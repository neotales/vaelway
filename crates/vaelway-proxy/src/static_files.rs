//! Pure-Rust, zero-`unsafe` static file server with symlink jail, precompressed
//! sidecars, conditional requests, and single byte-range streaming.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::SystemTime;

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full};
use time::format_description::FormatItem;
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};
use tokio::io::{AsyncRead, AsyncSeekExt, ReadBuf};
use vaelway_core::config::FileServerConfig;

use crate::l7::{BoxError, ProxyBody};

const CHUNK_SIZE: usize = 64 * 1024;
const SLAB_SIZE: usize = 256 * 1024;

/// Process-wide cache of canonicalized static roots, keyed by configured root.
/// Avoids two blocking `tokio::fs` hops per request; misses canonicalize once.
fn root_cache() -> &'static Mutex<BTreeMap<PathBuf, PathBuf>> {
    static CACHE: OnceLock<Mutex<BTreeMap<PathBuf, PathBuf>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

async fn cached_root_canon(root: &Path) -> Option<PathBuf> {
    if let Some(hit) = root_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(root)
        .cloned()
    {
        return Some(hit);
    }
    let canon = tokio::fs::canonicalize(root).await.ok()?;
    root_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(root.to_path_buf(), canon.clone());
    Some(canon)
}

const IMF_FIXDATE: &[FormatItem<'static>] = time::macros::format_description!(
    "[weekday repr:short], [day] [month repr:short] [year padding:zero] [hour]:[minute]:[second] GMT"
);
const ASCTIME_DATE: &[FormatItem<'static>] = time::macros::format_description!(
    "[weekday repr:short] [month repr:short] [day padding:space] [hour]:[minute]:[second] [year padding:zero]"
);
const RFC850_DATE: &[FormatItem<'static>] = time::macros::format_description!(
    "[weekday repr:long], [day]-[month repr:short]-[year repr:last_two] [hour]:[minute]:[second] GMT"
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContentEncoding {
    Zstd,
    Br,
    Gzip,
}

impl ContentEncoding {
    const fn preference(self) -> u8 {
        match self {
            Self::Zstd => 3,
            Self::Br => 2,
            Self::Gzip => 1,
        }
    }

    const fn header_value(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Br => "br",
            Self::Gzip => "gzip",
        }
    }

    const fn file_ext(self) -> &'static str {
        match self {
            Self::Zstd => ".zst",
            Self::Br => ".br",
            Self::Gzip => ".gz",
        }
    }

    const fn etag_suffix(self) -> &'static str {
        match self {
            Self::Zstd => "-zst",
            Self::Br => "-br",
            Self::Gzip => "-gz",
        }
    }
}

enum ResolveOutcome {
    Found {
        canon: PathBuf,
        meta: std::fs::Metadata,
    },
    NotFound,
    Rejected,
}

enum ParsedRange {
    Single { start: u64, end: u64 },
    Unsatisfiable,
    Ignore,
}

/// Streams up to `remaining` bytes from a [`tokio::fs::File`] in bounded 64 KiB chunks.
struct FileRangeBody {
    file: tokio::fs::File,
    remaining: u64,
    buf: BytesMut,
}

impl FileRangeBody {
    fn new(file: tokio::fs::File, len: u64) -> Self {
        Self {
            file,
            remaining: len,
            buf: BytesMut::with_capacity(SLAB_SIZE),
        }
    }
}

impl Body for FileRangeBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }

        let to_read = usize::try_from(this.remaining.min(CHUNK_SIZE as u64)).unwrap_or(CHUNK_SIZE);
        if this.buf.capacity() < to_read {
            this.buf.reserve(to_read - this.buf.capacity());
        }
        if this.buf.len() != to_read {
            this.buf.resize(to_read, 0);
        }

        let mut read_buf = ReadBuf::new(&mut this.buf[..to_read]);
        match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(Box::new(err))))
            }
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    this.remaining = 0;
                    return Poll::Ready(Some(Err(Box::new(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "static file truncated while streaming",
                    )))));
                }
                this.remaining -= n as u64;
                // Copy out of the reusable slab instead of `split_to`, which would
                // detach the whole allocation and force a fresh 64 KiB alloc per chunk.
                let chunk = Bytes::copy_from_slice(&this.buf[..n]);
                this.buf.clear();
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }
}

/// Serves a static file request using `cfg` against `rewritten_path`.
#[expect(
    clippy::too_many_lines,
    reason = "ordered static file pipeline kept together for security and RFC 9110 review"
)]
pub(crate) async fn serve(
    cfg: &FileServerConfig,
    method: &Method,
    req_headers: &HeaderMap,
    rewritten_path: &str,
) -> Response<ProxyBody> {
    if *method != Method::GET && *method != Method::HEAD {
        let mut res = text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        res.headers_mut()
            .insert(http::header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return res;
    }

    let Ok((segments, trailing_slash)) = parse_relative_segments(rewritten_path, cfg.hidden_files)
    else {
        return text_response(StatusCode::NOT_FOUND, "not found");
    };

    let Some(root_canon) = cached_root_canon(&cfg.root).await else {
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "file server root unavailable",
        );
    };
    let Ok(root_meta) = tokio::fs::metadata(&root_canon).await else {
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "file server root unavailable",
        );
    };
    if !root_meta.is_dir() {
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "file server root unavailable",
        );
    }

    let (target_canon, target_meta) =
        match resolve_target(&root_canon, &segments, trailing_slash, cfg).await {
            ResolveOutcome::Found { canon, meta } => (canon, meta),
            ResolveOutcome::Rejected => return text_response(StatusCode::NOT_FOUND, "not found"),
            ResolveOutcome::NotFound => {
                let Some(fallback) = resolve_fallback(&root_canon, cfg).await else {
                    return text_response(StatusCode::NOT_FOUND, "not found");
                };
                fallback
            }
        };

    let content_type = mime_for_path(&target_canon);
    let (serve_canon, serve_meta, encoding) = if cfg.precompressed {
        match select_precompressed(&root_canon, &target_canon, req_headers, cfg.hidden_files).await
        {
            Some((canon, meta, enc)) => (canon, meta, Some(enc)),
            None => (target_canon, target_meta, None),
        }
    } else {
        (target_canon, target_meta, None)
    };

    let total_len = serve_meta.len();
    let mtime = serve_meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let mtime_utc = OffsetDateTime::from(mtime).to_offset(UtcOffset::UTC);
    let mtime_secs = mtime_utc.unix_timestamp();
    let mtime_nanos = mtime_utc.nanosecond();
    let last_modified = mtime_utc.format(IMF_FIXDATE).ok();
    let etag = cfg.etag.then(|| {
        let suffix = encoding.map_or("", ContentEncoding::etag_suffix);
        format!("\"{total_len}-{mtime_secs}-{mtime_nanos}{suffix}\"")
    });

    if is_not_modified(req_headers, etag.as_deref(), mtime_secs) {
        let mut res = empty_response(StatusCode::NOT_MODIFIED);
        apply_common_headers(
            res.headers_mut(),
            None,
            None,
            etag.as_deref(),
            last_modified.as_deref(),
            cfg.cache_control.as_deref(),
            cfg.precompressed,
        );
        return res;
    }

    let range_spec = if *method == Method::GET
        && let Some(range_header) = single_header(req_headers, &http::header::RANGE)
        && if_range_allows_request(req_headers, etag.as_deref(), mtime_secs)
    {
        parse_byte_range(&range_header, total_len)
    } else {
        ParsedRange::Ignore
    };

    match range_spec {
        ParsedRange::Unsatisfiable => {
            let mut res = empty_response(StatusCode::RANGE_NOT_SATISFIABLE);
            insert_header(
                res.headers_mut(),
                &http::header::CONTENT_RANGE,
                &format!("bytes */{total_len}"),
            );
            return res;
        }
        ParsedRange::Single { start, end } => {
            let len = end - start + 1;
            let Ok(mut file) = tokio::fs::File::open(&serve_canon).await else {
                return text_response(StatusCode::NOT_FOUND, "not found");
            };
            if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
                return text_response(StatusCode::INTERNAL_SERVER_ERROR, "file read error");
            }
            let body = FileRangeBody::new(file, len).boxed();
            let mut res = Response::new(body);
            *res.status_mut() = StatusCode::PARTIAL_CONTENT;
            apply_common_headers(
                res.headers_mut(),
                Some(content_type),
                encoding,
                etag.as_deref(),
                last_modified.as_deref(),
                cfg.cache_control.as_deref(),
                cfg.precompressed,
            );
            res.headers_mut().insert(
                http::header::ACCEPT_RANGES,
                HeaderValue::from_static("bytes"),
            );
            insert_header(
                res.headers_mut(),
                &http::header::CONTENT_RANGE,
                &format!("bytes {start}-{end}/{total_len}"),
            );
            insert_header(
                res.headers_mut(),
                &http::header::CONTENT_LENGTH,
                &len.to_string(),
            );
            return res;
        }
        ParsedRange::Ignore => {}
    }

    let body = if *method == Method::HEAD {
        empty_body()
    } else {
        let Ok(file) = tokio::fs::File::open(&serve_canon).await else {
            return text_response(StatusCode::NOT_FOUND, "not found");
        };
        FileRangeBody::new(file, total_len).boxed()
    };

    let mut res = Response::new(body);
    *res.status_mut() = StatusCode::OK;
    apply_common_headers(
        res.headers_mut(),
        Some(content_type),
        encoding,
        etag.as_deref(),
        last_modified.as_deref(),
        cfg.cache_control.as_deref(),
        cfg.precompressed,
    );
    res.headers_mut().insert(
        http::header::ACCEPT_RANGES,
        HeaderValue::from_static("bytes"),
    );
    insert_header(
        res.headers_mut(),
        &http::header::CONTENT_LENGTH,
        &total_len.to_string(),
    );
    res
}

fn empty_body() -> ProxyBody {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed()
}

fn empty_response(status: StatusCode) -> Response<ProxyBody> {
    let mut res = Response::new(empty_body());
    *res.status_mut() = status;
    res
}

fn text_response(status: StatusCode, text: &'static str) -> Response<ProxyBody> {
    let mut res = Response::new(
        Full::new(Bytes::from_static(text.as_bytes()))
            .map_err(|never| match never {})
            .boxed(),
    );
    *res.status_mut() = status;
    res
}

fn insert_header(headers: &mut HeaderMap, name: &HeaderName, value: &str) {
    if let Ok(val) = HeaderValue::from_str(value) {
        headers.insert(name, val);
    }
}

fn single_header(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok().map(str::to_owned)
}

fn apply_common_headers(
    headers: &mut HeaderMap,
    content_type: Option<&'static str>,
    encoding: Option<ContentEncoding>,
    etag: Option<&str>,
    last_modified: Option<&str>,
    cache_control: Option<&str>,
    precompressed: bool,
) {
    if let Some(ct) = content_type {
        headers.insert(http::header::CONTENT_TYPE, HeaderValue::from_static(ct));
    }
    if let Some(enc) = encoding {
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static(enc.header_value()),
        );
    }
    if let Some(etag) = etag {
        insert_header(headers, &http::header::ETAG, etag);
    }
    if let Some(lm) = last_modified {
        insert_header(headers, &http::header::LAST_MODIFIED, lm);
    }
    if let Some(cc) = cache_control {
        insert_header(headers, &http::header::CACHE_CONTROL, cc);
    }
    if !headers.contains_key(http::header::X_CONTENT_TYPE_OPTIONS) {
        headers.insert(
            http::header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
    }
    if precompressed {
        crate::cors::append_vary(headers, &["Accept-Encoding"]);
    }
}

fn has_hidden_component(root: &Path, canon: &Path) -> bool {
    canon.strip_prefix(root).is_ok_and(|rel| {
        rel.components().any(|c| {
            c.as_os_str()
                .to_str()
                .is_some_and(|s| s.starts_with('.') && s != ".")
        })
    })
}

fn parse_relative_segments(
    rewritten_path: &str,
    hidden_files: bool,
) -> Result<(Vec<String>, bool), ()> {
    if rewritten_path.contains('\0') || rewritten_path.contains('\\') {
        return Err(());
    }
    let trailing_slash = rewritten_path.ends_with('/') && rewritten_path != "/";
    let rel = rewritten_path.strip_prefix('/').unwrap_or(rewritten_path);
    if rel.is_empty() {
        return Ok((Vec::new(), true));
    }

    let mut segments = Vec::new();
    for raw in rel.split('/') {
        if raw.is_empty() {
            continue;
        }
        let decoded = percent_decode_segment(raw)?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || vaelway_core::config::has_windows_drive_prefix(&decoded)
        {
            return Err(());
        }
        if !hidden_files && decoded.starts_with('.') {
            return Err(());
        }
        segments.push(decoded);
    }
    Ok((segments, trailing_slash))
}

fn percent_decode_segment(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 || b == b'/' || b == b'\\' {
            return Err(());
        }
        if b == b'%' {
            let hi = hex_val(*bytes.get(i + 1).ok_or(())?)?;
            let lo = hex_val(*bytes.get(i + 2).ok_or(())?)?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 || decoded == b'/' || decoded == b'\\' {
                return Err(());
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_val(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

async fn resolve_target(
    root_canon: &Path,
    segments: &[String],
    trailing_slash: bool,
    cfg: &FileServerConfig,
) -> ResolveOutcome {
    let mut candidate = root_canon.to_path_buf();
    for seg in segments {
        candidate.push(seg);
    }

    let Ok(canon) = tokio::fs::canonicalize(&candidate).await else {
        return ResolveOutcome::NotFound;
    };
    if !canon.starts_with(root_canon) {
        return ResolveOutcome::Rejected;
    }
    if !cfg.hidden_files && has_hidden_component(root_canon, &canon) {
        return ResolveOutcome::Rejected;
    }

    let Ok(meta) = tokio::fs::metadata(&canon).await else {
        return ResolveOutcome::NotFound;
    };
    if meta.is_file() {
        if trailing_slash {
            return ResolveOutcome::NotFound;
        }
        return ResolveOutcome::Found { canon, meta };
    }
    if meta.is_dir() {
        for index_name in &cfg.index {
            if index_name.is_empty()
                || index_name == "."
                || index_name == ".."
                || index_name.contains(['/', '\\', '\0'])
                || vaelway_core::config::has_windows_drive_prefix(index_name)
                || (!cfg.hidden_files && index_name.starts_with('.'))
            {
                continue;
            }
            let idx_cand = canon.join(index_name);
            let Ok(idx_canon) = tokio::fs::canonicalize(&idx_cand).await else {
                continue;
            };
            if !idx_canon.starts_with(root_canon)
                || (!cfg.hidden_files && has_hidden_component(root_canon, &idx_canon))
            {
                return ResolveOutcome::Rejected;
            }
            if let Ok(idx_meta) = tokio::fs::metadata(&idx_canon).await
                && idx_meta.is_file()
            {
                return ResolveOutcome::Found {
                    canon: idx_canon,
                    meta: idx_meta,
                };
            }
        }
        return ResolveOutcome::NotFound;
    }

    ResolveOutcome::Rejected
}

async fn resolve_fallback(
    root_canon: &Path,
    cfg: &FileServerConfig,
) -> Option<(PathBuf, std::fs::Metadata)> {
    let fb = cfg.fallback.as_deref()?;
    if !vaelway_core::config::is_clean_file_server_fallback(fb) {
        return None;
    }
    let mut fb_cand = root_canon.to_path_buf();
    for seg in fb.split('/') {
        if !cfg.hidden_files && seg.starts_with('.') {
            return None;
        }
        fb_cand.push(seg);
    }
    let fb_canon = tokio::fs::canonicalize(&fb_cand).await.ok()?;
    if !fb_canon.starts_with(root_canon)
        || (!cfg.hidden_files && has_hidden_component(root_canon, &fb_canon))
    {
        return None;
    }
    let fb_meta = tokio::fs::metadata(&fb_canon).await.ok()?;
    fb_meta.is_file().then_some((fb_canon, fb_meta))
}

async fn select_precompressed(
    root_canon: &Path,
    target_canon: &Path,
    req_headers: &HeaderMap,
    hidden_files: bool,
) -> Option<(PathBuf, std::fs::Metadata, ContentEncoding)> {
    if !req_headers.contains_key(http::header::ACCEPT_ENCODING) {
        return None;
    }
    let candidates = parse_accept_encoding(req_headers);
    if candidates.is_empty() {
        return None;
    }
    for encoding in candidates {
        let mut os = OsString::from(target_canon.as_os_str());
        os.push(encoding.file_ext());
        let sidecar_cand = PathBuf::from(os);
        let Ok(sidecar_canon) = tokio::fs::canonicalize(&sidecar_cand).await else {
            continue;
        };
        if !sidecar_canon.starts_with(root_canon)
            || (!hidden_files && has_hidden_component(root_canon, &sidecar_canon))
        {
            continue;
        }
        if let Ok(sidecar_meta) = tokio::fs::metadata(&sidecar_canon).await
            && sidecar_meta.is_file()
        {
            return Some((sidecar_canon, sidecar_meta, encoding));
        }
    }
    None
}

fn parse_accept_encoding(headers: &HeaderMap) -> Vec<ContentEncoding> {
    let mut zstd_q = None;
    let mut br_q = None;
    let mut gzip_q = None;
    let mut star_q = None;
    let mut saw_header = false;

    for value in headers.get_all(http::header::ACCEPT_ENCODING) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        saw_header = true;
        for item in raw.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.split(';');
            let coding = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let mut q = Some(1000_u16);
            for param in parts {
                let param = param.trim();
                if let Some((key, val)) = param.split_once('=')
                    && key.trim().eq_ignore_ascii_case("q")
                {
                    q = parse_q_value(val.trim());
                }
            }
            let Some(q) = q else {
                continue;
            };
            match coding.as_str() {
                "zstd" => zstd_q = Some(q),
                "br" => br_q = Some(q),
                "gzip" | "x-gzip" => gzip_q = Some(q),
                "*" => star_q = Some(q),
                _ => {}
            }
        }
    }

    if !saw_header {
        return Vec::new();
    }

    let mut ranked = [
        (ContentEncoding::Zstd, zstd_q.or(star_q).unwrap_or(0)),
        (ContentEncoding::Br, br_q.or(star_q).unwrap_or(0)),
        (ContentEncoding::Gzip, gzip_q.or(star_q).unwrap_or(0)),
    ]
    .into_iter()
    .filter(|(_, q)| *q > 0)
    .collect::<Vec<_>>();

    ranked.sort_by(|(enc_a, q_a), (enc_b, q_b)| {
        q_b.cmp(q_a)
            .then_with(|| enc_b.preference().cmp(&enc_a.preference()))
    });
    ranked.into_iter().map(|(enc, _)| enc).collect()
}

fn parse_q_value(raw: &str) -> Option<u16> {
    if raw == "1" || raw == "1." || raw == "1.0" || raw == "1.00" || raw == "1.000" {
        return Some(1000);
    }
    if raw == "0" || raw == "0." {
        return Some(0);
    }
    let frac = raw.strip_prefix("0.")?;
    if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = frac.parse::<u16>().ok()?;
    let scale = match frac.len() {
        1 => 100,
        2 => 10,
        3 => 1,
        _ => return None,
    };
    Some(digits * scale)
}

fn if_none_match_matches(req_headers: &HeaderMap, current_etag: Option<&str>) -> bool {
    let current_opaque = current_etag.map(strip_weak_prefix);
    for value in req_headers.get_all(http::header::IF_NONE_MATCH) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for tag in split_etag_list(raw) {
            if tag == "*" || current_opaque.is_some_and(|cur| strip_weak_prefix(tag) == cur) {
                return true;
            }
        }
    }
    false
}

fn is_not_modified(req_headers: &HeaderMap, current_etag: Option<&str>, mtime_secs: i64) -> bool {
    if req_headers.contains_key(http::header::IF_NONE_MATCH) {
        return if_none_match_matches(req_headers, current_etag);
    }

    if let Some(ims) = single_header(req_headers, &http::header::IF_MODIFIED_SINCE)
        && let Some(ims_secs) = parse_http_date(&ims)
    {
        return mtime_secs <= ims_secs;
    }
    false
}

fn strip_weak_prefix(tag: &str) -> &str {
    tag.strip_prefix("W/").unwrap_or(tag)
}

fn split_etag_list(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0;

    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                let token = raw[start..idx].trim();
                if !token.is_empty() {
                    out.push(token);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = raw[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn if_range_allows_request(
    req_headers: &HeaderMap,
    current_etag: Option<&str>,
    mtime_secs: i64,
) -> bool {
    if !req_headers.contains_key(http::header::IF_RANGE) {
        return true;
    }
    let Some(raw) = single_header(req_headers, &http::header::IF_RANGE) else {
        return false;
    };
    if_range_allows(Some(&raw), current_etag, mtime_secs)
}

fn if_range_allows(if_range: Option<&str>, current_etag: Option<&str>, mtime_secs: i64) -> bool {
    let Some(raw) = if_range.map(str::trim) else {
        return true;
    };
    if raw.starts_with('"') || raw.starts_with("W/\"") {
        if raw.starts_with("W/") {
            return false;
        }
        return current_etag.is_some_and(|etag| etag == raw);
    }
    parse_http_date(raw).is_some_and(|ir_secs| mtime_secs == ir_secs)
}

fn parse_http_date(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if let Ok(dt) = PrimitiveDateTime::parse(trimmed, IMF_FIXDATE) {
        return Some(dt.assume_utc().unix_timestamp());
    }
    if let Ok(dt) = PrimitiveDateTime::parse(trimmed, RFC850_DATE) {
        return Some(dt.assume_utc().unix_timestamp());
    }
    if let Ok(dt) = PrimitiveDateTime::parse(trimmed, ASCTIME_DATE) {
        return Some(dt.assume_utc().unix_timestamp());
    }
    OffsetDateTime::parse(trimmed, &time::format_description::well_known::Rfc2822)
        .ok()
        .map(OffsetDateTime::unix_timestamp)
}

fn parse_byte_range(raw: &str, total_len: u64) -> ParsedRange {
    let trimmed = raw.trim();
    let Some(prefix) = trimmed.get(..6) else {
        return ParsedRange::Ignore;
    };
    if !prefix.eq_ignore_ascii_case("bytes=") {
        return ParsedRange::Ignore;
    }
    let set = trimmed[6..].trim();
    if set.is_empty() || set.contains(',') {
        return ParsedRange::Ignore;
    }
    let Some((start_str, end_str)) = set.split_once('-') else {
        return ParsedRange::Ignore;
    };
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        if end_str.is_empty() || !end_str.bytes().all(|b| b.is_ascii_digit()) {
            return ParsedRange::Ignore;
        }
        let Ok(suffix) = end_str.parse::<u64>() else {
            return ParsedRange::Unsatisfiable;
        };
        if suffix == 0 || total_len == 0 {
            return ParsedRange::Unsatisfiable;
        }
        return ParsedRange::Single {
            start: total_len.saturating_sub(suffix),
            end: total_len - 1,
        };
    }

    if !start_str.bytes().all(|b| b.is_ascii_digit()) {
        return ParsedRange::Ignore;
    }
    let Ok(start) = start_str.parse::<u64>() else {
        return ParsedRange::Unsatisfiable;
    };

    if end_str.is_empty() {
        if start >= total_len {
            return ParsedRange::Unsatisfiable;
        }
        return ParsedRange::Single {
            start,
            end: total_len - 1,
        };
    }

    if !end_str.bytes().all(|b| b.is_ascii_digit()) {
        return ParsedRange::Ignore;
    }
    let Ok(end) = end_str.parse::<u64>() else {
        return ParsedRange::Ignore;
    };
    if start > end || start >= total_len {
        return ParsedRange::Unsatisfiable;
    }
    ParsedRange::Single {
        start,
        end: end.min(total_len - 1),
    }
}

fn mime_for_path(path: &Path) -> &'static str {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return "application/octet-stream";
    };
    let is = |name: &str| ext.eq_ignore_ascii_case(name);
    if is("html") || is("htm") {
        "text/html; charset=utf-8"
    } else if is("css") {
        "text/css; charset=utf-8"
    } else if is("js") || is("mjs") {
        "application/javascript; charset=utf-8"
    } else if is("json") || is("map") {
        "application/json; charset=utf-8"
    } else if is("svg") {
        "image/svg+xml"
    } else if is("png") {
        "image/png"
    } else if is("jpg") || is("jpeg") {
        "image/jpeg"
    } else if is("gif") {
        "image/gif"
    } else if is("webp") {
        "image/webp"
    } else if is("avif") {
        "image/avif"
    } else if is("ico") {
        "image/x-icon"
    } else if is("woff") {
        "font/woff"
    } else if is("woff2") {
        "font/woff2"
    } else if is("ttf") {
        "font/ttf"
    } else if is("otf") {
        "font/otf"
    } else if is("wasm") {
        "application/wasm"
    } else if is("txt") {
        "text/plain; charset=utf-8"
    } else if is("xml") {
        "application/xml; charset=utf-8"
    } else if is("pdf") {
        "application/pdf"
    } else if is("mp4") {
        "video/mp4"
    } else if is("webm") {
        "video/webm"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_encoding_respects_q_weights_zero_exclusion_and_preference() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, br, zstd"),
        );
        assert_eq!(
            parse_accept_encoding(&headers),
            vec![
                ContentEncoding::Zstd,
                ContentEncoding::Br,
                ContentEncoding::Gzip
            ]
        );

        headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("zstd;q=0, gzip;q=0.5, br;q=1.0"),
        );
        assert_eq!(
            parse_accept_encoding(&headers),
            vec![ContentEncoding::Br, ContentEncoding::Gzip]
        );

        headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("*;q=0.8, zstd;q=0"),
        );
        assert_eq!(
            parse_accept_encoding(&headers),
            vec![ContentEncoding::Br, ContentEncoding::Gzip]
        );
    }

    #[test]
    fn byte_range_parser_handles_single_suffix_multi_and_unsatisfiable() {
        assert!(matches!(
            parse_byte_range("bytes=0-3", 10),
            ParsedRange::Single { start: 0, end: 3 }
        ));
        assert!(matches!(
            parse_byte_range("bytes=4-99", 10),
            ParsedRange::Single { start: 4, end: 9 }
        ));
        assert!(matches!(
            parse_byte_range("bytes=4-", 10),
            ParsedRange::Single { start: 4, end: 9 }
        ));
        assert!(matches!(
            parse_byte_range("bytes=-4", 10),
            ParsedRange::Single { start: 6, end: 9 }
        ));
        assert!(matches!(
            parse_byte_range("bytes=-99", 10),
            ParsedRange::Single { start: 0, end: 9 }
        ));
        assert!(matches!(
            parse_byte_range("bytes=10-12", 10),
            ParsedRange::Unsatisfiable
        ));
        assert!(matches!(
            parse_byte_range("bytes=5-2", 10),
            ParsedRange::Unsatisfiable
        ));
        assert!(matches!(
            parse_byte_range("bytes=-0", 10),
            ParsedRange::Unsatisfiable
        ));
        assert!(matches!(
            parse_byte_range("bytes=-4", 0),
            ParsedRange::Unsatisfiable
        ));
        assert!(matches!(
            parse_byte_range("bytes=0-1, 4-5", 10),
            ParsedRange::Ignore
        ));
    }

    #[test]
    fn http_date_roundtrips_and_if_range_enforces_strong_tags() {
        let dt = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let formatted = dt.format(IMF_FIXDATE).unwrap();
        assert_eq!(formatted, "Tue, 14 Nov 2023 22:13:20 GMT");
        assert_eq!(parse_http_date(&formatted), Some(1_700_000_000));
        assert_eq!(
            parse_http_date("Sun Nov  6 08:49:37 1994"),
            Some(784_111_777)
        );

        assert!(if_range_allows(
            Some("\"10-1700000000-0\""),
            Some("\"10-1700000000-0\""),
            1_700_000_000
        ));
        assert!(!if_range_allows(
            Some("W/\"10-1700000000-0\""),
            Some("\"10-1700000000-0\""),
            1_700_000_000
        ));
        assert!(if_range_allows(
            Some(&formatted),
            Some("\"10-1700000000-0\""),
            1_700_000_000
        ));
        assert!(!if_range_allows(
            Some("Tue, 14 Nov 2023 22:13:19 GMT"),
            Some("\"10-1700000000-0\""),
            1_700_000_000
        ));
    }

    #[test]
    fn hidden_dotfiles_and_traversal_segments_are_rejected() {
        assert!(parse_relative_segments("/.git/HEAD", false).is_err());
        assert!(parse_relative_segments("/%2egit/HEAD", false).is_err());
        assert!(parse_relative_segments("/sub/.secret", false).is_err());
        assert!(parse_relative_segments("/sub/%2e%2e/a", false).is_err());
        assert!(parse_relative_segments("/C:/Windows/win.ini", false).is_err());
        assert!(parse_relative_segments("/%43%3a/secret", false).is_err());
        assert!(parse_relative_segments("/C:secret.txt", false).is_err());
        assert!(parse_relative_segments("/.well-known/security.txt", true).is_ok());
        assert_eq!(
            parse_relative_segments("/2026-12-15T00:00:00.log", false).unwrap(),
            (vec!["2026-12-15T00:00:00.log".to_owned()], false)
        );
        assert_eq!(
            parse_relative_segments("/hello%20world.txt", false).unwrap(),
            (vec!["hello world.txt".to_owned()], false)
        );
    }

    #[tokio::test]
    async fn symlink_to_dotfile_blocked_and_nosniff_emitted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".secret"), b"topsecret").unwrap();
        std::fs::write(dir.path().join("hello.txt"), b"hello").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join(".secret"), dir.path().join("link.txt"))
            .unwrap();
        let cfg = FileServerConfig {
            root: dir.path().to_path_buf(),
            ..FileServerConfig::default()
        };
        let ok = serve(&cfg, &Method::GET, &HeaderMap::new(), "/hello.txt").await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers()["x-content-type-options"], "nosniff");
        #[cfg(unix)]
        {
            let blocked = serve(&cfg, &Method::GET, &HeaderMap::new(), "/link.txt").await;
            assert_eq!(blocked.status(), StatusCode::NOT_FOUND);
        }
    }

    #[test]
    fn duplicate_if_range_fails_closed_and_wildcard_inm_works_without_etag() {
        let mut dup_ir = HeaderMap::new();
        dup_ir.append(
            http::header::IF_RANGE,
            HeaderValue::from_static("\"10-1700000000-0\""),
        );
        dup_ir.append(
            http::header::IF_RANGE,
            HeaderValue::from_static("\"10-1700000000-0\""),
        );
        assert!(!if_range_allows_request(
            &dup_ir,
            Some("\"10-1700000000-0\""),
            1_700_000_000
        ));

        let mut non_utf8_ir = HeaderMap::new();
        non_utf8_ir.insert(
            http::header::IF_RANGE,
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert!(!if_range_allows_request(
            &non_utf8_ir,
            Some("\"10-1700000000-0\""),
            1_700_000_000
        ));

        let mut inm_star = HeaderMap::new();
        inm_star.insert(http::header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        assert!(if_none_match_matches(&inm_star, None));
        assert!(is_not_modified(&inm_star, None, 1_700_000_000));

        let mut inm_tag = HeaderMap::new();
        inm_tag.insert(
            http::header::IF_NONE_MATCH,
            HeaderValue::from_static("\"abc\""),
        );
        assert!(!if_none_match_matches(&inm_tag, None));
        assert!(!is_not_modified(&inm_tag, None, 1_700_000_000));
    }
}
