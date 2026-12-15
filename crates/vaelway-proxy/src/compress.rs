//! Dynamic pure-Rust response compression (`gzip`, `brotli`, `zstd`).
//!
//! Eligibility gates, `Accept-Encoding` q-value negotiation aligned with
//! `static_files`, header mutations, and a streaming [`CompressBody`] that
//! wraps the inner proxy body frame-by-frame.

use std::io::Write as _;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{HeaderMap, HeaderValue, Method, Response};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full};
use vaelway_core::config::{CompressionAlgorithm, CompressionConfig};

use crate::l7::{BoxError, ProxyBody};

fn empty_body() -> ProxyBody {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed()
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Parses `Accept-Encoding` q-values for the supported codings (aligned with
/// `static_files::parse_accept_encoding`): returns `(zstd, br, gzip, *)` q in
/// thousandths, or `None` for an unparseable q parameter.
fn accept_encoding_qvalues(headers: &HeaderMap) -> [Option<u16>; 4] {
    let mut values: [Option<u16>; 4] = [None, None, None, None];
    for value in headers.get_all(http::header::ACCEPT_ENCODING) {
        let Ok(raw) = value.to_str() else { continue };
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
            let Some(q) = q else { continue };
            let slot = match coding.as_str() {
                "zstd" => &mut values[0],
                "br" => &mut values[1],
                "gzip" | "x-gzip" => &mut values[2],
                "*" => &mut values[3],
                _ => continue,
            };
            *slot = Some(q);
        }
    }
    values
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

/// Negotiates the algorithm to use: highest client q-value wins, ties broken
/// by the configured `algorithms` preference order.
fn negotiate(
    headers: &HeaderMap,
    configured: &[CompressionAlgorithm],
) -> Option<CompressionAlgorithm> {
    if !headers.contains_key(http::header::ACCEPT_ENCODING) {
        return None;
    }
    let [zstd_q, br_q, gzip_q, star_q] = accept_encoding_qvalues(headers);
    let q_for = |alg: CompressionAlgorithm| -> u16 {
        let explicit = match alg {
            CompressionAlgorithm::Zstd => zstd_q,
            CompressionAlgorithm::Br => br_q,
            CompressionAlgorithm::Gzip => gzip_q,
        };
        explicit.or(star_q).unwrap_or(0)
    };
    configured
        .iter()
        .enumerate()
        .filter(|(_, alg)| q_for(**alg) > 0)
        .max_by(|(idx_a, alg_a), (idx_b, alg_b)| {
            q_for(**alg_a)
                .cmp(&q_for(**alg_b))
                .then_with(|| idx_b.cmp(idx_a))
        })
        .map(|(_, alg)| *alg)
}

fn builtin_uncompressible(content_type: &str) -> bool {
    if content_type.starts_with("video/") || content_type.starts_with("audio/") {
        return true;
    }
    if content_type.starts_with("image/") && content_type != "image/svg+xml" {
        return true;
    }
    content_type.starts_with("application/grpc")
        || matches!(
            content_type,
            "font/woff2"
                | "application/zip"
                | "application/gzip"
                | "application/zstd"
                | "application/x-brotli"
                | "application/pdf"
        )
}

fn has_no_transform(headers: &HeaderMap) -> bool {
    headers
        .get_all(http::header::CACHE_CONTROL)
        .iter()
        .any(|value| {
            value.to_str().is_ok_and(|raw| {
                raw.split(',').any(|directive| {
                    directive
                        .split(';')
                        .next()
                        .is_some_and(|token| token.trim().eq_ignore_ascii_case("no-transform"))
                })
            })
        })
}

fn known_content_length(headers: &HeaderMap, body: &ProxyBody) -> Option<u64> {
    header_value(headers, "content-length")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .or_else(|| body.size_hint().exact())
}

fn weaken_etags(headers: &mut HeaderMap) {
    if !headers.contains_key(http::header::ETAG) {
        return;
    }
    let replacements: Vec<HeaderValue> = headers
        .get_all(http::header::ETAG)
        .iter()
        .map(|value| {
            let raw = value.to_str().unwrap_or("");
            if raw.starts_with('"') {
                HeaderValue::from_str(&format!("W/{raw}")).unwrap_or_else(|_| value.clone())
            } else {
                value.clone()
            }
        })
        .collect();
    if replacements
        .iter()
        .zip(headers.get_all(http::header::ETAG).iter())
        .any(|(n, o)| n != o)
    {
        headers.remove(http::header::ETAG);
        for value in replacements {
            headers.append(http::header::ETAG, value);
        }
    }
}

enum Encoder {
    Gzip(GzEncoder<Vec<u8>>),
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
    /// `ruzstd` 0.9.1 `FrameCompressor` is pull-based (`Read` -> `Write`), not
    /// an incremental `Write` sink, so each inner data frame is emitted as its
    /// own zstd frame (concatenated frames are one valid zstd stream).
    Zstd {
        level: ruzstd::encoding::CompressionLevel,
        out: Vec<u8>,
        emitted_frame: bool,
    },
}

impl Encoder {
    fn new(algorithm: CompressionAlgorithm, config: &CompressionConfig) -> Self {
        match algorithm {
            CompressionAlgorithm::Gzip => Self::Gzip(GzEncoder::new(
                Vec::new(),
                Compression::new(config.gzip_level),
            )),
            CompressionAlgorithm::Br => Self::Brotli(Box::new(brotli::CompressorWriter::new(
                Vec::new(),
                4096,
                config.brotli_quality,
                20,
            ))),
            CompressionAlgorithm::Zstd => Self::Zstd {
                // ruzstd 0.9.1 only implements `Fastest`; `Default`/`Better`
                // are `unimplemented!()` there, so map them to `Fastest`.
                level: ruzstd::encoding::CompressionLevel::Fastest,
                out: Vec::new(),
                emitted_frame: false,
            },
        }
    }

    /// Feeds one data chunk; returns newly-produced compressed bytes.
    fn feed(&mut self, data: &[u8]) -> Result<Bytes, BoxError> {
        match self {
            Self::Gzip(encoder) => {
                encoder.write_all(data)?;
                encoder.flush()?;
                let taken = std::mem::take(encoder.get_mut());
                let cap = taken.capacity().min(256 * 1024);
                *encoder.get_mut() = Vec::with_capacity(cap);
                Ok(Bytes::from(taken))
            }
            Self::Brotli(writer) => {
                writer.write_all(data)?;
                writer.flush()?;
                let taken = std::mem::take(writer.get_mut());
                let cap = taken.capacity().min(256 * 1024);
                *writer.get_mut() = Vec::with_capacity(cap);
                Ok(Bytes::from(taken))
            }
            Self::Zstd {
                level,
                out,
                emitted_frame,
            } => {
                let mut compressor = ruzstd::encoding::FrameCompressor::new(*level);
                compressor.set_source(data);
                compressor.set_drain(&mut *out);
                compressor.compress();
                *emitted_frame = true;
                let taken = std::mem::take(out);
                let cap = taken.capacity().min(256 * 1024);
                *out = Vec::with_capacity(cap);
                Ok(Bytes::from(taken))
            }
        }
    }

    /// Finalizes the stream; returns any trailing compressed bytes.
    fn finish(self) -> Result<Bytes, BoxError> {
        match self {
            Self::Gzip(encoder) => Ok(Bytes::from(encoder.finish()?)),
            Self::Brotli(writer) => Ok(Bytes::from(writer.finish()?)),
            Self::Zstd {
                level,
                mut out,
                emitted_frame,
            } => {
                if emitted_frame {
                    Ok(Bytes::new())
                } else {
                    let empty: &[u8] = &[];
                    let mut compressor = ruzstd::encoding::FrameCompressor::new(level);
                    compressor.set_source(empty);
                    compressor.set_drain(&mut out);
                    compressor.compress();
                    Ok(Bytes::from(out))
                }
            }
        }
    }
}

/// Streaming compression wrapper around the inner proxy body.
struct CompressBody {
    inner: ProxyBody,
    encoder: Option<Encoder>,
    pending: Option<Bytes>,
    pending_trailers: Option<HeaderMap>,
    finalized: bool,
}

impl Body for CompressBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        loop {
            if let Some(bytes) = this.pending.take() {
                if bytes.is_empty() {
                    // fall through to produce/finish more output
                } else {
                    return Poll::Ready(Some(Ok(Frame::data(bytes))));
                }
            }
            if this.finalized {
                if let Some(trailers) = this.pending_trailers.take() {
                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                }
                return Poll::Ready(None);
            }
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(error))),
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => match this
                        .encoder
                        .as_mut()
                        .map_or(Ok(Bytes::new()), |e| e.feed(&data))
                    {
                        Ok(bytes) => {
                            this.pending = Some(bytes);
                        }
                        Err(error) => return Poll::Ready(Some(Err(error))),
                    },
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            this.pending_trailers = Some(trailers);
                        }
                        match this
                            .encoder
                            .take()
                            .map_or(Ok(Bytes::new()), Encoder::finish)
                        {
                            Ok(bytes) => this.pending = Some(bytes),
                            Err(error) => return Poll::Ready(Some(Err(error))),
                        }
                        this.finalized = true;
                    }
                },
                Poll::Ready(None) => {
                    match this
                        .encoder
                        .take()
                        .map_or(Ok(Bytes::new()), Encoder::finish)
                    {
                        Ok(bytes) => this.pending = Some(bytes),
                        Err(error) => return Poll::Ready(Some(Err(error))),
                    }
                    this.finalized = true;
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }

    fn is_end_stream(&self) -> bool {
        self.finalized && self.pending.is_none() && self.pending_trailers.is_none()
    }
}

/// Applies dynamic compression to `response` when the effective config and all
/// eligibility gates allow it. Always appends `Accept-Encoding` to `Vary`
/// for responses eligible except for the client's `Accept-Encoding`.
pub(crate) fn apply(
    response: &mut Response<ProxyBody>,
    method: &Method,
    request_headers: &HeaderMap,
    config: Option<&CompressionConfig>,
) {
    let Some(config) = config.filter(|c| c.enabled) else {
        return;
    };
    if *method == Method::HEAD || *method == Method::CONNECT {
        return;
    }
    let status = response.status().as_u16();
    if status == 304 {
        // A 304 must carry the Vary the corresponding 200 would have sent.
        crate::cors::append_vary(response.headers_mut(), &["Accept-Encoding"]);
        return;
    }
    if (100..200).contains(&status) || matches!(status, 204 | 206) {
        return;
    }
    let headers = response.headers();
    if headers.contains_key(http::header::CONTENT_ENCODING) {
        return;
    }
    if has_no_transform(headers) {
        return;
    }
    if let Some(raw_type) = header_value(headers, "content-type") {
        let content_type = raw_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if content_type == "text/event-stream" || builtin_uncompressible(&content_type) {
            return;
        }
        if config.exclude_content_types.iter().any(|entry| {
            let entry = entry.trim().to_ascii_lowercase();
            !entry.is_empty() && content_type.starts_with(&entry)
        }) {
            return;
        }
    }
    if let Some(length) = known_content_length(response.headers(), response.body())
        && (length == 0 || length < config.min_bytes.as_u64())
    {
        return;
    }

    crate::cors::append_vary(response.headers_mut(), &["Accept-Encoding"]);

    let Some(algorithm) = negotiate(request_headers, &config.algorithms) else {
        return;
    };

    let encoder = Encoder::new(algorithm, config);
    let inner = std::mem::replace(response.body_mut(), empty_body());
    *response.body_mut() = CompressBody {
        inner,
        encoder: Some(encoder),
        pending: None,
        pending_trailers: None,
        finalized: false,
    }
    .boxed();

    response.headers_mut().insert(
        http::header::CONTENT_ENCODING,
        HeaderValue::from_static(algorithm.as_str()),
    );
    response.headers_mut().remove(http::header::CONTENT_LENGTH);
    weaken_etags(response.headers_mut());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with_accept_encoding(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_str(value).unwrap(),
        );
        headers
    }

    #[test]
    fn negotiation_prefers_client_q_then_configured_order() {
        let all = [
            CompressionAlgorithm::Zstd,
            CompressionAlgorithm::Br,
            CompressionAlgorithm::Gzip,
        ];
        assert_eq!(
            negotiate(&headers_with_accept_encoding("gzip, br, zstd"), &all),
            Some(CompressionAlgorithm::Zstd)
        );
        assert_eq!(
            negotiate(&headers_with_accept_encoding("zstd;q=0, gzip;q=1"), &all),
            Some(CompressionAlgorithm::Gzip)
        );
        assert_eq!(
            negotiate(&headers_with_accept_encoding("br;q=0.5, gzip;q=0.9"), &all),
            Some(CompressionAlgorithm::Gzip)
        );
        assert_eq!(negotiate(&HeaderMap::new(), &all), None);
        assert_eq!(
            negotiate(&headers_with_accept_encoding("*;q=0.8, zstd;q=0"), &all),
            Some(CompressionAlgorithm::Br)
        );
        // Configured order wins ties.
        let gzip_first = [CompressionAlgorithm::Gzip, CompressionAlgorithm::Br];
        assert_eq!(
            negotiate(&headers_with_accept_encoding("br, gzip"), &gzip_first),
            Some(CompressionAlgorithm::Gzip)
        );
    }

    #[tokio::test]
    async fn compressed_body_preserves_trailers_and_decompressed_body() {
        use std::io::Read as _;

        let payload = Bytes::from("trailer-payload/".repeat(100));
        let frames = [
            Ok::<_, BoxError>(Frame::data(payload.clone())),
            Ok(Frame::trailers(HeaderMap::from_iter([(
                http::HeaderName::from_static("x-checksum"),
                HeaderValue::from_static("abc123"),
            )]))),
        ];
        let inner = http_body_util::StreamBody::new(futures_util::stream::iter(frames)).boxed();
        let config = CompressionConfig {
            algorithms: vec![CompressionAlgorithm::Gzip],
            min_bytes: vaelway_core::types::ConfigByteSize::from_bytes(1),
            ..CompressionConfig::default()
        };
        let mut response = Response::new(inner);
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain"),
        );
        apply(
            &mut response,
            &Method::GET,
            &headers_with_accept_encoding("gzip"),
            Some(&config),
        );
        assert_eq!(response.headers()["content-encoding"], "gzip");
        let collected = response.into_body().collect().await.unwrap();
        let trailers = collected.trailers().cloned();
        let wire = collected.to_bytes();
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&wire[..])
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, payload.as_ref());
        let trailers = trailers.expect("compressed response must preserve trailers");
        assert_eq!(trailers["x-checksum"], "abc123");
    }

    #[test]
    fn builtin_exclusions_follow_spec_list() {
        assert!(builtin_uncompressible("image/png"));
        assert!(!builtin_uncompressible("image/svg+xml"));
        assert!(builtin_uncompressible("video/mp4"));
        assert!(builtin_uncompressible("audio/mpeg"));
        assert!(builtin_uncompressible("font/woff2"));
        assert!(builtin_uncompressible("application/grpc"));
        assert!(builtin_uncompressible("application/grpc+proto"));
        assert!(builtin_uncompressible("application/pdf"));
        assert!(!builtin_uncompressible("application/json"));
        assert!(!builtin_uncompressible("text/event-stream"));
    }
}
