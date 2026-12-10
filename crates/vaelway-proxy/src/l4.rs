//! Bounded protocol negotiation and transparent TCP/TLS tunnels.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use vaelway_core::config::TcpTlsMode;
use vaelway_core::snapshot::{CompiledTcpService, RuntimeSnapshot};
use vaelway_tls::{DynamicCertResolver, build_upstream_tls_config};

use crate::health::HealthRegistry;

/// A safe stream adapter that replays consumed negotiation bytes before reading the socket.
#[derive(Debug)]
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    /// Wraps a stream with bytes to replay.
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
    /// Returns the underlying stream.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() && buf.remaining() > 0 {
            let end = (this.offset + buf.remaining()).min(this.prefix.len());
            buf.put_slice(&this.prefix[this.offset..end]);
            this.offset = end;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub(crate) type BoxIo = Box<dyn Io>;

pub(crate) struct IdleStream<S> {
    inner: S,
    timeout: Duration,
    deadline: Pin<Box<tokio::time::Sleep>>,
    read_timeout: Duration,
    write_timeout: Duration,
    read_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    write_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl<S> IdleStream<S> {
    pub(crate) fn new(inner: S, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            deadline: Box::pin(tokio::time::sleep(timeout)),
            read_timeout: timeout,
            write_timeout: timeout,
            read_deadline: None,
            write_deadline: None,
        }
    }
    pub(crate) fn with_timeouts(inner: S, idle: Duration, read: Duration, write: Duration) -> Self {
        let mut stream = Self::new(inner, idle);
        stream.read_timeout = read;
        stream.write_timeout = write;
        stream
    }
    fn progress(&mut self) {
        self.deadline
            .as_mut()
            .reset(tokio::time::Instant::now() + self.timeout);
    }
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        std::future::Future::poll(self.deadline.as_mut(), cx).is_ready()
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for IdleStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.expired(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if result.is_pending() {
            let deadline = this
                .read_deadline
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(this.read_timeout)));
            if std::future::Future::poll(deadline.as_mut(), cx).is_ready() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
        } else {
            this.read_deadline = None;
        }
        if buf.filled().len() > before {
            this.progress();
        }
        result
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for IdleStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.expired(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if result.is_pending() {
            let deadline = this
                .write_deadline
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(this.write_timeout)));
            if std::future::Future::poll(deadline.as_mut(), cx).is_ready() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
        } else {
            this.write_deadline = None;
        }
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            this.progress();
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.expired(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
pub(crate) fn io_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

pub(crate) async fn connect(address: &str, timeout: Duration) -> io::Result<TcpStream> {
    tokio::time::timeout(timeout, TcpStream::connect(address))
        .await
        .map_err(io_error)?
}

pub(crate) async fn upstream_tls<S: Io + 'static>(
    stream: S,
    config: &vaelway_core::config::UpstreamTlsConfig,
    address: &str,
    http: bool,
) -> io::Result<BoxIo> {
    crate::install_ring();
    let mut tls = (*build_upstream_tls_config(config).map_err(io_error)?).clone();
    if !http {
        tls.alpn_protocols.clear();
        if config.postgres_direct {
            tls.alpn_protocols.push(b"postgresql".to_vec());
        }
    }
    let host = config.server_name.clone().unwrap_or_else(|| {
        address.parse::<http::uri::Authority>().map_or_else(
            |_| address.into(),
            |a| a.host().trim_matches(['[', ']']).to_owned(),
        )
    });
    let name = ServerName::try_from(host).map_err(io_error)?;
    let stream = TlsConnector::from(Arc::new(tls))
        .connect(name, stream)
        .await?;
    if !http && config.postgres_direct && stream.get_ref().1.alpn_protocol() != Some(b"postgresql")
    {
        return Err(invalid("PostgreSQL direct TLS requires postgresql ALPN"));
    }
    Ok(Box::new(stream))
}

fn sni_score(pattern: &str, host: &str) -> Option<usize> {
    if !vaelway_core::config::host_matches_pattern(host, pattern) {
        None
    } else if pattern.eq_ignore_ascii_case(host) {
        Some(usize::MAX)
    } else if pattern == "*" {
        Some(0)
    } else {
        pattern.strip_prefix("*.").map(str::len)
    }
}

fn service_for<'a>(
    services: &'a [&CompiledTcpService],
    host: Option<&str>,
) -> Option<&'a CompiledTcpService> {
    services
        .iter()
        .filter_map(|s| {
            let score = if s.sni.is_empty() {
                Some(0)
            } else {
                host.and_then(|host| s.sni.iter().filter_map(|p| sni_score(p, host)).max())
            };
            score.map(|score| (*s, score))
        })
        .max_by_key(|(_, score)| *score)
        .map(|(s, _)| s)
}

// All offsets and lengths are checked against the enclosing vector before access.
fn take<'a>(bytes: &mut &'a [u8], count: usize) -> io::Result<&'a [u8]> {
    if bytes.len() < count {
        return Err(invalid("truncated ClientHello"));
    }
    let (head, tail) = bytes.split_at(count);
    *bytes = tail;
    Ok(head)
}
fn u16_value(bytes: &mut &[u8]) -> io::Result<usize> {
    let b = take(bytes, 2)?;
    Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
}

/// Parses an SNI hostname from a complete, bounded TLS handshake record.
///
/// # Errors
/// Rejects truncated or malformed record/extension lengths.
pub fn parse_client_hello_sni(record: &[u8]) -> io::Result<Option<String>> {
    let mut bytes = record;
    let mut assembled = Vec::new();
    while !bytes.is_empty() {
        let header = take(&mut bytes, 5)?;
        if header[0] != 0x16 || header[1] != 3 || header[2] > 4 {
            return Err(invalid("not a TLS handshake"));
        }
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if assembled.len() + length > 16_384 {
            return Err(invalid("oversized ClientHello"));
        }
        assembled.extend_from_slice(take(&mut bytes, length)?);
    }
    let mut hello = assembled.as_slice();
    let handshake = take(&mut hello, 4)?;
    let length = (usize::from(handshake[1]) << 16)
        | (usize::from(handshake[2]) << 8)
        | usize::from(handshake[3]);
    if handshake[0] != 1 {
        return Err(invalid("not a ClientHello"));
    }
    let mut hello = take(&mut hello, length)?;
    take(&mut hello, 34)?;
    let length = usize::from(take(&mut hello, 1)?[0]);
    take(&mut hello, length)?;
    let length = u16_value(&mut hello)?;
    take(&mut hello, length)?;
    let length = usize::from(take(&mut hello, 1)?[0]);
    take(&mut hello, length)?;
    if hello.is_empty() {
        return Ok(None);
    }
    let length = u16_value(&mut hello)?;
    let mut extensions = take(&mut hello, length)?;
    while !extensions.is_empty() {
        let kind = u16_value(&mut extensions)?;
        let length = u16_value(&mut extensions)?;
        let mut ext = take(&mut extensions, length)?;
        if kind == 0 {
            let length = u16_value(&mut ext)?;
            let mut names = take(&mut ext, length)?;
            while !names.is_empty() {
                let kind = take(&mut names, 1)?[0];
                let length = u16_value(&mut names)?;
                let name = take(&mut names, length)?;
                if kind == 0 {
                    let name = std::str::from_utf8(name).map_err(io_error)?;
                    if name.is_empty()
                        || !name.is_ascii()
                        || name.bytes().any(|b| b.is_ascii_control())
                    {
                        return Err(invalid("invalid SNI"));
                    }
                    return Ok(Some(name.to_ascii_lowercase()));
                }
            }
        }
    }
    Ok(None)
}

async fn hello<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut raw = Vec::new();
        let mut assembled = Vec::new();
        loop {
            let mut head = [0; 5];
            stream.read_exact(&mut head).await?;
            let length = usize::from(u16::from_be_bytes([head[3], head[4]]));
            if head[0] != 0x16
                || head[1] != 3
                || head[2] > 4
                || length == 0
                || raw.len() + 5 + length > 16_384
            {
                return Err(invalid("invalid or oversized ClientHello"));
            }
            raw.extend_from_slice(&head);
            let start = raw.len();
            raw.resize(start + length, 0);
            stream.read_exact(&mut raw[start..]).await?;
            assembled.extend_from_slice(&raw[start..]);
            if assembled.len() >= 4 {
                let length = (usize::from(assembled[1]) << 16)
                    | (usize::from(assembled[2]) << 8)
                    | usize::from(assembled[3]);
                if assembled[0] != 1 || length + 4 > 16_384 {
                    return Err(invalid("invalid or oversized ClientHello"));
                }
                if assembled.len() >= length + 4 {
                    return Ok(raw);
                }
            }
        }
    })
    .await
    .map_err(io_error)?
}

async fn postgres_client<S: Io + 'static>(
    mut stream: S,
    acceptor: &TlsAcceptor,
    required: bool,
) -> io::Result<Option<BoxIo>> {
    let mut gss_attempts = 0;
    loop {
        let first = stream.read_u8().await?;
        if first == 0x16 {
            let tls = acceptor
                .accept(PrefixedStream::new(vec![first], stream))
                .await?;
            if tls.get_ref().1.alpn_protocol() != Some(b"postgresql") {
                return Err(invalid("PostgreSQL direct TLS requires postgresql ALPN"));
            }
            return Ok(Some(Box::new(tls)));
        }
        if first != 0 {
            return Err(invalid("invalid PostgreSQL startup"));
        }
        let mut header = [0; 8];
        header[0] = first;
        stream.read_exact(&mut header[1..]).await?;
        let length = u32::from_be_bytes(header[..4].try_into().map_err(io_error)?);
        let code = u32::from_be_bytes(header[4..].try_into().map_err(io_error)?);
        match (length, code) {
            (8, 0x04d2_1630) => {
                if gss_attempts >= 2 {
                    return Err(invalid("too many PostgreSQL GSSENC requests"));
                }
                gss_attempts += 1;
                stream.write_all(b"N").await?;
                stream.flush().await?;
            }
            (8, 0x04d2_162f) => {
                stream.write_all(b"S").await?;
                stream.flush().await?;
                return Ok(Some(Box::new(acceptor.accept(stream).await?)));
            }
            _ if required => {
                let fields = b"SFATAL\0C28000\0MTLS required\0\0";
                stream.write_u8(b'E').await?;
                stream
                    .write_u32(u32::try_from(fields.len() + 4).map_err(io_error)?)
                    .await?;
                stream.write_all(fields).await?;
                stream.shutdown().await?;
                return Ok(None);
            }
            _ => return Ok(Some(Box::new(PrefixedStream::new(header.to_vec(), stream)))),
        }
    }
}

const MAX_MYSQL_PACKET: usize = 64 * 1024;
async fn packet<S: AsyncRead + Unpin + ?Sized>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    let length = usize::from(head[0]) | (usize::from(head[1]) << 8) | (usize::from(head[2]) << 16);
    if length == 0 || length > MAX_MYSQL_PACKET {
        return Err(invalid("invalid MySQL packet"));
    }
    let mut bytes = head.to_vec();
    bytes.resize(4 + length, 0);
    stream.read_exact(&mut bytes[4..]).await?;
    Ok(bytes)
}

fn mysql_capabilities(handshake: &[u8]) -> io::Result<usize> {
    if handshake.get(4) != Some(&10) || handshake.get(3) != Some(&0) {
        return Err(invalid("invalid HandshakeV10"));
    }
    let version_end = handshake[5..]
        .iter()
        .position(|b| *b == 0)
        .ok_or_else(|| invalid("unterminated server version"))?
        + 5;
    let offset = version_end + 1 + 4 + 8 + 1;
    if handshake.len() < offset + 2 {
        return Err(invalid("truncated capabilities"));
    }
    Ok(offset)
}

async fn mysql<S: Io + 'static, U: Io + 'static>(
    mut client: S,
    mut backend: U,
    acceptor: &TlsAcceptor,
    service: &CompiledTcpService,
    address: &str,
) -> io::Result<Option<(BoxIo, BoxIo)>> {
    let mut greeting = packet(&mut backend).await?;
    let offset = mysql_capabilities(&greeting)?;
    let supported = greeting[offset + 1] & 0x08 != 0;
    greeting[offset + 1] |= 0x08;
    client.write_all(&greeting).await?;
    let reply = packet(&mut client).await?;
    let caps = u32::from_le_bytes(
        reply
            .get(4..8)
            .ok_or_else(|| invalid("truncated client capabilities"))?
            .try_into()
            .map_err(io_error)?,
    );
    if caps & 0x0800 == 0 {
        if service.require_tls {
            let payload = b"\xff\x15\x04#28000TLS connection required";
            let length = u32::try_from(payload.len())
                .map_err(io_error)?
                .to_le_bytes();
            client
                .write_all(&[length[0], length[1], length[2], 2])
                .await?;
            client.write_all(payload).await?;
            client.shutdown().await?;
            return Ok(None);
        }
        if service.upstream_tls.enabled {
            return Err(invalid(
                "plaintext client cannot negotiate configured upstream TLS",
            ));
        }
        backend.write_all(&reply).await?;
        return mysql_auth_passthrough(Box::new(client), Box::new(backend), false)
            .await
            .map(Some);
    }
    if reply.len() != 36 || reply[3] != 1 {
        return Err(invalid("invalid MySQL SSLRequest"));
    }
    if service.upstream_tls.enabled {
        if !supported {
            return Err(invalid("backend does not support CLIENT_SSL"));
        }
        backend.write_all(&reply).await?;
        let backend = upstream_tls(backend, &service.upstream_tls, address, false).await?;
        let client = acceptor.accept(client).await?;
        return mysql_auth_passthrough(Box::new(client), backend, true)
            .await
            .map(Some);
    }
    let mut client = acceptor.accept(client).await?;
    // The extra client SSLRequest consumes one sequence number, only during authentication.
    let mut response = packet(&mut client).await?;
    let caps = u32::from_le_bytes(
        response
            .get(4..8)
            .ok_or_else(|| invalid("truncated HandshakeResponse41"))?
            .try_into()
            .map_err(io_error)?,
    );
    response[4..8].copy_from_slice(&(caps & !0x0800).to_le_bytes());
    let mut rounds = 0;
    loop {
        rounds += 1;
        if rounds > 16 {
            return Err(invalid("too many MySQL authentication rounds"));
        }
        response[3] = response[3].wrapping_sub(1);
        backend.write_all(&response).await?;
        loop {
            rounds += 1;
            if rounds > 16 {
                return Err(invalid("too many MySQL authentication rounds"));
            }
            let mut response = packet(&mut backend).await?;
            let kind = response[4];
            let done = kind == 0x00 || kind == 0xff;
            let fast_auth = kind == 0x01 && response.get(5) == Some(&0x03);
            response[3] = response[3].wrapping_add(1);
            client.write_all(&response).await?;
            if done {
                return Ok(Some((Box::new(client), Box::new(backend))));
            }
            if !fast_auth {
                break;
            }
        }
        response = packet(&mut client).await?;
        if response[3] == 0 {
            backend.write_all(&response).await?;
            return Ok(Some((Box::new(client), Box::new(backend))));
        }
    }
}

async fn mysql_auth_passthrough(
    mut client: BoxIo,
    mut backend: BoxIo,
    client_first: bool,
) -> io::Result<(BoxIo, BoxIo)> {
    if client_first {
        let response = packet(&mut client).await?;
        backend.write_all(&response).await?;
    }
    for _ in 0..16 {
        let response = packet(&mut backend).await?;
        let done = matches!(response[4], 0x00 | 0xff);
        let fast_auth = response[4] == 0x01 && response.get(5) == Some(&0x03);
        client.write_all(&response).await?;
        if done {
            return Ok((client, backend));
        }
        if !fast_auth {
            let response = packet(&mut client).await?;
            backend.write_all(&response).await?;
        }
    }
    Err(invalid("too many MySQL authentication rounds"))
}

async fn mysql_until<S: Io + 'static, U: Io + 'static>(
    client: S,
    backend: U,
    acceptor: &TlsAcceptor,
    service: &CompiledTcpService,
    address: &str,
    deadline: tokio::time::Instant,
) -> io::Result<Option<(BoxIo, BoxIo)>> {
    tokio::time::timeout_at(deadline, mysql(client, backend, acceptor, service, address))
        .await
        .map_err(io_error)?
}

async fn negotiate_client<S: Io + 'static>(
    stream: S,
    prefix: Vec<u8>,
    service: &CompiledTcpService,
    acceptor: &TlsAcceptor,
    deadline: tokio::time::Instant,
) -> io::Result<Option<BoxIo>> {
    tokio::time::timeout_at(deadline, async {
        Ok(match service.mode {
            TcpTlsMode::Tcp | TcpTlsMode::SniPassthrough => {
                Some(Box::new(PrefixedStream::new(prefix, stream)) as BoxIo)
            }
            TcpTlsMode::RawTls | TcpTlsMode::Redis => {
                Some(Box::new(acceptor.accept(PrefixedStream::new(prefix, stream)).await?) as BoxIo)
            }
            TcpTlsMode::Postgres => {
                postgres_client(
                    PrefixedStream::new(prefix, stream),
                    acceptor,
                    service.require_tls,
                )
                .await?
            }
            TcpTlsMode::Mysql => unreachable!(),
        })
    })
    .await
    .map_err(io_error)?
}

fn strip_postgres_scram_plus(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() < 6 || payload[..4] != 10_u32.to_be_bytes() {
        return None;
    }
    let mut remaining = &payload[4..];
    let mut result = 10_u32.to_be_bytes().to_vec();
    let mut removed = false;
    let mut retained = false;
    loop {
        let end = remaining.iter().position(|byte| *byte == 0)?;
        let mechanism = &remaining[..end];
        remaining = &remaining[end + 1..];
        if mechanism.is_empty() {
            if !remaining.is_empty() {
                return None;
            }
            break;
        }
        if mechanism == b"SCRAM-SHA-256-PLUS" {
            removed = true;
        } else {
            retained = true;
            result.extend_from_slice(mechanism);
            result.push(0);
        }
    }
    if !removed || !retained {
        return None;
    }
    result.push(0);
    Some(result)
}

async fn postgres_upstream_tls_startup(
    mut client: BoxIo,
    mut backend: BoxIo,
    deadline: tokio::time::Instant,
) -> io::Result<(BoxIo, BoxIo)> {
    tokio::time::timeout_at(deadline, async {
        let len = client.read_u32().await?;
        if !(8..=65_536).contains(&len) {
            return Err(invalid("invalid PostgreSQL startup length"));
        }
        let mut packet = vec![0; (len - 4) as usize];
        client.read_exact(&mut packet).await?;
        backend.write_u32(len).await?;
        backend.write_all(&packet).await?;
        backend.flush().await?;
        if len == 16 && packet[..4] == 0x04d2_162e_u32.to_be_bytes() {
            return Ok((client, backend));
        }
        for _ in 0..8 {
            let tag = backend.read_u8().await?;
            let len = backend.read_u32().await?;
            if !(4..=65_536).contains(&len) {
                return Err(invalid("invalid PostgreSQL message length"));
            }
            let mut payload = vec![0; (len - 4) as usize];
            backend.read_exact(&mut payload).await?;
            let rewritten = (tag == b'R')
                .then(|| strip_postgres_scram_plus(&payload))
                .flatten();
            client.write_u8(tag).await?;
            if let Some(rewritten) = rewritten {
                client
                    .write_u32(u32::try_from(4 + rewritten.len()).map_err(io_error)?)
                    .await?;
                client.write_all(&rewritten).await?;
                client.flush().await?;
                return Ok((client, backend));
            }
            client.write_u32(len).await?;
            client.write_all(&payload).await?;
            client.flush().await?;
            if tag != b'N' && tag != b'v' {
                return Ok((client, backend));
            }
        }
        Ok((client, backend))
    })
    .await
    .map_err(io_error)?
}

pub(crate) async fn serve(
    stream: TcpStream,
    peer: SocketAddr,
    listener: &str,
    snapshot: Arc<RuntimeSnapshot>,
    resolver: Arc<DynamicCertResolver>,
    health: Arc<HealthRegistry>,
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let services: Vec<_> = snapshot
        .tcp_services
        .values()
        .filter(|s| s.listener == listener)
        .collect();
    let first = *services.first().ok_or_else(|| invalid("no TCP service"))?;
    let mut stream = IdleStream::new(stream, first.idle_timeout);
    let (service, prefix) =
        if first.mode == TcpTlsMode::SniPassthrough || services.iter().any(|s| !s.sni.is_empty()) {
            let prefix = hello(&mut stream).await?;
            let sni = parse_client_hello_sni(&prefix)?;
            (
                service_for(&services, sni.as_deref())
                    .ok_or_else(|| invalid("no matching SNI service"))?,
                prefix,
            )
        } else {
            (first, Vec::new())
        };
    let selected = health
        .select_tcp(&service.name, service.lb, peer.ip())
        .ok_or_else(|| invalid("no healthy TCP upstream"))?;
    let address = &selected.upstream.target.address;
    let acceptor = TlsAcceptor::from(
        resolver
            .build_server_config_with_alpn(
                &snapshot.config.tls,
                if service.mode == TcpTlsMode::Postgres {
                    vec![b"postgresql".to_vec()]
                } else {
                    Vec::new()
                },
            )
            .map_err(io_error)?,
    );
    metrics::counter!("vaelway_tcp_connections_total", "service" => service.name.clone(), "mode" => format!("{:?}", service.mode)).increment(1);
    let result = async {
        if service.mode == TcpTlsMode::Mysql {
            let negotiated = tokio::time::timeout_at(deadline, async {
                let backend = IdleStream::new(
                    connect(address, service.connect_timeout).await?,
                    service.idle_timeout,
                );
                mysql_until(stream, backend, &acceptor, service, address, deadline).await
            })
            .await
            .map_err(io_error)??;
            let Some((mut client, mut backend)) = negotiated else {
                return Ok((0, 0));
            };
            return tokio::io::copy_bidirectional(&mut client, &mut backend).await;
        }
        let client = negotiate_client(stream, prefix, service, &acceptor, deadline).await?;
        let Some(client) = client else {
            return Ok((0, 0));
        };
        let mut backend = IdleStream::new(
            connect(address, service.connect_timeout).await?,
            service.idle_timeout,
        );
        let backend: BoxIo =
            if service.upstream_tls.enabled && service.mode != TcpTlsMode::SniPassthrough {
                if service.mode == TcpTlsMode::Postgres && !service.upstream_tls.postgres_direct {
                    backend.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).await?;
                    if backend.read_u8().await? != b'S' {
                        return Err(invalid("upstream refused PostgreSQL TLS"));
                    }
                }
                upstream_tls(backend, &service.upstream_tls, address, false).await?
            } else {
                Box::new(backend)
            };
        let (mut client, mut backend) =
            if service.mode == TcpTlsMode::Postgres && service.upstream_tls.enabled {
                postgres_upstream_tls_startup(client, backend, deadline).await?
            } else {
                (client, backend)
            };
        tokio::io::copy_bidirectional(&mut client, &mut backend).await
    }
    .await;
    selected.upstream.record_outcome(result.is_ok());
    if let Ok((sent, received)) = result {
        for (direction, count) in [("upstream", sent), ("downstream", received)] {
            metrics::counter!("vaelway_tcp_bytes_transferred_total", "service" => service.name.clone(), "direction" => direction).increment(count);
            metrics::counter!("vaelway_tcp_bytes_total", "service" => service.name.clone(), "direction" => direction).increment(count);
        }
    }
    result.map(|_| ())
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn scram_plus_filter_handles_valid_and_invalid_lists() {
        let payload = b"\0\0\0\x0aSCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0";
        assert_eq!(
            strip_postgres_scram_plus(payload).unwrap(),
            b"\0\0\0\x0aSCRAM-SHA-256\0\0"
        );
        for payload in [
            b"\0\0\0\x0aSCRAM-SHA-256-PLUS\0\0".as_slice(),
            b"\0\0\0\x09SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0",
            b"\0\0\0\x0aSCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0",
        ] {
            assert!(strip_postgres_scram_plus(payload).is_none());
        }
    }

    fn acceptor() -> TlsAcceptor {
        let resolver = Arc::new(DynamicCertResolver::new_ring());
        let cert = vaelway_tls::DevCa::generate_self_signed(&["localhost".into()], 1).unwrap();
        resolver.set_fallback_from_stored(&cert).unwrap();
        TlsAcceptor::from(
            resolver
                .build_server_config_with_alpn(
                    &vaelway_core::config::TlsConfig::default(),
                    vec![b"postgresql".to_vec()],
                )
                .unwrap(),
        )
    }

    fn service(mode: TcpTlsMode) -> CompiledTcpService {
        let mut cfg = vaelway_core::VaelwayConfig::default();
        cfg.listeners.insert(
            "tcp".into(),
            vaelway_core::config::ListenerConfig {
                protocol: vaelway_core::config::ListenerProtocol::Tcp,
                ..Default::default()
            },
        );
        cfg.tcp_services.insert(
            "db".into(),
            vaelway_core::config::TcpServiceConfig {
                listener: "tcp".into(),
                mode,
                upstreams: vec![vaelway_core::config::UpstreamConfig {
                    address: "127.0.0.1:9000".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        RuntimeSnapshot::compile("test", 1, cfg, &std::collections::BTreeMap::new())
            .unwrap()
            .tcp_services
            .remove("db")
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn postgres_progress_and_tls_accept_share_one_nonresetting_deadline() {
        let (server, mut client) = tokio::io::duplex(256);
        let acceptor = acceptor();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let server = tokio::spawn(async move {
            negotiate_client(
                server,
                Vec::new(),
                &service(TcpTlsMode::Postgres),
                &acceptor,
                deadline,
            )
            .await
        });
        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(3)).await;
            client
                .write_all(&[0, 0, 0, 8, 4, 210, 22, 48])
                .await
                .unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'N');
        }
        client
            .write_all(&[0, 0, 0, 8, 4, 210, 22, 47])
            .await
            .unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'S');
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn raw_tls_accept_cannot_extend_its_deadline_with_partial_records() {
        for mode in [TcpTlsMode::RawTls, TcpTlsMode::Redis] {
            let (server, mut client) = tokio::io::duplex(256);
            let acceptor = acceptor();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let task = tokio::spawn(async move {
                negotiate_client(
                    IdleStream::new(server, Duration::from_secs(300)),
                    Vec::new(),
                    &service(mode),
                    &acceptor,
                    deadline,
                )
                .await
            });
            for byte in [0x16, 3, 1, 0] {
                tokio::time::advance(Duration::from_secs(2)).await;
                client.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            tokio::time::advance(Duration::from_secs(2)).await;
            assert!(task.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn mysql_auth_relay_caps_backend_fast_auth_rounds_at_sixteen() {
        let (client_proxy, mut client) = tokio::io::duplex(4096);
        let (backend_proxy, mut backend) = tokio::io::duplex(4096);
        let task = tokio::spawn(mysql_auth_passthrough(
            Box::new(client_proxy),
            Box::new(backend_proxy),
            false,
        ));
        for sequence in 0..16 {
            backend.write_all(&[2, 0, 0, sequence, 1, 3]).await.unwrap();
            let mut response = [0; 6];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(response, [2, 0, 0, sequence, 1, 3]);
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn mysql_greeting_and_tls_accept_share_a_single_deadline() {
        let (client_proxy, mut client) = tokio::io::duplex(4096);
        let (backend_proxy, mut backend) = tokio::io::duplex(4096);
        let acceptor = acceptor();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let task = tokio::spawn(async move {
            mysql_until(
                client_proxy,
                backend_proxy,
                &acceptor,
                &service(TcpTlsMode::Mysql),
                "unused",
                deadline,
            )
            .await
        });
        tokio::time::advance(Duration::from_secs(3)).await;
        let mut greeting = b"\x0a8.0-test\0".to_vec();
        greeting.extend(1_u32.to_le_bytes());
        greeting.extend(b"12345678\0");
        greeting.extend([0; 16]);
        let length = u32::try_from(greeting.len()).unwrap().to_le_bytes();
        backend
            .write_all(&[length[0], length[1], length[2], 0])
            .await
            .unwrap();
        backend.write_all(&greeting).await.unwrap();
        let _ = packet(&mut client).await.unwrap();
        tokio::time::advance(Duration::from_secs(3)).await;
        let mut ssl_request = [0; 36];
        ssl_request[..4].copy_from_slice(&[32, 0, 0, 1]);
        ssl_request[4..8].copy_from_slice(&0x0800_u32.to_le_bytes());
        client.write_all(&ssl_request).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(task.await.unwrap().is_err());
    }
}
