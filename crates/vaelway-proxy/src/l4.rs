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
    }
    let host = config.server_name.clone().unwrap_or_else(|| {
        address.parse::<http::uri::Authority>().map_or_else(
            |_| address.into(),
            |a| a.host().trim_matches(['[', ']']).to_owned(),
        )
    });
    let name = ServerName::try_from(host).map_err(io_error)?;
    Ok(Box::new(
        TlsConnector::from(Arc::new(tls))
            .connect(name, stream)
            .await?,
    ))
}

fn sni_score(pattern: &str, host: &str) -> Option<usize> {
    if pattern == host {
        Some(usize::MAX)
    } else if pattern == "*" {
        Some(0)
    } else {
        pattern
            .strip_prefix("*.")
            .filter(|suffix| {
                host.strip_suffix(*suffix)
                    .is_some_and(|p| p.ends_with('.') && p.len() > 1)
            })
            .map(str::len)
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
    let header = take(&mut bytes, 5)?;
    if header[0] != 0x16 || header[1] != 3 || header[2] > 4 {
        return Err(invalid("not a TLS handshake"));
    }
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let mut hello = take(&mut bytes, length)?;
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
        let mut head = [0; 5];
        stream.read_exact(&mut head).await?;
        let length = usize::from(u16::from_be_bytes([head[3], head[4]]));
        if length > 16_384 {
            return Err(invalid("oversized TLS record"));
        }
        let mut bytes = head.to_vec();
        bytes.resize(5 + length, 0);
        stream.read_exact(&mut bytes[5..]).await?;
        Ok(bytes)
    })
    .await
    .map_err(io_error)?
}

async fn postgres_client<S: Io + 'static>(
    mut stream: S,
    acceptor: &TlsAcceptor,
    required: bool,
) -> io::Result<Option<BoxIo>> {
    loop {
        let first = stream.read_u8().await?;
        if first == 0x16 {
            return Ok(Some(Box::new(
                acceptor
                    .accept(PrefixedStream::new(vec![first], stream))
                    .await?,
            )));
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

const MAX_MYSQL_PACKET: usize = 16 * 1024 * 1024 - 1;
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
) -> io::Result<(u64, u64)> {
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
            return Ok((0, 0));
        }
        if service.upstream_tls.enabled {
            return Err(invalid(
                "plaintext client cannot negotiate configured upstream TLS",
            ));
        }
        backend.write_all(&reply).await?;
        return tokio::io::copy_bidirectional(&mut client, &mut backend).await;
    }
    if reply.len() != 36 || reply[3] != 1 {
        return Err(invalid("invalid MySQL SSLRequest"));
    }
    if service.upstream_tls.enabled {
        if !supported {
            return Err(invalid("backend does not support CLIENT_SSL"));
        }
        backend.write_all(&reply).await?;
        let mut backend = upstream_tls(backend, &service.upstream_tls, address, false).await?;
        let mut client = acceptor.accept(client).await?;
        return tokio::io::copy_bidirectional(&mut client, &mut backend).await;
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
    loop {
        response[3] = response[3].wrapping_sub(1);
        backend.write_all(&response).await?;
        loop {
            let mut response = packet(&mut backend).await?;
            let kind = response[4];
            let done = kind == 0x00 || kind == 0xff;
            let fast_auth = kind == 0x01 && response.get(5) == Some(&0x03);
            response[3] = response[3].wrapping_add(1);
            client.write_all(&response).await?;
            if done {
                return tokio::io::copy_bidirectional(&mut client, &mut backend).await;
            }
            if !fast_auth {
                break;
            }
        }
        response = packet(&mut client).await?;
        if response[3] == 0 {
            backend.write_all(&response).await?;
            return tokio::io::copy_bidirectional(&mut client, &mut backend).await;
        }
    }
}

pub(crate) async fn serve(
    stream: TcpStream,
    peer: SocketAddr,
    listener: &str,
    snapshot: Arc<RuntimeSnapshot>,
    resolver: Arc<DynamicCertResolver>,
    health: Arc<HealthRegistry>,
) -> io::Result<()> {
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
            .build_server_config_with_alpn(&snapshot.config.tls, Vec::new())
            .map_err(io_error)?,
    );
    metrics::counter!("vaelway_tcp_connections_total", "service" => service.name.clone(), "mode" => format!("{:?}", service.mode)).increment(1);
    let result = async {
        let backend = IdleStream::new(
            connect(address, service.connect_timeout).await?,
            service.idle_timeout,
        );
        if service.mode == TcpTlsMode::Mysql {
            return mysql(stream, backend, &acceptor, service, address).await;
        }
        let client: BoxIo = match service.mode {
            TcpTlsMode::Tcp | TcpTlsMode::SniPassthrough => {
                Box::new(PrefixedStream::new(prefix, stream))
            }
            TcpTlsMode::RawTls | TcpTlsMode::Redis => {
                Box::new(acceptor.accept(PrefixedStream::new(prefix, stream)).await?)
            }
            TcpTlsMode::Postgres => {
                let Some(client) = postgres_client(stream, &acceptor, service.require_tls).await?
                else {
                    return Ok((0, 0));
                };
                client
            }
            TcpTlsMode::Mysql => unreachable!(),
        };
        let mut backend = backend;
        let mut backend: BoxIo =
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
        let mut client = client;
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
