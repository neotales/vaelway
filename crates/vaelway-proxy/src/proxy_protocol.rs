//! Inbound and outbound `HAProxy` PROXY protocol v1 and v2 codecs.

use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};
use vaelway_core::config::{ProxyProtocolInboundConfig, ProxyProtocolVersion};
use vaelway_core::error::VaelwayError;

const V1_MAX_LEN: usize = 107;
const V1_PREFIX: &[u8] = b"PROXY ";
const V2_PREFIX: &[u8] = ppp::v2::PROTOCOL_PREFIX;
const V2_MIN_LEN: usize = 16;

/// Parsed inbound PROXY protocol header and any leftover payload bytes read from the socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundProxyResult {
    /// Effective client peer address (`socket_peer` when header is `UNKNOWN` or `LOCAL`).
    pub effective_peer: SocketAddr,
    /// Effective local destination address (`socket_local` when header is `UNKNOWN` or `LOCAL`).
    pub local_dst: SocketAddr,
    /// Trailing payload bytes read after the PROXY header that must be replayed before further reads.
    pub leftover: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DetectedVersion {
    V1,
    V2,
}

/// Reads and validates a bounded PROXY protocol v1 or v2 header from `stream`.
///
/// Enforces `cfg.read_timeout`, `cfg.max_header_bytes` (rejecting oversized v2 TLV lengths
/// immediately upon reading the 16-byte fixed header), and `cfg.allow_versions`.
pub async fn read_inbound_header<S: AsyncRead + Unpin>(
    stream: &mut S,
    socket_peer: SocketAddr,
    socket_local: SocketAddr,
    cfg: &ProxyProtocolInboundConfig,
) -> Result<InboundProxyResult, VaelwayError> {
    if cfg.allow_versions.is_empty() {
        return Err(VaelwayError::Proxy(
            "no PROXY protocol versions allowed on listener".into(),
        ));
    }
    if !(16..=65_536).contains(&cfg.max_header_bytes.as_u64()) {
        return Err(VaelwayError::Proxy(
            "proxy_protocol.max_header_bytes must be between 16 and 65536".into(),
        ));
    }
    let timeout = cfg.read_timeout.as_duration();
    if timeout.is_zero() {
        return Err(VaelwayError::Proxy(
            "proxy_protocol.read_timeout must be greater than zero".into(),
        ));
    }

    tokio::time::timeout(
        timeout,
        read_inbound_header_inner(stream, socket_peer, socket_local, cfg),
    )
    .await
    .map_err(|_| VaelwayError::Proxy("timed out reading PROXY protocol header".into()))?
}

async fn read_inbound_header_inner<S: AsyncRead + Unpin>(
    stream: &mut S,
    socket_peer: SocketAddr,
    socket_local: SocketAddr,
    cfg: &ProxyProtocolInboundConfig,
) -> Result<InboundProxyResult, VaelwayError> {
    let allow_v1 = cfg.allow_versions.contains(&ProxyProtocolVersion::V1);
    let allow_v2 = cfg.allow_versions.contains(&ProxyProtocolVersion::V2);
    let max_bytes = usize::try_from(cfg.max_header_bytes.as_u64()).unwrap_or(usize::MAX);
    let mut buf = Vec::with_capacity(max_bytes.min(256));
    let mut chunk = [0u8; 512];
    let mut detected = None;

    loop {
        if let Some(result) = try_parse_buffered(
            &buf,
            socket_peer,
            socket_local,
            max_bytes,
            allow_v1,
            allow_v2,
            &mut detected,
        )? {
            return Ok(result);
        }

        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            return Err(VaelwayError::Proxy(format!(
                "PROXY protocol header exceeds max_header_bytes ({max_bytes})"
            )));
        }

        let read_cap = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..read_cap]).await?;
        if n == 0 {
            return Err(VaelwayError::Proxy(
                "unexpected EOF while reading PROXY protocol header".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn try_parse_buffered(
    buf: &[u8],
    socket_peer: SocketAddr,
    socket_local: SocketAddr,
    max_bytes: usize,
    allow_v1: bool,
    allow_v2: bool,
    detected: &mut Option<DetectedVersion>,
) -> Result<Option<InboundProxyResult>, VaelwayError> {
    if buf.is_empty() {
        return Ok(None);
    }

    if detected.is_none() {
        let maybe_v2 = if buf.len() < V2_PREFIX.len() {
            V2_PREFIX.starts_with(buf)
        } else {
            buf.starts_with(V2_PREFIX)
        };
        let maybe_v1 = if buf.len() < V1_PREFIX.len() {
            V1_PREFIX.starts_with(buf)
        } else {
            buf.starts_with(V1_PREFIX)
        };

        if !maybe_v1 && !maybe_v2 {
            return Err(VaelwayError::Proxy(
                "invalid PROXY protocol signature".into(),
            ));
        }
        if maybe_v2 && !maybe_v1 && !allow_v2 {
            return Err(VaelwayError::Proxy(
                "PROXY protocol v2 is not allowed on this listener".into(),
            ));
        }
        if maybe_v1 && !maybe_v2 && !allow_v1 {
            return Err(VaelwayError::Proxy(
                "PROXY protocol v1 is not allowed on this listener".into(),
            ));
        }

        if buf.len() >= V2_PREFIX.len() && maybe_v2 {
            *detected = Some(DetectedVersion::V2);
        } else if buf.len() >= V1_PREFIX.len() && maybe_v1 {
            *detected = Some(DetectedVersion::V1);
        } else {
            return Ok(None);
        }
    }

    match detected.expect("detected above") {
        DetectedVersion::V1 => parse_v1_buffered(buf, socket_peer, socket_local, max_bytes),
        DetectedVersion::V2 => parse_v2_buffered(buf, socket_peer, socket_local, max_bytes),
    }
}

fn parse_v1_buffered(
    buf: &[u8],
    socket_peer: SocketAddr,
    socket_local: SocketAddr,
    max_bytes: usize,
) -> Result<Option<InboundProxyResult>, VaelwayError> {
    let limit = buf.len().min(V1_MAX_LEN).min(max_bytes);
    let slice = &buf[..limit];

    if let Some(crlf) = slice.windows(2).position(|w| w == b"\r\n") {
        let header_end = crlf + 2;
        let parsed = ppp::v1::Header::try_from(&buf[..header_end]).map_err(|err| {
            VaelwayError::Proxy(format!("invalid PROXY protocol v1 header: {err}"))
        })?;
        let (effective_peer, local_dst) = match parsed.addresses {
            ppp::v1::Addresses::Unknown => (socket_peer, socket_local),
            ppp::v1::Addresses::Tcp4(a) => (
                SocketAddr::new(IpAddr::V4(a.source_address), a.source_port),
                SocketAddr::new(IpAddr::V4(a.destination_address), a.destination_port),
            ),
            ppp::v1::Addresses::Tcp6(a) => (
                SocketAddr::new(IpAddr::V6(a.source_address), a.source_port),
                SocketAddr::new(IpAddr::V6(a.destination_address), a.destination_port),
            ),
        };
        return Ok(Some(InboundProxyResult {
            effective_peer,
            local_dst,
            leftover: buf[header_end..].to_vec(),
        }));
    }

    if let Some(lf_pos) = slice.iter().position(|&b| b == b'\n')
        && (lf_pos == 0 || slice[lf_pos - 1] != b'\r')
    {
        return Err(VaelwayError::Proxy(
            "invalid PROXY protocol v1 header: bare LF without CR".into(),
        ));
    }

    if buf.len() >= V1_MAX_LEN {
        return Err(VaelwayError::Proxy(
            "PROXY protocol v1 header exceeds 107 bytes without CRLF".into(),
        ));
    }

    Ok(None)
}

pub(crate) fn parse_v2_buffered(
    buf: &[u8],
    socket_peer: SocketAddr,
    socket_local: SocketAddr,
    max_bytes: usize,
) -> Result<Option<InboundProxyResult>, VaelwayError> {
    if buf.len() < V2_MIN_LEN {
        return Ok(None);
    }

    let payload_len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    let total_len = V2_MIN_LEN + payload_len;
    if total_len > max_bytes {
        return Err(VaelwayError::Proxy(format!(
            "PROXY protocol v2 header length {total_len} exceeds max_header_bytes ({max_bytes})"
        )));
    }

    if buf.len() < total_len {
        return Ok(None);
    }

    let parsed = ppp::v2::Header::try_from(&buf[..total_len])
        .map_err(|err| VaelwayError::Proxy(format!("invalid PROXY protocol v2 header: {err}")))?;
    let (effective_peer, local_dst) = match parsed.command {
        ppp::v2::Command::Local => (socket_peer, socket_local),
        ppp::v2::Command::Proxy => match parsed.addresses {
            ppp::v2::Addresses::IPv4(a) => (
                SocketAddr::new(IpAddr::V4(a.source_address), a.source_port),
                SocketAddr::new(IpAddr::V4(a.destination_address), a.destination_port),
            ),
            ppp::v2::Addresses::IPv6(a) => (
                SocketAddr::new(IpAddr::V6(a.source_address), a.source_port),
                SocketAddr::new(IpAddr::V6(a.destination_address), a.destination_port),
            ),
            ppp::v2::Addresses::Unspecified | ppp::v2::Addresses::Unix(_) => {
                (socket_peer, socket_local)
            }
        },
    };

    Ok(Some(InboundProxyResult {
        effective_peer,
        local_dst,
        leftover: buf[total_len..].to_vec(),
    }))
}

fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Encodes an outbound PROXY protocol v1 or v2 header for `(client_addr, dst_addr)`.
///
/// Normalizes IPv4-mapped IPv6 addresses before encoding. If address families still differ,
/// encodes `PROXY UNKNOWN\r\n` (v1) or `Command::Proxy` with `Unspecified` addresses (v2).
pub fn encode_outbound_header(
    version: ProxyProtocolVersion,
    client_addr: SocketAddr,
    dst_addr: SocketAddr,
) -> Result<Vec<u8>, VaelwayError> {
    let client = normalize_socket_addr(client_addr);
    let dst = normalize_socket_addr(dst_addr);

    match version {
        ProxyProtocolVersion::V1 => {
            let addresses = ppp::v1::Addresses::from((client, dst));
            Ok(addresses.to_string().into_bytes())
        }
        ProxyProtocolVersion::V2 => {
            let addresses = ppp::v2::Addresses::from((client, dst));
            let protocol = match addresses {
                ppp::v2::Addresses::Unspecified => ppp::v2::Protocol::Unspecified,
                _ => ppp::v2::Protocol::Stream,
            };
            ppp::v2::Builder::with_addresses(
                ppp::v2::Version::Two | ppp::v2::Command::Proxy,
                protocol,
                addresses,
            )
            .build()
            .map_err(|err| {
                VaelwayError::Proxy(format!("failed to build PROXY protocol v2 header: {err}"))
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::Duration;

    use tokio::io::AsyncWriteExt;
    use vaelway_core::types::ConfigDuration;

    use super::*;

    fn socket_peer() -> SocketAddr {
        "10.0.0.50:55555".parse().unwrap()
    }

    fn socket_local() -> SocketAddr {
        "10.0.0.1:443".parse().unwrap()
    }

    fn default_cfg() -> ProxyProtocolInboundConfig {
        ProxyProtocolInboundConfig {
            enabled: true,
            trusted_cidrs: vec!["10.0.0.0/8".parse().unwrap()],
            ..ProxyProtocolInboundConfig::default()
        }
    }

    #[tokio::test]
    async fn v1_tcp4_tcp6_unknown_and_leftover() {
        let mut cursor = Cursor::new(
            b"PROXY TCP4 203.0.113.10 198.51.100.2 41234 8443\r\nGET /hello HTTP/1.1\r\n".to_vec(),
        );
        let res = read_inbound_header(&mut cursor, socket_peer(), socket_local(), &default_cfg())
            .await
            .unwrap();
        assert_eq!(res.effective_peer, "203.0.113.10:41234".parse().unwrap());
        assert_eq!(res.local_dst, "198.51.100.2:8443".parse().unwrap());
        assert_eq!(res.leftover, b"GET /hello HTTP/1.1\r\n");

        let mut cursor6 =
            Cursor::new(b"PROXY TCP6 2001:db8::1 2001:db8::2 54321 443\r\n\x16\x03\x01".to_vec());
        let res6 = read_inbound_header(&mut cursor6, socket_peer(), socket_local(), &default_cfg())
            .await
            .unwrap();
        assert_eq!(res6.effective_peer, "[2001:db8::1]:54321".parse().unwrap());
        assert_eq!(res6.local_dst, "[2001:db8::2]:443".parse().unwrap());
        assert_eq!(res6.leftover, b"\x16\x03\x01");

        let mut unknown = Cursor::new(b"PROXY UNKNOWN\r\nPING\r\n".to_vec());
        let res_u =
            read_inbound_header(&mut unknown, socket_peer(), socket_local(), &default_cfg())
                .await
                .unwrap();
        assert_eq!(res_u.effective_peer, socket_peer());
        assert_eq!(res_u.local_dst, socket_local());
        assert_eq!(res_u.leftover, b"PING\r\n");
    }

    #[tokio::test]
    async fn v1_trickle_tcp6_one_byte_at_a_time() {
        let (mut tx, mut rx) = tokio::io::duplex(64);
        tokio::spawn(async move {
            let msg = b"PROXY TCP6 2001:db8::10 2001:db8::20 1234 443\r\nPAYLOAD";
            for &b in msg {
                tx.write_all(&[b]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let res = read_inbound_header(&mut rx, socket_peer(), socket_local(), &default_cfg())
            .await
            .unwrap();
        assert_eq!(res.effective_peer, "[2001:db8::10]:1234".parse().unwrap());
        assert_eq!(res.local_dst, "[2001:db8::20]:443".parse().unwrap());
        let mut rest = res.leftover;
        rx.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"PAYLOAD");
    }

    #[tokio::test]
    async fn v2_ipv4_ipv6_local_and_leftover() {
        let src4: SocketAddr = "203.0.113.42:33333".parse().unwrap();
        let dst4: SocketAddr = "198.51.100.7:8443".parse().unwrap();
        let mut bytes4 = encode_outbound_header(ProxyProtocolVersion::V2, src4, dst4).unwrap();
        bytes4.extend_from_slice(b"HELLO");
        let mut cursor4 = Cursor::new(bytes4);
        let res4 = read_inbound_header(&mut cursor4, socket_peer(), socket_local(), &default_cfg())
            .await
            .unwrap();
        assert_eq!(res4.effective_peer, src4);
        assert_eq!(res4.local_dst, dst4);
        assert_eq!(res4.leftover, b"HELLO");

        let src6: SocketAddr = "[2001:db8::99]:44444".parse().unwrap();
        let dst6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let mut bytes6 = encode_outbound_header(ProxyProtocolVersion::V2, src6, dst6).unwrap();
        bytes6.extend_from_slice(b"\x16\x03\x03");
        let mut cursor6 = Cursor::new(bytes6);
        let res6 = read_inbound_header(&mut cursor6, socket_peer(), socket_local(), &default_cfg())
            .await
            .unwrap();
        assert_eq!(res6.effective_peer, src6);
        assert_eq!(res6.local_dst, dst6);
        assert_eq!(res6.leftover, b"\x16\x03\x03");

        let local_bytes = ppp::v2::Builder::with_addresses(
            ppp::v2::Version::Two | ppp::v2::Command::Local,
            ppp::v2::Protocol::Unspecified,
            ppp::v2::Addresses::Unspecified,
        )
        .build()
        .unwrap();
        let mut local_cursor = Cursor::new([local_bytes.as_slice(), b"DATA"].concat());
        let res_local = read_inbound_header(
            &mut local_cursor,
            socket_peer(),
            socket_local(),
            &default_cfg(),
        )
        .await
        .unwrap();
        assert_eq!(res_local.effective_peer, socket_peer());
        assert_eq!(res_local.local_dst, socket_local());
        assert_eq!(res_local.leftover, b"DATA");
    }

    #[tokio::test]
    async fn allow_versions_enforcement() {
        let v1_bytes = encode_outbound_header(
            ProxyProtocolVersion::V1,
            "203.0.113.1:1000".parse().unwrap(),
            socket_local(),
        )
        .unwrap();
        let v2_bytes = encode_outbound_header(
            ProxyProtocolVersion::V2,
            "203.0.113.1:1000".parse().unwrap(),
            socket_local(),
        )
        .unwrap();

        let mut cfg_v2_only = default_cfg();
        cfg_v2_only.allow_versions = vec![ProxyProtocolVersion::V2];
        assert!(
            read_inbound_header(
                &mut Cursor::new(v1_bytes.clone()),
                socket_peer(),
                socket_local(),
                &cfg_v2_only
            )
            .await
            .is_err()
        );
        assert!(
            read_inbound_header(
                &mut Cursor::new(v2_bytes.clone()),
                socket_peer(),
                socket_local(),
                &cfg_v2_only
            )
            .await
            .is_ok()
        );

        let mut cfg_v1_only = default_cfg();
        cfg_v1_only.allow_versions = vec![ProxyProtocolVersion::V1];
        assert!(
            read_inbound_header(
                &mut Cursor::new(v2_bytes),
                socket_peer(),
                socket_local(),
                &cfg_v1_only
            )
            .await
            .is_err()
        );
        assert!(
            read_inbound_header(
                &mut Cursor::new(v1_bytes),
                socket_peer(),
                socket_local(),
                &cfg_v1_only
            )
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn oversized_v2_tlv_and_malformed_and_timeout_rejected() {
        let mut oversized = Vec::from(ppp::v2::PROTOCOL_PREFIX);
        oversized.push(0x21);
        oversized.push(0x11);
        oversized.extend_from_slice(&5000u16.to_be_bytes());
        oversized.extend_from_slice(&[127, 0, 0, 1, 127, 0, 0, 2, 0, 80, 1, 187]);

        let mut cfg = default_cfg();
        cfg.max_header_bytes = vaelway_core::types::ConfigByteSize::from_bytes(512);
        let err = read_inbound_header(
            &mut Cursor::new(oversized),
            socket_peer(),
            socket_local(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("max_header_bytes"));

        let mut malformed_http =
            Cursor::new(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec());
        assert!(
            read_inbound_header(&mut malformed_http, socket_peer(), socket_local(), &cfg)
                .await
                .is_err()
        );

        let mut malformed_v1 =
            Cursor::new(b"PROXY TCP4 999.999.999.999 1.2.3.4 80 443\r\n".to_vec());
        assert!(
            read_inbound_header(&mut malformed_v1, socket_peer(), socket_local(), &cfg)
                .await
                .is_err()
        );

        let (mut tx, mut rx) = tokio::io::duplex(64);
        tx.write_all(b"PROXY TCP4 203.0.113.1").await.unwrap();
        let mut slow_cfg = default_cfg();
        slow_cfg.read_timeout = ConfigDuration::from(Duration::from_millis(40));
        let err = read_inbound_header(&mut rx, socket_peer(), socket_local(), &slow_cfg)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"));
    }

    #[tokio::test]
    async fn encode_roundtrip_and_ipv4_mapped_normalization() {
        let mapped_src: SocketAddr = "[::ffff:203.0.113.9]:50001".parse().unwrap();
        let v4_dst: SocketAddr = "198.51.100.1:443".parse().unwrap();

        let v1 = encode_outbound_header(ProxyProtocolVersion::V1, mapped_src, v4_dst).unwrap();
        assert_eq!(
            std::str::from_utf8(&v1).unwrap(),
            "PROXY TCP4 203.0.113.9 198.51.100.1 50001 443\r\n"
        );
        let parsed_v1 = read_inbound_header(
            &mut Cursor::new(v1),
            socket_peer(),
            socket_local(),
            &default_cfg(),
        )
        .await
        .unwrap();
        assert_eq!(
            parsed_v1.effective_peer,
            "203.0.113.9:50001".parse().unwrap()
        );
        assert_eq!(parsed_v1.local_dst, v4_dst);

        let v2 = encode_outbound_header(ProxyProtocolVersion::V2, mapped_src, v4_dst).unwrap();
        let parsed_v2 = read_inbound_header(
            &mut Cursor::new(v2),
            socket_peer(),
            socket_local(),
            &default_cfg(),
        )
        .await
        .unwrap();
        assert_eq!(
            parsed_v2.effective_peer,
            "203.0.113.9:50001".parse().unwrap()
        );
        assert_eq!(parsed_v2.local_dst, v4_dst);

        let v6_src: SocketAddr = "[2001:db8::5]:1111".parse().unwrap();
        let mixed_v1 = encode_outbound_header(ProxyProtocolVersion::V1, v6_src, v4_dst).unwrap();
        assert_eq!(mixed_v1, b"PROXY UNKNOWN\r\n");

        let mixed_v2 = encode_outbound_header(ProxyProtocolVersion::V2, v6_src, v4_dst).unwrap();
        let parsed_mixed = read_inbound_header(
            &mut Cursor::new(mixed_v2),
            socket_peer(),
            socket_local(),
            &default_cfg(),
        )
        .await
        .unwrap();
        assert_eq!(parsed_mixed.effective_peer, socket_peer());
        assert_eq!(parsed_mixed.local_dst, socket_local());
    }
}
