//! Deterministic workloads; fixture construction is outside timed iterations.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use metrics::Recorder;
use vaelway_core::config::{
    HttpRouteConfig, ListenerConfig, ServiceConfig, UpstreamConfig, VaelwayConfig,
    host_matches_pattern, normalize_http_path_strict,
};
use vaelway_core::snapshot::RuntimeSnapshot;
use vaelway_observability::prometheus::PrometheusRecorder;
use vaelway_proxy::CompiledRouter;
use vaelway_proxy::bench_support;

pub fn json_64k() -> bytes::Bytes {
    let unit = br#"{"k":"vaelway-bench","v":123456,"ok":true},"#;
    let mut out = Vec::with_capacity(65_536);
    while out.len() < 65_536 {
        out.extend_from_slice(unit);
    }
    out.truncate(65_536);
    bytes::Bytes::from(out)
}

pub fn json_chunks() -> Vec<bytes::Bytes> {
    let payload = json_64k();
    (0..4)
        .map(|i| payload.slice(i * 16_384..(i + 1) * 16_384))
        .collect()
}

use crate::stats::{MicroResult, SampleStats};

pub fn fixture(routes: usize) -> VaelwayConfig {
    let mut cfg = VaelwayConfig::default();
    cfg.listeners.insert(
        "bench".into(),
        ListenerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            ..ListenerConfig::default()
        },
    );
    for i in 0..routes.div_ceil(2) {
        cfg.services.insert(
            format!("s{i}"),
            ServiceConfig {
                upstreams: vec![UpstreamConfig {
                    address: "127.0.0.1:9000".into(),
                    ..UpstreamConfig::default()
                }],
                ..ServiceConfig::default()
            },
        );
    }
    for i in 0..routes {
        let mut route = HttpRouteConfig::for_service(format!("s{}", i / 2));
        route.hosts = vec!["bench.local".into()];
        route.paths = vec![format!("/route/{i}")];
        cfg.routes.insert(format!("r{i}"), route);
    }
    cfg
}

pub fn snapshot(cfg: VaelwayConfig, generation: u64) -> Result<Arc<RuntimeSnapshot>> {
    Ok(Arc::new(RuntimeSnapshot::compile(
        format!("bench-{generation}"),
        generation,
        cfg,
        &BTreeMap::new(),
    )?))
}

fn measure(
    iterations: usize,
    warmup: usize,
    mut operation: impl FnMut() -> Result<()>,
) -> Result<MicroResult> {
    for _ in 0..warmup {
        operation()?;
    }
    let start = Instant::now();
    let mut times = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let before = Instant::now();
        operation()?;
        times.push(before.elapsed());
    }
    Ok(MicroResult {
        iterations,
        stats: SampleStats::new(times, start.elapsed(), 0, 0),
    })
}

/// Batched timing for sub-microsecond ops: times `batch_size` ops per sample.
fn measure_batched(
    iterations: usize,
    warmup: usize,
    batch_size: usize,
    mut operation: impl FnMut() -> Result<()>,
) -> Result<MicroResult> {
    for _ in 0..warmup.max(batch_size) {
        operation()?;
    }
    let start = Instant::now();
    let mut times = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let before = Instant::now();
        for _ in 0..batch_size {
            operation()?;
        }
        times.push(before.elapsed() / batch_size as u32);
    }
    Ok(MicroResult {
        iterations: iterations * batch_size,
        stats: SampleStats::new(times, start.elapsed(), 0, 0),
    })
}

fn generated_ucl() -> Result<String> {
    let mut generated = String::from("version = 1\n");
    for i in 0..50 {
        writeln!(
            generated,
            "services \"s{i}\" {{ upstreams = [ {{ address = \"127.0.0.1:9000\" }} ] }}"
        )?;
    }
    for i in 0..100 {
        writeln!(
            generated,
            "routes \"r{i}\" {{ service = \"s{}\" paths = [\"/route/{i}\"] }}",
            i / 2
        )?;
    }
    Ok(generated)
}

#[expect(clippy::too_many_lines, reason = "benchmark suite kept together")]
pub fn run(iterations: usize, warmup: usize) -> Result<BTreeMap<String, MicroResult>> {
    anyhow::ensure!(iterations > 0, "iterations must be positive");
    let mut results = BTreeMap::new();
    let generated = generated_ucl()?;
    for (name, input) in [
        (
            "ucl_parse_small",
            include_str!("../../../examples/vaelway.ucl"),
        ),
        ("ucl_parse_100_routes", &generated),
    ] {
        results.insert(
            name.into(),
            measure(iterations, warmup, || {
                black_box(vaelway_config::ucl::parse_ucl_str(black_box(input))?);
                Ok(())
            })?,
        );
    }
    results.insert(
        "path_normalize_strict".into(),
        measure(iterations, warmup, || {
            for path in ["/api/v1/items", "/api/./v1/../items"] {
                black_box(normalize_http_path_strict(black_box(path)))?;
            }
            Ok(())
        })?,
    );
    results.insert(
        "host_wildcard_match".into(),
        measure(iterations, warmup, || {
            for (host, pattern) in [
                ("api.example.com", "api.example.com"),
                ("api.example.com", "*.example.com"),
                ("a.b.example.com", "*.example.com"),
            ] {
                black_box(host_matches_pattern(black_box(host), black_box(pattern)));
            }
            Ok(())
        })?,
    );
    let cfg = fixture(100);
    results.insert(
        "snapshot_compile_100_routes".into(),
        measure(iterations, warmup, || {
            black_box(CompiledRouter::new(snapshot(black_box(cfg.clone()), 1)?)?);
            Ok(())
        })?,
    );
    for count in [10, 100, 1000] {
        let router = CompiledRouter::new(snapshot(fixture(count), 1)?)?;
        let headers = http::HeaderMap::new();
        let paths = [
            "/route/0".to_string(),
            format!("/route/{}", count / 2),
            format!("/route/{}", count - 1),
            "/missing".into(),
        ];
        let mut i = 0;
        results.insert(
            format!("router_lookup_{count}_routes"),
            measure(iterations, warmup, || {
                black_box(router.route(
                    black_box("bench.local"),
                    black_box(&paths[i % paths.len()]),
                    &http::Method::GET,
                    &headers,
                ));
                i += 1;
                Ok(())
            })?,
        );
    }
    let recorder = PrometheusRecorder::new();
    for i in 0..100 {
        let key = metrics::Key::from_parts(
            "bench_requests_total",
            vec![metrics::Label::new("series", i.to_string())],
        );
        recorder
            .register_counter(
                &key,
                &metrics::Metadata::new("bench", metrics::Level::INFO, None),
            )
            .increment(1);
    }
    let handle = recorder.handle();
    results.insert(
        "prometheus_render_100_series".into(),
        measure(iterations, warmup, || {
            black_box(handle.render());
            Ok(())
        })?,
    );

    // ip_lookup_100k_cidrs: 80k spaced IPv4 /32 + 20k spaced IPv6 /64 (non-coalescing).
    {
        let mut cidrs: Vec<ipnet::IpNet> = Vec::with_capacity(100_000);
        for i in 0..80_000_u32 {
            let addr = std::net::Ipv4Addr::from(0x0a00_0000_u32 + i * 2);
            cidrs.push(ipnet::IpNet::V4(ipnet::Ipv4Net::new(addr, 32).unwrap()));
        }
        for i in 0..20_000_u32 {
            let seg = (i * 2) as u16;
            let addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, seg, 0, 0, 0, 0, 0);
            cidrs.push(ipnet::IpNet::V6(ipnet::Ipv6Net::new(addr, 64).unwrap()));
        }
        let matcher = vaelway_core::ip_matcher::CompiledIpList::new(&cidrs);
        assert_eq!(matcher.len_ranges(), 100_000);
        let probes: Vec<std::net::IpAddr> = vec![
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0)),
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000_u32 + 40_000 * 2)),
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000_u32 + 79_998)),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)),
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                0x2001, 0xdb8, 20_000, 0, 0, 0, 0, 0,
            )),
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0)),
            std::net::IpAddr::V6(std::net::Ipv4Addr::new(10, 0, 0, 0).to_ipv6_mapped()),
        ];
        let mut idx = 0_usize;
        results.insert(
            "ip_lookup_100k_cidrs".into(),
            measure_batched(iterations, warmup, 128, || {
                black_box(matcher.contains(black_box(probes[idx % probes.len()])));
                idx += 1;
                Ok(())
            })?,
        );
    }
    // proxy_protocol_v2_parse: cycle 4 pre-encoded v2 buffers.
    {
        use vaelway_core::config::ProxyProtocolVersion;
        let peer4: std::net::SocketAddr = "203.0.113.10:12345".parse().unwrap();
        let dst4: std::net::SocketAddr = "198.51.100.2:443".parse().unwrap();
        let peer6: std::net::SocketAddr = "[2001:db8::1]:12345".parse().unwrap();
        let dst6: std::net::SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let mut b1 =
            bench_support::encode_proxy_protocol_header(ProxyProtocolVersion::V2, peer4, dst4)?;
        b1.extend_from_slice(&[0x16; 32]);
        let mut b2 =
            bench_support::encode_proxy_protocol_header(ProxyProtocolVersion::V2, peer6, dst6)?;
        b2.extend_from_slice(&[0x16; 32]);
        // (c) IPv4 + TLVs (ALPN + Authority)
        let mut b3 =
            bench_support::encode_proxy_protocol_header(ProxyProtocolVersion::V2, peer4, dst4)?;
        let mut tlv = Vec::new();
        for (ty, val) in [(1_u8, b"h3".to_vec()), (2_u8, b"localhost".to_vec())] {
            tlv.push(ty);
            tlv.extend_from_slice(&(val.len() as u16).to_be_bytes());
            tlv.extend_from_slice(&val);
        }
        let hdr_len = u16::from_be_bytes([b3[14], b3[15]]) as usize + tlv.len();
        b3[14..16].copy_from_slice(&(hdr_len as u16).to_be_bytes());
        b3.extend_from_slice(&tlv);
        b3.extend_from_slice(&[0x47; 32]);
        // (d) LOCAL command + leftover
        let mut b4 =
            bench_support::encode_proxy_protocol_header(ProxyProtocolVersion::V2, peer4, dst4)?;
        b4[12] = 0x20;
        b4.extend_from_slice(&[0x47; 32]);
        let buffers = [b1, b2, b3, b4];
        for buf in &buffers {
            let parsed = bench_support::parse_proxy_protocol_v2_bytes(buf, peer4, dst4, 4096)?;
            anyhow::ensure!(parsed.is_some(), "pre-encoded v2 buffer must parse");
        }
        let sock_peer: std::net::SocketAddr = "10.0.0.50:55555".parse().unwrap();
        let sock_local: std::net::SocketAddr = "10.0.0.1:443".parse().unwrap();
        let mut idx = 0_usize;
        results.insert(
            "proxy_protocol_v2_parse".into(),
            measure_batched(iterations, warmup, 64, || {
                black_box(bench_support::parse_proxy_protocol_v2_bytes(
                    black_box(&buffers[idx % buffers.len()]),
                    sock_peer,
                    sock_local,
                    4096,
                )?);
                idx += 1;
                Ok(())
            })?,
        );
    }
    // compress_64k_{gzip,brotli,zstd} through production compress::apply.
    // Runs on a dedicated thread: `micro::run` itself is called from the
    // tokio main runtime, so a nested `block_on` on this thread would panic.
    {
        use vaelway_core::config::{CompressionAlgorithm, CompressionConfig};
        let chunks = json_chunks();
        let compress_results = std::thread::spawn(move || -> Result<Vec<(String, MicroResult)>> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let mut out = Vec::new();
            for (name, alg, ae) in [
                ("compress_64k_gzip", CompressionAlgorithm::Gzip, "gzip"),
                ("compress_64k_brotli", CompressionAlgorithm::Br, "br"),
                ("compress_64k_zstd", CompressionAlgorithm::Zstd, "zstd"),
            ] {
                let cfg = CompressionConfig {
                    enabled: true,
                    algorithms: vec![alg],
                    min_bytes: vaelway_core::types::ConfigByteSize::from_bytes(1024),
                    ..CompressionConfig::default()
                };
                let mut headers = http::HeaderMap::new();
                headers.insert(
                    http::header::ACCEPT_ENCODING,
                    http::HeaderValue::from_static(ae),
                );
                let chunks_c = chunks.clone();
                let headers_c = headers.clone();
                let measured = measure(iterations, warmup, || {
                    let bytes = rt
                        .block_on(bench_support::compress_chunks_for_bench(
                            black_box(chunks_c.clone()),
                            &headers_c,
                            &cfg,
                        ))
                        .map_err(|e| anyhow::anyhow!(e))?;
                    black_box(bytes.len());
                    Ok(())
                })?;
                out.push((name.to_owned(), measured));
            }
            Ok(out)
        })
        .join()
        .map_err(|_| anyhow::anyhow!("compress benchmark thread panicked"))??;
        for (name, measured) in compress_results {
            results.insert(name, measured);
        }
    }
    // jwt_verify_{eddsa,es256,rs256} with precompiled inline JWKS.
    {
        use base64::Engine as _;
        use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
        use rsa::signature::SignatureEncoding as _;
        use rsa::traits::PublicKeyParts as _;
        use vaelway_core::config::JwtAuthConfig;
        use vaelway_tls::jwt::{JwksCache, JwtVerifier, ParsedJwks};
        let b64 = |d: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()) as i64;
        let claims = serde_json::json!({"iss":"https://idp.test","sub":"bench","aud":"api","exp":now+86_400,"iat":now,"scope":"read"});
        let payload = b64(serde_json::to_vec(&claims).unwrap().as_slice());
        let sign_token = |header: &serde_json::Value, sign: &dyn Fn(&str) -> Vec<u8>| {
            let input = format!(
                "{}.{}",
                b64(serde_json::to_vec(header).unwrap().as_slice()),
                payload
            );
            format!("{input}.{}", b64(&sign(&input)))
        };
        let eddsa_key = EdSigningKey::from_bytes(&[9u8; 32]);
        let eddsa_jwk = serde_json::json!({"kty":"OKP","crv":"Ed25519","kid":"ed1","alg":"EdDSA","x":b64(&eddsa_key.verifying_key().to_bytes())});
        let eddsa_token = sign_token(
            &serde_json::json!({"alg":"EdDSA","kid":"ed1"}),
            &|i: &str| eddsa_key.sign(i.as_bytes()).to_bytes().to_vec(),
        );
        let ec256_key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pt = ec256_key.verifying_key().to_sec1_point(false);
        let pb = pt.as_bytes();
        let ec256_jwk = serde_json::json!({"kty":"EC","crv":"P-256","kid":"ec1","alg":"ES256","x":b64(&pb[1..33]),"y":b64(&pb[33..65])});
        let ec256_token = sign_token(
            &serde_json::json!({"alg":"ES256","kid":"ec1"}),
            &|i: &str| {
                <p256::ecdsa::SigningKey as p256::ecdsa::signature::Signer<
                    p256::ecdsa::Signature,
                >>::sign(&ec256_key, i.as_bytes())
                .to_bytes()
                .to_vec()
            },
        );
        let rsa_priv = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let rsa_pub = rsa::PublicKey::from(rsa_priv.clone());
        let rsa_jwk = serde_json::json!({"kty":"RSA","kid":"rsa1","alg":"RS256","n":b64(&rsa_pub.n().to_be_bytes_trimmed_vartime()),"e":b64(&rsa_pub.e().to_be_bytes_trimmed_vartime())});
        let rsa_signer = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(rsa_priv);
        let rsa_token = sign_token(
            &serde_json::json!({"alg":"RS256","kid":"rsa1"}),
            &|i: &str| rsa_signer.sign(i.as_bytes()).to_vec(),
        );
        let jwks = serde_json::json!({"keys":[eddsa_jwk, ec256_jwk, rsa_jwk]}).to_string();
        let parsed = ParsedJwks::parse(&jwks);
        let verifier = JwtVerifier::new(
            JwtAuthConfig {
                jwks_json: Some(jwks),
                issuer: Some("https://idp.test".into()),
                audience: Some("api".into()),
                required_scopes: vec!["read".into()],
                ..JwtAuthConfig::default()
            },
            Arc::new(JwksCache::new(None)),
        );
        for (name, token) in [
            ("jwt_verify_eddsa", &eddsa_token),
            ("jwt_verify_es256", &ec256_token),
            ("jwt_verify_rs256", &rsa_token),
        ] {
            black_box(verifier.verify_with_parsed_jwks(token, &parsed, None)?);
            results.insert(
                name.into(),
                measure(iterations, warmup, || {
                    black_box(verifier.verify_with_parsed_jwks(black_box(token), &parsed, None)?);
                    Ok(())
                })?,
            );
        }
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_iteration_smoke() {
        let results = super::run(1, 0).unwrap();
        assert_eq!(results.len(), 17);
        assert!(results.values().all(|r| r.stats.samples == 1));
    }
}
