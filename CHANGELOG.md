# Changelog

All notable changes to Vaelway are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.0-alpha.1] - 2026-12-12

### Added

- Linux ARMv7 hard-float release targets: `linux-arm32` (`armv7-unknown-linux-gnueabihf`)
  and `linux-arm32-musl` (`armv7-unknown-linux-musleabihf`), expanding normalized
  release archives from 8 to 10 for Raspberry Pi 2/3/4/5 and 32-bit ARM containers.
- Three-architecture GHCR container manifest (`linux/amd64`, `linux/arm64`,
  `linux/arm/v7`) using `examples/Dockerfile.prebuilt` to package the checksum-verified
  static-PIE `linux-arm32-musl` binary without QEMU Rust compilation.
- Bash (`install.sh`) and PowerShell (`install.ps1`) support for `linux-arm32` /
  `linux-arm32-musl`, Rust triple aliases (`armv7-unknown-linux-gnueabihf` /
  `armv7-unknown-linux-musleabihf`), and `armv7l` / 32-bit Raspberry Pi OS auto-detection.
- Reusable `.github/actions/arm32-toolchain` action (Ubuntu `gcc-arm-linux-gnueabihf`
  + `libc6-dev-armhf-cross` for glibc; digest-pinned cross-rs GNU musl static-PIE
  toolchain for musl) with CI ELF hard-float and `qemu-arm` smoke checks.

### Fixed

- Benchmark percentile indexing no longer overflows 32-bit `usize` with large
  latency sample counts (`crates/vaelway-bench/src/stats.rs`); regression coverage
  checks ranks up to `usize::MAX`.
- `vaelway_admin::VERSION` now derives from `env!("CARGO_PKG_VERSION")` instead of
  a hardcoded version string.

## [0.0.0-alpha.0] - 2026-12-12

First alpha. Not a stability commitment. Default branch is `dev`.
Includes the feature history and installer/CI preparation for this alpha.

### Added

- Cross-platform `install.sh`, `install.ps1`, and `latest.txt` for https://vaelway.com,
  with environment/CLI configuration, namespaced installation, HTTPS/TLS 1.2+,
  pre-extraction SHA256SUMS checks and archive safety limits. See [installation](README.md#install).
- Workspace of ten product crates (`vaelway-core`, `vaelway-config`, `vaelway-observability`, `vaelway-tls`, `vaelway-deploy`, `vaelway-docker`, `vaelway-proxy`, `vaelway-admin`, `vaelway-runtime`, `vaelway-cli`), the `vaelway` binary, and the opt-in `vaelway-bench` crate.
- Multi-format config: UCL with `.include`, TOML, YAML, JSON, INI fragments, `conf.d/`, `.env`, `${VAR}` interpolation, and `VAELWAY_` environment overrides. Hot reload of routes, upstreams, and ACME settings.
- L7 reverse proxy: HTTP/1.1, HTTP/2, h2c, gRPC, WebSockets, streaming uploads and SSE, GCRA rate limiting, Ed25519 JWT verification, HTTP `forward_auth`, static `respond` routes, circuit breaker, bulkhead, idempotent retries, active and passive health checks (including explicit probe Host), path normalization, and trusted-proxy forwarding. HTTP/2 authority is forwarded as Host; HEAD preserves Content-Length, and upstream header timeouts return 504 without imposing a whole-response timeout on streams.
- L4 listeners: plain TCP, SNI passthrough, raw TLS, Redis/Valkey TLS, PostgreSQL (`SSLRequest`, `GSSENCRequest`, PG17 direct TLS with ALPN `postgresql`), MySQL (`HandshakeV10` plus `SSLRequest` STARTTLS and authentication sequence-ID sync).
- ACME RFC 8555 client with `http-01`, `tls-alpn-01`, and `dns-01`. Built-in DNS-01 providers: Cloudflare (`api_token`, optional `zone_id`), Porkbun (`api_key`, `secret_api_key`, optional `zone`), AWS Route53 (`access_key_id`, `secret_access_key`, optional `session_token`, optional `hosted_zone_id`, `region`), Azure DNS (`subscription_id`, `resource_group`, `zone_name`, bearer token or client credentials), Google Cloud DNS (`project`, `managed_zone`, access token or service account). EAB (`eab_kid`, `eab_hmac_key`) for ZeroSSL, Google Trust Services, and Sectigo.
- Local Dev CA via `neotales-x509`. Atomic filesystem certificate store with mode `0600` private keys and optional `neotales-age` encryption. `VaelguardStore` trait and `VaelguardStoreStub` seam for a future vault.
- Blue/green deployments: named slots, canary weight shifts, header and cookie pinning, pre-shift and pre-promote health gate, automatic error-rate and consecutive-failure rollback, persistent immutable revision ledger, whole-config rollback.
- Docker label provider (`vaelway.*`) with live container events and graceful degradation when the daemon is absent. TCP re-encryption supports `vaelway.tcp.upstream_tls` and `vaelway.tcp.upstream_tls.*` labels for server name, CA PEM, verification bypass, and PostgreSQL direct TLS, including named TCP services; unknown upstream-TLS fields are rejected.
- Admin REST API (OpenAPI 3.1) with Bearer and Ed25519 JWT auth, per-resource CRUD and conditional ETag updates for IaC, and a tamper-evident `vaelx-audit` hash chain.
- DB-less Argon2id dashboard accounts in `admin.users`, signed stateless sessions bound to live user credentials, persistent `admin.session_secret`, configurable session lifetime, and CSRF protection. Vaelspire identity forwarding uses `admin.trusted_proxy` with explicit trusted peer CIDRs and sanitized identity headers; trusted-proxy mutations also require CSRF checks.
- Single-binary CSP-hardened embedded dashboard at `/ui`, with login/logout, multiple light/dark themes, and an unboxed hairline control-plane layout.
- Prometheus `/metrics`, W3C `traceparent`, OTLP/HTTP trace export, rotating JSON or combined access and error logs.
- CLI: `serve`, `init`, `validate`, `schema`, `doctor`, `explain`, `status`, `route`, `deploy`, `cert`, `audit`, `config`, and offline `auth` account management. Global `--json`.
- `vaelway auth set-user` (alias `add-user`), `remove-user`, `list-users`, and `hash-password`, with hidden Unix TTY input, file/env/stdin password sources, or one-time generation; no raw `--password` argument. Atomic config editing preserves unrelated UCL/TOML comments and formatting and raw environment references in every format, retains existing permissions, and creates Unix files with mode `0600`.
- Shared config lookup: explicit `--config`, `VAELWAY_CONFIG`, existing `./vaelway.ucl`, then existing `/etc/vaelway/vaelway.ucl` on Unix or `%ProgramData%\vaelway\etc\vaelway.ucl` on Windows (`C:\ProgramData` fallback). With no default file, `auth set-user` creates only the local config.
- Rust embedding via `VaelwayRuntime::start` and `RuntimeOptions`: initial config, extra providers, injected `RuntimeOptions::cert_store`, and opt-in global logging. The Admin router is independently embeddable; runtime state, audit, and the ledger remain file-backed.
- Opt-in `vaelway-bench` micro-benchmarks, async L7/L4 loopback and authorized remote load testing, JSON/Markdown reports, baseline comparisons, and regression thresholds. Performance workloads remain on-demand, not CI gates.

### Performance

- Perf Pass #1 adds `TCP_NODELAY` and reuses generation-scoped upstream connection pools and TLS acceptors instead of rebuilding them per request/connection. The recorded loopback HTTP/1 workload improved approximately 72x (769 to 55,424 requests/s); this is a workload-specific measurement, not a universal throughput guarantee. See [the baseline and its measurement caveats](benchmarks/BASELINE.md).
- L4 listeners avoid initializing unused TLS acceptors.

### Security

- `unsafe_code = "forbid"` workspace-wide. Single `ring` rustls crypto provider. `reqwest` uses `rustls-no-provider`.
- `SecretString` redacts in `Debug`, `Display`, and `Serialize`. Redaction markers are rejected as credentials. PUT and rollback restore secrets only from the live config, and DNS secrets only when the provider type matches.
- Non-loopback Admin bind requires authentication unless `allow_insecure_no_auth` is set explicitly.
- Admin HTTP client does not follow redirects, use ambient proxies, or retry mutations.
- ACME HTTP client does not follow redirects with credential bodies.
- Request paths are normalized before routing, including percent-encoded dot segments. Untrusted forwarding headers are stripped.
- Dashboard responses send a self-only Content-Security-Policy.
- Audit log is an append-only SHA-256 hash chain. A chain that does not verify is not extended. `vaelway audit` exits non-zero when `chain_valid` is false.
- Certificate private keys are written atomically with mode `0600`.
- Password buffers are zeroized. Session signatures are bound to the current account credentials so password changes invalidate old sessions; roles are session metadata, not an Admin API authorization boundary.
- PostgreSQL re-encryption suppresses `SCRAM-SHA-256-PLUS` advertisement. RFC 5802 prevents forging channel binding across terminated TLS: use `channel_binding=disable` with a TLS upstream using SCRAM, or PG17 direct TLS with SNI passthrough for end-to-end channel binding. TLS termination to a plaintext backend works with default `psql`.

### Release engineering

- Eight normalized release slugs: `linux-amd64`, `linux-arm64`,
  `linux-amd64-musl`, `linux-arm64-musl`, `macos-amd64`, `macos-arm64`,
  `windows-amd64`, and `windows-arm64`. Archives and their internal directories
  use these slugs, with a sorted, verified `SHA256SUMS` manifest.
- Bash and PowerShell installers accept normalized slugs and Rust triple aliases,
  detect Linux musl and Windows ARM64, and support `VAELWAY_LIBC=gnu|musl`
  (`--libc` / `-Libc`). Explicit targets take precedence over libc selection.
- Release builds use native Linux amd64/arm64 runners and target-specific static
  musl compiler/linker settings. CI checks both macOS architectures and Windows
  amd64/arm64 and verifies Linux amd64 musl binary links/ELF format.
- Two-architecture Docker manifest: `linux/amd64` and `linux/arm64`.
- CI and release jobs use the runner's temporary directory instead of a
  nonexistent checkout `target/` during toolchain setup. Workflows pin Rust 1.100.1.

### Known limitations

- Alpha quality. No compatibility promise for config fields, CLI flags, or on-disk ledger layout.
- `VaelguardStore` is a stub. Central vault storage and automated cert rotation are not implemented. Config cannot select a Vaelguard store (`file` or `memory` only).
- No DNS-01 webhook or exec hook. No Kubernetes Ingress or Gateway API provider. No HTTP/3 or QUIC. GCRA state is process-local, not distributed.
- Docker label patches replace an entire named service, route, or TCP service. They do not preserve file-level `auto_rollback`, pinning, or breaker policy on that name.
- Listener binds, admin/auth/dashboard settings (including users, sessions, and trusted proxies), Docker connection settings, `state_dir`, observability sinks, and the certificate-store backend require a process restart.
- No SIGHUP reload. `vaelway config reload` calls the Admin API.
- `vaelway doctor` does not test DNS provider credentials or permissions.
- Porkbun clamps TXT TTL to at least 600 seconds. Route53 defaults to `us-east-1`.
- Process termination during DNS-01 can leave `_acme-challenge` records for an operator to delete.
- `fallback_self_signed` is a localhost leaf used only while the store is empty. It is not a public certificate.
