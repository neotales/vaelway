# Changelog

All notable changes to Vaelway are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.0-alpha.0] - 2026-12-08

First alpha. Not a stability commitment. Default branch is `dev`.

### Added

- Workspace of ten crates (`vaelway-core`, `vaelway-config`, `vaelway-observability`, `vaelway-tls`, `vaelway-deploy`, `vaelway-docker`, `vaelway-proxy`, `vaelway-admin`, `vaelway-runtime`, `vaelway-cli`) and the `vaelway` binary.
- Multi-format config: UCL with `.include`, TOML, YAML, JSON, INI fragments, `conf.d/`, `.env`, `${VAR}` interpolation, and `VAELWAY_` environment overrides. Hot reload of routes, upstreams, and ACME settings.
- L7 reverse proxy: HTTP/1.1, HTTP/2, h2c, gRPC, WebSockets, GCRA rate limiting, Ed25519 JWT forward-auth, circuit breaker, bulkhead, idempotent retries, active and passive health checks, path normalization, trusted-proxy forwarding.
- L4 listeners: plain TCP, SNI passthrough, raw TLS, Redis/Valkey TLS, PostgreSQL (`SSLRequest`, `GSSENCRequest`, PG17 direct TLS with ALPN `postgresql`), MySQL (`HandshakeV10` plus `SSLRequest` STARTTLS and authentication sequence-ID sync).
- ACME RFC 8555 client with `http-01`, `tls-alpn-01`, and `dns-01`. Built-in DNS-01 providers: Cloudflare (`api_token`, optional `zone_id`), Porkbun (`api_key`, `secret_api_key`, optional `zone`), AWS Route53 (`access_key_id`, `secret_access_key`, optional `session_token`, optional `hosted_zone_id`, `region`), Azure DNS (`subscription_id`, `resource_group`, `zone_name`, bearer token or client credentials), Google Cloud DNS (`project`, `managed_zone`, access token or service account). EAB (`eab_kid`, `eab_hmac_key`) for ZeroSSL, Google Trust Services, and Sectigo.
- Local Dev CA via `neotales-x509`. Atomic filesystem certificate store with mode `0600` private keys and optional `neotales-age` encryption. `VaelguardStore` trait and `VaelguardStoreStub` seam for a future vault.
- Blue/green deployments: named slots, canary weight shifts, header and cookie pinning, pre-shift and pre-promote health gate, automatic error-rate and consecutive-failure rollback, persistent immutable revision ledger, whole-config rollback.
- Docker label provider (`vaelway.*`) with live container events and graceful degradation when the daemon is absent.
- Admin REST API (OpenAPI 3.1) with Bearer and Ed25519 JWT auth, tamper-evident `vaelx-audit` hash chain, and a single-binary CSP-hardened dashboard at `/ui`.
- Prometheus `/metrics`, W3C `traceparent`, OTLP/HTTP trace export, rotating JSON or combined access and error logs.
- CLI: `serve`, `init`, `validate`, `schema`, `doctor`, `explain`, `status`, `route`, `deploy`, `cert`, `audit`, `config`. Global `--json`.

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

### Known limitations

- Alpha quality. No compatibility promise for config fields, CLI flags, or on-disk ledger layout.
- `VaelguardStore` is a stub. Central vault storage and automated cert rotation are not implemented. Config cannot select a Vaelguard store (`file` or `memory` only).
- No DNS-01 webhook or exec hook. No Kubernetes Ingress or Gateway API provider. No HTTP/3 or QUIC. GCRA state is process-local, not distributed.
- Docker label patches replace an entire named service, route, or TCP service. They do not preserve file-level `auto_rollback`, pinning, or breaker policy on that name.
- Listener binds, admin bind, Docker connection settings, `state_dir`, observability sinks, and the certificate-store backend require a process restart.
- No SIGHUP reload. `vaelway config reload` calls the Admin API.
- `vaelway doctor` does not test DNS provider credentials or permissions.
- Porkbun clamps TXT TTL to at least 600 seconds. Route53 defaults to `us-east-1`.
- Process termination during DNS-01 can leave `_acme-challenge` records for an operator to delete.
- `fallback_self_signed` is a localhost leaf used only while the store is empty. It is not a public certificate.
