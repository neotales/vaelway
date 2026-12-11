# Agents and contributors

Work only in this repo unless the user explicitly names another. Default branch is **`dev`**, not `main`. Version `0.0.0-alpha.0`. Do not change Rust to satisfy a docs task.

## Crate map

| Crate | Responsibility |
| --- | --- |
| `vaelway-core` | Config AST, validation, `RuntimeSnapshot`, traits, `SecretString`, JSON Schema |
| `vaelway-config` | UCL parser, `conf.d`, dotenv, `VAELWAY_` env, hot-reload `ConfigProvider` |
| `vaelway-observability` | Prometheus recorder, OTLP/HTTP exporter, rotating logs, `audit.jsonl` hash chain |
| `vaelway-tls` | ACME client, DNS-01 providers, Dev CA, SNI resolver, filesystem/memory store, Vaelguard stub |
| `vaelway-deploy` | Slot state machine, health gate, auto-rollback, revision ledger |
| `vaelway-docker` | `vaelway.*` label parser and live Docker `ConfigProvider` |
| `vaelway-proxy` | L7 and L4 data plane, health registry, GCRA, JWT forward-auth |
| `vaelway-admin` | Axum Admin API, OpenAPI 3.1, auth, embedded dashboard |
| `vaelway-runtime` | Provider merge, certificate lifecycle, listener orchestration, graceful drain |
| `vaelway-cli` | `vaelway` binary. Admin client. E2E tests |

Dependency DAG (edges point at a dependency):

```text
vaelway-core
├── vaelway-config
├── vaelway-observability
├── vaelway-tls
├── vaelway-deploy
├── vaelway-docker
├── vaelway-proxy          → core, deploy, observability, tls
├── vaelway-admin          → config, core, deploy, observability, tls
├── vaelway-runtime        → admin, config, core, deploy, docker, observability, proxy, tls
└── vaelway-cli            → admin, config, core, deploy, docker, observability, runtime, tls
```

Binary: `crates/vaelway-cli/src/main.rs`, package `vaelway-cli`, name `vaelway`.

## Commands

Always pass `--offline --locked` to Cargo commands that resolve dependencies. `cargo fmt` has neither flag.

```sh
cargo test --offline --locked --workspace
cargo clippy --offline --locked --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

cargo test --offline --locked -p vaelway-proxy --test l4 postgres
cargo clippy --offline --locked -p vaelway-proxy --all-targets -- -D warnings
cargo fmt -p vaelway-proxy -- --check

cargo run --offline --locked --bin vaelway -- validate --config examples/vaelway.ucl --json
```

Workspace lints: `unsafe_code = "forbid"`, `edition = "2024"`, `rust-version = "1.100"`. Clippy `all` and `pedantic` are warnings. Do not introduce `unsafe`.

## Invariants

- **Embedding.** `VaelwayRuntime::start` accepts extra providers and a certificate store through `RuntimeOptions`; global logging is opt-in. `vaelway-admin::build_router` is a separate router boundary. Install the ring crypto provider; runtime startup also attempts installation. Runtime state and audit remain file-backed.

- **One TLS crypto provider.** Call `rustls::crypto::ring::default_provider().install_default()` and ignore `AlreadyInstalled`. `reqwest` is `rustls-no-provider`. Do not add `aws-lc-rs` or native-tls.
- **Offline feature pins.** `neotales-config` is `default-features = false` with `args`, `dotenv`, `environment`, `ini`, `json`, `reload`, `toml`, `yaml`. UCL is in `vaelway-config`, not a neotales feature. `tower-http` is `default-features = false`. Do not enable openssl features on `axum`, `bollard`, `tower-http`, or `reqwest`.
- **Atomic generation.** `ProxyEngine` publishes `ActiveGeneration` (snapshot + compiled router + forked health) with one `ArcSwap` store after compile. A rejected reload leaves the previous generation in place. Do not mix routes from one generation with backends from another.
- **Authoritative weights.** `DeploymentManager` slot weights are applied after provider merge. Discovery cannot undo a promotion. A new slot on an already managed service starts at weight 0. An active slot removed by discovery keeps its last endpoints until an operator moves traffic.
- **Secrets.** `SecretString` serializes, debugs, and displays as `[REDACTED]`. `preserve_redacted_secrets_from` restores admin bearer tokens, `eab_hmac_key`, and DNS secrets on PUT/rollback. DNS secrets restore only when the provider discriminant matches. Validation rejects the marker as a credential.
- **Startup-only settings.** Listener binds, admin/auth/dashboard, Docker connection, `state_dir`, observability sinks, and the cert-store backend need a process restart. Routes, upstreams, TLS material, and ACME settings reload. There is no SIGHUP handler. `vaelway config reload` calls `POST /api/v1/config/reload`.
- **MySQL STARTTLS.** Greeting is `HandshakeV10` (protocol byte 10, sequence 0). The proxy sets `CLIENT_SSL`. A TLS client reply is a 36-byte `SSLRequest` with sequence id 1. During authentication only, packets toward the backend have their sequence id decremented by 1 and packets toward the client incremented by 1 (cap 16 rounds). Do not adjust sequence ids after auth completes.
- **Postgres.** `GSSENCRequest` is length 8, code `0x04d21630`, answered `N` (max 2). `SSLRequest` is code `0x04d2162f`, answered `S`, then TLS. A leading `0x16` is PG17 direct TLS and requires ALPN `postgresql`. SNI dispatch is rejected for `postgres` and `mysql`. TLS termination with `upstream_tls.enabled = false` works with default `psql`; re-encryption to a TLS backend using `scram-sha-256` requires `channel_binding=disable`. RFC 5802 prevents forging channel binding across terminated TLS; use `mode = "sni_passthrough"` with PG17 `sslnegotiation=direct` for end-to-end `SCRAM-SHA-256-PLUS`.
- **Docker replace, not merge.** Typed Docker entries replace the named service, route, or TCP service. File priority is 100, Docker is 200, admin is 300.
- **ACME cleanup.** Issuance waits for DNS cleanup on success, failure, and cancellation. A killed process can leave `_acme-challenge` TXT records. Porkbun TTL is clamped to 600. Route53 region defaults to `us-east-1`.
- **Admin exposure.** Non-loopback `admin.bind` requires bearer tokens, JWT, or `allow_insecure_no_auth`. The Admin HTTP client does not follow redirects or use ambient proxies.

## Where to edit

### Local dashboard credentials and file lookup

- `vaelway auth set-user <USERNAME>` (alias `add-user`), `remove-user`,
  `list-users`, and `hash-password` operate offline. Dispatch:
  `crates/vaelway-cli/src/auth_cmd.rs`; surgical editor:
  `crates/vaelway-config/src/edit.rs`. Reuse `vaelway_admin::password` helpers;
  never add a raw `--password` argument. Password input is hidden Unix TTY,
  file, env, stdin, or one-time generation; buffers are zeroized.
- DB-less Argon2id hashes live in `admin.users`. `admin.session_secret`
  persists cookie signatures across restarts; `admin.session_ttl` defaults to
  `8h`. Vaelspire forwarding uses `admin.trusted_proxy` with explicit direct
  peer CIDRs and sanitized identity headers. All these settings are startup-only.
- Shared config lookup: explicit `--config`, `VAELWAY_CONFIG`, existing
  `./vaelway.ucl`, existing `/etc/vaelway/vaelway.ucl` (Unix) or
  `%ProgramData%\vaelway\etc\vaelway.ucl` (Windows, `C:\ProgramData` fallback).
  With no existing default, `auth set-user` creates only `./vaelway.ucl`.
- Never interpolate the raw file during editing. Preserve unrelated comments
  in UCL/TOML and raw `${VAR}` references in every format. Validate syntax,
  sync a unique sibling temp file, and atomically replace the original while
  retaining permissions (new files are Unix `0600`).

| Change | Start here |
| --- | --- |
| Config field or validation | `crates/vaelway-core/src/config.rs`, `dns_config.rs`, `schema.rs` |
| UCL syntax | `crates/vaelway-config/src/ucl.rs` |
| ACME / DNS-01 | `crates/vaelway-tls/src/acme.rs`, `dns.rs`, `DNS01.md` |
| L7 routing | `crates/vaelway-proxy/src/l7.rs`, `engine.rs` |
| L4 handshake | `crates/vaelway-proxy/src/l4.rs` |
| Deploy / rollback | `crates/vaelway-deploy/src/manager.rs`, `ledger.rs` |
| Labels | `crates/vaelway-docker/src/labels.rs` |
| Admin routes | `crates/vaelway-admin/src/routes.rs`, `openapi.rs` |
| Merge / lifecycle | `crates/vaelway-runtime/src/merger.rs`, `runtime.rs` |
| CLI flags | `crates/vaelway-cli/src/cli.rs`, `commands.rs` |

Examples under `examples/` must keep passing `vaelway validate`. Do not ship a config the binary rejects.
