# Vaelway

### Secret environment references

Secret fields support `${VAR}`, `${VAR:-default}` (also `${VAR:default}`), and
`${VAR:?message}` in config files **and** JSON sent to `PUT /api/v1/config`.
For example, use `api_token = "${CF_API_TOKEN}"` and
`bearer_tokens = ["${VAELWAY_ADMIN_TOKEN:-replace-me-admin-token}"]`.
Replace the development fallback before exposing the Admin API.

Files use the loader's `.env` plus environment snapshot (environment wins); the
Admin API uses the server process environment and expands **only secret fields**.
`GET /api/v1/config` always masks credentials as `[REDACTED]`.
Missing or empty variables name the variable and exact secret field when its
feature is enabled. Disabled ACME permits an unset `${CF_API_TOKEN}`; `:?` always
requires a value. Literal `$foo` in raw passwords is preserved; only braced
`${VAR}` references expand. In a string containing `${`, `$$` escapes a dollar.
Expansion is single-pass, so dollar signs in substituted values stay literal.

| Credential | Example reference |
| --- | --- |
| Cloudflare `api_token` | `${CF_API_TOKEN}` |
| Porkbun `api_key`, `secret_api_key` | `${PORKBUN_API_KEY}`, `${PORKBUN_SECRET_API_KEY}` |
| Route53 `access_key_id`, `secret_access_key`, `session_token` | `${AWS_ACCESS_KEY_ID}`, `${AWS_SECRET_ACCESS_KEY}`, `${AWS_SESSION_TOKEN}` |
| Azure `client_secret` or `access_token` | `${AZURE_CLIENT_SECRET}` or `${AZURE_ACCESS_TOKEN}` |
| GCP `service_account_json` or `access_token` | `${GCP_SERVICE_ACCOUNT_JSON}` or `${GCP_ACCESS_TOKEN}` |
| ACME `eab_hmac_key` | `${ACME_EAB_HMAC_KEY}` |
| Admin `bearer_tokens` entry | `${VAELWAY_ADMIN_TOKEN:?export the admin token}` |

Fast, zero-`unsafe` Rust reverse proxy and edge server. `0.0.0-alpha.1` is built on `neotales-*` and `vaelx-*` for Docker, bare servers, and Kubernetes.

Default branch is **`dev`**. License: MIT.

Documentation: **https://vaelway.com**.

## Install

Linux, macOS, or Windows Git Bash/MSYS2/Cygwin (Bash 3.2+):

```sh
curl -fsSL https://vaelway.com/install.sh | bash
curl -fsSL https://vaelway.com/install.sh | VAELWAY_VERSION=v0.0.0-alpha.1 bash
curl -fsSL https://vaelway.com/install.sh | bash -s -- --version v0.0.0-alpha.1 --install-dir "$HOME/.vael"
```

Set environment variables on **Bash**, not only on curl: the left side of a
pipeline does not configure the installer on the right.

Windows PowerShell 5.1+, or PowerShell 7+ on Windows/Linux/macOS:

```powershell
irm https://vaelway.com/install.ps1 | iex
$env:VAELWAY_VERSION="v0.0.0-alpha.1"; irm https://vaelway.com/install.ps1 | iex
& ([scriptblock]::Create((irm https://vaelway.com/install.ps1))) -Version v0.0.0-alpha.1 -InstallDir "$HOME/.vael"
# A downloaded local copy also accepts parameters:
./install.ps1 -Version v0.0.0-alpha.1 -InstallDir "$HOME/.vael"
```

Options override environment variables; environment overrides defaults:

| Environment | Bash | PowerShell | Default |
| --- | --- | --- | --- |
| `VAELWAY_VERSION` | `-v`, `--version` | `-Version` | `latest.txt` at vaelway.com, then GitHub `dev` |
| `VAELWAY_INSTALL_DIR` (fallback `VAEL_INSTALL_DIR`) | `-d`, `--install-dir` | `-InstallDir` | `~/.vael` |
| `VAELWAY_NO_MODIFY_PATH` | `--no-modify-path` | `-NoModifyPath` | false |
| `VAELWAY_RELEASE_BASE` | `--release-base` | `-ReleaseBase` | `https://github.com/vaelworks/vaelway/releases/download` |
| `VAELWAY_LATEST_URL` | `--latest-url` | `-LatestUrl` | overrides the default pointer URLs |
| `VAELWAY_TARGET` | `--target` | `-Target` | detected normalized slug; Rust triples also accepted |
| `VAELWAY_LIBC` | `--libc gnu\|musl` | `-Libc gnu\|musl` | detected Linux libc |
| `VAELWAY_QUIET` | `-q`, `--quiet` | `-Quiet` | false |
| — | `-h`, `--help` | `-Help` | show usage |

Boolean environment values accept `1`, `true`, or `yes`. Installs only
`bin/vaelway` (`vaelway.exe` on Windows) and `share/vaelway/LICENSE.md` under
the prefix, preserving sibling tools. Unix profiles are never edited; a PATH
hint is printed unless suppressed. PowerShell updates Windows user Path unless
`-NoModifyPath` is set. Downloads require HTTPS/TLS 1.2+, verify `SHA256SUMS`
before extraction, and reject unsafe archive entries and expansion over 256 MiB.
Checksums detect corruption; they are not independent release signatures.
For local mock tests only, `VAELWAY_ALLOW_INSECURE_LOCALHOST=1` permits HTTP
with the exact `127.0.0.1` or `localhost` authority.

Ten release targets (amd64/arm64 on each platform, plus Linux ARMv7 hard-float):

| Platform | Normalized slugs |
| --- | --- |
| Linux glibc | `linux-amd64`, `linux-arm64`, `linux-arm32` |
| Linux static musl | `linux-amd64-musl`, `linux-arm64-musl`, `linux-arm32-musl` |
| macOS | `macos-amd64`, `macos-arm64` |
| Windows | `windows-amd64`, `windows-arm64` |

Archives are `vaelway-<tag>-<slug>.tar.gz` (Unix) or `.zip` (Windows), with
the matching `vaelway-<tag>-<slug>/` directory and a sorted `SHA256SUMS` manifest.
Both installers accept the corresponding Rust target triples as aliases.
Linux defaults to glibc unless Alpine or musl is detected. Set `VAELWAY_LIBC=musl`,
pass `--libc musl` (Bash), or `-Libc musl` (PowerShell) to select static musl;
`gnu` forces glibc detection off. An explicit target takes precedence over libc
selection; CLI options override their environment counterparts.

32-bit Raspberry Pi OS (`armv7*`, `armv8l`, `armhf`) selects `linux-arm32`;
musl detection or overrides select `linux-arm32-musl`. Both installers also accept
`linux-armv7` / `linux-armv7-musl` and the corresponding
`armv7-unknown-linux-gnueabihf` / `armv7-unknown-linux-musleabihf` triples.
ARM32 builds use Ubuntu 24.04 with GNU cross-compilers; static-PIE musl uses
a digest-pinned cross-rs toolchain shared by CI link verification and releases.

The release Docker image supports `linux/amd64`, `linux/arm64`, and `linux/arm/v7`.
The first two compile natively; ARMv7 reuses the verified static musl release
binary in `examples/Dockerfile.prebuilt`, with QEMU only for runtime image setup.
`docker build -f examples/Dockerfile .` remains a standalone source build.

The Bash installer requires curl, tar, standard Unix utilities, and sha256sum
or shasum; Windows shells also require unzip with zipinfo support.
The installer URLs become available when the website publishes these root files;
release assets require the separately authorized release tag.

## Benchmarks & Load Testing

See [benchmarks/README.md](benchmarks/README.md) for opt-in micro-benchmarks,
async L7/L4 load tests, authorized remote targets, and baseline regression
comparison. These performance workloads do not run in CI by default.

## Embedding Vaelway

Host applications can call `vaelway_runtime::VaelwayRuntime::start` with
`RuntimeOptions::initial_config`, `extra_providers`, and an injected `cert_store`.
`init_global_logging` defaults to false so the host controls its subscriber.
`vaelway_admin::build_router` is also available as a separate admin-router boundary.
Install the rustls ring crypto provider (`rustls::crypto::ring::default_provider().install_default()`);
runtime startup also attempts installation. Shut down the returned runtime explicitly.
The certificate store may be in memory, but runtime state, deployment ledger and audit
log currently require filesystem storage.

## Key features (`0.0.0-alpha.1`)

- **Config.** UCL (nginx-style, pure Rust, `.include`), TOML, YAML, JSON, `conf.d/`, `.env`, and `${VAR}` / `${VAR:-default}` interpolation. Hot reload. `VAELWAY_` environment overrides use `__` as the nesting separator (`VAELWAY_ADMIN__BIND`).
- **L7.** HTTP/1.1, HTTP/2 (and HTTP/3 / QUIC over UDP on HTTPS listeners), h2c/gRPC, WebSockets, GCRA rate limiting, JWT forward-auth verification (RS256/ES256/ES384/EdDSA via JWKS), OIDC Authorization Code + PKCE for routes and the Admin UI, CORS, static `file_server` routes, gzip/brotli/zstd dynamic compression, bounded traffic mirroring, circuit breaker, bulkhead, idempotent retries, active and passive health checks.
- **L4.** Plain TCP, SNI passthrough, raw TLS, Redis/Valkey TLS, PostgreSQL (`SSLRequest`, `GSSENCRequest`, PG17 direct TLS with ALPN `postgresql`), MySQL (`HandshakeV10` + `SSLRequest` STARTTLS, sequence-ID sync). Inbound and outbound HAProxy PROXY protocol v1/v2 (`proxy_protocol` on listeners, `proxy_protocol_out` on L7/TCP services).
- **IP lists.** Named `ip_lists` (inline, file, HTTP pull, or API-managed) referenced by route/global/TCP `ip_filter` blocks and trusted-proxy settings; API bans support per-entry TTLs via `/api/v1/ip-lists/{name}/entries`.

  PostgreSQL TLS termination with `upstream_tls.enabled = false` works with default
  `psql`. When re-encrypting to a TLS backend using `scram-sha-256`, clients must
  set `channel_binding=disable`: RFC 5802 prevents a TLS-terminating proxy from
  forging `tls-server-end-point` channel binding. For end-to-end
  `SCRAM-SHA-256-PLUS`, use `mode = "sni_passthrough"` with PG17
  `sslnegotiation=direct`.
- **Certificates.** RFC 8555 ACME `http-01`, `tls-alpn-01`, and `dns-01`. Built-in DNS providers: Cloudflare, Porkbun, AWS Route53, Azure DNS, Google Cloud DNS, plus `httpreq` webhook and `exec` DNS-01 hooks. EAB for ZeroSSL, Google Trust Services, and Sectigo. On-Demand TLS for uncached SNIs (`acme.on_demand` ask hook / allowed suffixes). Local Dev CA (`neotales-x509`). Atomic filesystem store, private keys mode `0600`, optional `neotales-age` encryption. `VaelguardStore` is a documented seam only.
- **Blue/green.** Named slots, canary weights, header/cookie pinning, health-gated promotion, automatic error-rate and consecutive-failure rollback, immutable revision ledger, whole-config rollback.
- **Docker labels.** Live `vaelway.*` discovery. A missing daemon degrades the provider; it does not stop the process.
- **Admin and dashboard.** Optional Admin REST API (OpenAPI 3.1), Bearer, JWT (RS256/ES256/ES384/EdDSA), OIDC, DB-less Argon2id accounts, or trusted-proxy auth, tamper-evident `vaelx-audit` hash chain, CSP-hardened dashboard at `/ui` in the same binary. See [dashboard authentication](docs/DASHBOARD-AUTH.md).
- **Observability.** Prometheus `/metrics`, W3C `traceparent` plus OTLP/HTTP export, rotating access and error logs.
- **Agent and human CLI.** `--json` on every command. `vaelway schema` (JSON Schema 2020-12 and OpenAPI 3.1). `vaelway explain` dry-run route debugger. `vaelway doctor`.

## Quickstart

```sh
cargo run --offline --locked --bin vaelway -- init --format ucl -o vaelway.ucl
cargo run --offline --locked --bin vaelway -- validate --config vaelway.ucl --json
cargo run --offline --locked --bin vaelway -- explain --config vaelway.ucl --host localhost --path / --method GET --json
cargo run --offline --locked --bin vaelway -- serve --config vaelway.ucl
```

`init --with-dev-ca` writes a local CA under `state_dir/certs`. Do not trust that CA outside a dev machine.

Admin defaults to `http://127.0.0.1:9090`. Token: `--token` or `VAELWAY_ADMIN_TOKEN`. Exit `0` success, `1` operational failure (including a tampered audit chain), `2` bad CLI or invalid config.

## Configuration

When `--config` is omitted, file commands use `VAELWAY_CONFIG`, then
`./vaelway.ucl`, then an existing machine config: `/etc/vaelway/vaelway.ucl`
on Unix or `%ProgramData%\vaelway\etc\vaelway.ucl` on Windows
(`C:\ProgramData` fallback). `auth set-user` creates `./vaelway.ucl` if
neither default file exists; it never creates a machine config implicitly.

### Dashboard accounts

Manage DB-less Argon2id accounts in `admin.users` without a running server:

```sh
vaelway auth set-user alice --config vaelway.ucl
vaelway auth set-user automation --password-file /secure/password --roles admin
vaelway auth set-user bob --generate --json
vaelway auth list-users
vaelway auth remove-user bob --if-exists
vaelway auth hash-password --password-stdin
```

`set-user` (alias `add-user`) preserves existing roles unless `--roles` is
provided; new users default to `admin`. Password sources are mutually exclusive:
hidden Unix TTY prompt with confirmation, `--password-file`, `--password-env VAR`,
`--password-stdin`, or `--generate` (24 random characters, shown once). There is
no plaintext `--password` argument. `hash-password` intentionally prints the PHC
hash for `${VAELWAY_ADMIN_PASSWORD_HASH}` in dotenv or a secret manager; other
auth commands never print hashes. `--json` works on every command.
Config edits preserve unrelated raw `${VAR}` references; UCL and TOML also
preserve unrelated comments and formatting. JSON/YAML are reserialized.

Local login creates a signed `vaelway_session` cookie. Set
`admin.session_secret` to a persistent random secret (at least 16 bytes) to
retain sessions across restarts; `admin.session_ttl` defaults to `8h`.
For Vaelspire identity forwarding, configure `admin.trusted_proxy` with
explicit `trusted_cidrs`, identity/group headers and an optional paired shared
secret/header. The proxy must strip incoming identity headers. Roles are
session metadata, not an Admin API permission boundary. Account, session and
proxy-trust changes require a restart. See [dashboard authentication](docs/DASHBOARD-AUTH.md).

See [Product routing and IaC resources](docs/PRODUCTS-AND-IAC.md) for static
responses, HTTP forward-auth, upload streaming, and conditional resource CRUD.

Full validated files: [`examples/vaelway.ucl`](examples/vaelway.ucl) and [`examples/vaelway.toml`](examples/vaelway.toml). Excerpt:

```ucl
version = 1
state_dir = "/var/lib/vaelway"

listeners "http" {
  bind = 0.0.0.0:80
  protocol = http
  redirect_https_port = 443
}
listeners "https" {
  bind = 0.0.0.0:443
  protocol = https
  tls = true
}

services "api" {
  slots "blue" { weight = 100  upstreams = [{ address = "api-blue:8080" }] }
  slots "green" { weight = 0   upstreams = [{ address = "api-green:8080" }] }
  auto_rollback { enabled = true  watch_window = 60s  eval_interval = 5s  error_rate_threshold = 0.05  min_requests = 20  consecutive_failures = 5 }
  slot_pinning { header = "X-Vaelway-Slot"  cookie = "vaelway_slot" }
}
routes "api" {
  hosts = ["api.example.com"]
  paths = ["/api/{*rest}"]
  service = api
  rewrite { strip_prefix = "/api" }
}

tcp_services "postgres" { listener = postgres  mode = postgres  require_tls = true  upstreams = [{ address = "postgres:5432" }] }
tcp_services "mysql"    { listener = mysql     mode = mysql     require_tls = true  upstreams = [{ address = "mysql:3306" }] }
tcp_services "redis"    { listener = redis     mode = redis     require_tls = true  upstreams = [{ address = "redis:6379" }] }

acme {
  enabled = true
  agree_tos = true
  email = "ops@example.com"
  challenge = "dns-01"
  domains = ["*.example.com", "example.com"]
  dns { provider = cloudflare  api_token = "replace-with-a-scoped-cloudflare-token"  propagation_delay = 5s  ttl = 60 }
}
admin { enabled = true  bind = 0.0.0.0:9090  bearer_tokens = ["replace-me-admin-token"]  audit_log_path = "/var/lib/vaelway/audit.jsonl" }
dashboard { enabled = true  base_path = "/ui" }
observability {
  prometheus_enabled = true
  access_log { enabled = true  path = "/var/lib/vaelway/logs/access.log"  format = json }
  error_log  { enabled = true  path = "/var/lib/vaelway/logs/error.log"   format = json }
  otel { enabled = true  endpoint = "http://127.0.0.1:4318/v1/traces"  sample_rate = 0.1 }
}
```

`version` must be `1`. Slot weights in the file must sum to at most 100. A shift must sum to exactly 100. Postgres and MySQL cannot share a listener and cannot use SNI dispatch.

### DNS-01 providers

Set `acme.challenge` to `dns-01` and one tagged `acme.dns` block. `propagation_delay` (default `5s`) and `ttl` (default `60`) sit next to the provider fields, not inside a nested object. `provider` is the serde tag.

| `provider` | Aliases | Required | Optional |
| --- | --- | --- | --- |
| `cloudflare` | | `api_token` | `zone_id`, `api_base_url` |
| `porkbun` | | `api_key`, `secret_api_key` | `zone`, `api_base_url` |
| `route53` | `aws_route53`, `aws` | `access_key_id`, `secret_access_key` | `session_token`, `hosted_zone_id`, `region` (default `us-east-1`), `api_base_url` |
| `azure_dns` | `azure` | `subscription_id`, `resource_group`, `zone_name`, plus `access_token` **or** `tenant_id` + `client_id` + `client_secret` | `api_base_url`, `token_base_url` |
| `google_cloud_dns` | `gcp`, `google_dns`, `gcp_dns` | `project`, `managed_zone`, plus `access_token` **or** `service_account_json` **or** `service_account_file` | `api_base_url`, `token_url` |
| `httpreq` | `webhook` | `endpoint`, or both `present_url` and `cleanup_url` | `auth_token`/`auth_header`, `username`/`password`, secret `headers`, `allow_insecure_http`, `allow_private_ips`, `timeout` |
| `exec` | | `program` | `args`, `timeout`, `env_allowlist`, secret `env` |

Porkbun clamps TTL to at least 600. Set an explicit Porkbun `zone` for suffixes such as `co.uk`. Zone fields that are omitted are discovered (Cloudflare parent zone, Porkbun last two labels, Route53 exact-name parent). Azure and Google bearer tokens are not refreshed; client-credentials and service-account tokens are cached with an expiry margin.

`VAELWAY_` environment overrides lowercase nested map keys (`Case::Lower`), so case-sensitive subprocess variables for the `exec` DNS-01 provider should be declared in the config file with their exact casing — e.g. `acme.dns.env = { HOOK_TOKEN = "${HOOK_TOKEN}" }` — rather than via `VAELWAY_ACME__DNS__ENV__*`.

EAB: `eab_kid` and `eab_hmac_key` (base64url HMAC). Use them for ZeroSSL, GTS, and Sectigo. Let's Encrypt does not need EAB.

Secrets redact to `[REDACTED]` on GET, explain-from-live, and ledger snapshots. A later PUT or rollback restores a redaction marker only when the DNS provider type is unchanged. A provider switch must include new credentials. `vaelway doctor` checks DNS-01 shape and service-account file readability. It does not call the DNS API.

## Docker labels

Prefix defaults to `vaelway`. `vaelway.enable=true` is required unless `docker.exposed_by_default` is true. Invalid containers are skipped. TCP-only containers do not emit an L7 service.

| Label | Meaning |
| --- | --- |
| `vaelway.enable` | `true` or `false` |
| `vaelway.service` | L7 or default TCP service name (else container name) |
| `vaelway.slot` | Slot name (default `default`) |
| `vaelway.weight` | Slot weight `0..=100` |
| `vaelway.port` | Container port |
| `vaelway.protocol` | `http1`, `h2c`, `grpc`, `https` |
| `vaelway.lb` | `round_robin`, `weighted`, `least_conn`, `ip_hash` |
| `vaelway.network` | Docker network used to pick the container IP |
| `vaelway.host` / `hosts` | Route hosts (`*`, exact, or `*.example.com`) |
| `vaelway.path` / `paths` | `matchit` paths, must start with `/` |
| `vaelway.methods` | HTTP methods |
| `vaelway.strip_prefix` | Path prefix to strip |
| `vaelway.priority` | Route priority (higher wins) |
| `vaelway.tls` / `vaelway.acme` | TLS hint; `acme=true` adds hosts to ACME domains |
| `vaelway.websocket` | Allow HTTP upgrade |
| `vaelway.healthcheck.path` | Active probe path, must start with `/` |
| `vaelway.healthcheck.interval` | Probe interval (`10s`, `500ms`) |
| `vaelway.ratelimit.per_second` | Also `per_minute`, `per_hour`, `per_day` |
| `vaelway.max_body` | Body cap (`1mb`, `64kib`) |
| `vaelway.http.<route>.<field>` | Extra named route |
| `vaelway.tcp.mode` | `tcp`, `raw_tls`, `redis`, `sni_passthrough`, `postgres`, `mysql` |
| `vaelway.tcp.listener` | Existing TCP listener name |
| `vaelway.tcp.sni` | SNI patterns (raw TLS, Redis, passthrough only) |
| `vaelway.tcp.port` | Container port for that TCP service |
| `vaelway.tcp.upstream_tls` | Re-encrypt to the upstream |
| `vaelway.tcp.upstream_tls.server_name` | Upstream TLS server name |
| `vaelway.tcp.upstream_tls.ca_pem` | Upstream CA certificate PEM path |
| `vaelway.tcp.upstream_tls.insecure_skip_verify` | Skip upstream certificate verification (insecure) |
| `vaelway.tcp.upstream_tls.postgres_direct` | Use PostgreSQL direct TLS upstream |
| `vaelway.tcp.require_tls` | Reject plaintext clients |
| `vaelway.tcp.<name>.<field>` | Named TCP service on one container |
| `vaelway.preserve_host` | Preserve the client `Host` header upstream |
| `vaelway.upstream_host` | Override the upstream `Host` header |
| `vaelway.healthcheck.host` | `Host` header sent on active health probes |
| `vaelway.proxy_protocol_out` / `vaelway.service.proxy_protocol_out` | Outbound PROXY protocol (`v1`/`v2`) for an L7 service |
| `vaelway.tcp.proxy_protocol_out` | Outbound PROXY protocol for a TCP service |
| `vaelway.cors.*` | Route CORS policy (`enabled`, `allow_origins`, `allow_methods`, `allow_headers`, `expose_headers`, `allow_credentials`, `max_age`, `allow_private_network`) |
| `vaelway.compression.*` | Dynamic compression (`enabled`, `algorithms`, `min_bytes`, `gzip_level`, `brotli_quality`, `zstd_level`, `exclude_content_types`) |
| `vaelway.ip_filter.*` | Route IP filter (`allow`, `deny`, `allow_lists`, `deny_lists`) |
| `vaelway.tcp.ip_filter.*` | TCP IP filter (`allow`, `deny`, `allow_lists`, `deny_lists`) |

File patches are priority 100. Docker patches are priority 200 and **replace** the named service, route, or TCP service. They do not deep-merge `auto_rollback`, pinning, or breakers.

## Blue/green

Weights in `DeploymentManager` are authoritative after discovery. Pin with `X-Vaelway-Slot: green` or cookie `vaelway_slot=green` when `slot_pinning` is set.

```sh
export VAELWAY_ADMIN_URL=http://127.0.0.1:9090
export VAELWAY_ADMIN_TOKEN=replace-me-admin-token

vaelway deploy stage api --slot green --upstream api-green:8080 --reason "stage green"
vaelway deploy shift api --weight blue=90 --weight green=10 --reason "canary 10%"
vaelway deploy promote api --slot green --reason "promote green"
vaelway deploy rollback api --reason "manual rollback"
vaelway deploy history --service api
vaelway config rollback <revision_id> --reason "restore previous config"
```

The same mutations over HTTP. Shift weights must sum to **100**. A slot whose weight increases is health-gated. Failure is HTTP `409` with `error.code` `health_gate` (unhealthy, zero healthy upstreams, or an open circuit breaker). `--force` / `"force": true` bypasses the gate.

```sh
curl -sS -H "Authorization: Bearer $VAELWAY_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"slot":"green","upstreams":[{"address":"api-green:8080"}],"reason":"stage green"}' \
  "$VAELWAY_ADMIN_URL/api/v1/deployments/api/stage"

curl -sS -H "Authorization: Bearer $VAELWAY_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"weights":{"blue":90,"green":10},"force":false,"reason":"canary 10%"}' \
  "$VAELWAY_ADMIN_URL/api/v1/deployments/api/shift"

curl -sS -H "Authorization: Bearer $VAELWAY_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"slot":"green","force":false,"reason":"promote green"}' \
  "$VAELWAY_ADMIN_URL/api/v1/deployments/api/promote"

curl -sS -H "Authorization: Bearer $VAELWAY_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"reason":"manual rollback"}' \
  "$VAELWAY_ADMIN_URL/api/v1/deployments/api/rollback"

curl -sS -H "Authorization: Bearer $VAELWAY_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"reason":"restore previous config"}' \
  "$VAELWAY_ADMIN_URL/api/v1/revisions/$REVISION_ID/rollback"
```

After a shift or promote, enabled `auto_rollback` watches the slot that gained weight for `watch_window`. It rolls back when `consecutive_failures` is hit, or when `error_rate` reaches `error_rate_threshold` after `min_requests`. The audit action is `deploy.auto_rollback`. Ledger files live in `<state_dir>/ledger/`.

## Operations

- [docs/DEBUGGING.md](docs/DEBUGGING.md) — `explain`, `doctor`, `RUST_LOG`, 404 / 409 / ACME / L4 / Docker / audit.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — systemd, Docker Compose, Kubernetes.
- [CHANGELOG.md](CHANGELOG.md) — shipped scope and alpha limits.
- [AGENTS.md](AGENTS.md) — crate map and invariants for contributors.

Dashboard CSP: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'`.

## Roadmap

Shipped in `0.0.0-alpha.0`: the feature list above, including five DNS-01 providers and the `VaelguardStore` trait seam (`VaelguardStoreStub` returns not-implemented).

Not in this alpha:

- Vaelguard vault storage and automated central cert rotation
- Kubernetes Ingress / Gateway API provider
- Distributed GCRA store
