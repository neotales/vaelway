# Debugging

`explain` and `doctor` do not send proxy traffic and do not change DNS or certificates.

## `vaelway explain`

Dry-run host, path, method, and header matching against a file or the live Admin config.

```sh
vaelway explain --config examples/vaelway.ucl \
  --host api.example.com --path /api/v1/health --method GET --json
```

`--header K:V` may be repeated. `--slot-pin green` forces a slot that exists on the matched service. Without `--config`, explain loads `GET /api/v1/config` and overlays `GET /api/v1/deployments` so slot weights are the ledger's, not the file's. That path needs `VAELWAY_ADMIN_URL` and `VAELWAY_ADMIN_TOKEN`.

JSON fields that matter:

| Field | Meaning |
| --- | --- |
| `normalized_path` | Dot-segments removed. `..` cannot escape `/`. `%2e` is a dot. |
| `host_bucket` | Exact host wins over `*.parent`, then the fallback bucket |
| `candidates[].rejections` | Why a route lost (`host`, `path`, `method`, `header`, or shadowed by priority) |
| `rewritten_path` | Path after `strip_prefix` / `add_prefix` / `replace_path` |
| `slot_weights` | Configured or ledger weights |
| `effective_slot` | Pin, or the only slot with weight > 0. `null` when several slots have weight |
| `selection_note` | States that live health and weighted picks are not simulated |

Against `examples/vaelway.ucl`, the command above matches route `api`, rewrites `/api/v1/health` to `/v1/health`, and selects slot `blue` because it is the only weighted slot.

## `vaelway doctor`

```sh
vaelway doctor --config examples/vaelway.ucl --json
vaelway doctor --config examples/vaelway.ucl --check-upstreams --json
```

Checks, in order: config load and route compile, DNS-01 readiness when `challenge = dns-01` (service-account file readable; credentials are not network-tested), `state_dir` writable, certificate count and expiry, bind availability, Docker endpoint if enabled, optional TCP connect to upstreams.

Exit `0` if nothing is `fail`. Warnings (port in use, cert expiring inside 30 days) still exit `0`. An occupied port is not proof that Vaelway holds it. Bind probes never accept connections.

## Log filters

`observability.log_level` is the process default. `serve --log-level` overrides it. `RUST_LOG` is an env-filter and can be more specific:

```sh
RUST_LOG=vaelway_proxy::l7=debug,vaelway_proxy::l4=trace,info \
  vaelway serve --config examples/vaelway.ucl

RUST_LOG=vaelway_tls::acme=debug,vaelway_docker=debug,vaelway_deploy=debug,vaelway_config=debug \
  vaelway serve --config examples/vaelway.ucl
```

Access lines go to the access log file when enabled, not only stderr. Error logs and tracing share the error sink.

## 404 and rewrite mismatches

1. Run `explain` with the exact `Host`, path, and method the client used. Include `X-Forwarded-Host` only if you are debugging the edge in front of Vaelway, not Vaelway itself.
2. If `normalized_path` differs from the raw path, the client sent dot segments or a missing leading slash. Routes are matched after normalization.
3. Exact host buckets shadow wildcards. A route on `*.example.com` will not see `api.example.com` if another route claimed that exact host.
4. Empty `paths` matches every path. A path must start with `/` and have balanced braces (`/api/{*rest}`).
5. Methods are case-sensitive HTTP tokens (`GET`, not `get`) in files. Docker labels are uppercased.
6. `strip_prefix` runs after the match. A 404 from the upstream with `rewritten_path` set is an upstream miss, not a Vaelway miss.

## 409 health-gate rejections

`POST /api/v1/deployments/{service}/shift` and `.../promote` return `409` and `error.code = health_gate` when a slot gaining weight is unhealthy, has zero healthy upstreams, or has an open circuit breaker. Shift also rejects weights that do not sum to 100 (that is `400`/`Deploy`, not 409).

Check active probe path, expected statuses, and breaker state before retrying. `--force` skips the gate. Do not use it to hide a down slot.

## Auto-rollback

Enabled `auto_rollback` starts after a shift or promote that moves weight onto a slot. It fires when consecutive upstream/5xx failures reach `consecutive_failures`, or when the error rate reaches `error_rate_threshold` after `min_requests`, inside `watch_window`. Evaluation uses `eval_interval`, which must be `> 0` and `<= watch_window`.

Confirm with:

```sh
vaelway deploy history --service api --json
vaelway audit --prefix deploy --json
```

Look for actor `auto_rollback` and action `deploy.auto_rollback`. A failed rollback attempt keeps the watch so the next tick can retry. Ledger: `<state_dir>/ledger/deployments.jsonl` and `state.json`.

## ACME

HTTP-01 is served on HTTP listeners **before** `redirect_https_port`. A 308 on `/.well-known/acme-challenge/` means the request never hit Vaelway's port 80, or the path was rewritten by something in front.

TLS-ALPN-01 needs the HTTPS listener and ALPN `acme-tls/1`. DNS-01 needs `acme.dns` and a provider from the table in the README. Wildcard names require DNS-01.

```sh
RUST_LOG=vaelway_tls::acme=debug vaelway serve --config examples/vaelway.ucl
vaelway doctor --config examples/vaelway.ucl --json
```

Issuance failure is logged; it does not abort `serve`. Cleanup of `_acme-challenge` runs after success, failure, and cancellation. A killed process can leave TXT records. Inspect them before retrying. Do not point two issuers at the same TXT name. Route53 UPSERT/DELETE assumes this issuer owns that record.

`fallback_self_signed` applies only while the store is empty and no static PEM is configured. After the first stored cert, the fallback is cleared.

## Postgres, MySQL, Redis TLS

- Postgres clients that send `GSSENCRequest` (`0x04d21630`) must accept `N` and then `SSLRequest` (`0x04d2162f`). PG17 direct TLS is a ClientHello (`0x16`) with ALPN `postgresql`. Missing ALPN fails the handshake on purpose.
- MySQL is server-first. The upstream greeting must be `HandshakeV10`. The client `SSLRequest` must be 36 bytes, sequence id 1. Sequence ids are offset by one **only during authentication**. A client that speaks TLS immediately, or a proxy that "fixes" sequence ids after OK, will desynchronize.
- Redis / `raw_tls` expect a ClientHello. `require_tls = true` rejects a plaintext first byte.
- Two TCP services on one listener require SNI-capable modes (`raw_tls`, `redis`, `sni_passthrough`) and explicit `sni`. Postgres and MySQL cannot be multiplexed that way.
- `upstream_tls.postgres_direct` uses PG17 direct TLS toward the backend instead of `SSLRequest`.

Trace the handshake with `RUST_LOG=vaelway_proxy::l4=trace`.

## Docker labels

```sh
RUST_LOG=vaelway_docker=debug vaelway serve --config examples/vaelway.ucl
vaelway status --json
```

`provider_health` for source `docker` shows degraded when the socket is missing. The process keeps serving the file config. A bad label is a warning and that container is skipped; other containers still apply.

If a labeled service "lost" `auto_rollback` or pinning, the Docker patch replaced the whole named service (priority 200). Use a different service name, or accept that label-built services only carry fields the label parser sets (protocol, lb, health path/interval/host, slot, route matchers, rate limit, body cap, websocket, preserve/upstream host, CORS, compression, IP filters, outbound PROXY protocol, TCP mode).

The listener named by `vaelway.tcp.listener` must already exist and be `protocol = tcp`. Discovery does not create listeners.

## Audit hash chain

Default path is `<state_dir>/audit.jsonl`, or `admin.audit_log_path` when set. Each line is a `vaelx-audit` record. The chain is SHA-256 from genesis. Startup refuses to append if the chain or head anchor does not verify.

```sh
vaelway audit --limit 50 --json
vaelway audit --prefix admin.config --json
```

`chain_valid: false` (human output `TAMPERED`) exits `1`. Do not hand-edit the file. Truncating a torn last line is the only recovery the sink attempts on open; a mid-file edit is tampering. Query metadata field is `chain_hash`. Compare `chain_valid` before and after a suspected edit rather than trusting file mtime.
