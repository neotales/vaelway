# vaelway

An offline-capable CLI for the Vaelway runtime and its authenticated Admin API.
No dependencies or network downloads are needed beyond the locked workspace cache.

```sh
vaelway init --format ucl -o vaelway.ucl
vaelway validate -c vaelway.ucl --print-resolved --json
vaelway doctor -c vaelway.ucl --check-upstreams
vaelway serve -c vaelway.ucl --log-level info
```

## Automation contract

`--json`, `--admin-url` and `--token` are global flags: they work before or after
any subcommand. The Admin URL defaults to `http://127.0.0.1:9090`; environment
defaults are `VAELWAY_ADMIN_URL` and `VAELWAY_ADMIN_TOKEN`. Prefer the environment
for tokens rather than exposing them in process arguments.

JSON stdout contains exactly one document per invocation (a startup event for
`serve`). Logs go to stderr. Schemas are emitted as unwrapped JSON documents,
even without `--json`. Collections returned by the API remain arrays; mutation
responses retain their API shape. Errors contain `ok: false`, `error`, and
`issues`; validation issues contain `path` and `message`. Resolved configurations
use the core's secret-redacted serializer.

Exit codes:

* `0`: success; doctor may still contain warnings.
* `1`: operational/API failure, doctor failure, or a tampered audit chain.
* `2`: invalid CLI arguments or invalid configuration passed to `validate`.

The client does not follow redirects, use ambient HTTP proxies, retry mutations,
or disable TLS verification. Connect timeout is 5 seconds; request timeout is
120 seconds to accommodate ACME operations.

## Commands

* `serve`: `-c/--config`, `--conf-dir`, `--dotenv`, `--log-level`; starts the full
  runtime with file watching, reports actual bound addresses and revision, and
  drains on SIGINT/SIGTERM.
* `init`: `--format ucl|toml|yaml|json`, `-o/--output`, `--force`, `--with-dev-ca`,
  `--state-dir`. Use an output extension matching the selected format.
  Development CA and localhost leaf material are generated in `state-dir/certs`;
  keys have mode `0600`. Do not trust a development CA on production machines.
* `validate`: `-c`, `--conf-dir`, `--dotenv`, `--print-resolved`.
* `schema`: `--kind config|openapi`, optional `-o`.
* `doctor`: `-c`, `--conf-dir`, `--dotenv`, `--check-upstreams`. Reports config,
  writable state ancestry, certificate count/expiry, bind availability, enabled
  Docker endpoint and optional TCP upstream reachability. Every warning/failure
  has a remediation hint. An occupied port is a warning, not proof that the
  process holding it is Vaelway. Bind probes never accept connections.
* `explain`: optional `-c` (otherwise live Admin config and deployment state),
  `--host`, `--path`, `--method`, repeated `--header K:V`, `--slot-pin`.
  Reports normalization, host-bucket precedence, rejection reasons, priority,
  rewrites, middleware, authoritative slot weights and upstreams. Header/cookie
  pinning is considered. Weighted selection and backend health are runtime
  state: when no unique slot is inferable, `effective_slot` is null with an
  explicit explanation. This command does not send proxy traffic.
* `status`; `route list`.
* `deploy list|stage|shift|promote|rollback|history`. Stage uses repeated
  `--upstream`, shift repeated `--weight slot=weight`. Changes accept `--reason`;
  shift/promote accept `--force`. Rollback optionally accepts `--revision`.
* `cert list|issue|renew|self-signed`. Issue and self-signed accept domain lists;
  renew accepts `--force`. Self-signed supports `--days` and offline
  `--local --state-dir`.
* `audit --limit 50 --prefix admin.`: reports records and verified hash-chain
  integrity (`VALID`/`TAMPERED` in human output, `chain_valid` in JSON).
* `config show|reload|rollback <revision_id> [--reason ...]`.

## Verification

```sh
cargo test --offline --locked -p vaelway-cli
cargo clippy --offline --locked -p vaelway-cli --all-targets -- -D warnings
cargo fmt -p vaelway-cli -- --check
```

`tests/e2e_cli_and_proxy.rs` runs the compiled binary, authenticated daemon
mutations, Blue/Green promotion/rollback, dashboard, redaction and audit chain,
then a combined runtime with locally issued RFC 8555 HTTP-01 certificates,
CA-verified HTTPS/Postgres/MySQL/Redis TLS, rotating JSON logs and nonzero
Prometheus traffic counters. All servers and upstreams are local mocks.
