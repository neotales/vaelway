# vaelway-runtime

Unified control-plane/data-plane lifecycle for Vaelway.

## API

- `VaelwayRuntime::start(RuntimeOptions) -> Result<RunningVaelway, VaelwayError>`
- `RuntimeOptions`: file/`conf.d`/dotenv inputs, direct `initial_config`,
  `extra_providers`, an injected `cert_store`, and optional process-global logging.
- `RuntimeHandle` implements `RuntimeControl`: current configuration, apply,
  revision rollback, immediate reload, and provider health.
- `RunningVaelway`: actual listener/admin addresses, runtime control, deployment
  manager, certificate store, Prometheus handle, and consuming async `shutdown`.
- `run_until_signal`: SIGINT/Ctrl-C or Unix SIGTERM followed by graceful shutdown.

`RuntimeOptions::default()` disables global logging for embedding and concurrent
tests. CLI `serve` should set `init_global_logging: true`. File inputs use the
configuration loader's environment precedence; direct programmatic input does not
implicitly read process environment. When file inputs are present they take
precedence over `initial_config`.

## Configuration ownership

The merger rebuilds each candidate from base configuration and the latest patch
per provider. Patches sort by ascending `(priority, source_name)`; file is `100`,
Docker is `200`. Replacing a provider patch removes that provider's old
contributions. Typed service/route/TCP definitions replace whole named entries;
JSON fragments deep-merge objects and replace arrays/scalars.

Full admin configurations and revision rollbacks override provider configuration.
Discovered ACME domains are normalized and unioned with the configured set.
API-staged endpoints and deployment-manager weights are applied last. New slots
in an already managed service start at zero; discovery cannot undo a promotion.
An active slot removed by discovery retains its last endpoints until an operator
moves traffic away. Removed services cease routing, while manager weights remain
available if a service reappears.

Candidates undergo semantic validation and route compilation before publication.
Rejected patches do not replace the accepted provider layer or live snapshot.
Reload failures emit ERROR logs and `vaelway_config_reload_errors_total`; accepted
reloads increment `vaelway_config_reloads_total`. Provider health includes
merge-time rejection state. Deployment broadcasts rebuild the live snapshot with
the manager's **per-slot generations**, preserving auto-rollback outcome isolation.
Lagged broadcasts reconcile from current state and the revision ledger; automated
rollbacks also produce hash-chained `deploy.auto_rollback` audit events.

Listener definitions, admin/auth/dashboard settings, Docker connection settings,
state directory, observability sinks and certificate-store backend are
startup-only. Reloads attempting to change them fail explicitly and require a
restart. Routing, endpoints, TLS material, and ACME settings are reloadable.
Reloading also rereads static PEM files at unchanged paths. Store certificate
events preserve static certificates. ACME issuance/renewal runs outside the config
mutation lock and is cancelled on reconfiguration/shutdown.

Secrets stay intact in internal configurations; ledger/API snapshots remain
redacted. Callers sending full configurations through the Admin API must supply
actual secrets, not the `[REDACTED]` placeholders returned by GET.

## Lifecycle

Ring is installed before creating TLS/HTTP clients. Startup returns only after
all sockets bind and readiness becomes true. A bind failure cleans up already
started listeners. `shutdown().await` clears readiness, signals workers, stops
providers, drains proxy/admin listeners, and flushes OTLP and audit output.
Always await shutdown; dropping the running owner only signals the shutdown
channel and does not guarantee drains or flushes.

```rust,no_run
use vaelway_runtime::{RuntimeOptions, VaelwayRuntime, run_until_signal};

# async fn example() -> Result<(), vaelway_core::VaelwayError> {
let running = VaelwayRuntime::start(RuntimeOptions {
    config_path: Some("vaelway.ucl".into()),
    init_global_logging: true,
    ..RuntimeOptions::default()
}).await?;
run_until_signal(running).await
# }
```

## Verification

```sh
cargo test --offline --locked -p vaelway-runtime
cargo clippy --offline --locked -p vaelway-runtime --all-targets -- -D warnings
cargo fmt -p vaelway-runtime -- --check
```

Integration tests use real ephemeral loopback sockets, temporary state, HTTP/TLS
backends, authenticated Admin API requests, and a local mock Docker Engine.
