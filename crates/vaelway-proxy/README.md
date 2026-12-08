# vaelway-proxy

Vaelway's HTTP and protocol-aware TCP data plane. All TLS constructors install the
`ring` provider defensively; server certificates and upstream trust/mTLS settings
use `vaelway-tls`.

## Integration

1. Compile an `Arc<RuntimeSnapshot>`.
2. Construct `HealthRegistry::new(snapshot.clone())`, a `DynamicCertResolver`,
   and the shared deployment recorder, ACME handler, access logger and OTLP exporter.
3. Construct `ProxyEngine::new(snapshot, resolver, health, outcomes, acme, access, exporter)`.
4. Wrap the engine in `Arc` and call `start_listeners(shutdown_receiver).await`.
   Its returned `Vec<ListenerStatus>` contains actual socket addresses, including
   OS-assigned ports when configured with port zero. A bind/TLS setup failure does
   not start a partially configured set of accept loops.
5. Use `apply_snapshot(snapshot)` for reloads, rather than independently writing
   the exposed snapshot/router swaps. Each compiled router retains its own snapshot
   to prevent routes and service configuration from different generations mixing.
   Reload updates routing, backend membership and probe workers; changes to bound
   listener addresses require restarting listeners.
6. Send `true` on the shutdown watch channel and await `wait_for_shutdown()`.
   HTTP connections gracefully stop accepting requests, TCP connections drain,
   and upgraded tunnels are tracked and cancelled at their listener drain deadline.

`HealthRegistry` implements `SlotHealthChecker`; `ProxyEngine` implements
`ProxyStatusProvider`. `HealthRegistry::reports()` returns the shared L7 health
DTOs; `tcp_health(service)` returns detailed L4 backend reports (the shared
`ServiceHealthReport` protocol enum describes HTTP services only).

## Other exported APIs

- `CompiledRouter::new` / `route`: immutable host/path/method/header routing.
- `HealthRegistry::select_slot_and_upstream`: header/cookie pinning, weighted
  slot selection, then healthy round-robin/weighted/least-connection/IP-hash LB.
- `UpstreamPoolState::healthy` / `record_outcome`: health and breaker state.
- `SelectedUpstream`: RAII backend connection reservation.
- `PrefixedStream::new` / `into_inner`: safe negotiation-byte replay adapter.
- `l4::parse_client_hello_sni`: bounds-checked TLS record SNI parser.
- `l7::forwarded_headers`: trusted-chain extraction and forwarding sanitization.

## Data-plane guarantees

- ACME HTTP-01 runs before redirects and routing.
- Paths normalize before matching and rewriting; untrusted forwarding metadata
  is removed. Trusted XFF chains are walked from the socket peer toward the first
  untrusted hop.
- CIDR policies, compound GCRA limits and Ed25519 JWKS/issuer/audience/scope
  verification run before forwarding. Claimed identity headers are removed before
  verified values are injected. Remote JWKS refreshes are cached and bounded.
- Bodies and trailers stream. Retryable methods buffer only up to the configured
  retry cap; larger valid bodies fall back to one streaming attempt, not rejection.
  Retries use the configured attempt cap, delay/budget and bounded `Retry-After`.
- Bulkhead permits and backend reservations live through response/tunnel
  completion. Passive ejection, active HTTP/TCP probes and breaker cooldowns
  affect selection; only one recovery probe is reserved at a time.
- L4 supports plain TCP, bounded SNI passthrough, raw/Redis TLS termination,
  PostgreSQL GSS/SSL/direct TLS negotiation, and MySQL server-first SSL negotiation
  with authentication-only sequence reconciliation. Optional upstream TLS includes
  PostgreSQL SSLRequest/direct negotiation and MySQL SSLRequest forwarding.
- HTTP completion emits access records, OTLP spans, deployment outcomes and
  request/upstream metrics. TCP copies emit directional byte counters and listener
  connection gauges.

## Verification

```sh
CARGO_TARGET_DIR=/home/dev/work/vaelway/.cargo-targets/wu6 cargo test --offline --locked -p vaelway-proxy
CARGO_TARGET_DIR=/home/dev/work/vaelway/.cargo-targets/wu6 cargo clippy --offline --locked -p vaelway-proxy --all-targets -- -D warnings
CARGO_TARGET_DIR=/home/dev/work/vaelway/.cargo-targets/wu6 cargo fmt -p vaelway-proxy -- --check
```

`cargo fmt` does not resolve dependencies and has no `--offline`/`--locked`
options; test and clippy always use both.
