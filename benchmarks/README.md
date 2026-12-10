# Benchmarks & Load Testing

`vaelway-bench` is an opt-in release-mode micro-benchmark and async load tester.
It uses only existing workspace dependencies. Benchmarks and load tests **do not
run in CI pipelines by default**; workspace tests exercise only fast statistics,
serialization, comparison, and a single micro-suite iteration.

Run from the repository root. Set `TMPDIR` for Cargo commands on machines with a
small `/tmp` tmpfs (including tests and release builds):

```sh
export TMPDIR="$PWD/target"
mkdir -p "$TMPDIR"
```

## Micro-benchmarks

```sh
cargo run --release --offline --locked -p vaelway-bench -- micro \
  --iterations 5000 --warmup 100 --output target/micro.json --markdown
cargo bench --offline --locked -p vaelway-bench -- --iterations 200
```

Workloads: parse the production-style five-listener example; parse generated UCL
with 100 routes and 50 services; normalize clean/dot-segment paths; exact,
wildcard, and missed host matches; compile a 100-route snapshot and router;
look up routes in 10/100/1000-route routers; render 100 Prometheus label series.
Fixtures and recorder setup are outside timing. Snapshot compilation includes
config cloning and router construction. Lookup cycles first/middle/last/miss.
Path and host micro-operations each contain their documented input batch.
Warmup is an iteration count for `micro`, seconds for load commands.

## Loopback load and soak tests

```sh
cargo run --release --offline --locked -p vaelway-bench -- load \
  --scenario all --concurrency 32 --duration 5 --warmup 1 --markdown
cargo run --release --offline --locked -p vaelway-bench -- load \
  --scenario l7-reload --concurrency 64 --duration 300 \
  --output target/soak.json --markdown
```

| Selector | Report entries / workload |
| --- | --- |
| `l7-http1` | `l7_http1_direct`, `l7_http1_proxy`: identical 14-byte HTTP/1.1 keep-alive requests directly to a Hyper backend and through `ProxyEngine` |
| `l7-h2` | `l7_https_h2_proxy`: multiplexed HTTP/2 over TLS 1.3 through embedded `VaelwayRuntime`, with a verified DevCa certificate injected into `MemoryCertificateStore` |
| `l7-stream` | `l7_stream_16mib`: each operation uploads 4 MiB, drains a streamed 16 MiB response, and verifies its length and payload; route `max_body_bytes = 0` |
| `l7-reload` | `l7_hot_reload_under_load`: HTTP/1.1 traffic while alternating snapshots every 50 ms with `apply_snapshot` |
| `l4-tcp` | `l4_tcp_throughput`: persistent plaintext connections, concurrent bidirectional 1 MiB echo exchanges |
| `l4-tls` | `l4_tls_throughput`: same exchanges through `raw_tls` termination using TLS 1.3 and the exact ephemeral certificate as trust root |
| `l4-pg` | `l4_postgres_tls_handshakes`: fresh PostgreSQL SSLRequest → `S` → verified TLS 1.3 handshake, then a tiny mock-backend echo; TLS session resumption disabled |

All listeners bind ephemeral loopback ports. Backends and accepted connections
are cancelled on teardown; proxy/runtime listeners drain explicitly. TLS
certificate storage is entirely in memory. The embedded runtime **still requires
disk-backed state/audit**, created in an automatically removed directory under
`target/`; this is not a claim of a disk-free runtime.

Load uses closed-loop concurrency (1–4096), a preflight request/connection, and
warmup excluded from samples. HTTP/2 preflight establishes a shared pooled
connection before multiplexed workers start. Each HTTP operation drains its
whole response without accumulating it. A reusable immutable 4 MiB upload
buffer is shared; the backend consumes uploads incrementally and emits 64 KiB
response chunks. L4 sends and receives simultaneously and verifies the echo.
Hot reload precompiles alternating snapshots outside timing; `apply_snapshot`
still compiles the production router and atomically publishes each generation.
Failures/timeouts or zero successful operations make the command fail rather
than produce a misleading successful baseline. Individual operations time out
after 10 seconds.

## Authorized remote targets

Only test services you own or have explicit permission to load-test. Start with
low concurrency and a short duration; remote load is never run automatically.

```sh
cargo run --release --offline --locked -p vaelway-bench -- external \
  --url https://your-authorized-host.example/health \
  --host your-route.example --concurrency 4 --duration 10 \
  --output target/external.json

# Equivalent load subcommand; --insecure is for explicitly trusted test systems.
cargo run --release --offline --locked -p vaelway-bench -- load \
  --target-url https://your-authorized-host.example/health \
  --host your-route.example --concurrency 4 --duration 10 --insecure
```

External mode uses HTTP/1.1, does not follow redirects or use ambient proxies,
and requires successful HTTP status responses. It drains arbitrary response
bodies and measures received bytes, not the fixed loopback body. `--host`
overrides HTTP Host, not TLS SNI; SNI and certificate verification use the URL
hostname. Certificate verification is enabled unless `--insecure` is supplied.

## Baselines and regressions

```sh
cargo run --release --offline --locked -p vaelway-bench -- all \
  --duration 3 --concurrency 32 --output target/current.json --markdown
cargo run --release --offline --locked -p vaelway-bench -- compare \
  --baseline benchmarks/baseline.json --current target/current.json \
  --max-regression-pct 15
```

Comparison returns nonzero for an ops/s or MiB/s decrease, or a p99 increase,
**greater than** the threshold. It also rejects missing baseline scenarios,
unsupported schemas, invalid thresholds, failed load samples, and empty runs.
New scenarios are allowed. Zero-to-zero metrics pass; a latency increase from
zero fails; a throughput increase from zero is not a regression. Reports expose
structured metric diffs in the library and a Markdown table in the CLI.

To intentionally update the baseline, run:

```sh
cargo run --release --offline --locked -p vaelway-bench -- all \
  --duration 3 --concurrency 32 --output benchmarks/baseline.json --markdown
cargo run --release --offline --locked -p vaelway-bench -- compare \
  --baseline benchmarks/baseline.json --current benchmarks/baseline.json
```

Update [BASELINE.md](BASELINE.md) with the actual table and machine details.
Commit both baseline files together after reviewing any regressions.

### Interpreting the results

- `ops_per_sec` counts successful operations divided by measured wall time,
  including final in-flight drain and worker collection. L7 values are RPS;
  PostgreSQL values are handshakes plus the tiny verification round trip/s.
- Latencies use exact stored `Duration` samples and nearest-rank percentiles
  (`ceil(n*p)-1`), not histograms or interpolation. They include client scheduling,
  proxying, backend work, and full body transfer; timer/sample collection adds
  overhead. This closed-loop tester does not correct coordinated omission.
- MiB/s counts application payload only: HTTP download plus upload, or both
  directions of L4 echo. TLS/HTTP framing and handshake bytes are excluded.
  PostgreSQL payload throughput is intentionally zero.
- HTTP/1 proxy overhead is the difference in mean latency between separate
  sequential direct/proxy runs; retained throughput is proxy RPS / direct RPS.
  Both are measured comparisons, not isolated CPU costs.
- `peak_rss_kib` is Linux `/proc/self/status` **process-lifetime** `VmHWM`,
  not per-scenario RSS or just the proxy. Later rows inherit earlier high-water
  marks. Other platforms report `null`. Exact samples grow with test duration;
  sample memory and client/backend buffers contribute to the high-water mark.
- JSON schema 1 records Git SHA, UTC timestamp, rustc, OS/architecture and
  available CPU count. The SHA identifies the starting revision; a baseline
  captured before its own commit cannot contain that future commit SHA.
- Compare on the same idle machine, compiler, concurrency, duration, power
  settings and build flags. Short 3-second baselines are noisy; repeat runs
  and use longer durations before concluding a regression.
