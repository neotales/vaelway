# Initial baseline — 0.0.0-alpha.0

Captured from the real release-mode run in [baseline.json](baseline.json).
These are measurements, not performance targets.

## Machine and run

| Property | Captured value |
| --- | --- |
| Timestamp (UTC) | 2026-12-10T20:32:32.757377191Z |
| Starting Git revision | `2d5efb66e7ae77a8d414caa9304d49f83d5df799` plus the WU-12 working tree |
| Compiler | `rustc 1.100.1 (20ddd0171 2026-11-25)` |
| OS / architecture | Fedora Linux 45 Workstation / x86_64 |
| Kernel | `Linux 7.2.11-300.fc45.x86_64` |
| CPU exposed to guest | AMD Ryzen 9 8945HS w/ Radeon 780M Graphics |
| Available logical CPUs | 8 (KVM guest, one NUMA node) |
| Guest memory / swap | 23 GiB / 8 GiB |
| Runtime | Tokio multi-thread runtime, default worker count |
| Load settings | concurrency 32; 3 seconds **per scenario**; 1-second warmup |
| Micro settings | 5,000 measured iterations; 100 warmup iterations per workload |
| Build | Cargo default release profile; no additional benchmark build flags |

The machine was not isolated: immediately before capture, approximately 13 GiB
RAM and all 8 GiB swap were occupied, with 10 GiB RAM reported available.
This is a short initial reference, not a capacity certification. Repeat on an
idle machine and use longer durations for performance decisions.

```sh
TMPDIR="$PWD/target" cargo run --release --offline --locked -p vaelway-bench -- \
  all --duration 3 --concurrency 32 --output benchmarks/baseline.json --markdown
```

## Load summary

RPS means completed requests/s, except PostgreSQL (fresh TLS handshakes plus a
tiny backend verification round trip/s) and L4 TCP/TLS (1 MiB echo exchanges/s).
MiB/s counts both application-payload directions, excluding protocol overhead.

| Scenario | RPS / ops/s | p50 µs | p99 µs | MiB/s | Errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/1 direct | 115095.99 | 207.09 | 933.19 | 1.54 | 0 |
| HTTP/1 proxy | 769.31 | 41018.81 | 42114.27 | 0.01 | 0 |
| HTTPS HTTP/2 proxy | 1825.10 | 1256.90 | 42718.06 | 0.02 | 0 |
| Streaming: 16 MiB download + 4 MiB upload | 154.97 | 187724.52 | 386269.03 | 3099.40 | 0 |
| HTTP/1 hot reload every 50 ms | 776.76 | 41014.55 | 43857.26 | 0.01 | 0 |
| L4 TCP bidirectional | 1099.57 | 41993.10 | 50306.26 | 2199.15 | 0 |
| L4 TLS bidirectional | 960.25 | 42936.66 | 52252.18 | 1920.50 | 0 |
| PostgreSQL TLS handshakes | 736.34 | 42951.36 | 49546.62 | 0.00 | 0 |

Measured HTTP/1 mean proxy overhead: **40861.90 µs**.
Throughput retained versus the sequential direct run: **0.67%**.
The approximately 41 ms HTTP/1 latency plateau is a real observed result of
this harness and current proxy; its cause has not been diagnosed here. No
production proxy code was changed or favorable results substituted.

The streaming row recorded Linux process-lifetime `VmHWM` of **170212 KiB**
(about 166.22 MiB), including the client, backend, runtime, and stored samples.
This is neither isolated proxy RSS nor a per-scenario allocation measurement.
See [measurement caveats](README.md#interpreting-the-results).

## Micro summary

| Workload | ops/s | p50 µs | p99 µs |
| --- | ---: | ---: | ---: |
| UCL production-style five-listener config | 24451.23 | 39.21 | 63.84 |
| UCL 100 routes / 50 services | 11376.54 | 81.62 | 148.63 |
| Strict path normalization batch | 5572427.63 | 0.14 | 0.25 |
| Exact/wildcard/miss host batch | 14248464.73 | 0.05 | 0.07 |
| Compile 100-route snapshot + router | 6920.17 | 128.91 | 229.22 |
| Router lookup, 10 routes | 3291604.57 | 0.31 | 0.34 |
| Router lookup, 100 routes | 1495876.91 | 0.73 | 1.43 |
| Router lookup, 1000 routes | 259244.09 | 5.16 | 8.55 |
| Prometheus render, 100 label series | 144613.67 | 6.68 | 11.48 |

## Verification

- Offline workspace check (lock refresh and locked): passed, zero warnings.
- Lockfile adds only the local `vaelway-bench` package; no external packages.
- Workspace tests: **237 passed, 0 failed, 0 ignored**, including four fast
  benchmark-crate unit tests and no automatic load generation.
- Workspace Clippy (`--all-targets -- -D warnings`) and formatting check: passed.
- All-scenario release capture: passed, zero operation errors.
- Baseline compared against itself at the default 15% threshold: passed.
- Custom `cargo bench` harness with `--iterations 200`: passed.
- No benchmark jobs were added to CI.
