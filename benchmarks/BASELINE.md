# Perf Pass #1 baseline — 0.0.0-alpha.0

Captured in [baseline.json](baseline.json); measurements, not performance targets.

Captured 2026-12-10T20:39:30.862042992Z from revision `3a8079fc968cae5400f19a2d10906792ada064fc` plus this working tree; rustc 1.100.1 (20ddd0171 2026-11-25); linux-x86_64; 8 logical CPUs. Concurrency 32, 3 seconds per load scenario, 1-second warmup; 5,000 micro iterations. The machine was not isolated. Repeat on an idle machine with longer runs for performance decisions.

RPS means requests/s, except PostgreSQL (fresh TLS handshakes plus a backend round trip/s) and L4 TCP/TLS (1 MiB echo exchanges/s). MiB/s counts both payload directions. See [measurement caveats](README.md#interpreting-the-results).

## Load summary

| Scenario | ops/s | p50 µs | p99 µs | MiB/s | Errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/1 direct | 181860.79 | 147.27 | 676.34 | 2.43 | 0 |
| HTTP/1 proxy | 55424.07 | 512.62 | 1398.97 | 0.74 | 0 |
| HTTPS HTTP/2 proxy | 49310.69 | 619.35 | 1423.44 | 0.66 | 0 |
| Streaming: 16 MiB download + 4 MiB upload | 158.84 | 178931.24 | 392909.87 | 3176.85 | 0 |
| HTTP/1 hot reload every 50 ms | 63652.17 | 446.48 | 2400.93 | 0.85 | 0 |
| L4 TCP bidirectional | 1718.90 | 16974.51 | 46812.03 | 3437.80 | 0 |
| L4 TLS bidirectional | 1475.82 | 19692.37 | 61573.03 | 2951.64 | 0 |
| PostgreSQL TLS handshakes | 3988.31 | 7922.23 | 11368.04 | 0.00 | 0 |

## Perf Pass #1 delta (`TCP_NODELAY` + per-generation `PooledClient` & `TlsAcceptor`)

| Scenario | Before ops/s | After ops/s | Before p50 µs | After p50 µs | Before p99 µs | After p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1 proxy | 769.31 | 55424.07 | 41018.81 | 512.62 | 42114.27 | 1398.97 |
| HTTPS HTTP/2 proxy | 1825.10 | 49310.69 | 1256.90 | 619.35 | 42718.06 | 1423.44 |
| HTTP/1 hot reload every 50 ms | 776.76 | 63652.17 | 41014.55 | 446.48 | 43857.26 | 2400.93 |
| L4 TCP bidirectional | 1099.57 | 1718.90 | 41993.10 | 16974.51 | 50306.26 | 46812.03 |
| L4 TLS bidirectional | 960.25 | 1475.82 | 42936.66 | 19692.37 | 52252.18 | 61573.03 |
| PostgreSQL TLS handshakes | 736.34 | 3988.31 | 42951.36 | 7922.23 | 49546.62 | 11368.04 |

The informational 15% regression comparison failed for L4 TLS p99 (52,252.18 → 61,573.03 µs) and path-normalization microbenchmark p99 (0.25 → 0.50 µs). The short, non-isolated captures cannot establish the cause.

## Micro summary

| Workload | ops/s | p50 µs | p99 µs |
| --- | ---: | ---: | ---: |
| host_wildcard_match | 14788436.63 | 0.04 | 0.05 |
| path_normalize_strict | 4751790.24 | 0.13 | 0.50 |
| prometheus_render_100_series | 141762.62 | 6.96 | 12.67 |
| router_lookup_1000_routes | 244084.74 | 5.31 | 8.90 |
| router_lookup_100_routes | 1643465.86 | 0.71 | 1.29 |
| router_lookup_10_routes | 3385359.54 | 0.30 | 0.33 |
| snapshot_compile_100_routes | 7669.46 | 125.89 | 197.48 |
| ucl_parse_100_routes | 12156.13 | 79.06 | 126.50 |
| ucl_parse_small | 24611.70 | 39.13 | 64.05 |

## Verification

Offline locked workspace check, 236 workspace tests, Clippy and formatting passed. The isolated all-scenario release run recorded zero errors. The baseline self-comparison passed.
