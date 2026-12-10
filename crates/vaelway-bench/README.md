# vaelway-bench

Explicit performance tooling for Vaelway: deterministic micro-benchmarks,
Tokio loopback L7/L4 load scenarios, and versioned JSON regression comparison.
Uses workspace dependencies only and forbids unsafe code.

See [Benchmarks & Load Testing](../../benchmarks/README.md) for commands,
measurement semantics, remote-target usage, and baseline maintenance.

Fast unit tests:

```sh
TMPDIR="$PWD/target" cargo test --offline --locked -p vaelway-bench
```

Run commands from the repository root. Load generation is never run by unit
tests or added to CI.
