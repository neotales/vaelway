#!/usr/bin/env bash
# Rust's ARMv7 target defaults to static EXEC, not static PIE. Let GCC select
# musl's rcrt1.o via -static-pie, replacing Rust's incompatible driver flags.
# ARM GCC's specs omit the static-PIE ld flags, so supply those explicitly too.
set -euo pipefail
args=()
for arg in "$@"; do
  case "$arg" in
    -static|-no-pie) ;;
    *) args+=("$arg") ;;
  esac
done
exec "${CC_armv7_unknown_linux_musleabihf:?}" -static-pie "${args[@]}" \
  -Wl,-static,-pie,--no-dynamic-linker,-z,text
