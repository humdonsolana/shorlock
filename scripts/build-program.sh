#!/usr/bin/env bash
# Builds the program into target/deploy/shorlock_vault.so as SBPF v3, the only version
# devnet still accepts new programs in, with platform-tools v1.57, as the verified-build
# image does. Fails if any function needs a stack frame over 4 KiB: v3 lays fixed 4 KiB
# frames end to end, so a larger one silently overwrites its caller's, and the compiler
# only reports it. Older platform-tools say nothing at all about v3 frames.
set -euo pipefail
cd "$(dirname "$0")/.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT
cargo build-sbf --arch v3 --tools-version v1.57 --manifest-path programs/vault/Cargo.toml -- --locked 2>&1 | tee "$log"
if grep -qi "stack offset" "$log"; then
  echo "error: a function's stack frame exceeds the 4 KiB SBF limit; see the build output above" >&2
  exit 1
fi
ls -l target/deploy/shorlock_vault.so
