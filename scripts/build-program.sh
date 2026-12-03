#!/usr/bin/env bash
# Builds the program into target/deploy/shorlock_vault.so. Fails if any function
# needs a stack frame over the 4 KiB SBF allows: the compiler only reports it, and
# exceeding the limit is undefined behaviour when the program runs.
set -euo pipefail
cd "$(dirname "$0")/.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT
cargo build-sbf --manifest-path programs/vault/Cargo.toml -- --locked 2>&1 | tee "$log"
if grep -qi "stack offset" "$log"; then
  echo "error: a function's stack frame exceeds the 4 KiB SBF limit; see the build output above" >&2
  exit 1
fi
ls -l target/deploy/shorlock_vault.so
