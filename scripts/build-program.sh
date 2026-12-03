#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build-sbf --manifest-path programs/vault/Cargo.toml -- --locked
ls -l target/deploy/shorlock_vault.so
