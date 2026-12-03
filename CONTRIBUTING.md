# Contributing

Keep it small and keep it verifiable.

- Account layouts, instruction encodings, the signed digest, PDA seeds and error codes are the vault protocol. They are written down in `crates/interface/README.md`. Open an issue before changing any of them.
- The program and the interface crate are `no_std` and contain no `unwrap`, `expect` or panicking indexing outside tests.
- `tests/reference/shorlock_ref.py` is an independent implementation of the protocol in Python with no dependencies. When the protocol changes, change the reference from the written spec, regenerate the vectors from it, and make the Rust code reproduce them.
- Every change ships with a test at the right level: host tests for the interface and the CLI, Mollusk tests against the compiled program for anything on chain. The local demo must still pass.

Before you push:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
scripts/build-program.sh
cargo test --workspace --locked
python3 -I tests/reference/shorlock_ref.py --check crates/interface/tests/vectors.json
scripts/demo-localnet.sh
```

Commit messages say what changed and why, in plain sentences, one logical change per commit.
