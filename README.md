<p align="center">
  <img src="assets/banner.png" alt="Shorlock by QUBIT. A Solana token vault whose withdrawals need a separate post-quantum signature." width="100%">
</p>

<p align="center">
  <b>Tokens sit in accounts that no private key controls,<br>and leave only with a Falcon-512 signature over that exact withdrawal.</b><br>
  Open source. Not audited yet, and on devnet first.
</p>

<p align="center">
  Built by <a href="https://bornfromqubit.com"><b>QUBIT</b></a> ·
  <a href="https://x.com/QubitResearch">x.com/QubitResearch</a> ·
  <a href="SECURITY.md">Bug bounty, paid in $QUBIT</a>
</p>

<p align="center">
  <a href="#how-a-withdrawal-works">How it works</a> ·
  <a href="#what-it-protects-against">What it protects against</a> ·
  <a href="#supported-tokens">Supported tokens</a> ·
  <a href="#run-it-locally">Run it locally</a> ·
  <a href="#verify-a-deployment">Verify</a> ·
  <a href="#repository-layout">Layout</a>
</p>

<table align="center">
  <tr>
    <td align="center" width="25%"><b>Post-quantum signature</b><br>Every withdrawal needs a Falcon-512 signature from the vault key, checked on-chain.</td>
    <td align="center" width="25%"><b>One exact withdrawal</b><br>The signature fixes the amount, destination, counter and deadline. Change any of them and it fails.</td>
    <td align="center" width="25%"><b>No admin</b><br>Two instructions. No admin, delegate or key reset, and a vault is never closed.</td>
    <td align="center" width="25%"><b>Checkable</b><br>An independent Python reference, attack tests on the compiled program, and a reproducible build.</td>
  </tr>
</table>

# Shorlock by QUBIT

Every Solana wallet address is an ed25519 public key. A quantum computer large enough to run Shor's algorithm could
work out the private key from the address, and with it move everything the address holds.

Shorlock keeps tokens in token accounts owned by a vault: a program-derived address, which has no private key at all.
The Shorlock program moves tokens out only when the vault's own Falcon-512 key has signed that exact withdrawal.
Falcon-512 is a lattice-based signature scheme that NIST selected for standardization, and no known quantum algorithm
breaks it.

The Falcon key never signs a Solana transaction. It signs a 32-byte digest of one withdrawal, and any wallet can then
submit that withdrawal and pay its fee. That wallet's own key controls nothing in the vault, so it can be an ordinary
hot wallet.

## How a withdrawal works

<p align="center">
  <img src="assets/flow.svg" alt="Any wallet deposits tokens into a token account the vault owns. The vault's Falcon-512 key signs the amount, destination, counter and deadline. Any Solana wallet relays it and pays the fee. The program checks the signature on-chain and moves exactly that, and the vault's counter goes up by one." width="100%">
</p>

The vault key signs this digest, built from every account and number in the withdrawal:

```text
SHA-256("SHORLOCK-v1" || 0x03 || program_id || vault || token_program || mint
        || source || destination || recipient
        || amount || decimals || counter || expiry_slot)
```

The program rebuilds it from the accounts it was given, the destination's owner, its own stored counter and the
instruction data, then checks the signature with [`solana-falcon512`](https://github.com/blueshift-gg/solana-falcon512).
If anything differs from what was signed, the check fails and nothing moves. A successful withdrawal adds one to the
vault's counter, so the same signature never passes twice. The vault is never closed, so the counter never starts over.

A vault's address is a PDA of the hash of its Falcon public key and a 32-byte domain, which clients set to the
cluster's genesis hash, so nobody can create your vault with a different key. The program has no built-in address:
each cluster runs the same executable under its own program ID, which every vault address and every approval include,
so an approval made on one cluster never works on another. Creating a vault costs the rent-exempt minimum for its
1,104-byte account (`solana rent 1104` shows it for your cluster), and that SOL stays in the vault for good.

| | Create a vault | Withdraw |
|---|---|---|
| Instruction data | 930 bytes | 683 bytes |
| Transaction as the CLI sends it (limit 1,232 bytes) | 1,207 bytes | 1,164 bytes |
| Compute units, program only | 49,000 to 54,000 | 165,000 to 179,000 |

The compute ranges come from the verified build running in Mollusk. Creating a vault searches for its PDA bump, and
Falcon's hash-to-point squeezes SHAKE256 eight or nine times, about 10,000 units each. On devnet, a whole CLI
withdrawal measured 189,069 compute units when it also created the recipient's token account and 169,751 when that
account already existed; clients request 300,000. Program errors are custom codes 6000 to 6009.
[`crates/interface/README.md`](crates/interface/README.md) lists them, with the whole protocol byte for byte.

## What it protects against

| Covered | Not covered |
|---|---|
| Recovery of ed25519 keys from public keys, at any speed: no ed25519 key controls a vault | Losing the vault key file: there is no recovery path and no admin |
| A compromised fee payer or relayer: it can send or withhold the withdrawal you signed, never change it | A practical break of Falcon-512 or SHA-256 |
| Replaying a withdrawal, or sending it after its expiry slot | Malware on the machine that holds the vault key |
| Using an approval on another vault, mint, cluster or deployment | Issuer powers listed under [Supported tokens](#supported-tokens): freezing, minting, and the Token-2022 extensions clients refuse to deposit |
| Creating your vault with a different key, or blocking it by funding its address first | Code changes by the program's upgrade authority, while the deployment has one |

Each covered row has an attack test against the compiled program in [`programs/vault/tests/`](programs/vault/tests/).

A vault is for holding. Browser wallets and DeFi cannot sign for it; withdraw to an ordinary wallet when you need the
tokens.

## Supported tokens

Shorlock's guarantee covers any SPL Token mint, and Token-2022 mints with no extensions or with only MetadataPointer
and TokenMetadata. Clients refuse to deposit anything else: a Token-2022 permanent delegate can move vault tokens
without the vault, and a transfer hook, pause or default-frozen state can block them. No signature check can override
those powers.

The program itself withdraws any balance its vault holds, whatever the mint. Deposits are plain token transfers that
never pass through it, so refusing a mint at withdrawal would protect nothing and would only lock tokens in for good.
It forwards exactly four accounts to `transfer_checked`, so a mint with an active transfer hook fails closed: its hook
never runs with the vault's signature.

A mint's freeze authority can freeze any account, including a vault's, and its mint authority can inflate supply.
Those are the issuer's powers, outside what a vault can control.

On the receiving side, a destination account that requires incoming memos cannot receive a withdrawal, because the
vault's transfer carries no memo. With a Token-2022 transfer fee, the vault sends exactly the signed amount and the
recipient's account receives it less the fee.

The program moves tokens only. SOL sent straight to a vault's address stays in the vault account for good.

## Run it locally

`scripts/demo-localnet.sh` runs the whole flow on a local validator in about 15 seconds. It needs Rust 1.89 or newer,
the Solana CLI 4.2 or newer (`solana-test-validator` and `cargo build-sbf`), `spl-token` and Python 3; the first build
downloads platform-tools v1.57. It works in a temporary directory, loads the program under a fresh program ID, and
never touches your own keypairs.

```bash
git clone https://github.com/humdonsolana/shorlock && cd shorlock
scripts/demo-localnet.sh
```

It mints a test token, creates a vault with a new Falcon-512 key, deposits 1,000 tokens, then tries every way out:

| Step | Result |
|---|---|
| The owner's ordinary wallet key moves the vault's tokens with a plain token transfer | The token program refuses: `owner does not match` |
| Another Falcon-512 key signs a withdrawal from this vault | `InvalidSignature` |
| The relayer raises the approved amount from 100 to 1,000 | `InvalidSignature` |
| The relayer redirects the payment to itself | `InvalidSignature` |
| The relayer submits the genuine approval | 100 tokens arrive, the vault keeps 900, the counter is 1 |
| The relayer replays it | `InvalidSignature`, and `shorlock status` reports it spent |
| A withdrawal larger than the balance, forced on chain | Fails with `InsufficientFunds`; balances and counter unchanged |
| An approval submitted after its expiry slot | `ApprovalExpired` |

It ends with `demo ok`.

The `shorlock` CLI picks the program by the cluster's genesis hash: on devnet it uses Shorlock's deployment. Anywhere
else, such as your own local validator, pass the program's address with `--program-id` or `SHORLOCK_PROGRAM_ID`. It
refuses the devnet program ID on any other cluster, and refuses an approval made for another cluster or program.

## Build and test

Rust 1.97 or newer (the Mollusk test dependencies require it), Solana CLI 4.2+ with `cargo build-sbf`, and Python 3:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
scripts/build-program.sh
cargo test --workspace --locked
python3 -I tests/reference/shorlock_ref.py --check crates/interface/tests/vectors.json
scripts/demo-localnet.sh
```

`cargo test --workspace` runs 114 tests, 57 of them against the compiled program in Mollusk with real Falcon-512
signatures from PQClean and the real SPL Token and Token-2022 programs. [`tests/reference/shorlock_ref.py`](tests/reference/shorlock_ref.py) is an
independent implementation of the vault address, account layout, instructions and signed digest that uses only the
Python standard library. It writes the test vectors, and the Rust crate must reproduce every one byte for byte.

`scripts/build-program.sh` builds the program as SBPF v3, the only version devnet still accepts new programs in, with
platform-tools v1.57 as the verified-build image does. It fails if any function's stack frame exceeds 4 KiB: v3 lays
fixed 4 KiB frames end to end, so a larger one would overwrite its caller's.

## Verify a deployment

| | |
|---|---|
| Program | Devnet: `ShoriTPJzhFjmoomXvYHbu81aRrfki4NHGr8MHHNgLe`. Mainnet will get its own program ID: the same executable runs under a different one on each cluster. |
| Status | Live on devnet since slot 529,154,482 (2026-12-03), last upgraded in slot 530,955,100 (2026-12-08), upgrade transaction `2ZKEHw1UAmJUuySrPTejGfy16nhzaHuc8c8PXsd1R9WXKYtFZHfR4yudHUrna1WSZNM1LVdtjZYgdKBm33R9QZT9`. Not on mainnet. |
| Upgrade authority | `2rw9pUvaM1TV2bUEdJueeTv8uJKjCXFdC1Kx8qj5j3Z8`, held by the developer so devnet can take fixes. Whoever holds it can replace the program and every rule it enforces, so treat devnet vaults as test vaults. |
| Executable hash | `98b0eb92bb89997040ebea4f3ee0a5b09f7dfc40e926ca5c51dae2e883be673e` for the program source of commit `006b21d` built as SBPF v3, the same on every cluster |
| Build image | `solanafoundation/solana-verifiable-build:4.3.0` (`sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd`) |
| Audit | Not audited, and neither is `solana-falcon512` 0.2.1. Hold only what you can afford to lose. |

Needs Docker and [`solana-verify`](https://github.com/Ellipsis-Labs/solana-verifiable-build)
(`cargo install solana-verify --locked`). This rebuilds the program inside the pinned image and prints the hash of the
executable it produced:

```bash
git clone https://github.com/humdonsolana/shorlock && cd shorlock
solana-verify build --arch v3 --base-image solanafoundation/solana-verifiable-build:4.3.0 --library-name shorlock_vault "$PWD"
solana-verify get-executable-hash target/deploy/shorlock_vault.so
solana-verify get-program-hash -u devnet ShoriTPJzhFjmoomXvYHbu81aRrfki4NHGr8MHHNgLe
```

The last two commands must print the same hash.

## Repository layout

| Path | What it holds |
| --- | --- |
| `programs/vault/` | The on-chain program and its attack tests |
| `crates/interface/` | What the program and its clients share: vault address, account layout, instructions, signed digest |
| `cli/` | The `shorlock` command-line tool |
| `tests/reference/` | The independent Python reference and the test vectors it writes |
| `scripts/` | Program build and the local demo |
| `assets/` | Images used in this README |

## Credits

The on-chain Falcon-512 verifier is Blueshift's [`solana-falcon512`](https://github.com/blueshift-gg/solana-falcon512)
0.2.1, which is not audited. Signing uses the [PQClean](https://github.com/PQClean/PQClean) Falcon-512 implementation
through [`pqcrypto-falcon`](https://github.com/rustpq/pqcrypto). The program is written with
[Pinocchio](https://github.com/anza-xyz/pinocchio) and tested with [Mollusk](https://github.com/anza-xyz/mollusk).

## License

MIT or Apache-2.0, at your option: [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE).
