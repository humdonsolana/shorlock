# Security

Shorlock holds tokens, so please report problems privately first.

**Reporting.** Use **Report a vulnerability** under this repository's Security tab, which opens a private advisory. Include the commit, the cluster and a way to reproduce. You will hear back within 72 hours.

**Bounty.** A critical bug in Shorlock earns a bounty paid in $QUBIT from the QUBIT developer wallet. The amount is set by severity: the more a bug puts at risk, the more it pays. Critical means one of these, shown on a local validator or on devnet against the code on `main`:

- tokens leave a vault without a valid Falcon-512 signature over that exact withdrawal, including through a bug in `solana-falcon512` that makes the program accept a signature it should refuse;
- one approval is accepted twice, after its expiry slot, or by another vault, mint, cluster or deployment;
- a vault's registered key changes, its counter resets, or someone creates your vault with a different key or blocks it from being created;
- a supported token gets stuck in a vault where a valid signature cannot take it out, in a way the README does not disclose;
- the `shorlock` CLI signs a withdrawal other than the one it was asked for.

Each critical bug is paid once, to its first reporter, and one root cause counts as one bug. We pay once we reproduce it. Test only against vaults you created: `scripts/demo-localnet.sh` runs the whole flow on a local validator. Keep the bug private until the fix ships. Other in-scope findings below are welcome, but the bounty pays for critical bugs only. It runs until this file says it has ended.

**In scope.** Moving tokens out of a vault without a valid Falcon-512 signature for that exact withdrawal, getting one approval accepted twice, after its expiry slot, or by another vault, cluster or deployment, changing a vault's registered key or resetting its counter, creating a vault at an address that does not commit to its key and domain, any difference between the Rust code and the Python reference in `tests/reference/`, token handling that lets tokens leave a vault or get stuck in one in a way the README does not disclose, and any client path that signs a withdrawal other than the one it was asked for or deposits a mint that clients must refuse.

**Out of scope.** Losing the vault key file, a practical break of Falcon-512 or SHA-256, validator-level attacks on Solana, malware on the machine that holds the vault key, and the issuer powers the README discloses under [Supported tokens](README.md#supported-tokens):

> Shorlock's guarantee covers any SPL Token mint, and Token-2022 mints with no extensions or with only MetadataPointer and TokenMetadata. Clients refuse to deposit anything else: a Token-2022 permanent delegate can move vault tokens without the vault, and a transfer hook, pause or default-frozen state can block them. No signature check can override those powers.
>
> The program itself withdraws any balance its vault holds, whatever the mint. Deposits are plain token transfers that never pass through it, so refusing a mint at withdrawal would protect nothing and would only lock tokens in for good. It forwards exactly four accounts to `transfer_checked`, so a mint with an active transfer hook fails closed: its hook never runs with the vault's signature.
>
> A mint's freeze authority can freeze any account, including a vault's, and its mint authority can inflate supply. Those are the issuer's powers, outside what a vault can control.

**Status.** Shorlock has not been audited, and neither has the Falcon-512 verifier it uses, [`solana-falcon512`](https://github.com/blueshift-gg/solana-falcon512) 0.2.1. Do not keep more in a vault than you can afford to lose.
