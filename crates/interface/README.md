# shorlock-interface

Everything the program and its clients must agree on, in one place: the vault address, the 1,104-byte vault account, the two instructions, the digest a vault key signs, and the program ID of each public deployment. `no_std`; with the `host` feature it adds `HostSha256` for clients and tests.

Changing anything below changes the protocol. Open an issue first.

## Vault address

```text
key_hash = SHA-256("SHORLOCK-v1" || 0x01 || falcon_public_key)     // 897-byte standard encoding
vault    = PDA(program_id, ["vault", key_hash, domain])
```

`domain` is 32 bytes chosen at creation; clients use the cluster's genesis hash. The address commits to the key, so nobody can create a vault at your address with a different key.

## Program ID

The program has no built-in address. It derives vaults under, owns accounts as, and checks approvals against the address it is deployed at, so each cluster runs the same executable under its own program ID, and `program_id` in the signed digest is that address. Never deploy one program ID on two clusters: whoever creates a vault chooses its domain, so on a cluster sharing a program ID with another, anyone could create a vault at the address of the other cluster's vault and replay its public approvals there. `DEVNET_PROGRAM_ID` in this crate is the devnet deployment; mainnet will get its own.

## Vault account (1,104 bytes, owned by the program)

| Bytes | Field |
|---|---|
| 0 | discriminator `1` |
| 1 | version `1` |
| 2 | PDA bump |
| 3..8 | zero |
| 8..16 | withdrawal counter, u64 little-endian: withdrawals executed so far |
| 16..48 | `key_hash` |
| 48..80 | `domain` |
| 80..1104 | the Falcon-512 public key in prepared NTT form (`solana-falcon512` 0.2.1 layout, 512 × u16 LE) |

The registered key never changes, and the vault is never closed: a closed and recreated vault would restart its counter and revive old approvals. To change keys, create a new vault and withdraw into it.

## Instructions

**`InitializeVault`**: `0 || domain[32] || falcon_public_key[897]` (930 bytes)

| # | Account | |
|---|---|---|
| 0 | payer | signer, writable |
| 1 | vault | writable |
| 2 | system program | |

**`Withdraw`**: `1 || amount u64 LE || expiry_slot u64 LE || signature[666]` (683 bytes)

| # | Account | |
|---|---|---|
| 0 | vault | writable |
| 1 | source: token account owned by the vault | writable |
| 2 | mint | |
| 3 | destination token account | writable |
| 4 | token program (SPL Token or Token-2022) | |

The fee payer is just the transaction's payer: anyone can relay a signed withdrawal. A withdrawal measures 165,000 to 185,000 compute units with either token program, depending on the build toolchain and on whether Falcon's hash-to-point squeezes SHAKE256 eight or nine times (about 10,000 each). Clients set a limit of 300,000, which also covers creating the destination's associated token account in the same transaction.

## The signed digest

The vault key signs one 32-byte digest per withdrawal:

```text
SHA-256("SHORLOCK-v1" || 0x02 || program_id || vault || token_program || mint
        || source || destination || recipient
        || amount u64 LE || counter u64 LE || expiry_slot u64 LE)
```

`recipient` is the owner of `destination`. `counter` is the vault's counter at signing time. A withdrawal whose destination is its own source moves nothing and still advances the counter; only the vault key can sign one, so its holder can use it to cancel an approval handed out earlier. The program rebuilds this digest from the accounts it was given, the destination's owner field, its own stored counter and the instruction data, so a relayer that changes anything invalidates the signature.

The signature is a standard Falcon-512 signature (SHAKE256, as in PQClean) over those 32 bytes, in the compressed format with header byte `0x39`, zero-padded to 666 bytes. A signer whose output is longer than 666 bytes signs again.

## Program errors

Codes start at 6000 so they never collide with the token programs' own codes, which a failed transfer passes through unchanged. `VaultError` in this crate is the single source of truth.

| Code | Name | Meaning |
|---|---|---|
| 6000 | `InvalidVault` | Not a writable vault account of this program |
| 6001 | `InvalidVaultAddress` | `InitializeVault`: the address is not `PDA(["vault", key_hash, domain])` |
| 6002 | `InvalidPublicKey` | `InitializeVault`: not a valid Falcon-512 public key encoding |
| 6003 | `UnsupportedTokenProgram` | Neither SPL Token nor Token-2022 |
| 6004 | `InvalidMint` | Mint not owned by that token program, not initialized, or malformed |
| 6005 | `InvalidSource` | Source is not a token account of this mint owned by the vault |
| 6006 | `InvalidDestination` | Destination is not a token account of this mint |
| 6007 | `InvalidAmount` | Amount is zero |
| 6008 | `ApprovalExpired` | The current slot is past `expiry_slot` |
| 6009 | `InvalidSignature` | The signature does not match this exact withdrawal |

Malformed instruction data fails with `InvalidInstructionData`.

## Supported tokens

Shorlock's guarantee covers any SPL Token mint, and Token-2022 mints with no extensions or with only MetadataPointer and TokenMetadata. Clients refuse to deposit anything else: a Token-2022 permanent delegate can move vault tokens without the vault, and a transfer hook, pause or default-frozen state can block them. No signature check can override those powers.

The program itself withdraws any balance its vault holds, whatever the mint. Deposits are plain token transfers that never pass through it, so refusing a mint at withdrawal would protect nothing and would only lock tokens in for good. It forwards exactly four accounts to `transfer_checked`, so a mint with an active transfer hook fails closed: its hook never runs with the vault's signature.

A mint's freeze authority can freeze any account, including a vault's, and its mint authority can inflate supply. Those are the issuer's powers, outside what a vault can control.

On the receiving side, a destination account that requires incoming memos cannot receive a withdrawal, because the vault's transfer carries no memo. With a Token-2022 transfer fee, the vault sends exactly the signed amount and the recipient's account receives it less the fee.
