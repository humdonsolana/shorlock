//! Byte layouts shared by the Shorlock vault program and its clients.
#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;
use core::ops::Range;

/// A 32-byte hash or address.
pub type Hash = [u8; 32];

/// SHA-256 over the concatenation of `parts`.
pub trait Sha256 {
    /// Hashes the concatenation of all parts.
    fn hashv(parts: &[&[u8]]) -> Hash;
}

/// Program ID of the devnet deployment (`ShoriTPJzhFjmoomXvYHbu81aRrfki4NHGr8MHHNgLe`).
///
/// The program itself has no built-in address: each cluster runs it under its
/// own program ID, which every vault address and approval include. This ID is
/// never deployed anywhere but devnet.
pub const DEVNET_PROGRAM_ID: [u8; 32] = [
    6, 149, 169, 110, 190, 43, 30, 231, 66, 136, 87, 174, 217, 252, 4, 163, 253, 168, 125, 4, 10,
    94, 119, 174, 51, 183, 218, 177, 187, 235, 106, 183,
];
/// SPL Token program id (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
pub const TOKEN_PROGRAM_ID: [u8; 32] = [
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
];
/// Token-2022 program id (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
pub const TOKEN_2022_PROGRAM_ID: [u8; 32] = [
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77,
    131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252,
];

/// Prefix of every hash input in the Shorlock protocol.
pub const PREFIX: &[u8; 11] = b"SHORLOCK-v1";
/// Domain byte of a vault key's fingerprint.
pub const DOMAIN_KEY: u8 = 0x01;
/// Domain byte of the withdrawal digest the vault key signs. 0x02 was a digest
/// without the mint's decimals; it is never accepted.
pub const DOMAIN_WITHDRAWAL: u8 = 0x03;
/// Seed prefix of the vault PDA: `["vault", key_hash, domain]`.
pub const VAULT_SEED: &[u8] = b"vault";

/// Length of a Falcon-512 public key in its standard encoding.
pub const PUBLIC_KEY_LEN: usize = 897;
/// Length of a Falcon-512 signature: compressed format (header `0x39`), zero-padded.
pub const SIGNATURE_LEN: usize = 666;
/// Length of the prepared (NTT form) public key a vault stores.
pub const PREPARED_KEY_LEN: usize = 1024;
/// Length of the vault header that precedes the prepared key.
pub const HEADER_LEN: usize = 80;
/// Size in bytes of a vault account.
pub const VAULT_LEN: usize = HEADER_LEN + PREPARED_KEY_LEN;
/// Bytes of a vault account that hold its withdrawal counter.
pub const COUNTER_RANGE: Range<usize> = 8..16;
/// Bytes of a vault account that hold its prepared public key.
pub const PREPARED_KEY_RANGE: Range<usize> = HEADER_LEN..VAULT_LEN;

/// Discriminator of `InitializeVault`.
pub const INITIALIZE_VAULT: u8 = 0;
/// Discriminator of `Withdraw`.
pub const WITHDRAW: u8 = 1;

const VAULT_DISCRIMINATOR: u8 = 1;
const VAULT_VERSION: u8 = 1;

/// Custom errors the program returns. Codes start at 6000 so they never collide
/// with the token programs' own error codes, which a failed transfer passes through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum VaultError {
    /// Not a writable vault account of this program.
    InvalidVault = 6000,
    /// `InitializeVault`: the address is not `PDA(["vault", key_hash, domain])`.
    InvalidVaultAddress = 6001,
    /// `InitializeVault`: not a valid Falcon-512 public key encoding.
    InvalidPublicKey = 6002,
    /// Neither SPL Token nor Token-2022.
    UnsupportedTokenProgram = 6003,
    /// Mint not owned by the token program, not initialized, or malformed.
    InvalidMint = 6004,
    /// Source is not a token account of this mint owned by the vault.
    InvalidSource = 6005,
    /// Destination is not a token account of this mint.
    InvalidDestination = 6006,
    /// Amount is zero.
    InvalidAmount = 6007,
    /// The current slot is past the approval's expiry slot.
    ApprovalExpired = 6008,
    /// The signature does not match this exact withdrawal.
    InvalidSignature = 6009,
}

impl VaultError {
    /// Every error, in code order.
    pub const ALL: [Self; 10] = [
        Self::InvalidVault,
        Self::InvalidVaultAddress,
        Self::InvalidPublicKey,
        Self::UnsupportedTokenProgram,
        Self::InvalidMint,
        Self::InvalidSource,
        Self::InvalidDestination,
        Self::InvalidAmount,
        Self::ApprovalExpired,
        Self::InvalidSignature,
    ];

    /// The error for a custom program error code, if it is one of ours.
    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|error| *error as u32 == code)
    }

    /// The error's name, as the README and the program logs spell it.
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidVault => "InvalidVault",
            Self::InvalidVaultAddress => "InvalidVaultAddress",
            Self::InvalidPublicKey => "InvalidPublicKey",
            Self::UnsupportedTokenProgram => "UnsupportedTokenProgram",
            Self::InvalidMint => "InvalidMint",
            Self::InvalidSource => "InvalidSource",
            Self::InvalidDestination => "InvalidDestination",
            Self::InvalidAmount => "InvalidAmount",
            Self::ApprovalExpired => "ApprovalExpired",
            Self::InvalidSignature => "InvalidSignature",
        }
    }
}

/// The fixed head of a vault account; the prepared public key fills the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultHeader {
    /// Bump of the vault PDA.
    pub bump: u8,
    /// Withdrawals executed so far. The next approval must sign this value.
    pub counter: u64,
    /// Fingerprint of the registered Falcon-512 public key, see [`key_hash`].
    pub key_hash: Hash,
    /// Domain the vault was created for; clients use the cluster's genesis hash.
    pub domain: Hash,
}

impl VaultHeader {
    /// Parses a vault account; `None` unless `data` is exactly [`VAULT_LEN`] bytes
    /// with this layout's discriminator and version.
    pub fn from_account_data(data: &[u8]) -> Option<Self> {
        if data.len() != VAULT_LEN {
            return None;
        }
        let (head, _) = data.split_first_chunk::<HEADER_LEN>()?;
        if head[0] != VAULT_DISCRIMINATOR || head[1] != VAULT_VERSION {
            return None;
        }
        Some(Self {
            bump: head[2],
            counter: u64::from_le_bytes(array(&head[8..16])?),
            key_hash: array(&head[16..48])?,
            domain: array(&head[48..80])?,
        })
    }

    /// Serializes the header.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = VAULT_DISCRIMINATOR;
        out[1] = VAULT_VERSION;
        out[2] = self.bump;
        out[8..16].copy_from_slice(&self.counter.to_le_bytes());
        out[16..48].copy_from_slice(&self.key_hash);
        out[48..80].copy_from_slice(&self.domain);
        out
    }
}

fn array<const L: usize>(slice: &[u8]) -> Option<[u8; L]> {
    slice.try_into().ok()
}

/// A parsed program instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction<'a> {
    /// Create the vault for `public_key` in `domain`.
    InitializeVault {
        /// Domain the vault is created for.
        domain: &'a Hash,
        /// Falcon-512 public key in its standard encoding.
        public_key: &'a [u8; PUBLIC_KEY_LEN],
    },
    /// Release `amount` base units to the token account the signature names.
    Withdraw {
        /// Amount in the mint's base units.
        amount: u64,
        /// Last slot at which the approval is valid.
        expiry_slot: u64,
        /// Falcon-512 signature over the [`Withdrawal`] digest.
        signature: &'a [u8; SIGNATURE_LEN],
    },
}

impl<'a> Instruction<'a> {
    /// Parses instruction data; `None` on any malformed input, including trailing bytes.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let (&tag, rest) = data.split_first()?;
        match tag {
            INITIALIZE_VAULT => {
                let (domain, rest) = rest.split_first_chunk::<32>()?;
                let (public_key, rest) = rest.split_first_chunk::<PUBLIC_KEY_LEN>()?;
                rest.is_empty()
                    .then_some(Self::InitializeVault { domain, public_key })
            }
            WITHDRAW => {
                let (amount, rest) = rest.split_first_chunk::<8>()?;
                let (expiry_slot, rest) = rest.split_first_chunk::<8>()?;
                let (signature, rest) = rest.split_first_chunk::<SIGNATURE_LEN>()?;
                rest.is_empty().then_some(Self::Withdraw {
                    amount: u64::from_le_bytes(*amount),
                    expiry_slot: u64::from_le_bytes(*expiry_slot),
                    signature,
                })
            }
            _ => None,
        }
    }
}

/// Encodes `InitializeVault`.
pub fn encode_initialize_vault(domain: &Hash, public_key: &[u8; PUBLIC_KEY_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + PUBLIC_KEY_LEN);
    out.push(INITIALIZE_VAULT);
    out.extend_from_slice(domain);
    out.extend_from_slice(public_key);
    out
}

/// Encodes `Withdraw`.
pub fn encode_withdraw(amount: u64, expiry_slot: u64, signature: &[u8; SIGNATURE_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 8 + 8 + SIGNATURE_LEN);
    out.push(WITHDRAW);
    out.extend_from_slice(&amount.to_le_bytes());
    out.extend_from_slice(&expiry_slot.to_le_bytes());
    out.extend_from_slice(signature);
    out
}

/// Everything one approval authorizes: one transfer, out of one vault, once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    /// The vault program.
    pub program_id: Hash,
    /// The vault account.
    pub vault: Hash,
    /// Token program that owns the mint and both token accounts.
    pub token_program: Hash,
    /// Mint of the tokens.
    pub mint: Hash,
    /// Vault-owned token account the tokens leave.
    pub source: Hash,
    /// Token account that receives them.
    pub destination: Hash,
    /// Owner of `destination`.
    pub recipient: Hash,
    /// Amount in the mint's base units.
    pub amount: u64,
    /// Decimals of the mint. Signed so that a client told the wrong decimals, and
    /// so led to sign the wrong number of base units, makes an approval the program
    /// refuses: it checks them against the mint.
    pub decimals: u8,
    /// The vault counter this approval consumes.
    pub counter: u64,
    /// Last slot at which the approval is valid.
    pub expiry_slot: u64,
}

impl Withdrawal {
    /// The 32-byte digest the vault key signs.
    pub fn digest<H: Sha256>(&self) -> Hash {
        H::hashv(&[
            PREFIX,
            &[DOMAIN_WITHDRAWAL],
            &self.program_id,
            &self.vault,
            &self.token_program,
            &self.mint,
            &self.source,
            &self.destination,
            &self.recipient,
            &self.amount.to_le_bytes(),
            &[self.decimals],
            &self.counter.to_le_bytes(),
            &self.expiry_slot.to_le_bytes(),
        ])
    }
}

/// Fingerprint of a Falcon-512 public key. The vault address commits to it.
pub fn key_hash<H: Sha256>(public_key: &[u8; PUBLIC_KEY_LEN]) -> Hash {
    H::hashv(&[PREFIX, &[DOMAIN_KEY], public_key])
}

/// SHA-256 for host-side code (CLI and tests); enabled by the `host` feature.
#[cfg(feature = "host")]
pub struct HostSha256;

#[cfg(feature = "host")]
impl Sha256 for HostSha256 {
    fn hashv(parts: &[&[u8]]) -> Hash {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    struct Host;

    impl Sha256 for Host {
        fn hashv(parts: &[&[u8]]) -> Hash {
            use sha2::Digest;
            let mut hasher = sha2::Sha256::new();
            for part in parts {
                hasher.update(part);
            }
            hasher.finalize().into()
        }
    }

    fn header() -> VaultHeader {
        VaultHeader {
            bump: 253,
            counter: 9,
            key_hash: [7; 32],
            domain: [3; 32],
        }
    }

    // The bytes of `header()`; tests/reference/shorlock_ref.py checks the same layout.
    const GOLDEN_HEADER: [u8; HEADER_LEN] = [
        1, 1, 253, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
        3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    ];

    fn account(head: &[u8; HEADER_LEN]) -> Vec<u8> {
        let mut data = vec![0x5a; VAULT_LEN];
        data[..HEADER_LEN].copy_from_slice(head);
        data
    }

    fn withdrawal() -> Withdrawal {
        Withdrawal {
            program_id: [1; 32],
            vault: [2; 32],
            token_program: [3; 32],
            mint: [4; 32],
            source: [5; 32],
            destination: [6; 32],
            recipient: [7; 32],
            amount: 100,
            decimals: 6,
            counter: 4,
            expiry_slot: 5_000,
        }
    }

    #[test]
    fn header_round_trips() {
        assert_eq!(header().to_bytes(), GOLDEN_HEADER);
        assert_eq!(
            VaultHeader::from_account_data(&account(&GOLDEN_HEADER)),
            Some(header())
        );
    }

    #[test]
    fn counter_range_matches_the_header() {
        let bytes = header().to_bytes();
        assert_eq!(bytes[COUNTER_RANGE], 9u64.to_le_bytes());
    }

    #[test]
    fn header_rejects_other_layouts() {
        let good = account(&GOLDEN_HEADER);
        assert!(VaultHeader::from_account_data(&good[..VAULT_LEN - 1]).is_none());
        let mut longer = good.clone();
        longer.push(0);
        assert!(VaultHeader::from_account_data(&longer).is_none());
        let mut other = good.clone();
        other[0] = 2;
        assert!(VaultHeader::from_account_data(&other).is_none());
        let mut newer = good;
        newer[1] = 2;
        assert!(VaultHeader::from_account_data(&newer).is_none());
    }

    #[test]
    fn initialize_round_trips() {
        let public_key = [9u8; PUBLIC_KEY_LEN];
        let data = encode_initialize_vault(&[4; 32], &public_key);
        assert_eq!(data.len(), 1 + 32 + PUBLIC_KEY_LEN);
        assert_eq!(
            Instruction::parse(&data),
            Some(Instruction::InitializeVault {
                domain: &[4; 32],
                public_key: &public_key,
            })
        );
        assert!(Instruction::parse(&data[..data.len() - 1]).is_none());
        let mut longer = data;
        longer.push(0);
        assert!(Instruction::parse(&longer).is_none());
    }

    #[test]
    fn withdraw_round_trips() {
        let signature = [8u8; SIGNATURE_LEN];
        let data = encode_withdraw(250, 77, &signature);
        assert_eq!(data.len(), 1 + 8 + 8 + SIGNATURE_LEN);
        assert_eq!(
            Instruction::parse(&data),
            Some(Instruction::Withdraw {
                amount: 250,
                expiry_slot: 77,
                signature: &signature,
            })
        );
        assert!(Instruction::parse(&data[..data.len() - 1]).is_none());
        let mut longer = data;
        longer.push(0);
        assert!(Instruction::parse(&longer).is_none());
    }

    #[test]
    fn unknown_tags_and_empty_input_fail() {
        assert!(Instruction::parse(&[]).is_none());
        for tag in 2..=u8::MAX {
            assert!(Instruction::parse(&[tag]).is_none());
        }
    }

    #[test]
    fn digest_binds_every_field() {
        let base = withdrawal().digest::<Host>();
        assert_ne!(base, [0; 32]);
        let changes: [fn(&mut Withdrawal); 11] = [
            |w| w.program_id[0] ^= 1,
            |w| w.vault[0] ^= 1,
            |w| w.token_program[0] ^= 1,
            |w| w.mint[0] ^= 1,
            |w| w.source[0] ^= 1,
            |w| w.destination[0] ^= 1,
            |w| w.recipient[0] ^= 1,
            |w| w.amount += 1,
            |w| w.decimals += 1,
            |w| w.counter += 1,
            |w| w.expiry_slot += 1,
        ];
        for change in changes {
            let mut changed = withdrawal();
            change(&mut changed);
            assert_ne!(changed.digest::<Host>(), base);
        }
    }

    #[test]
    fn error_codes_are_stable_and_named() {
        assert_eq!(VaultError::ALL.len(), 10);
        for (offset, error) in VaultError::ALL.into_iter().enumerate() {
            let code = 6000 + offset as u32;
            assert_eq!(error as u32, code);
            assert_eq!(VaultError::from_code(code), Some(error));
            assert!(!error.name().is_empty());
        }
        assert_eq!(VaultError::InvalidSignature.name(), "InvalidSignature");
        assert_eq!(VaultError::from_code(1), None);
        assert_eq!(VaultError::from_code(5999), None);
        assert_eq!(VaultError::from_code(6010), None);
        let mut names: Vec<&str> = VaultError::ALL.iter().map(|e| e.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 10);
    }

    #[test]
    fn key_hash_is_domain_separated() {
        let key = [5u8; PUBLIC_KEY_LEN];
        let mut other = key;
        other[PUBLIC_KEY_LEN - 1] = 6;
        assert_ne!(key_hash::<Host>(&key), key_hash::<Host>(&other));
        assert_ne!(key_hash::<Host>(&key), Host::hashv(&[&key]));
    }
}
