#![allow(dead_code)]

use mollusk_svm::{
    program::{keyed_account_for_system_program, loader_keys::LOADER_V3},
    result::{InstructionResult, ProgramResult},
    Mollusk,
};
use mollusk_svm_programs_token::{token, token2022};
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use shorlock_interface::{
    encode_initialize_vault, encode_withdraw, key_hash, HostSha256 as Host, VaultError,
    VaultHeader, Withdrawal, DEVNET_PROGRAM_ID, PUBLIC_KEY_LEN, SIGNATURE_LEN,
    TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID, VAULT_SEED,
};
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;

pub const ELF: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/deploy/shorlock_vault.so"
);
pub const SOL: u64 = 1_000_000_000;
/// The slot every test starts at.
pub const START_SLOT: u64 = 1_000;
/// 1,000 tokens at 6 decimals.
pub const DEPOSIT: u64 = 1_000_000_000;
/// 100 tokens at 6 decimals.
pub const AMOUNT: u64 = 100_000_000;
pub const DECIMALS: u8 = 6;

// Token-2022 extension types, numbered as `ExtensionType` in spl-token-2022-interface.
pub const EXT_TRANSFER_FEE_CONFIG: u16 = 1;
pub const EXT_TRANSFER_FEE_AMOUNT: u16 = 2;
pub const EXT_MINT_CLOSE_AUTHORITY: u16 = 3;
pub const EXT_CONFIDENTIAL_TRANSFER_ACCOUNT: u16 = 5;
pub const EXT_IMMUTABLE_OWNER: u16 = 7;
pub const EXT_MEMO_TRANSFER: u16 = 8;
pub const EXT_NON_TRANSFERABLE: u16 = 9;
pub const EXT_CPI_GUARD: u16 = 11;
pub const EXT_PERMANENT_DELEGATE: u16 = 12;
pub const EXT_NON_TRANSFERABLE_ACCOUNT: u16 = 13;
pub const EXT_TRANSFER_HOOK: u16 = 14;
pub const EXT_TRANSFER_HOOK_ACCOUNT: u16 = 15;
pub const EXT_METADATA_POINTER: u16 = 18;
pub const EXT_TOKEN_METADATA: u16 = 19;
pub const EXT_PAUSABLE: u16 = 26;
pub const EXT_PAUSABLE_ACCOUNT: u16 = 27;

pub fn program_id() -> Pubkey {
    Pubkey::new_from_array(DEVNET_PROGRAM_ID)
}

/// A second address the same program is deployed at, as on another cluster.
pub fn other_deployment() -> Pubkey {
    Pubkey::new_from_array(*b"shorlock-another-deployment-0001")
}

pub fn spl_token() -> Pubkey {
    Pubkey::new_from_array(TOKEN_PROGRAM_ID)
}

pub fn token_2022() -> Pubkey {
    Pubkey::new_from_array(TOKEN_2022_PROGRAM_ID)
}

pub fn mollusk() -> Mollusk {
    let elf = std::fs::read(ELF).expect("run scripts/build-program.sh first");
    let mut mollusk = Mollusk::default();
    for program in [program_id(), other_deployment()] {
        mollusk.add_program_with_loader_and_elf(&program, &LOADER_V3, &elf);
    }
    token::add_program(&mut mollusk);
    token2022::add_program(&mut mollusk);
    mollusk.warp_to_slot(START_SLOT);
    mollusk
}

pub fn program_account(id: &Pubkey) -> Account {
    if *id == spl_token() {
        token::account()
    } else if *id == token_2022() {
        token2022::account()
    } else {
        panic!("not a token program: {id}")
    }
}

/// A Falcon-512 vault key, generated and used through PQClean.
#[derive(Clone)]
pub struct VaultKey {
    pub public: [u8; PUBLIC_KEY_LEN],
    secret: falcon512::SecretKey,
}

impl VaultKey {
    pub fn generate() -> Self {
        let (public, secret) = falcon512::keypair();
        Self {
            public: public.as_bytes().try_into().expect("897-byte public key"),
            secret,
        }
    }

    /// Signs `digest` and zero-pads the compressed signature to 666 bytes.
    pub fn sign(&self, digest: &[u8; 32]) -> [u8; SIGNATURE_LEN] {
        loop {
            let signature = falcon512::detached_sign(digest, &self.secret);
            let bytes = signature.as_bytes();
            if bytes.len() <= SIGNATURE_LEN {
                let mut out = [0u8; SIGNATURE_LEN];
                out[..bytes.len()].copy_from_slice(bytes);
                return out;
            }
        }
    }
}

/// A vault for `public` in `domain`, whether or not it exists yet.
pub struct TestVault {
    /// The deployment of the program the vault belongs to.
    pub program: Pubkey,
    pub public: [u8; PUBLIC_KEY_LEN],
    pub domain: [u8; 32],
    pub address: Pubkey,
    pub bump: u8,
}

impl TestVault {
    pub fn new(public: &[u8; PUBLIC_KEY_LEN], domain: [u8; 32]) -> Self {
        Self::at(program_id(), public, domain)
    }

    /// The vault for `public` in `domain` under the deployment at `program`.
    pub fn at(program: Pubkey, public: &[u8; PUBLIC_KEY_LEN], domain: [u8; 32]) -> Self {
        let key_hash = key_hash::<Host>(public);
        let (address, bump) =
            Pubkey::find_program_address(&[VAULT_SEED, &key_hash, &domain], &program);
        Self {
            program,
            public: *public,
            domain,
            address,
            bump,
        }
    }

    pub fn key_hash(&self) -> [u8; 32] {
        key_hash::<Host>(&self.public)
    }

    pub fn initialize_instruction(&self, payer: &Pubkey) -> Instruction {
        Instruction {
            program_id: self.program,
            accounts: vec![
                AccountMeta::new(*payer, true),
                AccountMeta::new(self.address, false),
                AccountMeta::new_readonly(keyed_account_for_system_program().0, false),
            ],
            data: encode_initialize_vault(&self.domain, &self.public),
        }
    }

    pub fn initialize_accounts(&self, payer: &Pubkey, vault: Account) -> Vec<(Pubkey, Account)> {
        vec![
            (*payer, system_account(10 * SOL)),
            (self.address, vault),
            keyed_account_for_system_program(),
        ]
    }

    /// Creates the vault through the program itself and returns its account.
    pub fn create(&self, mollusk: &Mollusk) -> Account {
        let payer = Pubkey::new_unique();
        let result = mollusk.process_instruction(
            &self.initialize_instruction(&payer),
            &self.initialize_accounts(&payer, Account::default()),
        );
        assert_eq!(result.program_result, ProgramResult::Success, "initialize");
        result
            .get_account(&self.address)
            .expect("vault account")
            .clone()
    }
}

pub fn system_account(lamports: u64) -> Account {
    Account::new(lamports, 0, &Pubkey::default())
}

fn rent_exempt(data: Vec<u8>, owner: &Pubkey) -> Account {
    let lamports = Mollusk::default().sysvars.rent.minimum_balance(data.len());
    Account {
        lamports,
        data,
        owner: *owner,
        executable: false,
        rent_epoch: 0,
    }
}

fn mint_base(decimals: u8) -> Vec<u8> {
    let mut data = vec![0u8; 82];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..36].copy_from_slice(&[9; 32]);
    data[36..44].copy_from_slice(&u64::MAX.to_le_bytes());
    data[44] = decimals;
    data[45] = 1;
    data
}

/// A mint with no extensions.
pub fn mint_account(token_program: &Pubkey, decimals: u8) -> Account {
    rent_exempt(mint_base(decimals), token_program)
}

/// A Token-2022 mint carrying `extensions` as raw `(type, value)` TLV entries.
pub fn mint_2022_with(decimals: u8, extensions: &[(u16, Vec<u8>)]) -> Account {
    let mut data = mint_base(decimals);
    data.resize(165, 0);
    data.push(1);
    for (kind, value) in extensions {
        data.extend_from_slice(&kind.to_le_bytes());
        data.extend_from_slice(&(value.len() as u16).to_le_bytes());
        data.extend_from_slice(value);
    }
    rent_exempt(data, &token_2022())
}

/// MetadataPointer and TokenMetadata entries describing `mint`.
pub fn metadata_extensions(mint: &Pubkey) -> Vec<(u16, Vec<u8>)> {
    let mut pointer = vec![9u8; 32];
    pointer.extend_from_slice(mint.as_ref());
    let mut metadata = vec![9u8; 32];
    metadata.extend_from_slice(mint.as_ref());
    for text in ["Shorlock Test", "SHT", "https://example.com/sht.json"] {
        metadata.extend_from_slice(&(text.len() as u32).to_le_bytes());
        metadata.extend_from_slice(text.as_bytes());
    }
    metadata.extend_from_slice(&0u32.to_le_bytes());
    vec![
        (EXT_METADATA_POINTER, pointer),
        (EXT_TOKEN_METADATA, metadata),
    ]
}

fn token_account_base(mint: &Pubkey, owner: &Pubkey, amount: u64) -> Vec<u8> {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(owner.as_ref());
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    data[108] = 1;
    data
}

pub fn token_account(
    token_program: &Pubkey,
    mint: &Pubkey,
    owner: &Pubkey,
    amount: u64,
) -> Account {
    rent_exempt(token_account_base(mint, owner, amount), token_program)
}

/// A Token-2022 account carrying `extensions` as raw `(type, value)` TLV entries.
pub fn token_2022_account_with(
    mint: &Pubkey,
    owner: &Pubkey,
    amount: u64,
    extensions: &[(u16, Vec<u8>)],
) -> Account {
    let mut data = token_account_base(mint, owner, amount);
    data.push(2);
    for (kind, value) in extensions {
        data.extend_from_slice(&kind.to_le_bytes());
        data.extend_from_slice(&(value.len() as u16).to_le_bytes());
        data.extend_from_slice(value);
    }
    rent_exempt(data, &token_2022())
}

/// A Token-2022 account with the ImmutableOwner extension, as the associated token program creates it.
pub fn token_2022_account_immutable(mint: &Pubkey, owner: &Pubkey, amount: u64) -> Account {
    token_2022_account_with(mint, owner, amount, &[(EXT_IMMUTABLE_OWNER, Vec::new())])
}

/// `account` grown to a multisig's 355 bytes with `account_type` where extended
/// Token-2022 state keeps its type: a look-alike of a mint or token account.
pub fn as_multisig(mut account: Account, account_type: u8) -> Account {
    account.data.resize(355, 0);
    account.data[165] = account_type;
    account.lamports = Mollusk::default().sysvars.rent.minimum_balance(355);
    account
}

pub fn token_amount(account: &Account) -> u64 {
    u64::from_le_bytes(account.data[64..72].try_into().unwrap())
}

pub fn vault_error(error: VaultError) -> ProgramResult {
    ProgramResult::Failure(ProgramError::Custom(error as u32))
}

/// Runs `instruction` and checks that it fails with `error`.
pub fn expect(scenario: &Scenario, instruction: &Instruction, error: VaultError) {
    let result = scenario.run(instruction);
    assert_eq!(
        result.program_result,
        vault_error(error),
        "expected {}",
        error.name()
    );
}

/// A vault holding `DEPOSIT` tokens and a recipient with an empty token account.
pub struct Scenario {
    pub mollusk: Mollusk,
    pub key: VaultKey,
    pub vault: TestVault,
    pub vault_account: Account,
    pub token_program: Pubkey,
    pub mint: Pubkey,
    pub mint_account: Account,
    pub source: Pubkey,
    pub source_account: Account,
    pub destination: Pubkey,
    pub destination_account: Account,
    pub recipient: Pubkey,
}

impl Scenario {
    pub fn new(token_program: Pubkey) -> Self {
        let mint_account = mint_account(&token_program, DECIMALS);
        Self::with_mint(token_program, Pubkey::new_unique(), mint_account)
    }

    pub fn with_mint(token_program: Pubkey, mint: Pubkey, mint_account: Account) -> Self {
        Self::build(
            token_program,
            mint,
            mint_account,
            VaultKey::generate(),
            [7; 32],
        )
    }

    /// Creates the vault for `key` in `domain` and funds it.
    pub fn build(
        token_program: Pubkey,
        mint: Pubkey,
        mint_account: Account,
        key: VaultKey,
        domain: [u8; 32],
    ) -> Self {
        Self::build_at(program_id(), token_program, mint, mint_account, key, domain)
    }

    /// As `build`, under the deployment at `program`.
    pub fn build_at(
        program: Pubkey,
        token_program: Pubkey,
        mint: Pubkey,
        mint_account: Account,
        key: VaultKey,
        domain: [u8; 32],
    ) -> Self {
        let mollusk = mollusk();
        let vault = TestVault::at(program, &key.public, domain);
        let vault_account = vault.create(&mollusk);
        let recipient = Pubkey::new_unique();
        Self {
            source: Pubkey::new_unique(),
            source_account: token_account(&token_program, &mint, &vault.address, DEPOSIT),
            destination: Pubkey::new_unique(),
            destination_account: token_account(&token_program, &mint, &recipient, 0),
            mollusk,
            key,
            vault,
            vault_account,
            token_program,
            mint,
            mint_account,
            recipient,
        }
    }

    pub fn counter(&self) -> u64 {
        VaultHeader::from_account_data(&self.vault_account.data)
            .expect("vault header")
            .counter
    }

    /// The withdrawal these accounts describe, at the vault's current counter.
    pub fn withdrawal(&self, amount: u64, expiry_slot: u64) -> Withdrawal {
        Withdrawal {
            program_id: self.vault.program.to_bytes(),
            vault: self.vault.address.to_bytes(),
            token_program: self.token_program.to_bytes(),
            mint: self.mint.to_bytes(),
            source: self.source.to_bytes(),
            destination: self.destination.to_bytes(),
            recipient: self.recipient.to_bytes(),
            amount,
            decimals: self.mint_account.data[44],
            counter: self.counter(),
            expiry_slot,
        }
    }

    pub fn sign(&self, withdrawal: &Withdrawal) -> [u8; SIGNATURE_LEN] {
        self.key.sign(&withdrawal.digest::<Host>())
    }

    pub fn instruction(
        &self,
        amount: u64,
        expiry_slot: u64,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Instruction {
        Instruction {
            program_id: self.vault.program,
            accounts: vec![
                AccountMeta::new(self.vault.address, false),
                AccountMeta::new(self.source, false),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new(self.destination, false),
                AccountMeta::new_readonly(self.token_program, false),
            ],
            data: encode_withdraw(amount, expiry_slot, signature),
        }
    }

    /// A correctly signed withdrawal of `AMOUNT` that expires 100 slots from now.
    pub fn signed(&self) -> Instruction {
        let withdrawal = self.withdrawal(AMOUNT, START_SLOT + 100);
        self.instruction(AMOUNT, START_SLOT + 100, &self.sign(&withdrawal))
    }

    pub fn accounts(&self) -> Vec<(Pubkey, Account)> {
        vec![
            (self.vault.address, self.vault_account.clone()),
            (self.source, self.source_account.clone()),
            (self.mint, self.mint_account.clone()),
            (self.destination, self.destination_account.clone()),
            (self.token_program, program_account(&self.token_program)),
        ]
    }

    pub fn run(&self, instruction: &Instruction) -> InstructionResult {
        self.mollusk
            .process_instruction(instruction, &self.accounts())
    }

    /// Adopts the accounts a successful instruction left behind.
    pub fn commit(&mut self, result: &InstructionResult) {
        assert_eq!(result.program_result, ProgramResult::Success);
        self.vault_account = result.get_account(&self.vault.address).unwrap().clone();
        self.source_account = result.get_account(&self.source).unwrap().clone();
        self.destination_account = result.get_account(&self.destination).unwrap().clone();
    }
}
