use shorlock_interface::{
    encode_initialize_vault, encode_withdraw, Hash, Withdrawal, PUBLIC_KEY_LEN, SIGNATURE_LEN,
    TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID, VAULT_SEED,
};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

pub const SYSTEM_PROGRAM: Address = Address::from_str_const("11111111111111111111111111111111");
pub const TOKEN_PROGRAM: Address = Address::new_from_array(TOKEN_PROGRAM_ID);
pub const TOKEN_2022_PROGRAM: Address = Address::new_from_array(TOKEN_2022_PROGRAM_ID);
pub const ASSOCIATED_TOKEN_PROGRAM: Address =
    Address::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
pub const COMPUTE_BUDGET_PROGRAM: Address =
    Address::from_str_const("ComputeBudget111111111111111111111111111111");

/// The vault for a key fingerprint in a domain under the Shorlock program `program`:
/// `PDA(program, ["vault", key_hash, domain])`.
pub fn vault_address(program: &Address, key_hash: &Hash, domain: &Hash) -> Address {
    Address::find_program_address(&[VAULT_SEED, key_hash, domain], program).0
}

pub fn associated_token_address(
    owner: &Address,
    mint: &Address,
    token_program: &Address,
) -> Address {
    Address::find_program_address(
        &[owner.as_array(), token_program.as_array(), mint.as_array()],
        &ASSOCIATED_TOKEN_PROGRAM,
    )
    .0
}

pub fn create_associated_token_account_idempotent(
    payer: &Address,
    owner: &Address,
    mint: &Address,
    token_program: &Address,
) -> Instruction {
    Instruction {
        program_id: ASSOCIATED_TOKEN_PROGRAM,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(associated_token_address(owner, mint, token_program), false),
            AccountMeta::new_readonly(*owner, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            AccountMeta::new_readonly(*token_program, false),
        ],
        data: vec![1],
    }
}

pub fn transfer_checked(
    token_program: &Address,
    source: &Address,
    mint: &Address,
    destination: &Address,
    authority: &Address,
    amount: u64,
    decimals: u8,
) -> Instruction {
    let mut data = vec![12u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

pub fn set_compute_unit_limit(units: u32) -> Instruction {
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET_PROGRAM,
        accounts: Vec::new(),
        data,
    }
}

pub fn set_compute_unit_price(micro_lamports: u64) -> Instruction {
    let mut data = vec![3u8];
    data.extend_from_slice(&micro_lamports.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET_PROGRAM,
        accounts: Vec::new(),
        data,
    }
}

pub fn initialize_vault(
    program: &Address,
    payer: &Address,
    vault: &Address,
    domain: &Hash,
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Instruction {
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*vault, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data: encode_initialize_vault(domain, public_key),
    }
}

/// The `Withdraw` instruction for a signed withdrawal, sent to the program it was signed
/// for; no account signs it.
pub fn withdraw(withdrawal: &Withdrawal, signature: &[u8; SIGNATURE_LEN]) -> Instruction {
    Instruction {
        program_id: Address::new_from_array(withdrawal.program_id),
        accounts: vec![
            AccountMeta::new(Address::new_from_array(withdrawal.vault), false),
            AccountMeta::new(Address::new_from_array(withdrawal.source), false),
            AccountMeta::new_readonly(Address::new_from_array(withdrawal.mint), false),
            AccountMeta::new(Address::new_from_array(withdrawal.destination), false),
            AccountMeta::new_readonly(Address::new_from_array(withdrawal.token_program), false),
        ],
        data: encode_withdraw(withdrawal.amount, withdrawal.expiry_slot, signature),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shorlock_interface::{Instruction as Parsed, WITHDRAW};

    fn addr(byte: u8) -> Address {
        Address::new_from_array([byte; 32])
    }

    fn withdrawal() -> Withdrawal {
        Withdrawal {
            program_id: [2; 32],
            vault: [1; 32],
            token_program: TOKEN_PROGRAM_ID,
            mint: [3; 32],
            source: [4; 32],
            destination: [5; 32],
            recipient: [6; 32],
            amount: 100_000_000,
            decimals: 6,
            counter: 2,
            expiry_slot: 1_000,
        }
    }

    #[test]
    fn token_program_ids_match_their_names() {
        assert_eq!(
            TOKEN_PROGRAM.to_string(),
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        );
        assert_eq!(
            TOKEN_2022_PROGRAM.to_string(),
            "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
        );
    }

    #[test]
    fn withdraw_accounts_follow_the_interface() {
        let signature = [7u8; SIGNATURE_LEN];
        let ix = withdraw(&withdrawal(), &signature);
        assert_eq!(ix.program_id, addr(2));
        let expected = [
            (addr(1), true),
            (addr(4), true),
            (addr(3), false),
            (addr(5), true),
            (TOKEN_PROGRAM, false),
        ];
        assert_eq!(ix.accounts.len(), expected.len());
        for (meta, (address, writable)) in ix.accounts.iter().zip(expected) {
            assert_eq!(meta.pubkey, address);
            assert_eq!(meta.is_writable, writable);
            assert!(!meta.is_signer);
        }
        assert_eq!(ix.data[0], WITHDRAW);
        assert_eq!(
            Parsed::parse(&ix.data),
            Some(Parsed::Withdraw {
                amount: 100_000_000,
                expiry_slot: 1_000,
                signature: &signature,
            })
        );
    }

    #[test]
    fn initialize_accounts_follow_the_interface() {
        let key = [9u8; PUBLIC_KEY_LEN];
        let ix = initialize_vault(&addr(7), &addr(1), &addr(2), &[3; 32], &key);
        assert_eq!(ix.program_id, addr(7));
        assert!(ix.accounts[0].is_signer && ix.accounts[0].is_writable);
        assert!(!ix.accounts[1].is_signer && ix.accounts[1].is_writable);
        assert_eq!(ix.accounts[2].pubkey, SYSTEM_PROGRAM);
        assert!(!ix.accounts[2].is_writable);
        assert_eq!(
            Parsed::parse(&ix.data),
            Some(Parsed::InitializeVault {
                domain: &[3; 32],
                public_key: &key,
            })
        );
    }

    #[test]
    fn each_deployment_has_its_own_vault_for_a_key_and_domain() {
        assert_ne!(
            vault_address(&addr(7), &[1; 32], &[2; 32]),
            vault_address(&addr(8), &[1; 32], &[2; 32])
        );
    }

    #[test]
    fn compute_budget_bytes() {
        assert_eq!(set_compute_unit_limit(300_000).data, [2, 224, 147, 4, 0]);
        assert_eq!(set_compute_unit_price(5).data, [3, 5, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn token_instruction_bytes() {
        let ix = transfer_checked(
            &TOKEN_PROGRAM,
            &addr(1),
            &addr(2),
            &addr(3),
            &addr(4),
            250_000,
            6,
        );
        assert_eq!(ix.data, [12, 144, 208, 3, 0, 0, 0, 0, 0, 6]);
        assert!(ix.accounts[3].is_signer && !ix.accounts[3].is_writable);
        let ata = create_associated_token_account_idempotent(
            &addr(1),
            &addr(2),
            &addr(3),
            &TOKEN_PROGRAM,
        );
        assert_eq!(ata.data, [1]);
        assert_eq!(
            ata.accounts[1].pubkey,
            associated_token_address(&addr(2), &addr(3), &TOKEN_PROGRAM)
        );
    }

    #[test]
    fn known_associated_token_address() {
        let owner = Address::from_str_const("4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T");
        let usdc = Address::from_str_const("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
        assert_eq!(
            associated_token_address(&owner, &usdc, &TOKEN_PROGRAM).to_string(),
            "F8biqkCRK2tHR6EncrcXDGgVTkGRrtojqyW39w41Qspn"
        );
    }
}
