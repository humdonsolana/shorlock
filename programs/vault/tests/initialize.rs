mod common;

use common::{
    mollusk, other_deployment, program_account, program_id, spl_token, system_account, vault_error,
    TestVault, VaultKey,
};
use mollusk_svm::{program::keyed_account_for_system_program, result::ProgramResult};
use shorlock_interface::{VaultError, VaultHeader, PREPARED_KEY_RANGE, VAULT_LEN};
use solana_account::Account;
use solana_falcon512::Falcon512Pubkey;
use solana_instruction::{error::InstructionError, AccountMeta};
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;

#[test]
fn creates_the_vault_at_the_address_of_its_key() {
    let mollusk = mollusk();
    let vault = TestVault::new(&VaultKey::generate().public, [7; 32]);
    let payer = Pubkey::new_unique();
    let result = mollusk.process_instruction(
        &vault.initialize_instruction(&payer),
        &vault.initialize_accounts(&payer, Account::default()),
    );
    assert_eq!(result.program_result, ProgramResult::Success);
    println!("initialize_vault CU: {}", result.compute_units_consumed);

    let account = result.get_account(&vault.address).unwrap();
    assert_eq!(account.owner, program_id());
    assert_eq!(account.data.len(), VAULT_LEN);
    assert_eq!(
        account.lamports,
        mollusk.sysvars.rent.minimum_balance(VAULT_LEN)
    );
    assert_eq!(
        VaultHeader::from_account_data(&account.data),
        Some(VaultHeader {
            bump: vault.bump,
            counter: 0,
            key_hash: vault.key_hash(),
            domain: [7; 32],
        })
    );
    // The stored key is exactly what the verifier itself prepares from the 897-byte key.
    let prepared = Falcon512Pubkey::<false>::from_ref(&vault.public)
        .try_prepare_pubkey()
        .unwrap();
    assert_eq!(&account.data[PREPARED_KEY_RANGE], prepared.as_bytes());
}

#[test]
fn rejects_an_address_that_does_not_commit_to_the_key() {
    let mollusk = mollusk();
    let vault = TestVault::new(&VaultKey::generate().public, [7; 32]);
    let elsewhere = TestVault::new(&VaultKey::generate().public, [7; 32]);
    let payer = Pubkey::new_unique();
    let mut instruction = vault.initialize_instruction(&payer);
    instruction.accounts[1].pubkey = elsewhere.address;
    let mut accounts = vault.initialize_accounts(&payer, Account::default());
    accounts[1].0 = elsewhere.address;
    let result = mollusk.process_instruction(&instruction, &accounts);
    assert_eq!(
        result.program_result,
        vault_error(VaultError::InvalidVaultAddress)
    );
}

#[test]
fn rejects_a_malformed_public_key() {
    let mollusk = mollusk();
    let mutations: [fn(&mut [u8; 897]); 3] = [
        |key| key[0] = 0x0a,
        |key| key[1..].fill(0xff),
        |key| key[0] = 0x00,
    ];
    for mutate in mutations {
        let mut public = VaultKey::generate().public;
        mutate(&mut public);
        let vault = TestVault::new(&public, [7; 32]);
        let payer = Pubkey::new_unique();
        let result = mollusk.process_instruction(
            &vault.initialize_instruction(&payer),
            &vault.initialize_accounts(&payer, Account::default()),
        );
        assert_eq!(
            result.program_result,
            vault_error(VaultError::InvalidPublicKey)
        );
    }
}

#[test]
fn cannot_initialize_twice() {
    let mollusk = mollusk();
    let vault = TestVault::new(&VaultKey::generate().public, [7; 32]);
    let existing = vault.create(&mollusk);
    let payer = Pubkey::new_unique();
    let result = mollusk.process_instruction(
        &vault.initialize_instruction(&payer),
        &vault.initialize_accounts(&payer, existing.clone()),
    );
    assert_eq!(
        result.program_result,
        ProgramResult::Failure(ProgramError::AccountAlreadyInitialized)
    );
    assert_eq!(result.get_account(&vault.address), Some(&existing));
}

#[test]
fn requires_the_payer_signature() {
    let mollusk = mollusk();
    let vault = TestVault::new(&VaultKey::generate().public, [7; 32]);
    let payer = Pubkey::new_unique();
    let mut instruction = vault.initialize_instruction(&payer);
    instruction.accounts[0].is_signer = false;
    let result = mollusk.process_instruction(
        &instruction,
        &vault.initialize_accounts(&payer, Account::default()),
    );
    assert_eq!(
        result.program_result,
        ProgramResult::Failure(ProgramError::MissingRequiredSignature)
    );
}

#[test]
fn works_when_someone_prefunded_the_address() {
    let mollusk = mollusk();
    let minimum = mollusk.sysvars.rent.minimum_balance(VAULT_LEN);
    for prefund in [1, minimum + 5_000] {
        let vault = TestVault::new(&VaultKey::generate().public, [7; 32]);
        let payer = Pubkey::new_unique();
        let result = mollusk.process_instruction(
            &vault.initialize_instruction(&payer),
            &vault.initialize_accounts(&payer, system_account(prefund)),
        );
        assert_eq!(result.program_result, ProgramResult::Success);
        let account = result.get_account(&vault.address).unwrap();
        assert_eq!(account.owner, program_id());
        assert_eq!(account.lamports, prefund.max(minimum));
        assert!(VaultHeader::from_account_data(&account.data).is_some());
    }
}

#[test]
fn the_same_key_gets_a_separate_vault_in_each_domain() {
    let mollusk = mollusk();
    let key = VaultKey::generate();
    let first = TestVault::new(&key.public, [1; 32]);
    let second = TestVault::new(&key.public, [2; 32]);
    assert_ne!(first.address, second.address);
    first.create(&mollusk);
    second.create(&mollusk);
}

#[test]
fn works_at_whatever_address_it_is_deployed_at() {
    // Each cluster runs the same executable under its own program ID. The vault
    // belongs to the deployment that created it, at an address derived from it.
    let mollusk = mollusk();
    let key = VaultKey::generate();
    let here = TestVault::new(&key.public, [7; 32]);
    let there = TestVault::at(other_deployment(), &key.public, [7; 32]);
    assert_ne!(there.address, here.address);

    let vault = there.create(&mollusk);
    assert_eq!(vault.owner, other_deployment());
    let header = VaultHeader::from_account_data(&vault.data).unwrap();
    assert_eq!(header.bump, there.bump);
    assert_eq!(header.domain, [7; 32]);
}

#[test]
fn the_payer_and_the_vault_must_be_writable() {
    // Creating the vault debits the payer and writes the vault. Passed read-only,
    // either one makes the runtime refuse the program's call to the System Program.
    let mollusk = mollusk();
    for index in [0, 1] {
        let vault = TestVault::new(&VaultKey::generate().public, [7; 32]);
        let payer = Pubkey::new_unique();
        let mut instruction = vault.initialize_instruction(&payer);
        instruction.accounts[index].is_writable = false;
        let result = mollusk.process_instruction(
            &instruction,
            &vault.initialize_accounts(&payer, Account::default()),
        );
        assert_eq!(
            result.program_result,
            ProgramResult::UnknownError(InstructionError::PrivilegeEscalation),
            "account {index} read-only"
        );
    }
}

#[test]
fn creation_always_goes_through_the_system_program() {
    // The third account is not trusted: the vault is created by calling the
    // System Program at its fixed address. A decoy there changes nothing as long
    // as the transaction includes the System Program; without it, creation fails.
    let mollusk = mollusk();
    let vault = TestVault::new(&VaultKey::generate().public, [7; 32]);
    let payer = Pubkey::new_unique();
    let decoy = (spl_token(), program_account(&spl_token()));
    let mut instruction = vault.initialize_instruction(&payer);
    instruction.accounts[2] = AccountMeta::new_readonly(decoy.0, false);
    let mut accounts = vault.initialize_accounts(&payer, Account::default());
    accounts[2] = decoy;

    let mut with_system = instruction.clone();
    with_system.accounts.push(AccountMeta::new_readonly(
        keyed_account_for_system_program().0,
        false,
    ));
    let mut all = accounts.clone();
    all.push(keyed_account_for_system_program());
    let result = mollusk.process_instruction(&with_system, &all);
    assert_eq!(result.program_result, ProgramResult::Success);
    assert_eq!(
        result.get_account(&vault.address).unwrap().owner,
        program_id()
    );

    assert_eq!(
        mollusk
            .process_instruction(&instruction, &accounts)
            .program_result,
        ProgramResult::Failure(ProgramError::NotEnoughAccountKeys)
    );
}

#[test]
fn rejects_unknown_instructions() {
    let mollusk = mollusk();
    let vault = TestVault::new(&VaultKey::generate().public, [7; 32]);
    let payer = Pubkey::new_unique();
    for tag in 2..=u8::MAX {
        let mut instruction = vault.initialize_instruction(&payer);
        instruction.data[0] = tag;
        let result = mollusk.process_instruction(
            &instruction,
            &vault.initialize_accounts(&payer, Account::default()),
        );
        assert_eq!(
            result.program_result,
            ProgramResult::Failure(ProgramError::InvalidInstructionData)
        );
    }
}
