//! Accounts a submitter can put in the wrong slot of a withdrawal. Where the
//! addresses change, the vault key signs for exactly the accounts submitted, so
//! only the program's own account checks stand between them and a transfer.
mod common;

use common::*;
use mollusk_svm::result::ProgramResult;
use shorlock_interface::{VaultError, Withdrawal};
use solana_account::Account;
use solana_pubkey::Pubkey;

const EXPIRY: u64 = START_SLOT + 100;

/// Submits a withdrawal the vault key signed for `keys` (vault, source, mint,
/// destination, token program), passing each account once however many slots
/// it fills.
fn submit(scenario: &Scenario, keys: [Pubkey; 5]) -> ProgramResult {
    let [vault, source, mint, destination, token_program] = keys;
    let withdrawal = Withdrawal {
        vault: vault.to_bytes(),
        source: source.to_bytes(),
        mint: mint.to_bytes(),
        destination: destination.to_bytes(),
        token_program: token_program.to_bytes(),
        ..scenario.withdrawal(AMOUNT, EXPIRY)
    };
    let mut instruction = scenario.instruction(AMOUNT, EXPIRY, &scenario.sign(&withdrawal));
    for (meta, key) in instruction.accounts.iter_mut().zip(keys) {
        meta.pubkey = key;
    }
    let known = scenario.accounts();
    let mut accounts: Vec<(Pubkey, Account)> = Vec::new();
    for key in keys {
        if accounts.iter().all(|(listed, _)| *listed != key) {
            let entry = known
                .iter()
                .find(|(address, _)| *address == key)
                .expect("one of the scenario's accounts");
            accounts.push(entry.clone());
        }
    }
    scenario
        .mollusk
        .process_instruction(&instruction, &accounts)
        .program_result
}

#[test]
fn no_account_fills_two_slots() {
    for token_program in [spl_token(), token_2022()] {
        let scenario = Scenario::new(token_program);
        let vault = scenario.vault.address;
        let (source, mint, destination) = (scenario.source, scenario.mint, scenario.destination);
        let cases = [
            (
                [source, source, mint, destination, token_program],
                VaultError::InvalidVault,
            ),
            (
                [vault, vault, mint, destination, token_program],
                VaultError::InvalidSource,
            ),
            (
                [vault, source, source, destination, token_program],
                VaultError::InvalidMint,
            ),
            (
                [vault, source, mint, vault, token_program],
                VaultError::InvalidDestination,
            ),
            (
                [vault, source, mint, mint, token_program],
                VaultError::InvalidDestination,
            ),
            (
                [vault, source, mint, destination, mint],
                VaultError::UnsupportedTokenProgram,
            ),
        ];
        for (keys, error) in cases {
            assert_eq!(
                submit(&scenario, keys),
                vault_error(error),
                "{} under {token_program}",
                error.name()
            );
        }
    }
}

#[test]
fn a_multisig_is_never_read_as_a_mint_or_token_account() {
    // A 355-byte account is a multisig. Token-2022 never gives an extended mint or
    // account that length, so its byte 165 means nothing, even when it reads 1 or 2.
    for token_program in [spl_token(), token_2022()] {
        let mut scenario = Scenario::new(token_program);
        scenario.mint_account = as_multisig(scenario.mint_account, 1);
        expect(&scenario, &scenario.signed(), VaultError::InvalidMint);

        let mut scenario = Scenario::new(token_program);
        scenario.source_account = as_multisig(scenario.source_account, 2);
        expect(&scenario, &scenario.signed(), VaultError::InvalidSource);

        let mut scenario = Scenario::new(token_program);
        scenario.destination_account = as_multisig(scenario.destination_account, 2);
        expect(
            &scenario,
            &scenario.signed(),
            VaultError::InvalidDestination,
        );
    }
}

#[test]
fn token_2022_mints_and_accounts_are_told_apart_by_their_type() {
    // Extended Token-2022 state names its type in the byte after the 165-byte
    // base account: 1 for a mint, 2 for a token account.
    let mint = Pubkey::new_unique();
    let extended_mint = mint_2022_with(DECIMALS, &metadata_extensions(&mint));

    let mut scenario = Scenario::with_mint(token_2022(), mint, extended_mint.clone());
    scenario.source_account = extended_mint.clone();
    expect(&scenario, &scenario.signed(), VaultError::InvalidSource);

    let mut scenario = Scenario::with_mint(token_2022(), mint, extended_mint.clone());
    scenario.destination_account = extended_mint.clone();
    expect(
        &scenario,
        &scenario.signed(),
        VaultError::InvalidDestination,
    );

    let mut scenario = Scenario::with_mint(token_2022(), mint, extended_mint);
    scenario.mint_account = token_2022_account_immutable(&mint, &scenario.vault.address, DEPOSIT);
    expect(&scenario, &scenario.signed(), VaultError::InvalidMint);
}

#[test]
fn spl_token_state_has_exactly_its_length() {
    let mut scenario = Scenario::new(spl_token());
    scenario.source_account.data.push(0);
    expect(&scenario, &scenario.signed(), VaultError::InvalidSource);

    let mut scenario = Scenario::new(spl_token());
    scenario.destination_account.data.push(0);
    expect(
        &scenario,
        &scenario.signed(),
        VaultError::InvalidDestination,
    );

    let mut scenario = Scenario::new(spl_token());
    scenario.mint_account.data.push(0);
    expect(&scenario, &scenario.signed(), VaultError::InvalidMint);
}

#[test]
fn a_wallet_is_not_a_destination() {
    // Approvals name token accounts. The recipient's wallet address itself,
    // owned by the System Program, is refused.
    let mut scenario = Scenario::new(spl_token());
    scenario.destination = scenario.recipient;
    scenario.destination_account = system_account(SOL);
    expect(
        &scenario,
        &scenario.signed(),
        VaultError::InvalidDestination,
    );
}
