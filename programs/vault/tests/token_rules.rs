//! What the token programs' own rules do to a withdrawal. Shorlock refuses no
//! mint, so these are the token program's answers to the vault's one transfer;
//! a refusal fails the whole instruction, the counter's advance included.
mod common;

use common::*;
use mollusk_svm::result::ProgramResult;
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;

// TokenError codes from spl-token-2022-interface; SPL Token shares the first 20.
const ACCOUNT_FROZEN: u32 = 17;
const NO_MEMO: u32 = 36;
const NON_TRANSFERABLE: u32 = 37;
const CPI_GUARD_TRANSFER_BLOCKED: u32 = 42;
const NON_CONFIDENTIAL_TRANSFERS_DISABLED: u32 = 49;
const MINT_PAUSED: u32 = 67;

/// A Token-2022 vault whose mint, source and destination carry these extensions.
fn vault_2022(
    mint: &[(u16, Vec<u8>)],
    source: &[(u16, Vec<u8>)],
    destination: &[(u16, Vec<u8>)],
) -> Scenario {
    let mut scenario = Scenario::with_mint(
        token_2022(),
        Pubkey::new_unique(),
        mint_2022_with(DECIMALS, mint),
    );
    scenario.source_account =
        token_2022_account_with(&scenario.mint, &scenario.vault.address, DEPOSIT, source);
    scenario.destination_account =
        token_2022_account_with(&scenario.mint, &scenario.recipient, 0, destination);
    scenario
}

fn refused(scenario: &Scenario, code: u32, label: &str) {
    assert_eq!(
        scenario.run(&scenario.signed()).program_result,
        ProgramResult::Failure(ProgramError::Custom(code)),
        "{label}"
    );
}

#[test]
fn frozen_accounts_neither_send_nor_receive() {
    // Byte 108 holds the account state; 2 is Frozen.
    for token_program in [spl_token(), token_2022()] {
        let mut scenario = Scenario::new(token_program);
        scenario.source_account.data[108] = 2;
        refused(&scenario, ACCOUNT_FROZEN, "frozen source");

        let mut scenario = Scenario::new(token_program);
        scenario.destination_account.data[108] = 2;
        refused(&scenario, ACCOUNT_FROZEN, "frozen destination");
    }
}

#[test]
fn a_destination_that_requires_memos_cannot_receive() {
    // The vault's transfer carries no memo.
    let scenario = vault_2022(&[], &[], &[(EXT_MEMO_TRANSFER, vec![1])]);
    refused(&scenario, NO_MEMO, "incoming memos required");
}

#[test]
fn cpi_guard_would_block_the_vault_cleanly() {
    // A vault cannot turn CPI Guard on: that takes the owner's signature outside
    // a CPI, and an account with it on cannot change owner. Were it on, the
    // withdrawal would fail as a whole.
    let scenario = vault_2022(&[], &[(EXT_CPI_GUARD, vec![1])], &[]);
    refused(&scenario, CPI_GUARD_TRANSFER_BLOCKED, "CPI Guard on");
}

#[test]
fn non_transferable_tokens_stay_put() {
    let accounts = [
        (EXT_NON_TRANSFERABLE_ACCOUNT, Vec::new()),
        (EXT_IMMUTABLE_OWNER, Vec::new()),
    ];
    let scenario = vault_2022(&[(EXT_NON_TRANSFERABLE, Vec::new())], &accounts, &accounts);
    refused(&scenario, NON_TRANSFERABLE, "non-transferable");
}

#[test]
fn a_paused_mint_holds_withdrawals_until_it_resumes() {
    // PausableConfig: a 32-byte authority, then the paused flag.
    let config = |paused: u8| {
        let mut value = vec![9u8; 32];
        value.push(paused);
        vec![(EXT_PAUSABLE, value)]
    };
    let accounts = [(EXT_PAUSABLE_ACCOUNT, Vec::new())];
    refused(
        &vault_2022(&config(1), &accounts, &accounts),
        MINT_PAUSED,
        "paused",
    );
    let resumed = vault_2022(&config(0), &accounts, &accounts);
    assert_eq!(
        resumed.run(&resumed.signed()).program_result,
        ProgramResult::Success
    );
}

#[test]
fn a_confidential_only_destination_refuses_plain_transfers() {
    // ConfidentialTransferAccount is 295 bytes; all zero leaves
    // allow_non_confidential_credits (offset 262) off.
    let scenario = vault_2022(
        &[],
        &[],
        &[(EXT_CONFIDENTIAL_TRANSFER_ACCOUNT, vec![0; 295])],
    );
    refused(
        &scenario,
        NON_CONFIDENTIAL_TRANSFERS_DISABLED,
        "confidential credits only",
    );
}

#[test]
fn a_transfer_fee_comes_out_of_the_signed_amount() {
    // TransferFeeConfig: two authorities, the mint's withheld amount, then the
    // older and newer fees (epoch, maximum fee, basis points). Both are 1%.
    let mut config = vec![9u8; 64];
    config.extend_from_slice(&0u64.to_le_bytes());
    for _ in 0..2 {
        config.extend_from_slice(&0u64.to_le_bytes());
        config.extend_from_slice(&u64::MAX.to_le_bytes());
        config.extend_from_slice(&100u16.to_le_bytes());
    }
    let withheld = [(EXT_TRANSFER_FEE_AMOUNT, vec![0u8; 8])];
    let scenario = vault_2022(&[(EXT_TRANSFER_FEE_CONFIG, config)], &withheld, &withheld);

    let result = scenario.run(&scenario.signed());
    assert_eq!(result.program_result, ProgramResult::Success);
    let fee = AMOUNT / 100;
    let source = result.get_account(&scenario.source).unwrap();
    let destination = result.get_account(&scenario.destination).unwrap();
    // The vault parts with exactly the signed amount; the recipient's account
    // receives it less the fee, which Token-2022 withholds there.
    assert_eq!(token_amount(source), DEPOSIT - AMOUNT);
    assert_eq!(token_amount(destination), AMOUNT - fee);
    // Base account, account type, then the TransferFeeAmount entry's 4-byte header.
    assert_eq!(destination.data[170..178], fee.to_le_bytes());
}

#[test]
fn wrapped_sol_leaves_with_its_lamports() {
    let native_mint: Pubkey = "So11111111111111111111111111111111111111112"
        .parse()
        .unwrap();
    let mut scenario = Scenario::with_mint(spl_token(), native_mint, mint_account(&spl_token(), 9));
    let reserve = scenario.source_account.lamports;
    for (account, balance) in [
        (&mut scenario.source_account, DEPOSIT),
        (&mut scenario.destination_account, 0),
    ] {
        // is_native: Some(rent-exempt reserve), and lamports to match the balance.
        account.data[109..113].copy_from_slice(&1u32.to_le_bytes());
        account.data[113..121].copy_from_slice(&reserve.to_le_bytes());
        account.lamports = reserve + balance;
    }

    let result = scenario.run(&scenario.signed());
    assert_eq!(result.program_result, ProgramResult::Success);
    let source = result.get_account(&scenario.source).unwrap();
    let destination = result.get_account(&scenario.destination).unwrap();
    assert_eq!(token_amount(source), DEPOSIT - AMOUNT);
    assert_eq!(source.lamports, reserve + DEPOSIT - AMOUNT);
    assert_eq!(token_amount(destination), AMOUNT);
    assert_eq!(destination.lamports, reserve + AMOUNT);
}
