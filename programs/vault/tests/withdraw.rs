//! The withdrawal rules, run against the compiled program with real Falcon-512
//! signatures from PQClean and the real SPL Token and Token-2022 programs.
mod common;

use common::*;
use mollusk_svm::result::ProgramResult;
use shorlock_interface::{
    HostSha256 as Host, VaultError, VaultHeader, Withdrawal, COUNTER_RANGE, SIGNATURE_LEN, WITHDRAW,
};
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;

const EXPIRY: u64 = START_SLOT + 100;

fn assert_withdrew(scenario: &Scenario, label: &str) {
    let result = scenario.run(&scenario.signed());
    assert_eq!(result.program_result, ProgramResult::Success, "{label}");
    println!("withdraw ({label}) CU: {}", result.compute_units_consumed);
    // 165,000 to 185,000 depending on the toolchain and on whether Falcon's
    // hash-to-point squeezes SHAKE256 eight or nine times, about 10,000 each.
    // Clients allow 300,000 for the whole transaction.
    assert!(result.compute_units_consumed < 200_000);

    let source = result.get_account(&scenario.source).unwrap();
    let destination = result.get_account(&scenario.destination).unwrap();
    assert_eq!(token_amount(source), DEPOSIT - AMOUNT);
    assert_eq!(token_amount(destination), AMOUNT);
    // Nothing but the balance changed: no delegate, no new owner, no close authority.
    assert_eq!(source.data[..64], scenario.source_account.data[..64]);
    assert_eq!(source.data[72..], scenario.source_account.data[72..]);
    let vault = result.get_account(&scenario.vault.address).unwrap();
    assert_eq!(
        VaultHeader::from_account_data(&vault.data).unwrap().counter,
        1
    );
    assert_eq!(vault.data[..8], scenario.vault_account.data[..8]);
    assert_eq!(vault.data[16..], scenario.vault_account.data[16..]);
    assert_eq!(vault.lamports, scenario.vault_account.lamports);
}

#[test]
fn withdraws_exactly_the_signed_amount_spl_token() {
    assert_withdrew(&Scenario::new(spl_token()), "SPL Token");
}

#[test]
fn withdraws_exactly_the_signed_amount_token_2022() {
    assert_withdrew(&Scenario::new(token_2022()), "Token-2022");
}

#[test]
fn withdraws_from_a_token_2022_mint_with_metadata() {
    let mint = Pubkey::new_unique();
    let account = mint_2022_with(DECIMALS, &metadata_extensions(&mint));
    assert_withdrew(
        &Scenario::with_mint(token_2022(), mint, account),
        "Token-2022 with metadata",
    );
}

#[test]
fn withdraws_between_immutable_owner_token_2022_accounts() {
    let mut scenario = Scenario::new(token_2022());
    scenario.source_account =
        token_2022_account_immutable(&scenario.mint, &scenario.vault.address, DEPOSIT);
    scenario.destination_account =
        token_2022_account_immutable(&scenario.mint, &scenario.recipient, 0);
    let result = scenario.run(&scenario.signed());
    assert_eq!(result.program_result, ProgramResult::Success);
    assert_eq!(
        token_amount(result.get_account(&scenario.destination).unwrap()),
        AMOUNT
    );
}

#[test]
fn the_wallet_key_cannot_move_vault_tokens() {
    // Whoever holds the depositor's ordinary wallet key can sign token
    // instructions, but the vault's token account answers only to the vault.
    let scenario = Scenario::new(spl_token());
    let wallet = Pubkey::new_unique();
    let mut data = vec![12];
    data.extend_from_slice(&AMOUNT.to_le_bytes());
    data.push(DECIMALS);
    let direct = Instruction {
        program_id: spl_token(),
        accounts: vec![
            AccountMeta::new(scenario.source, false),
            AccountMeta::new_readonly(scenario.mint, false),
            AccountMeta::new(scenario.destination, false),
            AccountMeta::new_readonly(wallet, true),
        ],
        data,
    };
    let mut accounts = scenario.accounts();
    accounts.pop();
    accounts.push((wallet, system_account(SOL)));
    let result = scenario.mollusk.process_instruction(&direct, &accounts);
    // SPL Token's OwnerMismatch.
    assert_eq!(
        result.program_result,
        ProgramResult::Failure(ProgramError::Custom(4))
    );
}

#[test]
fn a_withdrawal_without_the_vault_signature_fails() {
    let scenario = Scenario::new(spl_token());
    let mut garbage = [0x5au8; SIGNATURE_LEN];
    garbage[0] = 0x39;
    for signature in [[0u8; SIGNATURE_LEN], [0xff; SIGNATURE_LEN], garbage] {
        expect(
            &scenario,
            &scenario.instruction(AMOUNT, EXPIRY, &signature),
            VaultError::InvalidSignature,
        );
    }
}

#[test]
fn another_falcon_key_cannot_sign_for_the_vault() {
    let scenario = Scenario::new(spl_token());
    let attacker = VaultKey::generate();
    let digest = scenario.withdrawal(AMOUNT, EXPIRY).digest::<Host>();
    let signature = attacker.sign(&digest);
    expect(
        &scenario,
        &scenario.instruction(AMOUNT, EXPIRY, &signature),
        VaultError::InvalidSignature,
    );
}

#[test]
fn signing_the_wrong_decimals_fails() {
    // A client told the wrong decimals by its RPC signs the wrong number of base
    // units; the decimals it signed then disagree with the mint, so the program refuses.
    let scenario = Scenario::new(spl_token());
    for decimals in [DECIMALS + 3, DECIMALS - 1, 0] {
        let withdrawal = Withdrawal {
            decimals,
            ..scenario.withdrawal(AMOUNT, EXPIRY)
        };
        expect(
            &scenario,
            &scenario.instruction(AMOUNT, EXPIRY, &scenario.sign(&withdrawal)),
            VaultError::InvalidSignature,
        );
    }
}

#[test]
fn changing_the_amount_fails() {
    let scenario = Scenario::new(spl_token());
    let signature = scenario.sign(&scenario.withdrawal(AMOUNT, EXPIRY));
    for amount in [AMOUNT + 1, AMOUNT - 1, DEPOSIT] {
        expect(
            &scenario,
            &scenario.instruction(amount, EXPIRY, &signature),
            VaultError::InvalidSignature,
        );
    }
}

#[test]
fn changing_the_expiry_fails() {
    let scenario = Scenario::new(spl_token());
    let signature = scenario.sign(&scenario.withdrawal(AMOUNT, EXPIRY));
    expect(
        &scenario,
        &scenario.instruction(AMOUNT, EXPIRY + 1_000, &signature),
        VaultError::InvalidSignature,
    );
}

#[test]
fn changing_the_destination_fails() {
    let mut scenario = Scenario::new(spl_token());
    let instruction = scenario.signed();
    let thief = Pubkey::new_unique();
    let thief_account = token_account(&spl_token(), &scenario.mint, &thief, 0);
    scenario.destination = Pubkey::new_unique();
    scenario.destination_account = thief_account;
    let mut redirected = instruction;
    redirected.accounts[3].pubkey = scenario.destination;
    expect(&scenario, &redirected, VaultError::InvalidSignature);
}

#[test]
fn changing_the_recipient_owner_fails() {
    // Same destination address, but its owner field now names someone else.
    let mut scenario = Scenario::new(spl_token());
    let instruction = scenario.signed();
    scenario.destination_account =
        token_account(&spl_token(), &scenario.mint, &Pubkey::new_unique(), 0);
    expect(&scenario, &instruction, VaultError::InvalidSignature);
}

#[test]
fn changing_the_source_fails() {
    let mut scenario = Scenario::new(spl_token());
    let instruction = scenario.signed();
    let other_source = Pubkey::new_unique();
    scenario.source = other_source;
    let mut redirected = instruction;
    redirected.accounts[1].pubkey = other_source;
    expect(&scenario, &redirected, VaultError::InvalidSignature);
}

#[test]
fn changing_the_mint_fails() {
    let mut scenario = Scenario::new(spl_token());
    let instruction = scenario.signed();
    let other_mint = Pubkey::new_unique();
    scenario.mint = other_mint;
    scenario.mint_account = mint_account(&spl_token(), DECIMALS);
    scenario.source_account =
        token_account(&spl_token(), &other_mint, &scenario.vault.address, DEPOSIT);
    scenario.destination_account = token_account(&spl_token(), &other_mint, &scenario.recipient, 0);
    let mut redirected = instruction;
    redirected.accounts[2].pubkey = other_mint;
    expect(&scenario, &redirected, VaultError::InvalidSignature);
}

#[test]
fn a_withdrawal_cannot_be_replayed() {
    let mut scenario = Scenario::new(spl_token());
    let instruction = scenario.signed();
    let first = scenario.run(&instruction);
    scenario.commit(&first);
    assert_eq!(scenario.counter(), 1);

    let replay = scenario.run(&instruction);
    assert_eq!(
        replay.program_result,
        vault_error(VaultError::InvalidSignature)
    );
    assert_eq!(token_amount(&scenario.source_account), DEPOSIT - AMOUNT);
    assert_eq!(token_amount(&scenario.destination_account), AMOUNT);

    // A fresh approval for the next counter works.
    let next = scenario.signed();
    let second = scenario.run(&next);
    scenario.commit(&second);
    assert_eq!(scenario.counter(), 2);
    assert_eq!(token_amount(&scenario.destination_account), 2 * AMOUNT);
}

#[test]
fn an_approval_for_the_same_key_in_another_domain_fails() {
    // The same key and the same token account addresses, as on another cluster:
    // only the vault address differs, because its seeds include the domain.
    let scenario = Scenario::new(spl_token());
    let approval = scenario.signed();
    let mut key = VaultKey::generate();
    key.public = scenario.key.public;
    let mut other = Scenario::build(
        spl_token(),
        scenario.mint,
        scenario.mint_account.clone(),
        key,
        [8; 32],
    );
    assert_ne!(other.vault.address, scenario.vault.address);
    other.source = scenario.source;
    other.destination = scenario.destination;
    other.destination_account = scenario.destination_account.clone();
    other.recipient = scenario.recipient;

    let mut moved = approval;
    moved.accounts[0].pubkey = other.vault.address;
    expect(&other, &moved, VaultError::InvalidSignature);
}

#[test]
fn an_approval_for_another_deployment_fails() {
    let scenario = Scenario::new(spl_token());
    let withdrawal = Withdrawal {
        program_id: Pubkey::new_unique().to_bytes(),
        ..scenario.withdrawal(AMOUNT, EXPIRY)
    };
    let signature = scenario.sign(&withdrawal);
    expect(
        &scenario,
        &scenario.instruction(AMOUNT, EXPIRY, &signature),
        VaultError::InvalidSignature,
    );
}

#[test]
fn an_approval_never_crosses_deployments() {
    // Shorlock runs under its own program ID on each cluster, so the same key in
    // the same domain has one vault per deployment, and an approval names its own.
    let here = Scenario::new(spl_token());
    let there = Scenario::build_at(
        other_deployment(),
        spl_token(),
        here.mint,
        here.mint_account.clone(),
        here.key.clone(),
        here.vault.domain,
    );
    assert_ne!(there.vault.address, here.vault.address);

    // Everything about the other deployment's withdrawal is right except the
    // program ID the key signed: the program checks it against its own address.
    let signed_for_here = Withdrawal {
        program_id: here.vault.program.to_bytes(),
        ..there.withdrawal(AMOUNT, EXPIRY)
    };
    let signature = there.sign(&signed_for_here);
    expect(
        &there,
        &there.instruction(AMOUNT, EXPIRY, &signature),
        VaultError::InvalidSignature,
    );

    // This deployment's approval, sent unchanged to the other one, names a vault
    // the other deployment does not own.
    let mut moved = here.signed();
    moved.program_id = there.vault.program;
    assert_eq!(
        here.run(&moved).program_result,
        vault_error(VaultError::InvalidVault)
    );

    assert_withdrew(&there, "another deployment");
}

#[test]
fn an_approval_expires_after_its_slot() {
    let mut scenario = Scenario::new(spl_token());
    let instruction = scenario.signed();
    scenario.mollusk.warp_to_slot(EXPIRY);
    assert_eq!(
        scenario.run(&instruction).program_result,
        ProgramResult::Success,
        "valid through its expiry slot"
    );
    scenario.mollusk.warp_to_slot(EXPIRY + 1);
    expect(&scenario, &instruction, VaultError::ApprovalExpired);
}

#[test]
fn a_fake_token_program_is_refused() {
    let scenario = Scenario::new(spl_token());
    let fake = Pubkey::new_unique();
    let mut instruction = scenario.signed();
    instruction.accounts[4].pubkey = fake;
    let mut accounts = scenario.accounts();
    accounts[4] = (fake, program_account(&spl_token()));
    let result = scenario
        .mollusk
        .process_instruction(&instruction, &accounts);
    assert_eq!(
        result.program_result,
        vault_error(VaultError::UnsupportedTokenProgram)
    );
}

#[test]
fn token_accounts_must_belong_to_the_token_program() {
    // A look-alike source account owned by another program.
    let mut scenario = Scenario::new(spl_token());
    scenario.source_account.owner = Pubkey::new_unique();
    expect(&scenario, &scenario.signed(), VaultError::InvalidSource);

    let mut scenario = Scenario::new(spl_token());
    scenario.destination_account.owner = token_2022();
    expect(
        &scenario,
        &scenario.signed(),
        VaultError::InvalidDestination,
    );

    let mut scenario = Scenario::new(spl_token());
    scenario.mint_account.owner = token_2022();
    expect(&scenario, &scenario.signed(), VaultError::InvalidMint);

    // A mint passed where a token account belongs.
    let mut scenario = Scenario::new(spl_token());
    scenario.destination_account = scenario.mint_account.clone();
    expect(
        &scenario,
        &scenario.signed(),
        VaultError::InvalidDestination,
    );
}

#[test]
fn the_source_must_be_the_vaults_own_account_of_this_mint() {
    let mut scenario = Scenario::new(spl_token());
    scenario.source_account =
        token_account(&spl_token(), &scenario.mint, &Pubkey::new_unique(), DEPOSIT);
    expect(&scenario, &scenario.signed(), VaultError::InvalidSource);

    let mut scenario = Scenario::new(spl_token());
    scenario.source_account = token_account(
        &spl_token(),
        &Pubkey::new_unique(),
        &scenario.vault.address,
        DEPOSIT,
    );
    expect(&scenario, &scenario.signed(), VaultError::InvalidSource);

    let mut scenario = Scenario::new(spl_token());
    scenario.destination_account =
        token_account(&spl_token(), &Pubkey::new_unique(), &scenario.recipient, 0);
    expect(
        &scenario,
        &scenario.signed(),
        VaultError::InvalidDestination,
    );
}

#[test]
fn tokens_of_any_token_2022_mint_can_still_leave_a_vault() {
    // Deposits never pass through the program, so it refuses no mint: tokens the
    // clients would not deposit must still come out with a valid approval.
    let mint = Pubkey::new_unique();
    let mut extensions = metadata_extensions(&mint);
    extensions.push((EXT_PERMANENT_DELEGATE, vec![9u8; 32]));
    extensions.push((EXT_MINT_CLOSE_AUTHORITY, vec![9u8; 32]));
    assert_withdrew(
        &Scenario::with_mint(token_2022(), mint, mint_2022_with(DECIMALS, &extensions)),
        "Token-2022 with a permanent delegate",
    );
}

#[test]
fn an_active_transfer_hook_never_runs_with_the_vault_signature() {
    // The program forwards exactly four accounts to the token program, so
    // Token-2022 cannot reach the hook program and the withdrawal fails whole.
    let mint = Pubkey::new_unique();
    let mut hook = vec![9u8; 32];
    hook.extend_from_slice(Pubkey::new_unique().as_ref());
    let mut scenario = Scenario::with_mint(
        token_2022(),
        mint,
        mint_2022_with(DECIMALS, &[(EXT_TRANSFER_HOOK, hook)]),
    );
    let transferring = [(EXT_TRANSFER_HOOK_ACCOUNT, vec![0u8])];
    scenario.source_account =
        token_2022_account_with(&mint, &scenario.vault.address, DEPOSIT, &transferring);
    scenario.destination_account =
        token_2022_account_with(&mint, &scenario.recipient, 0, &transferring);
    // The vault accepted the approval; Token-2022 then found no hook accounts.
    assert_eq!(
        scenario.run(&scenario.signed()).program_result,
        ProgramResult::Failure(ProgramError::NotEnoughAccountKeys)
    );
}

#[test]
fn rejects_malformed_mints() {
    let mut scenario = Scenario::new(spl_token());
    scenario.mint_account.data[45] = 0;
    expect(&scenario, &scenario.signed(), VaultError::InvalidMint);

    // SPL Token mints are exactly 82 bytes.
    let mint = Pubkey::new_unique();
    let mut account = mint_2022_with(DECIMALS, &metadata_extensions(&mint));
    account.owner = spl_token();
    let scenario = Scenario::with_mint(spl_token(), mint, account);
    expect(&scenario, &scenario.signed(), VaultError::InvalidMint);

    // A Token-2022 token account passed as the mint.
    let mut scenario = Scenario::new(token_2022());
    scenario.mint_account = token_2022_account_immutable(&scenario.mint, &scenario.recipient, 0);
    expect(&scenario, &scenario.signed(), VaultError::InvalidMint);

    // A Token-2022 mint cut off between its base layout and its extensions.
    let mut scenario = Scenario::new(token_2022());
    scenario.mint_account.data.resize(120, 0);
    expect(&scenario, &scenario.signed(), VaultError::InvalidMint);
}

#[test]
fn malformed_signatures_are_rejected_without_panicking() {
    let scenario = Scenario::new(spl_token());
    let valid = scenario.sign(&scenario.withdrawal(AMOUNT, EXPIRY));
    let mutations: [fn(&mut [u8; SIGNATURE_LEN]); 5] = [
        |s| s[0] = 0x49,
        |s| s[0] = 0x00,
        |s| s[300] ^= 0x01,
        |s| s[41..].fill(0),
        |s| s[1..41].fill(0),
    ];
    for mutate in mutations {
        let mut signature = valid;
        mutate(&mut signature);
        expect(
            &scenario,
            &scenario.instruction(AMOUNT, EXPIRY, &signature),
            VaultError::InvalidSignature,
        );
    }
    let mut truncated = scenario.instruction(AMOUNT, EXPIRY, &valid);
    truncated.data.pop();
    assert_eq!(
        scenario.run(&truncated).program_result,
        ProgramResult::Failure(ProgramError::InvalidInstructionData)
    );
    let mut empty = truncated;
    empty.data = vec![WITHDRAW];
    assert_eq!(
        scenario.run(&empty).program_result,
        ProgramResult::Failure(ProgramError::InvalidInstructionData)
    );
}

#[test]
fn random_damage_to_a_signature_never_verifies() {
    // 64 seeded corruptions of a valid signature: single bit flips anywhere,
    // padding included (the decoder requires it to be zero), rewritten bytes,
    // random bodies after the 40-byte nonce, and wholly random signatures.
    let scenario = Scenario::new(spl_token());
    let valid = scenario.sign(&scenario.withdrawal(AMOUNT, EXPIRY));
    let mut state = 0x5348_4f52_4c4f_434b_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..64 {
        let mut signature = valid;
        let index = next() as usize % SIGNATURE_LEN;
        match round % 4 {
            0 => signature[index] ^= 1 << (next() % 8),
            1 => signature[index] ^= next() as u8 | 1,
            2 => signature[41..]
                .iter_mut()
                .for_each(|byte| *byte = next() as u8),
            _ => signature.iter_mut().for_each(|byte| *byte = next() as u8),
        }
        expect(
            &scenario,
            &scenario.instruction(AMOUNT, EXPIRY, &signature),
            VaultError::InvalidSignature,
        );
    }
}

#[test]
fn the_last_counter_value_is_never_spent() {
    // After u64::MAX withdrawals the counter cannot advance. Wrapping to zero
    // would revive the vault's first approval, so the program refuses instead.
    let mut scenario = Scenario::new(spl_token());
    scenario.vault_account.data[COUNTER_RANGE].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        scenario.run(&scenario.signed()).program_result,
        ProgramResult::Failure(ProgramError::ArithmeticOverflow)
    );
}

#[test]
fn an_approval_names_its_token_program() {
    // Submitted under the other token program, the mint is not that program's.
    let scenario = Scenario::new(spl_token());
    let mut instruction = scenario.signed();
    instruction.accounts[4].pubkey = token_2022();
    let mut accounts = scenario.accounts();
    accounts[4] = (token_2022(), program_account(&token_2022()));
    assert_eq!(
        scenario
            .mollusk
            .process_instruction(&instruction, &accounts)
            .program_result,
        vault_error(VaultError::InvalidMint)
    );

    // Signed for the other token program, submitted with the right one.
    let scenario = Scenario::new(token_2022());
    let withdrawal = Withdrawal {
        token_program: spl_token().to_bytes(),
        ..scenario.withdrawal(AMOUNT, EXPIRY)
    };
    expect(
        &scenario,
        &scenario.instruction(AMOUNT, EXPIRY, &scenario.sign(&withdrawal)),
        VaultError::InvalidSignature,
    );
}

#[test]
fn a_zero_amount_is_refused() {
    let scenario = Scenario::new(spl_token());
    let signature = scenario.sign(&scenario.withdrawal(0, EXPIRY));
    expect(
        &scenario,
        &scenario.instruction(0, EXPIRY, &signature),
        VaultError::InvalidAmount,
    );
}

#[test]
fn a_failed_transfer_consumes_nothing() {
    let scenario = Scenario::new(spl_token());
    let too_much = DEPOSIT + 1;
    let signature = scenario.sign(&scenario.withdrawal(too_much, EXPIRY));
    let result = scenario.run(&scenario.instruction(too_much, EXPIRY, &signature));
    // SPL Token's InsufficientFunds, passed through unchanged.
    assert_eq!(
        result.program_result,
        ProgramResult::Failure(ProgramError::Custom(1))
    );
    assert_eq!(
        result.get_account(&scenario.vault.address),
        Some(&scenario.vault_account)
    );
    assert_eq!(
        result.get_account(&scenario.source),
        Some(&scenario.source_account)
    );
    // Counter 0 is still unused: a new approval at counter 0 goes through.
    assert_eq!(
        scenario.run(&scenario.signed()).program_result,
        ProgramResult::Success
    );
}

#[test]
fn the_vault_account_must_be_a_writable_vault_of_this_program() {
    let mut scenario = Scenario::new(spl_token());
    scenario.vault_account.owner = Pubkey::new_unique();
    expect(&scenario, &scenario.signed(), VaultError::InvalidVault);

    let scenario = Scenario::new(spl_token());
    let mut instruction = scenario.signed();
    instruction.accounts[0].is_writable = false;
    expect(&scenario, &instruction, VaultError::InvalidVault);

    let mut scenario = Scenario::new(spl_token());
    let instruction = scenario.signed();
    scenario.vault_account.data[0] = 9;
    expect(&scenario, &instruction, VaultError::InvalidVault);
}

#[test]
fn needs_all_five_accounts() {
    let scenario = Scenario::new(spl_token());
    let mut instruction = scenario.signed();
    instruction.accounts.pop();
    let mut accounts: Vec<(Pubkey, Account)> = scenario.accounts();
    accounts.pop();
    assert_eq!(
        scenario
            .mollusk
            .process_instruction(&instruction, &accounts)
            .program_result,
        ProgramResult::Failure(ProgramError::NotEnoughAccountKeys)
    );
}

#[test]
fn a_transfer_to_its_own_source_moves_nothing_and_spends_the_counter() {
    // Only the vault key can sign one. Its holder can use it to cancel an
    // approval handed out earlier, without moving any tokens.
    let scenario = Scenario::new(spl_token());
    let outstanding = scenario.signed();

    let withdrawal = Withdrawal {
        destination: scenario.source.to_bytes(),
        recipient: scenario.vault.address.to_bytes(),
        ..scenario.withdrawal(AMOUNT, EXPIRY)
    };
    let mut cancel = scenario.instruction(AMOUNT, EXPIRY, &scenario.sign(&withdrawal));
    cancel.accounts[3].pubkey = scenario.source;
    let mut accounts = scenario.accounts();
    accounts.retain(|(key, _)| *key != scenario.destination);
    let result = scenario.mollusk.process_instruction(&cancel, &accounts);
    assert_eq!(result.program_result, ProgramResult::Success);
    assert_eq!(
        token_amount(result.get_account(&scenario.source).unwrap()),
        DEPOSIT
    );
    let vault = result.get_account(&scenario.vault.address).unwrap();
    assert_eq!(
        VaultHeader::from_account_data(&vault.data).unwrap().counter,
        1
    );

    // The approval handed out at counter 0 no longer passes.
    let mut after = scenario.accounts();
    after[0].1 = vault.clone();
    assert_eq!(
        scenario
            .mollusk
            .process_instruction(&outstanding, &after)
            .program_result,
        vault_error(VaultError::InvalidSignature)
    );
}
