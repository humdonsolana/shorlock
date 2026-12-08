use crate::{error::fail, hash::ProgramSha256, token};
use pinocchio::{
    cpi::{invoke_signed, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};
use shorlock_interface::{
    Hash, VaultError, VaultHeader, Withdrawal, COUNTER_RANGE, PREPARED_KEY_RANGE, SIGNATURE_LEN,
    VAULT_SEED,
};
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Signature};

/// `TransferChecked`, the same instruction index in SPL Token and Token-2022.
const TRANSFER_CHECKED: u8 = 12;

/// Moves exactly `amount` from the vault's token account if the vault key signed
/// this transfer at the vault's current counter, then advances the counter.
pub fn withdraw(
    program_id: &Address,
    accounts: &mut [AccountView],
    amount: u64,
    expiry_slot: u64,
    signature: &[u8; SIGNATURE_LEN],
) -> ProgramResult {
    let [vault, source, mint, destination, token_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if amount == 0 {
        return Err(fail(VaultError::InvalidAmount));
    }
    if Clock::get()?.slot > expiry_slot {
        return Err(fail(VaultError::ApprovalExpired));
    }
    let header = load_vault(program_id, vault)?;
    let tokens = token::check(token_program, mint, source, destination, vault.address())?;

    let digest = Withdrawal {
        program_id: *program_id.as_array(),
        vault: *vault.address().as_array(),
        token_program: *token_program.address().as_array(),
        mint: *mint.address().as_array(),
        source: *source.address().as_array(),
        destination: *destination.address().as_array(),
        recipient: tokens.recipient,
        amount,
        decimals: tokens.decimals,
        counter: header.counter,
        expiry_slot,
    }
    .digest::<ProgramSha256>();
    verify(vault, &digest, signature)?;

    // Spend the approval before the tokens move. If the transfer fails, the
    // runtime rolls back the whole instruction, counter included.
    let next = header
        .counter
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    store_counter(vault, next)?;

    let mut data = [0u8; 10];
    let [tag, amount_bytes @ .., decimals] = &mut data;
    *tag = TRANSFER_CHECKED;
    *amount_bytes = amount.to_le_bytes();
    *decimals = tokens.decimals;
    let metas = [
        InstructionAccount::writable(source.address()),
        InstructionAccount::readonly(mint.address()),
        InstructionAccount::writable(destination.address()),
        InstructionAccount::readonly_signer(vault.address()),
    ];
    let instruction = InstructionView {
        program_id: token_program.address(),
        data: &data,
        accounts: &metas,
    };
    let bump = [header.bump];
    let seeds = [
        Seed::from(VAULT_SEED),
        Seed::from(&header.key_hash),
        Seed::from(&header.domain),
        Seed::from(&bump),
    ];
    invoke_signed(
        &instruction,
        &[&*source, &*mint, &*destination, &*vault],
        &[Signer::from(&seeds)],
    )
}

fn load_vault(program_id: &Address, vault: &AccountView) -> Result<VaultHeader, ProgramError> {
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(fail(VaultError::InvalidVault));
    }
    let data = vault.try_borrow()?;
    VaultHeader::from_account_data(&data).ok_or(fail(VaultError::InvalidVault))
}

/// Checks `signature` over `digest` against the key stored in the vault.
#[inline(never)]
fn verify(vault: &AccountView, digest: &Hash, signature: &[u8; SIGNATURE_LEN]) -> ProgramResult {
    let data = vault.try_borrow()?;
    let key = data
        .get(PREPARED_KEY_RANGE)
        .ok_or(fail(VaultError::InvalidVault))?;
    let key = Falcon512PreparedPubkey::<false>::try_from_slice(key)
        .map_err(|_| fail(VaultError::InvalidVault))?;
    if !Falcon512Signature::from_ref(signature).verify_with_prepared(digest, key) {
        return Err(fail(VaultError::InvalidSignature));
    }
    Ok(())
}

fn store_counter(vault: &mut AccountView, counter: u64) -> ProgramResult {
    let mut data = vault.try_borrow_mut()?;
    let slot: &mut [u8; 8] = data
        .get_mut(COUNTER_RANGE)
        .and_then(|slot| slot.try_into().ok())
        .ok_or(fail(VaultError::InvalidVault))?;
    *slot = counter.to_le_bytes();
    Ok(())
}
