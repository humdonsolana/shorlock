use crate::{error::fail, hash::ProgramSha256};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use shorlock_interface::{
    key_hash, Hash, VaultError, VaultHeader, HEADER_LEN, PREPARED_KEY_LEN, PUBLIC_KEY_LEN,
    VAULT_LEN, VAULT_SEED,
};
use solana_falcon512::Falcon512Pubkey;

/// Creates the vault for `public_key` in `domain`, with its counter at zero.
pub fn initialize_vault(
    program_id: &Address,
    accounts: &mut [AccountView],
    domain: &Hash,
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> ProgramResult {
    let [payer, vault, _system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let prepared_key = prepare_key(public_key)?;
    let key_hash = key_hash::<ProgramSha256>(public_key);
    let (expected, bump) =
        Address::find_program_address(&[VAULT_SEED, &key_hash, domain], program_id);
    if vault.address() != &expected {
        return Err(fail(VaultError::InvalidVaultAddress));
    }
    if !vault.owned_by(&pinocchio_system::ID) || vault.data_len() != 0 {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    let bump_seed = [bump];
    let seeds = [
        Seed::from(VAULT_SEED),
        Seed::from(&key_hash),
        Seed::from(domain),
        Seed::from(&bump_seed),
    ];
    let signer = [Signer::from(&seeds)];
    let rent = Rent::get()?.try_minimum_balance(VAULT_LEN)?;
    if vault.lamports() == 0 {
        CreateAccount {
            from: payer,
            to: vault,
            lamports: rent,
            space: VAULT_LEN as u64,
            owner: program_id,
        }
        .invoke_signed(&signer)?;
    } else {
        // Lamports sent to the address in advance would make CreateAccount fail,
        // so top up, allocate and assign one step at a time.
        let top_up = rent.saturating_sub(vault.lamports());
        if top_up > 0 {
            Transfer {
                from: payer,
                to: vault,
                lamports: top_up,
            }
            .invoke()?;
        }
        Allocate {
            account: vault,
            space: VAULT_LEN as u64,
        }
        .invoke_signed(&signer)?;
        Assign {
            account: vault,
            owner: program_id,
        }
        .invoke_signed(&signer)?;
    }

    let header = VaultHeader {
        bump,
        counter: 0,
        key_hash,
        domain: *domain,
    };
    let mut data = vault.try_borrow_mut()?;
    let (head, key) = data
        .split_first_chunk_mut::<HEADER_LEN>()
        .ok_or(ProgramError::AccountDataTooSmall)?;
    let key: &mut [u8; PREPARED_KEY_LEN] = key
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    *head = header.to_bytes();
    *key = prepared_key;
    Ok(())
}

/// The key in the verifier's prepared form, or `InvalidPublicKey` if it does not
/// decode. Out of line because decoding needs 3 KiB of stack on its own.
#[inline(never)]
fn prepare_key(public_key: &[u8; PUBLIC_KEY_LEN]) -> Result<[u8; PREPARED_KEY_LEN], ProgramError> {
    Falcon512Pubkey::<false>::from_ref(public_key)
        .try_prepare_pubkey()
        .map(|prepared| *prepared.as_bytes())
        .map_err(|_| fail(VaultError::InvalidPublicKey))
}
