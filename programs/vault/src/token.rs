//! Reads the token accounts of a withdrawal. The token program re-checks all of
//! this when it runs the transfer; reading it here gives clear errors and the
//! two fields the program needs: the mint's decimals and the destination's owner.

use crate::error::fail;
use pinocchio::{error::ProgramError, AccountView, Address};
use shorlock_interface::{VaultError, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID};

const MINT_LEN: usize = 82;
const MINT_DECIMALS: usize = 44;
const MINT_INITIALIZED: usize = 45;
const ACCOUNT_LEN: usize = 165;
const ACCOUNT_MINT: usize = 0;
const ACCOUNT_OWNER: usize = 32;
/// Token-2022 accounts with extensions carry their type in the byte after the
/// 165-byte base account; mints are zero-padded up to it.
const ACCOUNT_TYPE: usize = 165;
const ACCOUNT_TYPE_MINT: u8 = 1;
const ACCOUNT_TYPE_ACCOUNT: u8 = 2;
/// Token-2022 never gives an extended mint or account this length, so it is a multisig.
const MULTISIG_LEN: usize = 355;

/// What a withdrawal reads from its token accounts once they check out.
pub struct TokenAccounts {
    /// Decimals of the mint, which `transfer_checked` repeats.
    pub decimals: u8,
    /// Owner of the destination account, which the approval names.
    pub recipient: [u8; 32],
}

/// Checks the token program, the mint and both token accounts of a withdrawal
/// from `vault`.
pub fn check(
    token_program: &AccountView,
    mint: &AccountView,
    source: &AccountView,
    destination: &AccountView,
    vault: &Address,
) -> Result<TokenAccounts, ProgramError> {
    let program = token_program.address();
    let token_2022 = match program.as_array() {
        id if id == &TOKEN_PROGRAM_ID => false,
        id if id == &TOKEN_2022_PROGRAM_ID => true,
        _ => return Err(fail(VaultError::UnsupportedTokenProgram)),
    };
    let decimals =
        mint_decimals(mint, program, token_2022)?.ok_or(fail(VaultError::InvalidMint))?;
    let mint_address = mint.address().as_array();

    let source_is_the_vaults = matches!(
        token_account(source, program, token_2022)?,
        Some(source) if &source.mint == mint_address && &source.owner == vault.as_array()
    );
    if !source_is_the_vaults {
        return Err(fail(VaultError::InvalidSource));
    }
    let recipient = match token_account(destination, program, token_2022)? {
        Some(destination) if &destination.mint == mint_address => destination.owner,
        _ => return Err(fail(VaultError::InvalidDestination)),
    };
    Ok(TokenAccounts {
        decimals,
        recipient,
    })
}

/// The decimals of an initialized mint of `program`, or `None` if `account` is not one.
fn mint_decimals(
    account: &AccountView,
    program: &Address,
    token_2022: bool,
) -> Result<Option<u8>, ProgramError> {
    if !account.owned_by(program) {
        return Ok(None);
    }
    let data = account.try_borrow()?;
    if !has_layout(&data, MINT_LEN, ACCOUNT_TYPE_MINT, token_2022) {
        return Ok(None);
    }
    Ok(
        match (data.get(MINT_DECIMALS), data.get(MINT_INITIALIZED)) {
            (Some(&decimals), Some(&1)) => Some(decimals),
            _ => None,
        },
    )
}

/// The two fields of a token account a withdrawal checks.
struct Holding {
    mint: [u8; 32],
    owner: [u8; 32],
}

/// The mint and owner of a token account of `program`, or `None` if `account` is not one.
fn token_account(
    account: &AccountView,
    program: &Address,
    token_2022: bool,
) -> Result<Option<Holding>, ProgramError> {
    if !account.owned_by(program) {
        return Ok(None);
    }
    let data = account.try_borrow()?;
    if !has_layout(&data, ACCOUNT_LEN, ACCOUNT_TYPE_ACCOUNT, token_2022) {
        return Ok(None);
    }
    Ok(read(&data, ACCOUNT_MINT)
        .zip(read(&data, ACCOUNT_OWNER))
        .map(|(mint, owner)| Holding { mint, owner }))
}

/// SPL Token state is exactly its base length; Token-2022 state may instead be
/// extended, with its account type after the base account.
fn has_layout(data: &[u8], base_len: usize, account_type: u8, token_2022: bool) -> bool {
    data.len() == base_len
        || (token_2022
            && data.len() > ACCOUNT_TYPE
            && data.len() != MULTISIG_LEN
            && data.get(ACCOUNT_TYPE) == Some(&account_type))
}

fn read(data: &[u8], offset: usize) -> Option<[u8; 32]> {
    data.get(offset..offset.checked_add(32)?)?.try_into().ok()
}
