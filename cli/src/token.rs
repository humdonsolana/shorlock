use crate::{
    ix::{TOKEN_2022_PROGRAM, TOKEN_PROGRAM},
    rpc::{AccountInfo, Rpc},
};
use anyhow::{anyhow, bail, Result};
use solana_address::Address;

const MINT_LEN: usize = 82;
const ACCOUNT_LEN: usize = 165;
const MULTISIG_LEN: usize = 355;
const DECIMALS_OFFSET: usize = 44;
const MINT_INITIALIZED_OFFSET: usize = 45;
const FREEZE_AUTHORITY_OFFSET: usize = 46;
const ACCOUNT_STATE_OFFSET: usize = 108;
const ACCOUNT_TYPE_MINT: u8 = 1;
/// Token-2022 extensions a vault can protect: MetadataPointer and TokenMetadata.
pub const SUPPORTED_EXTENSIONS: [u16; 2] = [18, 19];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mint {
    pub address: Address,
    pub token_program: Address,
    pub decimals: u8,
    pub freeze_authority: Option<Address>,
    /// Token-2022 extension types in account order; `None` if the list cannot be read.
    pub extensions: Option<Vec<u16>>,
}

impl Mint {
    /// Extensions the vault cannot protect against: a permanent delegate can move vault
    /// tokens without the vault key, and a transfer hook, pause or default-frozen state can
    /// block them. Withdrawals still work for any mint; only deposits are refused.
    pub fn unsupported_extensions(&self) -> Option<Vec<u16>> {
        self.extensions.as_ref().map(|extensions| {
            extensions
                .iter()
                .copied()
                .filter(|extension| !SUPPORTED_EXTENSIONS.contains(extension))
                .collect()
        })
    }

    /// Refuses mints whose tokens a vault cannot protect. Deposits call this; withdrawals
    /// never do, so tokens already in a vault can always leave.
    pub fn ensure_supported(&self) -> Result<()> {
        match self.unsupported_extensions() {
            Some(unsupported) if unsupported.is_empty() => Ok(()),
            Some(unsupported) => bail!(
                "mint {} has Token-2022 extensions {unsupported:?}; Shorlock protects only mints with no extensions or with MetadataPointer (18) and TokenMetadata (19), because a permanent delegate can move vault tokens and a transfer hook, pause or default-frozen state can block them",
                self.address
            ),
            None => bail!(
                "mint {} has an extension list this client cannot read; refusing to deposit",
                self.address
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenAccount {
    pub mint: Address,
    pub owner: Address,
    pub amount: u64,
}

pub fn is_token_program(program: &Address) -> bool {
    *program == TOKEN_PROGRAM || *program == TOKEN_2022_PROGRAM
}

fn address_at(data: &[u8], offset: usize) -> Option<Address> {
    let bytes: [u8; 32] = data.get(offset..offset + 32)?.try_into().ok()?;
    Some(Address::new_from_array(bytes))
}

/// Parses an initialized token account of either token program.
pub fn parse_token_account(data: &[u8]) -> Option<TokenAccount> {
    if data.len() < ACCOUNT_LEN || !matches!(data.get(ACCOUNT_STATE_OFFSET), Some(1 | 2)) {
        return None;
    }
    Some(TokenAccount {
        mint: address_at(data, 0)?,
        owner: address_at(data, 32)?,
        amount: u64::from_le_bytes(data.get(64..72)?.try_into().ok()?),
    })
}

/// Walks a Token-2022 mint's extension list the way the token program does.
fn mint_extensions(data: &[u8]) -> Option<Vec<u16>> {
    if data.len() == MINT_LEN {
        return Some(Vec::new());
    }
    if !data.get(MINT_LEN..ACCOUNT_LEN)?.iter().all(|&b| b == 0) {
        return None;
    }
    let mut extensions = Vec::new();
    let mut rest = data.get(ACCOUNT_LEN + 1..)?;
    while let Some((kind, tail)) = rest.split_first_chunk::<2>() {
        let kind = u16::from_le_bytes(*kind);
        if kind == 0 {
            break;
        }
        let (length, tail) = tail.split_first_chunk::<2>()?;
        rest = tail.get(usize::from(u16::from_le_bytes(*length))..)?;
        extensions.push(kind);
    }
    Some(extensions)
}

fn is_mint_layout(program: &Address, data: &[u8]) -> bool {
    let initialized = data.len() >= MINT_LEN && data.get(MINT_INITIALIZED_OFFSET) == Some(&1);
    let sized = data.len() == MINT_LEN
        || (*program == TOKEN_2022_PROGRAM
            && data.len() > ACCOUNT_LEN
            && data.len() != MULTISIG_LEN
            && data.get(ACCOUNT_LEN) == Some(&ACCOUNT_TYPE_MINT));
    initialized && sized
}

pub fn parse_mint(address: &Address, account: &AccountInfo) -> Result<Mint> {
    if !is_token_program(&account.owner) {
        bail!("{address} is not a token mint (owned by {})", account.owner);
    }
    let data = &account.data;
    if !is_mint_layout(&account.owner, data) {
        bail!("{address} is not an initialized token mint");
    }
    let freeze_authority = match data.get(FREEZE_AUTHORITY_OFFSET..FREEZE_AUTHORITY_OFFSET + 4) {
        Some([1, 0, 0, 0]) => address_at(data, FREEZE_AUTHORITY_OFFSET + 4),
        _ => None,
    };
    Ok(Mint {
        address: *address,
        token_program: account.owner,
        decimals: data.get(DECIMALS_OFFSET).copied().unwrap_or_default(),
        freeze_authority,
        extensions: mint_extensions(data),
    })
}

pub fn fetch_mint(rpc: &Rpc, address: &Address) -> Result<Mint> {
    let account = rpc
        .account(address)?
        .ok_or_else(|| anyhow!("mint {address} does not exist on this cluster"))?;
    parse_mint(address, &account)
}

/// Every token account `owner` holds, under both token programs.
pub fn token_accounts(rpc: &Rpc, owner: &Address) -> Result<Vec<(Address, TokenAccount)>> {
    let mut accounts = Vec::new();
    for program in [TOKEN_PROGRAM, TOKEN_2022_PROGRAM] {
        for (address, info) in rpc.token_accounts(owner, &program)? {
            if let Some(account) = parse_token_account(&info.data) {
                accounts.push((address, account));
            }
        }
    }
    Ok(accounts)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: Address = Address::new_from_array([1; 32]);

    fn mint_data(decimals: u8) -> Vec<u8> {
        let mut data = vec![0u8; MINT_LEN];
        data[DECIMALS_OFFSET] = decimals;
        data[MINT_INITIALIZED_OFFSET] = 1;
        data
    }

    fn with_extensions(entries: &[(u16, usize)]) -> Vec<u8> {
        let mut data = mint_data(6);
        data.resize(ACCOUNT_LEN, 0);
        data.push(ACCOUNT_TYPE_MINT);
        for &(kind, length) in entries {
            data.extend_from_slice(&kind.to_le_bytes());
            data.extend_from_slice(&u16::try_from(length).unwrap().to_le_bytes());
            data.extend(std::iter::repeat_n(7u8, length));
        }
        data
    }

    fn mint(owner: Address, data: Vec<u8>) -> Result<Mint> {
        parse_mint(&ADDRESS, &AccountInfo { owner, data })
    }

    #[test]
    fn reads_spl_token_mints() {
        let parsed = mint(TOKEN_PROGRAM, mint_data(9)).unwrap();
        assert_eq!(parsed.decimals, 9);
        assert_eq!(parsed.extensions, Some(Vec::new()));
        assert_eq!(parsed.freeze_authority, None);
        parsed.ensure_supported().unwrap();
        let mut frozen = mint_data(9);
        frozen[FREEZE_AUTHORITY_OFFSET] = 1;
        frozen[FREEZE_AUTHORITY_OFFSET + 4..].copy_from_slice(&[5; 32]);
        assert_eq!(
            mint(TOKEN_PROGRAM, frozen).unwrap().freeze_authority,
            Some(Address::new_from_array([5; 32]))
        );
        let mut uninitialized = mint_data(9);
        uninitialized[MINT_INITIALIZED_OFFSET] = 0;
        assert!(mint(TOKEN_PROGRAM, uninitialized).is_err());
        assert!(mint(TOKEN_PROGRAM, with_extensions(&[])).is_err());
        assert!(mint(Address::new_from_array([0; 32]), mint_data(9)).is_err());
    }

    #[test]
    fn deposits_accept_only_metadata_extensions() {
        mint(TOKEN_2022_PROGRAM, mint_data(6))
            .unwrap()
            .ensure_supported()
            .unwrap();
        let metadata = mint(TOKEN_2022_PROGRAM, with_extensions(&[(18, 64), (19, 120)])).unwrap();
        assert_eq!(metadata.extensions, Some(vec![18, 19]));
        metadata.ensure_supported().unwrap();
        // TransferFeeConfig, PermanentDelegate, TransferHook, Pausable.
        for kind in [1u16, 12, 14, 26] {
            let parsed = mint(TOKEN_2022_PROGRAM, with_extensions(&[(18, 64), (kind, 8)])).unwrap();
            assert_eq!(parsed.unsupported_extensions(), Some(vec![kind]));
            assert!(parsed.ensure_supported().is_err());
        }
    }

    #[test]
    fn unreadable_extension_lists_refuse_deposits_but_still_parse() {
        let mut overrun = with_extensions(&[(18, 64)]);
        overrun.truncate(overrun.len() - 1);
        let mut dirty_padding = with_extensions(&[(18, 64)]);
        dirty_padding[100] = 1;
        for data in [overrun, dirty_padding] {
            let parsed = mint(TOKEN_2022_PROGRAM, data).unwrap();
            assert_eq!(parsed.decimals, 6);
            assert_eq!(parsed.extensions, None);
            assert!(parsed.ensure_supported().is_err());
        }
        let mut trailing = with_extensions(&[(18, 4)]);
        trailing.extend_from_slice(&[0, 0, 0]);
        let parsed = mint(TOKEN_2022_PROGRAM, trailing).unwrap();
        assert_eq!(parsed.extensions, Some(vec![18]));
    }

    #[test]
    fn rejects_accounts_that_are_not_mints() {
        let mut token_account = with_extensions(&[(7, 0)]);
        token_account[ACCOUNT_LEN] = 2;
        assert!(mint(TOKEN_2022_PROGRAM, token_account).is_err());
        let mut short = mint_data(6);
        short.push(0);
        assert!(mint(TOKEN_2022_PROGRAM, short).is_err());
        let mut multisig = with_extensions(&[]);
        multisig.resize(MULTISIG_LEN, 0);
        assert!(mint(TOKEN_2022_PROGRAM, multisig).is_err());
    }

    #[test]
    fn parses_token_accounts() {
        let mut data = vec![0u8; ACCOUNT_LEN];
        data[..32].copy_from_slice(&[1; 32]);
        data[32..64].copy_from_slice(&[2; 32]);
        data[64..72].copy_from_slice(&900_000_000u64.to_le_bytes());
        assert_eq!(parse_token_account(&data), None);
        data[ACCOUNT_STATE_OFFSET] = 1;
        assert_eq!(
            parse_token_account(&data),
            Some(TokenAccount {
                mint: Address::new_from_array([1; 32]),
                owner: Address::new_from_array([2; 32]),
                amount: 900_000_000,
            })
        );
        assert_eq!(parse_token_account(&data[..100]), None);
    }
}
