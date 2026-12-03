use crate::{
    ix::{self, PROGRAM_ID, SYSTEM_PROGRAM},
    key::VaultKey,
    rpc::Rpc,
};
use anyhow::{bail, Result};
use shorlock_interface::{Hash, VaultHeader, PREPARED_KEY_RANGE};
use solana_address::Address;

/// A vault account as stored on chain.
pub struct Vault {
    pub header: VaultHeader,
    pub prepared_key: Vec<u8>,
}

/// The vault `key` owns on the cluster whose genesis hash is `genesis`.
pub fn address(key: &VaultKey, genesis: &Hash) -> Address {
    ix::vault_address(&key.fingerprint(), genesis)
}

/// Reads the vault at `address`; `None` while it has not been created.
pub fn fetch(rpc: &Rpc, address: &Address) -> Result<Option<Vault>> {
    let Some(account) = rpc.account(address)? else {
        return Ok(None);
    };
    if account.owner == SYSTEM_PROGRAM && account.data.is_empty() {
        return Ok(None);
    }
    if account.owner != PROGRAM_ID {
        bail!(
            "{address} is not a Shorlock vault: it is owned by {}",
            account.owner
        );
    }
    let (Some(header), Some(prepared_key)) = (
        VaultHeader::from_account_data(&account.data),
        account.data.get(PREPARED_KEY_RANGE),
    ) else {
        bail!("{address} is owned by the Shorlock program but is not a vault account");
    };
    Ok(Some(Vault {
        header,
        prepared_key: prepared_key.to_vec(),
    }))
}

/// Reads the vault at `address`, failing with a hint when it does not exist yet.
pub fn require(rpc: &Rpc, address: &Address) -> Result<Vault> {
    match fetch(rpc, address)? {
        Some(vault) => Ok(vault),
        None => bail!("no vault at {address} on this cluster; `shorlock create` creates yours"),
    }
}
