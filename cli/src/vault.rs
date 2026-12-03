use crate::{
    cluster::Cluster,
    ix::{self, SYSTEM_PROGRAM},
    key::VaultKey,
    rpc::Rpc,
};
use anyhow::{bail, Result};
use shorlock_interface::{VaultHeader, PREPARED_KEY_RANGE};
use solana_address::Address;

/// A vault account as stored on chain.
pub struct Vault {
    pub header: VaultHeader,
    pub prepared_key: Vec<u8>,
}

/// The vault `key` owns on `cluster`.
pub fn address(cluster: &Cluster, key: &VaultKey) -> Address {
    ix::vault_address(&cluster.program, &key.fingerprint(), &cluster.genesis)
}

/// Reads the vault of the Shorlock program `program` at `address`; `None` while it has not
/// been created.
pub fn fetch(rpc: &Rpc, program: &Address, address: &Address) -> Result<Option<Vault>> {
    let Some(account) = rpc.account(address)? else {
        return Ok(None);
    };
    if account.owner == SYSTEM_PROGRAM && account.data.is_empty() {
        return Ok(None);
    }
    if account.owner != *program {
        bail!(
            "{address} is not a vault of the Shorlock program {program}: it is owned by {}",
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
pub fn require(rpc: &Rpc, program: &Address, address: &Address) -> Result<Vault> {
    match fetch(rpc, program, address)? {
        Some(vault) => Ok(vault),
        None => bail!("no vault at {address} on this cluster; `shorlock create` creates yours"),
    }
}
