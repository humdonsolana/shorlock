use anyhow::{bail, Result};
use shorlock_interface::{Hash, DEVNET_PROGRAM_ID};
use solana_address::Address;
use solana_hash::Hash as SolanaHash;

/// The program ID Shorlock runs under on one cluster.
struct Deployment {
    cluster: &'static str,
    genesis: Hash,
    program: Address,
}

/// Every known Shorlock deployment. A program ID belongs to one cluster only: approvals
/// commit to the program ID, so an ID shared by two clusters would let an approval signed
/// on one execute on the other.
const DEPLOYMENTS: [Deployment; 1] = [Deployment {
    cluster: "devnet",
    genesis: from_base58("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"),
    program: Address::new_from_array(DEVNET_PROGRAM_ID),
}];

const MAINNET_GENESIS: Hash = from_base58("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d");

/// 32 bytes from their base58 text, decoded at compile time.
const fn from_base58(text: &str) -> Hash {
    Address::from_str_const(text).to_bytes()
}

/// The cluster a command runs on, and the Shorlock program it uses there.
pub struct Cluster {
    /// The domain of every vault address, and the cluster every approval names.
    pub genesis: Hash,
    pub program: Address,
}

/// The Shorlock program ID for the cluster whose genesis hash is `genesis`: `explicit` if
/// given, else the cluster's known deployment. A known deployment's ID is refused on any
/// other cluster.
pub fn resolve_program(genesis: &Hash, explicit: Option<Address>) -> Result<Address> {
    let Some(program) = explicit else {
        return known_program(genesis);
    };
    if let Some(deployment) = DEPLOYMENTS
        .iter()
        .find(|deployment| deployment.program == program && deployment.genesis != *genesis)
    {
        bail!(
            "{program} is Shorlock's {} deployment and cannot be used on this cluster (genesis hash {}): a program ID shared by two clusters would let approvals signed on one be replayed on the other",
            deployment.cluster,
            SolanaHash::new_from_array(*genesis)
        );
    }
    Ok(program)
}

fn known_program(genesis: &Hash) -> Result<Address> {
    if let Some(deployment) = DEPLOYMENTS
        .iter()
        .find(|deployment| deployment.genesis == *genesis)
    {
        return Ok(deployment.program);
    }
    if *genesis == MAINNET_GENESIS {
        bail!("Shorlock is not deployed on mainnet yet");
    }
    bail!(
        "no Shorlock deployment is known for this cluster (genesis hash {}); pass --program-id or set SHORLOCK_PROGRAM_ID to the program's address, for example on a local validator",
        SolanaHash::new_from_array(*genesis)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::parse_hash;

    const DEVNET_PROGRAM: &str = "ShoriTPJzhFjmoomXvYHbu81aRrfki4NHGr8MHHNgLe";
    const OWN_PROGRAM: Address = Address::new_from_array([9; 32]);

    /// A genesis hash as `getGenesisHash` returns it.
    fn genesis(text: &str) -> Hash {
        parse_hash(text).unwrap().to_bytes()
    }

    fn devnet() -> Hash {
        genesis("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG")
    }

    fn mainnet() -> Hash {
        genesis("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d")
    }

    fn localnet() -> Hash {
        genesis("8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR")
    }

    fn refusal(genesis: &Hash, explicit: Option<Address>) -> String {
        resolve_program(genesis, explicit).unwrap_err().to_string()
    }

    #[test]
    fn a_known_cluster_uses_its_deployment() {
        assert_eq!(
            resolve_program(&devnet(), None).unwrap().to_string(),
            DEVNET_PROGRAM
        );
    }

    #[test]
    fn mainnet_has_no_deployment_yet() {
        assert_eq!(
            refusal(&mainnet(), None),
            "Shorlock is not deployed on mainnet yet"
        );
    }

    #[test]
    fn any_other_cluster_needs_an_explicit_program() {
        assert_eq!(
            refusal(&localnet(), None),
            "no Shorlock deployment is known for this cluster (genesis hash 8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR); pass --program-id or set SHORLOCK_PROGRAM_ID to the program's address, for example on a local validator"
        );
    }

    #[test]
    fn a_deployments_program_id_is_refused_on_every_other_cluster() {
        let devnet_program = Address::from_str_const(DEVNET_PROGRAM);
        assert_eq!(
            refusal(&localnet(), Some(devnet_program)),
            "ShoriTPJzhFjmoomXvYHbu81aRrfki4NHGr8MHHNgLe is Shorlock's devnet deployment and cannot be used on this cluster (genesis hash 8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR): a program ID shared by two clusters would let approvals signed on one be replayed on the other"
        );
        assert!(refusal(&mainnet(), Some(devnet_program)).starts_with(
            "ShoriTPJzhFjmoomXvYHbu81aRrfki4NHGr8MHHNgLe is Shorlock's devnet deployment and cannot be used on this cluster (genesis hash 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d)"
        ));
        assert_eq!(
            resolve_program(&devnet(), Some(devnet_program)).unwrap(),
            devnet_program
        );
    }

    #[test]
    fn an_explicit_program_is_used_otherwise() {
        for cluster in [localnet(), mainnet(), devnet()] {
            assert_eq!(
                resolve_program(&cluster, Some(OWN_PROGRAM)).unwrap(),
                OWN_PROGRAM
            );
        }
    }
}
