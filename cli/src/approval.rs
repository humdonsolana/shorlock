use crate::rpc::{parse_address, parse_hash};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use shorlock_interface::{Hash, Withdrawal, SIGNATURE_LEN};
use solana_address::Address;
use solana_hash::Hash as SolanaHash;
use std::{fs, path::Path};

pub const APPROVAL_VERSION: u8 = 1;

/// A signed withdrawal, as a self-contained JSON document anyone can submit.
///
/// Every field except `version`, `genesis_hash` and `decimals` is part of the signed digest;
/// `amount` is in base units, as a string so JavaScript readers keep every digit.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub version: u8,
    pub genesis_hash: String,
    pub program: String,
    pub vault: String,
    pub token_program: String,
    pub mint: String,
    pub decimals: u8,
    pub source: String,
    pub destination: String,
    pub recipient: String,
    pub amount: String,
    pub counter: u64,
    pub expiry_slot: u64,
    pub signature: String,
}

/// An approval with every field decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub genesis_hash: Hash,
    pub withdrawal: Withdrawal,
    pub decimals: u8,
    pub signature: [u8; SIGNATURE_LEN],
}

fn text(bytes: &[u8; 32]) -> String {
    Address::new_from_array(*bytes).to_string()
}

fn field(name: &str, value: &str) -> Result<Hash> {
    parse_address(value)
        .map(|address| address.to_bytes())
        .with_context(|| format!("approval field `{name}`"))
}

impl Approval {
    pub fn new(
        genesis_hash: &Hash,
        withdrawal: &Withdrawal,
        decimals: u8,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Self {
        Self {
            version: APPROVAL_VERSION,
            genesis_hash: SolanaHash::new_from_array(*genesis_hash).to_string(),
            program: text(&withdrawal.program_id),
            vault: text(&withdrawal.vault),
            token_program: text(&withdrawal.token_program),
            mint: text(&withdrawal.mint),
            decimals,
            source: text(&withdrawal.source),
            destination: text(&withdrawal.destination),
            recipient: text(&withdrawal.recipient),
            amount: withdrawal.amount.to_string(),
            counter: withdrawal.counter,
            expiry_slot: withdrawal.expiry_slot,
            signature: STANDARD.encode(signature),
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("{} is not a Shorlock approval", path.display()))
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)? + "\n")
    }

    /// Decodes every field. Checks the encoding only: whether the signature is valid is the
    /// program's call.
    pub fn parse(&self) -> Result<Parsed> {
        if self.version != APPROVAL_VERSION {
            bail!(
                "approval version {} is not supported; this client reads version {APPROVAL_VERSION}",
                self.version
            );
        }
        if self.amount.is_empty() || !self.amount.bytes().all(|b| b.is_ascii_digit()) {
            bail!(
                "approval field `amount` must be a whole number of base units, got {:?}",
                self.amount
            );
        }
        let amount = self
            .amount
            .parse()
            .map_err(|_| anyhow!("approval field `amount` does not fit in 64 bits"))?;
        let signature = STANDARD
            .decode(&self.signature)
            .context("approval field `signature` is not base64")?
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                anyhow!(
                    "approval field `signature` is {} bytes, expected {SIGNATURE_LEN}",
                    bytes.len()
                )
            })?;
        Ok(Parsed {
            genesis_hash: parse_hash(&self.genesis_hash)
                .context("approval field `genesis_hash`")?
                .to_bytes(),
            withdrawal: Withdrawal {
                program_id: field("program", &self.program)?,
                vault: field("vault", &self.vault)?,
                token_program: field("token_program", &self.token_program)?,
                mint: field("mint", &self.mint)?,
                source: field("source", &self.source)?,
                destination: field("destination", &self.destination)?,
                recipient: field("recipient", &self.recipient)?,
                amount,
                counter: self.counter,
                expiry_slot: self.expiry_slot,
            },
            decimals: self.decimals,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::{verify, VaultKey};
    use shorlock_interface::{HostSha256, DEVNET_PROGRAM_ID, TOKEN_PROGRAM_ID};

    fn withdrawal() -> Withdrawal {
        Withdrawal {
            program_id: DEVNET_PROGRAM_ID,
            vault: [1; 32],
            token_program: TOKEN_PROGRAM_ID,
            mint: [3; 32],
            source: [4; 32],
            destination: [5; 32],
            recipient: [6; 32],
            amount: u64::MAX,
            counter: 7,
            expiry_slot: 123_456,
        }
    }

    #[test]
    fn round_trips_through_json() {
        let signature = [0x39; SIGNATURE_LEN];
        let approval = Approval::new(&[8; 32], &withdrawal(), 6, &signature);
        let json = approval.to_json().unwrap();
        assert!(
            json.contains("\"amount\": \"18446744073709551615\""),
            "{json}"
        );
        let read: Approval = serde_json::from_str(&json).unwrap();
        assert_eq!(read, approval);
        let parsed = read.parse().unwrap();
        assert_eq!(parsed.withdrawal, withdrawal());
        assert_eq!(parsed.genesis_hash, [8; 32]);
        assert_eq!(parsed.decimals, 6);
        assert_eq!(parsed.signature, signature);
    }

    #[test]
    fn a_tampered_amount_breaks_the_signature() {
        let key = VaultKey::generate().unwrap();
        let signed = withdrawal();
        let signature = key.sign(&signed.digest::<HostSha256>()).unwrap();
        let mut approval = Approval::new(&[8; 32], &signed, 6, &signature);
        let genuine = approval.parse().unwrap();
        assert!(verify(
            key.public_key(),
            &genuine.withdrawal.digest::<HostSha256>(),
            &genuine.signature
        ));
        approval.amount = "1".to_owned();
        let tampered = approval.parse().unwrap();
        assert!(!verify(
            key.public_key(),
            &tampered.withdrawal.digest::<HostSha256>(),
            &tampered.signature
        ));
    }

    #[test]
    fn rejects_malformed_fields() {
        let good = Approval::new(&[8; 32], &withdrawal(), 6, &[0x39; SIGNATURE_LEN]);
        let cases: [fn(&mut Approval); 7] = [
            |a| a.version = 2,
            |a| a.amount = "1.5".to_owned(),
            |a| a.amount = "+1".to_owned(),
            |a| a.amount = "18446744073709551616".to_owned(),
            |a| a.signature = STANDARD.encode([0x39; 665]),
            |a| a.recipient = "not-an-address".to_owned(),
            |a| a.genesis_hash = String::new(),
        ];
        for (index, tamper) in cases.into_iter().enumerate() {
            let mut approval = good.clone();
            tamper(&mut approval);
            assert!(approval.parse().is_err(), "case {index} parsed");
        }
    }
}
