use crate::{errors, ix, rpc::Rpc};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use solana_address::Address;
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::{legacy::Message, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use std::{
    fmt, thread,
    time::{Duration, Instant},
};

/// The largest legacy transaction a validator accepts, in bytes.
pub const LEGACY_SIZE_LIMIT: usize = 1232;
/// Compute units requested for `InitializeVault` and `Withdraw`.
pub const CU_VAULT: u32 = 300_000;
/// Compute units requested for a deposit: an idempotent ATA create and a transfer.
pub const CU_DEPOSIT: u32 = 100_000;
const POLL_INTERVAL: Duration = Duration::from_millis(1_000);
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_ATTEMPTS: usize = 4;

pub struct TxConfig {
    pub compute_unit_limit: Option<u32>,
    /// Priority fee in micro-lamports per compute unit.
    pub priority_fee: Option<u64>,
    /// Simulate before sending, and stop with the program's error and logs if it fails.
    pub simulate: bool,
    /// The Shorlock program on this cluster, so failures name its errors.
    pub shorlock: Address,
}

impl TxConfig {
    fn budget_instructions(&self) -> Vec<Instruction> {
        self.compute_unit_limit
            .map(ix::set_compute_unit_limit)
            .into_iter()
            .chain(self.priority_fee.map(ix::set_compute_unit_price))
            .collect()
    }
}

/// Simulation rejected the transaction; `description` names the program's error.
#[derive(Debug)]
pub struct SimulationFailed {
    pub description: String,
    pub logs: Vec<String>,
}

impl fmt::Display for SimulationFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rejected: {}", self.description)?;
        if !self.logs.is_empty() {
            write!(f, "\nprogram logs:")?;
            for line in &self.logs {
                write!(f, "\n  {line}")?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for SimulationFailed {}

/// Compiles and signs a legacy transaction paid and signed by `payer`.
pub fn build(
    payer: &Keypair,
    instructions: &[Instruction],
    blockhash: Hash,
) -> Result<VersionedTransaction> {
    let message = Message::new_with_blockhash(instructions, Some(&payer.pubkey()), &blockhash);
    VersionedTransaction::try_new(VersionedMessage::Legacy(message), &[payer])
        .map_err(|error| anyhow!("signing failed: {error}"))
}

/// Serializes a transaction, enforcing the legacy size limit.
pub fn serialize(transaction: &VersionedTransaction) -> Result<Vec<u8>> {
    let bytes = wincode::serialize(transaction)
        .map_err(|error| anyhow!("cannot serialize transaction: {error:?}"))?;
    if bytes.len() > LEGACY_SIZE_LIMIT {
        bail!(
            "transaction is {} bytes, the limit is {LEGACY_SIZE_LIMIT}",
            bytes.len()
        );
    }
    Ok(bytes)
}

/// Builds, signs, simulates, sends and confirms `instructions`, with a fresh blockhash
/// on each retry. Returns the transaction signature.
pub fn submit(
    rpc: &Rpc,
    payer: &Keypair,
    instructions: &[Instruction],
    config: &TxConfig,
) -> Result<String> {
    let mut all = config.budget_instructions();
    all.extend_from_slice(instructions);
    let mut previous: Option<String> = None;
    for attempt in 1..=MAX_ATTEMPTS {
        // An earlier attempt can still land right as its blockhash expires.
        if let Some(signature) = &previous {
            if let Some(status) = rpc
                .signature_status(signature)
                .with_context(|| may_have_landed(signature))?
            {
                if let Some(err) = status.err {
                    bail!(
                        "transaction {signature} failed: {}",
                        errors::describe(&err, &all, &config.shorlock)
                    );
                }
                if status.is_confirmed() {
                    return Ok(signature.clone());
                }
            }
        }
        let blockhash = rpc.latest_blockhash()?;
        let bytes = serialize(&build(payer, &all, blockhash)?)?;
        let encoded = STANDARD.encode(&bytes);
        if config.simulate {
            let simulation = rpc.simulate(&encoded)?;
            if let Some(err) = simulation.err {
                return Err(SimulationFailed {
                    description: errors::describe(&err, &all, &config.shorlock),
                    logs: simulation.logs.unwrap_or_default(),
                }
                .into());
            }
            eprintln!(
                "simulated: {} compute units, {} bytes",
                simulation
                    .units_consumed
                    .map_or_else(|| "?".to_owned(), |units| units.to_string()),
                bytes.len()
            );
        }
        let signature = rpc.send(&encoded)?;
        let started = Instant::now();
        while started.elapsed() < CONFIRM_TIMEOUT {
            thread::sleep(POLL_INTERVAL);
            match rpc
                .signature_status(&signature)
                .with_context(|| may_have_landed(&signature))?
            {
                Some(status) => {
                    if let Some(err) = status.err {
                        bail!(
                            "transaction {signature} failed: {}",
                            errors::describe(&err, &all, &config.shorlock)
                        );
                    }
                    if status.is_confirmed() {
                        return Ok(signature);
                    }
                }
                None if !rpc
                    .is_blockhash_valid(&blockhash)
                    .with_context(|| may_have_landed(&signature))? =>
                {
                    break
                }
                None => {}
            }
        }
        eprintln!(
            "not confirmed before its blockhash expired (attempt {attempt}/{MAX_ATTEMPTS}), retrying"
        );
        previous = Some(signature);
    }
    bail!("transaction not confirmed after {MAX_ATTEMPTS} attempts")
}

/// Context for an RPC failure after a transaction went out, when it may already
/// have landed and sending it again could repeat it.
fn may_have_landed(signature: &str) -> String {
    format!(
        "transaction {signature} was sent but its status could not be read, so it may have landed; \
         check it with `solana confirm {signature}` before running this again"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use shorlock_interface::{Withdrawal, DEVNET_PROGRAM_ID, SIGNATURE_LEN, TOKEN_PROGRAM_ID};

    const SHORLOCK: Address = Address::new_from_array(DEVNET_PROGRAM_ID);

    fn withdraw_instructions(payer: &Address) -> Vec<Instruction> {
        let mint = Address::new_from_array([3; 32]);
        let recipient = Address::new_from_array([6; 32]);
        let vault = Address::new_from_array([1; 32]);
        let destination = ix::associated_token_address(&recipient, &mint, &ix::TOKEN_PROGRAM);
        let withdrawal = Withdrawal {
            program_id: SHORLOCK.to_bytes(),
            vault: vault.to_bytes(),
            token_program: TOKEN_PROGRAM_ID,
            mint: mint.to_bytes(),
            source: ix::associated_token_address(&vault, &mint, &ix::TOKEN_PROGRAM).to_bytes(),
            destination: destination.to_bytes(),
            recipient: recipient.to_bytes(),
            amount: u64::MAX,
            decimals: 6,
            counter: u64::MAX,
            expiry_slot: u64::MAX,
        };
        vec![
            ix::create_associated_token_account_idempotent(
                payer,
                &recipient,
                &mint,
                &ix::TOKEN_PROGRAM,
            ),
            ix::withdraw(&withdrawal, &[0xff; SIGNATURE_LEN]),
        ]
    }

    fn size(config: &TxConfig) -> usize {
        let payer = Keypair::new();
        let mut all = config.budget_instructions();
        all.extend(withdraw_instructions(&payer.pubkey()));
        let transaction = build(&payer, &all, Hash::new_from_array([1; 32])).unwrap();
        serialize(&transaction).unwrap().len()
    }

    #[test]
    fn withdrawal_fits_one_legacy_transaction() {
        let plain = size(&TxConfig {
            compute_unit_limit: Some(CU_VAULT),
            priority_fee: None,
            simulate: true,
            shorlock: SHORLOCK,
        });
        let with_fee = size(&TxConfig {
            compute_unit_limit: Some(CU_VAULT),
            priority_fee: Some(u64::MAX),
            simulate: true,
            shorlock: SHORLOCK,
        });
        println!("withdraw transaction: {plain} bytes, {with_fee} with a priority fee (limit {LEGACY_SIZE_LIMIT})");
        assert!(plain <= LEGACY_SIZE_LIMIT);
        assert!(with_fee <= LEGACY_SIZE_LIMIT);
    }

    #[test]
    fn create_fits_one_legacy_transaction() {
        let payer = Keypair::new();
        let mut all = TxConfig {
            compute_unit_limit: Some(CU_VAULT),
            priority_fee: Some(u64::MAX),
            simulate: true,
            shorlock: SHORLOCK,
        }
        .budget_instructions();
        all.push(ix::initialize_vault(
            &SHORLOCK,
            &payer.pubkey(),
            &Address::new_from_array([1; 32]),
            &[2; 32],
            &[3; shorlock_interface::PUBLIC_KEY_LEN],
        ));
        let transaction = build(&payer, &all, Hash::new_from_array([1; 32])).unwrap();
        let size = serialize(&transaction).unwrap().len();
        println!(
            "create transaction with a priority fee: {size} bytes (limit {LEGACY_SIZE_LIMIT})"
        );
        assert!(size <= LEGACY_SIZE_LIMIT);
    }

    #[test]
    fn serialize_rejects_oversized() {
        let payer = Keypair::new();
        let mut all = withdraw_instructions(&payer.pubkey());
        all.push(Instruction {
            program_id: ix::SYSTEM_PROGRAM,
            accounts: Vec::new(),
            data: vec![0; 200],
        });
        let transaction = build(&payer, &all, Hash::new_from_array([1; 32])).unwrap();
        assert!(serialize(&transaction).is_err());
    }

    #[test]
    fn budget_instructions_come_first_and_only_when_asked() {
        assert!(TxConfig {
            compute_unit_limit: None,
            priority_fee: None,
            simulate: true,
            shorlock: SHORLOCK,
        }
        .budget_instructions()
        .is_empty());
        let both = TxConfig {
            compute_unit_limit: Some(CU_VAULT),
            priority_fee: Some(7),
            simulate: true,
            shorlock: SHORLOCK,
        }
        .budget_instructions();
        assert_eq!(both.len(), 2);
        assert_eq!(both[0].data[0], 2);
        assert_eq!(both[1].data[0], 3);
    }
}
