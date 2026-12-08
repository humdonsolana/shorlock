//! The Rust interface must reproduce the independent Python reference byte for byte.
//! Regenerate with `python3 -I tests/reference/shorlock_ref.py --write crates/interface/tests/vectors.json`.

use serde::Deserialize;
use shorlock_interface::{
    encode_initialize_vault, encode_withdraw, key_hash, HostSha256, Instruction, VaultHeader,
    Withdrawal, PREPARED_KEY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN, VAULT_SEED,
};
use solana_address::Address;
use std::str::FromStr;

const ASSOCIATED_TOKEN_PROGRAM: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

#[derive(Deserialize)]
struct Vector {
    label: String,
    program_id: String,
    domain: String,
    public_key: String,
    token_program: String,
    mint: String,
    recipient: String,
    amount: u64,
    decimals: u8,
    counter: u64,
    expiry_slot: u64,
    signature: String,
    key_hash: String,
    vault: String,
    vault_bump: u8,
    source: String,
    destination: String,
    vault_header: String,
    initialize_vault_data: String,
    withdraw_data: String,
    digest: String,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().expect("field length")
}

fn address(text: &str) -> Address {
    Address::from_str(text).expect("base58 address")
}

fn associated_token_address(owner: &Address, token_program: &Address, mint: &Address) -> Address {
    Address::find_program_address(
        &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
        &address(ASSOCIATED_TOKEN_PROGRAM),
    )
    .0
}

fn vectors() -> Vec<Vector> {
    serde_json::from_str(include_str!("vectors.json")).expect("valid vectors.json")
}

#[test]
fn matches_python_reference() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 6);
    for v in &vectors {
        let label = v.label.as_str();
        let program_id = address(&v.program_id);
        let token_program = address(&v.token_program);
        let mint = address(&v.mint);
        let recipient = address(&v.recipient);
        let domain = bytes::<32>(&v.domain);
        let public_key = bytes::<PUBLIC_KEY_LEN>(&v.public_key);
        let signature = bytes::<SIGNATURE_LEN>(&v.signature);

        let key = key_hash::<HostSha256>(&public_key);
        assert_eq!(key, bytes::<32>(&v.key_hash), "{label}: key_hash");

        let (vault, bump) =
            Address::find_program_address(&[VAULT_SEED, &key, &domain], &program_id);
        assert_eq!(vault, address(&v.vault), "{label}: vault");
        assert_eq!(bump, v.vault_bump, "{label}: vault bump");

        let source = associated_token_address(&vault, &token_program, &mint);
        let destination = associated_token_address(&recipient, &token_program, &mint);
        assert_eq!(source, address(&v.source), "{label}: source");
        assert_eq!(destination, address(&v.destination), "{label}: destination");

        let withdrawal = Withdrawal {
            program_id: *program_id.as_array(),
            vault: *vault.as_array(),
            token_program: *token_program.as_array(),
            mint: *mint.as_array(),
            source: *source.as_array(),
            destination: *destination.as_array(),
            recipient: *recipient.as_array(),
            amount: v.amount,
            decimals: v.decimals,
            counter: v.counter,
            expiry_slot: v.expiry_slot,
        };
        assert_eq!(
            withdrawal.digest::<HostSha256>(),
            bytes::<32>(&v.digest),
            "{label}: digest"
        );

        let header = VaultHeader {
            bump,
            counter: v.counter,
            key_hash: key,
            domain,
        };
        assert_eq!(
            header.to_bytes().to_vec(),
            hex(&v.vault_header),
            "{label}: header"
        );
        let mut account = hex(&v.vault_header);
        account.resize(account.len() + PREPARED_KEY_LEN, 0);
        assert_eq!(
            VaultHeader::from_account_data(&account),
            Some(header),
            "{label}: header parse"
        );

        let initialize = encode_initialize_vault(&domain, &public_key);
        assert_eq!(
            initialize,
            hex(&v.initialize_vault_data),
            "{label}: InitializeVault"
        );
        assert_eq!(
            Instruction::parse(&initialize),
            Some(Instruction::InitializeVault {
                domain: &domain,
                public_key: &public_key,
            }),
            "{label}: InitializeVault parse"
        );

        let withdraw = encode_withdraw(v.amount, v.expiry_slot, &signature);
        assert_eq!(withdraw, hex(&v.withdraw_data), "{label}: Withdraw");
        assert_eq!(
            Instruction::parse(&withdraw),
            Some(Instruction::Withdraw {
                amount: v.amount,
                expiry_slot: v.expiry_slot,
                signature: &signature,
            }),
            "{label}: Withdraw parse"
        );
    }
}

#[test]
fn one_key_gets_a_different_vault_in_each_domain_and_deployment() {
    let vectors = vectors();
    let (first, other_domain, other_deployment) = (&vectors[0], &vectors[1], &vectors[2]);
    assert_eq!(first.program_id, other_domain.program_id);
    assert_ne!(first.domain, other_domain.domain);
    assert_ne!(first.program_id, other_deployment.program_id);
    assert_eq!(first.domain, other_deployment.domain);
    for other in [other_domain, other_deployment] {
        assert_eq!(first.public_key, other.public_key);
        assert_ne!(first.vault, other.vault);
        assert_ne!(first.digest, other.digest);
    }
}
