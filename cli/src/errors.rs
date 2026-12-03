use crate::{
    ix::{
        ASSOCIATED_TOKEN_PROGRAM, COMPUTE_BUDGET_PROGRAM, PROGRAM_ID, SYSTEM_PROGRAM,
        TOKEN_2022_PROGRAM, TOKEN_PROGRAM,
    },
    token::is_token_program,
};
use serde_json::Value;
use shorlock_interface::{VaultError, INITIALIZE_VAULT, WITHDRAW};
use solana_address::Address;
use solana_instruction::Instruction;

/// `TokenError` codes shared by SPL Token and Token-2022, in code order.
const TOKEN_ERRORS: [&str; 20] = [
    "NotRentExempt",
    "InsufficientFunds",
    "InvalidMint",
    "MintMismatch",
    "OwnerMismatch",
    "FixedSupply",
    "AlreadyInUse",
    "InvalidNumberOfProvidedSigners",
    "InvalidNumberOfRequiredSigners",
    "UninitializedState",
    "NativeNotSupported",
    "NonNativeHasBalance",
    "InvalidInstruction",
    "InvalidState",
    "Overflow",
    "AuthorityTypeNotSupported",
    "MintCannotFreeze",
    "AccountFrozen",
    "MintDecimalsMismatch",
    "NonNativeNotSupported",
];

/// `SystemError` codes, in code order.
const SYSTEM_ERRORS: [&str; 9] = [
    "AccountAlreadyInUse",
    "ResultWithNegativeLamports",
    "InvalidProgramId",
    "InvalidAccountDataLength",
    "MaxSeedLengthExceeded",
    "AddressWithSeedMismatch",
    "NonceNoRecentBlockhashes",
    "NonceBlockhashNotExpired",
    "NonceUnexpectedBlockhashValue",
];

/// What each program error means, in the words of the interface README.
pub fn meaning(error: VaultError) -> &'static str {
    match error {
        VaultError::InvalidVault => "not a writable vault account of this program",
        VaultError::InvalidVaultAddress => {
            "the vault address does not commit to this key and domain"
        }
        VaultError::InvalidPublicKey => "not a valid Falcon-512 public key encoding",
        VaultError::UnsupportedTokenProgram => "neither SPL Token nor Token-2022",
        VaultError::InvalidMint => {
            "mint not owned by the token program, not initialized, or malformed"
        }
        VaultError::InvalidSource => {
            "source is not a token account of this mint owned by the vault"
        }
        VaultError::InvalidDestination => "destination is not a token account of this mint",
        VaultError::InvalidAmount => "amount is zero",
        VaultError::ApprovalExpired => "the approval's expiry slot has passed",
        VaultError::InvalidSignature => {
            "the Falcon-512 signature does not match this exact withdrawal"
        }
    }
}

fn named(table: &[&str], kind: &str, code: u32) -> String {
    match usize::try_from(code)
        .ok()
        .and_then(|index| table.get(index))
    {
        Some(name) => format!("{name} ({kind} error {code})"),
        None => format!("{kind} error {code}"),
    }
}

fn program_name(program: &Address) -> String {
    let known = [
        (PROGRAM_ID, "the Shorlock program"),
        (TOKEN_PROGRAM, "the SPL Token program"),
        (TOKEN_2022_PROGRAM, "the Token-2022 program"),
        (
            ASSOCIATED_TOKEN_PROGRAM,
            "the associated token account program",
        ),
        (SYSTEM_PROGRAM, "the system program"),
        (COMPUTE_BUDGET_PROGRAM, "the compute budget program"),
    ];
    known.iter().find(|(id, _)| id == program).map_or_else(
        || format!("program {program}"),
        |(_, name)| (*name).to_owned(),
    )
}

/// A custom code from a Shorlock instruction: ours, or passed through from its CPI.
fn shorlock_error(instruction: &Instruction, code: u32) -> String {
    if let Some(error) = VaultError::from_code(code) {
        return format!(
            "{} (Shorlock error {code}): {}",
            error.name(),
            meaning(error)
        );
    }
    match instruction.data.first() {
        Some(&WITHDRAW) => format!(
            "the token program refused the transfer: {}",
            named(&TOKEN_ERRORS, "token", code)
        ),
        Some(&INITIALIZE_VAULT) => format!(
            "the system program refused to create the vault: {}",
            named(&SYSTEM_ERRORS, "system", code)
        ),
        _ => format!("the Shorlock program failed with custom error {code}"),
    }
}

/// One line saying why a transaction failed, naming Shorlock's own errors.
pub fn describe(err: &Value, instructions: &[Instruction]) -> String {
    let Some(details) = err.get("InstructionError").and_then(Value::as_array) else {
        return format!("transaction error: {err}");
    };
    let (Some(index), Some(detail)) = (details.first().and_then(Value::as_u64), details.get(1))
    else {
        return format!("transaction error: {err}");
    };
    let Some(instruction) = usize::try_from(index)
        .ok()
        .and_then(|index| instructions.get(index))
    else {
        return format!("instruction {index} failed: {detail}");
    };
    let program = &instruction.program_id;
    let custom = detail
        .get("Custom")
        .and_then(Value::as_u64)
        .and_then(|code| u32::try_from(code).ok());
    match custom {
        Some(code) if *program == PROGRAM_ID => shorlock_error(instruction, code),
        Some(code) if is_token_program(program) => format!(
            "{} failed: {}",
            program_name(program),
            named(&TOKEN_ERRORS, "token", code)
        ),
        Some(code) if *program == SYSTEM_PROGRAM => format!(
            "the system program failed: {}",
            named(&SYSTEM_ERRORS, "system", code)
        ),
        Some(code) => format!("{} failed with custom error {code}", program_name(program)),
        None => format!("{} failed: {detail}", program_name(program)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn instruction(program_id: Address, data: Vec<u8>) -> Instruction {
        Instruction {
            program_id,
            accounts: Vec::new(),
            data,
        }
    }

    /// The shape of a `submit` transaction: budget, ATA create, withdraw.
    fn instructions() -> Vec<Instruction> {
        vec![
            instruction(COMPUTE_BUDGET_PROGRAM, vec![2]),
            instruction(ASSOCIATED_TOKEN_PROGRAM, vec![1]),
            instruction(PROGRAM_ID, vec![WITHDRAW]),
            instruction(PROGRAM_ID, vec![INITIALIZE_VAULT]),
            instruction(TOKEN_PROGRAM, vec![12]),
        ]
    }

    fn custom(index: u8, code: u32) -> Value {
        json!({ "InstructionError": [index, { "Custom": code }] })
    }

    #[test]
    fn names_every_vault_error() {
        for (offset, error) in VaultError::ALL.into_iter().enumerate() {
            let code = 6000 + u32::try_from(offset).unwrap();
            assert_eq!(error as u32, code);
            let text = describe(&custom(2, code), &instructions());
            assert!(text.starts_with(error.name()), "{text}");
            assert!(text.contains(meaning(error)), "{text}");
        }
        assert_eq!(
            describe(&custom(2, 6009), &instructions()),
            "InvalidSignature (Shorlock error 6009): the Falcon-512 signature does not match this exact withdrawal"
        );
        assert!(describe(&custom(2, 6008), &instructions()).starts_with("ApprovalExpired"));
    }

    #[test]
    fn names_errors_passed_through_from_cpi() {
        assert_eq!(
            describe(&custom(2, 1), &instructions()),
            "the token program refused the transfer: InsufficientFunds (token error 1)"
        );
        assert_eq!(
            describe(&custom(2, 17), &instructions()),
            "the token program refused the transfer: AccountFrozen (token error 17)"
        );
        assert_eq!(
            describe(&custom(2, 99), &instructions()),
            "the token program refused the transfer: token error 99"
        );
        assert_eq!(
            describe(&custom(3, 0), &instructions()),
            "the system program refused to create the vault: AccountAlreadyInUse (system error 0)"
        );
        assert!(!describe(&custom(2, 1), &instructions()).contains("Shorlock error"));
    }

    #[test]
    fn names_other_programs() {
        assert_eq!(
            describe(&custom(4, 4), &instructions()),
            "the SPL Token program failed: OwnerMismatch (token error 4)"
        );
        assert_eq!(
            describe(&custom(1, 3), &instructions()),
            "the associated token account program failed with custom error 3"
        );
        assert_eq!(
            describe(
                &json!({ "InstructionError": [2, "InvalidInstructionData"] }),
                &instructions()
            ),
            "the Shorlock program failed: \"InvalidInstructionData\""
        );
        assert_eq!(
            describe(&json!("BlockhashNotFound"), &instructions()),
            "transaction error: \"BlockhashNotFound\""
        );
        assert_eq!(
            describe(&custom(9, 1), &instructions()),
            "instruction 9 failed: {\"Custom\":1}"
        );
    }
}
