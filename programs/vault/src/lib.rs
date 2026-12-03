//! Shorlock vault: a Solana token vault whose withdrawals need a Falcon-512 signature.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod error;
mod hash;
mod processor;
mod token;

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use shorlock_interface::Instruction;

#[cfg(target_os = "solana")]
pinocchio::program_entrypoint!(process_instruction);
#[cfg(target_os = "solana")]
pinocchio::default_allocator!();
#[cfg(target_os = "solana")]
pinocchio::nostd_panic_handler!();

/// Dispatches one instruction.
///
/// The program has no built-in address. It derives vaults from, owns accounts as,
/// and checks approvals against the address it is deployed at, so each cluster
/// runs the same executable under its own program ID and an approval for one
/// deployment never verifies at another.
#[inline(never)]
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    match Instruction::parse(data).ok_or(ProgramError::InvalidInstructionData)? {
        Instruction::InitializeVault { domain, public_key } => {
            processor::initialize_vault(program_id, accounts, domain, public_key)
        }
        Instruction::Withdraw {
            amount,
            expiry_slot,
            signature,
        } => processor::withdraw(program_id, accounts, amount, expiry_slot, signature),
    }
}
