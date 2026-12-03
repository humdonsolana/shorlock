//! Shorlock vault: a Solana token vault whose withdrawals need a Falcon-512 signature.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod error;
mod hash;
mod processor;
mod token;

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use shorlock_interface::{Instruction, ID};

#[cfg(target_os = "solana")]
pinocchio::program_entrypoint!(process_instruction);
#[cfg(target_os = "solana")]
pinocchio::default_allocator!();
#[cfg(target_os = "solana")]
pinocchio::nostd_panic_handler!();

/// Program id.
pub const PROGRAM_ID: Address = Address::new_from_array(ID);

/// Dispatches one instruction.
#[inline(never)]
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if program_id != &PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    match Instruction::parse(data).ok_or(ProgramError::InvalidInstructionData)? {
        Instruction::InitializeVault { domain, public_key } => {
            processor::initialize_vault(accounts, domain, public_key)
        }
        Instruction::Withdraw {
            amount,
            expiry_slot,
            signature,
        } => processor::withdraw(accounts, amount, expiry_slot, signature),
    }
}
