use pinocchio::error::ProgramError;
use shorlock_interface::VaultError;

/// Converts one of the vault's errors into the custom program error it is returned as.
pub fn fail(error: VaultError) -> ProgramError {
    ProgramError::Custom(error as u32)
}
