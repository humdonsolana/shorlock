/// SHA-256 through the runtime syscall on-chain.
#[cfg(target_os = "solana")]
pub struct ProgramSha256;

#[cfg(target_os = "solana")]
impl shorlock_interface::Sha256 for ProgramSha256 {
    fn hashv(parts: &[&[u8]]) -> shorlock_interface::Hash {
        let mut out = [0u8; 32];
        // SAFETY: `parts` is a live slice of `&[u8]` fat pointers, which is the
        // layout the syscall expects, and `out` is a writable 32-byte buffer.
        unsafe {
            pinocchio::syscalls::sol_sha256(
                parts.as_ptr().cast(),
                parts.len() as u64,
                out.as_mut_ptr(),
            );
        }
        out
    }
}

/// Off-chain builds (clippy, docs) hash with the same SHA-256 the clients use.
#[cfg(not(target_os = "solana"))]
pub use shorlock_interface::HostSha256 as ProgramSha256;
