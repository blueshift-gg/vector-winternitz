//! The DKKW25 Winternitz verifier for Vector accounts.
//!
//! A key signs once, so every `Advance` replaces it: the identity is the
//! key that signs next, and the entry's next key takes its place. What is
//! signed is the SHA-256 of `"vector:" || message`.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_nostd_sha256::hash;
use solana_vector_verifier::{signed, Entry};
use solana_winternitz::{Signature, VerifyingKey, PUBLIC_KEY_LEN};

pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use solana_vector_winternitz_sdk::ID;
use solana_vector_winternitz_sdk::{WinternitzError, IDENTITY_LEN, SIGNATURE_LEN};

// The lengths clients build with are the keys' own.
const _: () = assert!(IDENTITY_LEN == PUBLIC_KEY_LEN);
const _: () = assert!(SIGNATURE_LEN == size_of::<Signature>());

/// `Verify`, the program's one instruction: see [`solana_vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    solana_vector_verifier::verify(accounts, instruction_data, verify)
}

/// Check that the key `identity` signed `entry`'s message, and that the next
/// key is another: the same key again would sign a second time.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // Both are read in place: a signature is too big for the stack.
    let key =
        VerifyingKey::ref_from_bytes(identity).map_err(|_| ProgramError::InvalidAccountData)?;
    let signature = Signature::ref_from_bytes(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    key.verify(&hash(&signed(entry.message)), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)?;
    match entry.next_key {
        Some(next_key) if next_key != identity => Ok(()),
        Some(_) => Err(WinternitzError::KeyReused.into()),
        // The key signs once: it is always replaced.
        None => Err(ProgramError::InvalidInstructionData),
    }
}
