//! The DKKW25 Winternitz verifier for Vector accounts.
//!
//! A key signs once, so every `Advance` replaces it (see
//! [`vector_interface`]). The identity is the SHA-256 of the key:
//!
//! ```text
//! Verify:  data key (41) || signature (849)
//!          accounts vector, digest, instructions sysvar
//! ```
//!
//! `Verify` checks that the key is the one the identity commits to, and the
//! signature with it, over the SHA-256 of `"vector:" || digest`. `next` is
//! the SHA-256 of the key after it, which the `Advance` stores. The digest
//! covers it, so only the key's owner picks it. It writes nothing.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_nostd_sha256::hash;
use solana_winternitz::{Signature, VerifyingKey};
use vector_interface::{signed, Entry};

pinocchio::program_entrypoint_with_r2!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use vector_winternitz::ID;
use vector_winternitz::{WinternitzError, PUBLIC_KEY_LEN, SIGNATURE_LEN};

// The lengths clients build with are the keys' own.
const _: () = assert!(PUBLIC_KEY_LEN == solana_winternitz::PUBLIC_KEY_LEN);
const _: () = assert!(SIGNATURE_LEN == size_of::<Signature>());

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_interface::verify(program_id, accounts, instruction_data, verify)
}

/// Check that the key `identity` commits to signed `entry`'s digest, and that
/// its `next` commits to another.
pub fn verify(identity: &[u8], entry: Entry) -> ProgramResult {
    let identity: &[u8; 32] = identity
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    // The key changes at every signature: its one account is the
    // instructions sysvar, to read the next identity from the `Advance`.
    let [sysvar] = entry.accounts else {
        return Err(ProgramError::InvalidArgument);
    };
    let Some(next) = vector_interface::next(sysvar)? else {
        return Err(ProgramError::InvalidArgument);
    };
    let (key, signature) = entry
        .signature
        .split_first_chunk::<PUBLIC_KEY_LEN>()
        .ok_or(ProgramError::InvalidInstructionData)?;
    // Read in place: a signature is too big for the stack.
    let signature =
        Signature::ref_from_bytes(signature).map_err(|_| ProgramError::InvalidInstructionData)?;
    // The data is not signed: a key that is not the identity's is a
    // signature that does not check.
    if hash(key) != *identity {
        return Err(ProgramError::MissingRequiredSignature);
    }
    // The same key again would sign a second time.
    if &next == identity {
        return Err(WinternitzError::KeyReused.into());
    }
    VerifyingKey::ref_from_bytes(key)
        .map_err(|_| ProgramError::InvalidInstructionData)?
        .verify(&hash(&signed(entry.digest)), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)
}
