//! The Winternitz verifier for Vector accounts: its address, its lengths and
//! its errors.
//!
//! A key signs once. The identity is the key that signs next, and every
//! advance carries the one after it. A signature is over the SHA-256 of
//! `"vector:" || message`.
#![cfg_attr(not(feature = "client"), no_std)]

use pinocchio::error::ProgramError;
use solana_address::declare_id;
#[cfg(feature = "client")]
use solana_vector_sdk::{signed_hash, SignError, VectorSigner};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-winternitz");
// A placeholder until the program has its deployment key.
declare_id!("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

/// Length of the identity: the public key that signs next.
pub const IDENTITY_LEN: usize = 41;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 849;

/// The program's own errors, as `ProgramError::Custom(code)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "idl", derive(codama::CodamaErrors))]
#[repr(u32)]
pub enum WinternitzError {
    /// The next key is the key that just signed.
    #[cfg_attr(
        feature = "idl",
        codama(error("The next key is the key that just signed"))
    )]
    KeyReused,
}

impl From<WinternitzError> for ProgramError {
    fn from(error: WinternitzError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

/// The signer of the account whose first key was `first_key`, for everything
/// in `solana-vector-sdk`. `next_key` is the key that signs after this one.
///
/// `sign` is the current key's, of the 32-byte digest it is given. Use one
/// that records the key as used before it returns, such as
/// `solana_winternitz`'s `SigningKey`. The signature spends the key even if the
/// transaction never lands: send the same one again, and never sign another
/// message with that key.
#[cfg(feature = "client")]
pub fn signer<'a>(
    first_key: &[u8; IDENTITY_LEN],
    next_key: &[u8; IDENTITY_LEN],
    mut sign: impl FnMut(&[u8; 32]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    VectorSigner {
        next_key: next_key.to_vec(),
        ..VectorSigner::new(ID, first_key, move |message| {
            Ok(sign(&signed_hash(message))?.to_vec())
        })
    }
}

/// The instruction, as the IDL has it: `solana_vector_sdk::execute` builds it.
#[allow(dead_code)]
#[cfg_attr(feature = "idl", derive(codama::CodamaInstructions))]
#[repr(u8)]
enum Instruction {
    /// Check that the account's key signed `message`. Vector's `Advance`, later
    /// in the transaction, checks that the message is that transaction.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "vector", docs = "The vector account, which stores the key")),
        codama(account(
            name = "message",
            docs = "The message, as an address: no account is there"
        ))
    )]
    Verify {
        /// What signs after this, which the account stores.
        next_key: [u8; 41],
        signature: [u8; 849],
    } = 1,
}
const _: () = assert!(size_of::<Instruction>() == 1 + IDENTITY_LEN + SIGNATURE_LEN);
