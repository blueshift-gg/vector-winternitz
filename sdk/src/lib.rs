//! The Winternitz verifier for Vector accounts: its address, its lengths and
//! its errors.
//!
//! A key signs once. The identity is the key that signs next, and every
//! advance carries the one after it. A signature is over the SHA-256 of
//! `"vector:" || message`.
#![no_std]

use pinocchio::error::ProgramError;
use solana_address::declare_id;

// A placeholder until the program has its deployment key.
declare_id!("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

/// Length of the identity: the public key that signs next.
pub const IDENTITY_LEN: usize = 41;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 849;

/// The program's own errors, as `ProgramError::Custom(code)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum WinternitzError {
    /// The next key is the key that just signed.
    KeyReused,
}

impl From<WinternitzError> for ProgramError {
    fn from(error: WinternitzError) -> Self {
        ProgramError::Custom(error as u32)
    }
}
