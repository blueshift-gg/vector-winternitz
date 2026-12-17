//! The SDK of the Winternitz verifier for Vector accounts.
//!
//! A key signs once, so every advance names the key after it. The identity
//! is the SHA-256 of the key, and the update the SHA-256 of the next key. A
//! signature is over the SHA-256 of `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use pinocchio::error::ProgramError;
use solana_address::declare_id;
#[cfg(feature = "client")]
use {
    solana_nostd_sha256::hash,
    vector_signer::{signed_hash, SignError, VectorSigner},
};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-winternitz");
// A placeholder until the program has its deployment key.
declare_id!("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

/// Length of a public key.
pub const PUBLIC_KEY_LEN: usize = 41;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 849;

/// What an update writes: the whole identity, the hash of the next key.
pub const MUTABLE_LEN: u16 = 32;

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

/// The signer of `key`, for everything in `vector-signer`. `next_key` is the
/// key that signs after it. The account is that of `key`: for a later key,
/// give it the account's address with `with_address`.
///
/// `sign` is the key's, of the 32-byte digest it is given. Use one that
/// records the key as used before it returns, such as `solana_winternitz`'s
/// `SigningKey`. The signature spends the key even if the transaction never
/// lands: send the same one again, and never sign another message with that
/// key.
#[cfg(feature = "client")]
pub fn signer<'a>(
    key: &[u8; PUBLIC_KEY_LEN],
    next_key: &[u8; PUBLIC_KEY_LEN],
    mut sign: impl FnMut(&[u8; 32]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    let key = *key;
    VectorSigner::new(
        ID,
        &hash(&key),
        PUBLIC_KEY_LEN + SIGNATURE_LEN,
        move |digest| Ok([&key[..], &sign(&signed_hash(digest))?[..]].concat()),
    )
    .with_mutable_len(MUTABLE_LEN)
    .with_update(hash(next_key).to_vec())
}

/// Check that the key the identity commits to signed `digest`, and that the
/// next key is another. Vector's `Advance`, right after it, checks that the
/// digest is the transaction, and stores `next` as the identity.
#[allow(dead_code)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaInstruction),
    codama(account(
        name = "vector",
        docs = "The vector account, which stores the identity"
    )),
    codama(account(
        name = "digest",
        docs = "The digest, as an address: no account is there"
    ))
)]
struct Verify {
    /// Length of `next`: 32.
    update_len: u16,
    /// The SHA-256 of the next key.
    next: [u8; 32],
    /// The key the identity commits to.
    key: [u8; 41],
    signature: [u8; 849],
}
const _: () =
    assert!(size_of::<Verify>() == 2 + MUTABLE_LEN as usize + PUBLIC_KEY_LEN + SIGNATURE_LEN);
