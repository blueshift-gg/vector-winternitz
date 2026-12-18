//! The SDK of the Winternitz verifier for Vector accounts.
//!
//! A key signs once, so every advance names the key after it. The identity
//! is the SHA-256 of the key, and all of it is the state: the next state is
//! the SHA-256 of the next key. A
//! signature is over the SHA-256 of `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use pinocchio::error::ProgramError;
use solana_address::declare_id;
#[cfg(feature = "client")]
use {
    solana_address::Address,
    solana_nostd_sha256::hash,
    vector_signer::{signed_hash, SignError},
};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-winternitz");
// A placeholder until the program has its deployment key.
declare_id!("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

/// Length of a public key.
pub const PUBLIC_KEY_LEN: usize = 41;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 849;

/// The length of the state: the whole identity, the hash of the key.
pub const STATE_LEN: u16 = 32;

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
    KeyReused = 0x100,
}

impl From<WinternitzError> for ProgramError {
    fn from(error: WinternitzError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

/// A Winternitz public key, for everything in `vector-signer`. It signs
/// once, so each signature names the key after it:
/// `account.at(nonce, NextKey(next))`. The account keeps the address of its
/// first key: `Account::from_address(address, Winternitz::new(next))`.
///
/// Its private key signs the 32-byte message. Use one that records the key as
/// used before it returns, such as `solana_winternitz`'s `SigningKey`. The
/// signature spends the key even if the transaction never lands: send the
/// same one again, and never sign another message with that key.
#[cfg(feature = "client")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Winternitz {
    public_key: [u8; PUBLIC_KEY_LEN],
}

#[cfg(feature = "client")]
impl Winternitz {
    /// The key of `public_key`.
    pub fn new(public_key: [u8; PUBLIC_KEY_LEN]) -> Self {
        Self { public_key }
    }
}

/// The public key that signs after the one that signs now.
#[cfg(feature = "client")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextKey(pub [u8; PUBLIC_KEY_LEN]);

#[cfg(feature = "client")]
impl vector_signer::Key for Winternitz {
    type Update = NextKey;

    fn verifier(&self) -> Address {
        ID
    }

    fn identity(&self) -> Vec<u8> {
        hash(&self.public_key).to_vec()
    }

    fn state_len(&self) -> u16 {
        STATE_LEN
    }

    /// Its verifier refuses the key itself as the next (`KeyReused`).
    fn update(&self, next: &NextKey) -> Result<Vec<u8>, vector_signer::SignError> {
        if next.0 == self.public_key {
            return Err("the next key is this key: a Winternitz key signs once".into());
        }
        Ok(hash(&next.0).to_vec())
    }

    /// The key, then the signature.
    fn signature_len(&self) -> usize {
        PUBLIC_KEY_LEN + SIGNATURE_LEN
    }

    fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
        signed_hash(digest).to_vec()
    }

    fn encode(&self, _: &[u8], signature: Vec<u8>) -> Result<Vec<u8>, SignError> {
        Ok([&self.public_key[..], &signature].concat())
    }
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
    /// The number of updates: 1.
    update_count: u8,
    /// Where the update starts in the state: 0.
    #[cfg_attr(feature = "idl", codama(type = number(u16)))]
    offset: [u8; 2],
    /// The update's length: 32, the whole state.
    #[cfg_attr(feature = "idl", codama(type = number(u16)))]
    length: [u8; 2],
    /// The SHA-256 of the next key.
    next: [u8; 32],
    /// The key the identity commits to.
    key: [u8; 41],
    signature: [u8; 849],
}
const _: () =
    assert!(size_of::<Verify>() == 1 + 2 + 2 + STATE_LEN as usize + PUBLIC_KEY_LEN + SIGNATURE_LEN);
