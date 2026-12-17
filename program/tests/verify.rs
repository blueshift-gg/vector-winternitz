//! Winternitz: every advance replaces the key that signed it, no key signs
//! twice, and a copied `Verify` hands nothing over.

use mollusk_svm::{
    result::{types::TransactionProgramResult, Check},
    Mollusk,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_nostd_sha256::hash;
use solana_program_error::ProgramError;
use solana_winternitz::hazmat;
use vector_signer::{
    create_withdraw_instruction, execute, find_vector_pda, signed_hash, Options, VectorAccount,
};
use vector_testing::{
    account_len, build_vector_account, load_vector, process_transaction, unsigned,
    with_mutable_len, Key, NONCE,
};
use vector_winternitz::{
    signer, WinternitzError, ID as WINTERNITZ, MUTABLE_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN,
};

/// Vector and this verifier, as built.
fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&WINTERNITZ, "../target/deploy/vector_winternitz_program");
    load_vector(&mut mollusk);
    mollusk
}

/// Fills with a fixed stream: these keys are for tests only.
fn fill(
    state: &mut u64,
) -> impl FnMut(&mut [u8]) -> Result<(), solana_winternitz::SigningError> + '_ {
    move |bytes| {
        for byte in bytes {
            *state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (*state >> 56) as u8;
        }
        Ok(())
    }
}

/// `count` keys, from the stream at `seed`.
fn keys<const N: usize>(seed: &mut u64) -> [(hazmat::SecretKey, [u8; PUBLIC_KEY_LEN]); N] {
    [(); N].map(|()| {
        let key = hazmat::SecretKey::generate(fill(seed)).unwrap();
        let public = key.verifying_key().to_bytes();
        (key, public)
    })
}

/// The vector account of `first`, at `nonce`, holding the SHA-256 of
/// `key`, and its address.
fn vector(
    first: &[u8; PUBLIC_KEY_LEN],
    key: &[u8; PUBLIC_KEY_LEN],
    nonce: [u8; 32],
    extra: u64,
) -> (Address, Account) {
    let identity = hash(first);
    let rent = mollusk()
        .sysvars
        .rent
        .minimum_balance(account_len(&identity));
    let account = build_vector_account(nonce, &WINTERNITZ, &identity, rent + extra, &hash(key));
    let account = with_mutable_len(account, MUTABLE_LEN);
    (find_vector_pda(&WINTERNITZ, &identity).0, account)
}

/// The advance of the account of `first`, at `nonce`, running `instructions`,
/// that `key` (`public`) signs naming `next_key`, and its digest.
fn advance(
    first: &[u8; PUBLIC_KEY_LEN],
    (key, public): (&hazmat::SecretKey, &[u8; PUBLIC_KEY_LEN]),
    seed: &mut u64,
    next_key: &[u8; PUBLIC_KEY_LEN],
    nonce: [u8; 32],
    instructions: &[Instruction],
) -> (Vec<Instruction>, [u8; 32]) {
    let prepared = unsigned(
        &WINTERNITZ,
        &hash(first),
        PUBLIC_KEY_LEN + SIGNATURE_LEN,
        &hash(next_key),
        nonce,
        instructions,
    );
    let digest = prepared.digest;
    let signature = key.sign_at(0, &signed_hash(&digest), fill(seed)).unwrap();
    let data = [&public[..], signature.as_bytes()].concat();
    (prepared.finish(&[data]).unwrap(), digest)
}

/// The scenarios every scheme shares, with a key that signs once.
fn with_key(run: impl FnOnce(Key)) {
    let mut seed = 11;
    let [(key, public), (_, next)] = keys(&mut seed);
    run(Key {
        name: "winternitz",
        signer: signer(&public, &next, |digest| {
            Ok(key.sign_at(0, digest, fill(&mut seed))?.to_bytes())
        }),
        mollusk,
    });
}

#[test]
fn initialize() {
    with_key(|key| key.initialize());
}

#[test]
fn advance_empty() {
    with_key(|key| key.advance_empty());
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    with_key(|key| key.round_trip_spl());
}

#[test]
fn close_via_advance() {
    with_key(|key| key.close_via_advance());
}

#[test]
fn withdraw_via_advance() {
    with_key(|key| key.withdraw_via_advance());
}

#[test]
fn refusals() {
    with_key(|key| key.refusals());
}

/// Anyone can copy a broadcast transaction and name a next key of their
/// own: the digest covers it, so the `Advance` refuses it. Its `Verify`
/// alone writes nothing. The owner's transaction then lands.
#[test]
fn a_copied_verify_hands_nothing_over() {
    let mollusk = mollusk();
    let mut seed = 3;
    let [(key, first), (_, next_key), (_, thief_key)] = keys(&mut seed);
    let accounts = [vector(&first, &first, NONCE, 0)];
    let (owners, _) = advance(&first, (&key, &first), &mut seed, &next_key, NONCE, &[]);

    let mut copied = owners.clone();
    copied[0].data[2..34].copy_from_slice(&hash(&thief_key));
    let result = process_transaction(&mollusk, &copied, &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
    let result = process_transaction(&mollusk, &copied[..1], &accounts, &[Check::success()]);
    assert_eq!(result.resulting_accounts, accounts);

    let result = process_transaction(&mollusk, &owners, &accounts, &[Check::success()]);
    assert_eq!(
        result.resulting_accounts[0].1.data[VectorAccount::HEADER_LEN..],
        hash(&next_key)
    );
}

/// The key in the data is not signed: one the identity does not commit to is
/// refused, even with its own signature.
#[test]
fn verify_refuses_a_key_the_identity_does_not_commit_to() {
    let mollusk = mollusk();
    let mut seed = 4;
    let [(_, first), (other, other_key), (_, next_key)] = keys(&mut seed);
    let accounts = [vector(&first, &first, NONCE, 0)];
    let (transaction, _) = advance(
        &first,
        (&other, &other_key),
        &mut seed,
        &next_key,
        NONCE,
        &[],
    );
    let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature)
    );
}

/// The next key cannot be the key that signs: it would sign again.
#[test]
fn a_key_signs_once() {
    let mollusk = mollusk();
    let mut seed = 1;
    let [(key, first)] = keys(&mut seed);
    let accounts = [vector(&first, &first, NONCE, 0)];
    let (again, _) = advance(&first, (&key, &first), &mut seed, &first, NONCE, &[]);
    let result = process_transaction(&mollusk, &again, &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, WinternitzError::KeyReused.into())
    );
}

/// Known limitation: the program only checks that the next key differs from
/// the current one, so A -> B -> A is accepted and A signs again. The signer
/// must never rotate back to a key it has used.
#[test]
fn rotating_back_to_an_old_key_is_accepted_and_the_signer_must_prevent_it() {
    let mollusk = mollusk();
    let mut seed = 5;
    let [(a, a_key), (b, b_key)] = keys(&mut seed);
    let mut accounts = vec![vector(&a_key, &a_key, NONCE, 0)];
    let mut nonce = NONCE;
    for (key, next) in [
        ((&a, &a_key), &b_key),
        ((&b, &b_key), &a_key),
        ((&a, &a_key), &b_key),
    ] {
        let (transaction, digest) = advance(&a_key, key, &mut seed, next, nonce, &[]);
        accounts = process_transaction(&mollusk, &transaction, &accounts, &[Check::success()])
            .resulting_accounts;
        nonce = digest;
    }
}

/// A key or signature a byte longer or shorter is refused.
#[test]
fn wrong_length_key_or_signature_is_refused() {
    let mollusk = mollusk();
    let mut seed = 6;
    let [(key, first), (_, next_key)] = keys(&mut seed);
    let accounts = [vector(&first, &first, NONCE, 0)];
    let (transaction, _) = advance(&first, (&key, &first), &mut seed, &next_key, NONCE, &[]);
    for edit in 0..4 {
        let mut invalid = transaction[0].clone();
        match edit {
            // After the update's length and the update.
            0 => drop(invalid.data.remove(34 + PUBLIC_KEY_LEN - 1)),
            1 => invalid.data.insert(34 + PUBLIC_KEY_LEN, 0),
            2 => drop(invalid.data.pop()),
            _ => invalid.data.push(0),
        }
        let result = process_transaction(&mollusk, [&invalid, &transaction[1]], &accounts, &[]);
        assert!(matches!(
            result.program_result,
            TransactionProgramResult::Failure(0, _)
        ));
        assert_eq!(result.resulting_accounts, accounts);
    }
}

/// What a client runs: the SDK's signer, through `execute`. The second key
/// signs at the nonce the first leaves, before the first has landed.
#[test]
fn the_sdk_signers_spend_one_after_the_other() {
    let mollusk = mollusk();
    let mut seed = 7;
    let [(one, first), (two, second), (_, third)] = keys(&mut seed);
    let mut randomness = [1, 2];
    let [r1, r2] = &mut randomness;
    let vector = find_vector_pda(&WINTERNITZ, &hash(&first)).0;
    let mut signers = [
        signer(&first, &second, |digest| {
            Ok(one.sign_at(0, digest, fill(r1))?.to_bytes())
        }),
        signer(&second, &third, |digest| {
            Ok(two.sign_at(0, digest, fill(r2))?.to_bytes())
        })
        .with_address(vector),
    ];
    let (receiver, payer) = (Address::new_unique(), Address::new_unique());
    let withdraw = [create_withdraw_instruction(&vector, &receiver, 1_000_000)];
    let mut nonce = NONCE;
    let mut runs = vec![];
    for signer in &mut signers {
        let run = execute(
            &mut [signer.at(nonce)],
            &payer,
            &withdraw,
            &Options::default(),
        )
        .unwrap();
        nonce = run.next_nonce;
        runs.push(run);
    }

    let mut accounts = vec![
        self::vector(&first, &first, NONCE, 5_000_000),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    for (run, next) in runs.into_iter().zip([second, third]) {
        let advanced =
            build_vector_account(run.next_nonce, &WINTERNITZ, &hash(&first), 0, &hash(&next));
        let expected = with_mutable_len(advanced, MUTABLE_LEN).data;
        accounts = process_transaction(
            &mollusk,
            &run.instructions,
            &accounts,
            &[
                Check::success(),
                Check::account(&vector).data(&expected).build(),
            ],
        )
        .resulting_accounts;
    }
    assert_eq!(accounts[1].1.lamports, 3_000_000);
}

/// The signature binds the withdrawal: to someone else, it is refused.
#[test]
fn signature_binds_withdrawal() {
    let mollusk = mollusk();
    let mut seed = 9;
    let [(key, first), (_, next_key)] = keys(&mut seed);
    let (vector, account) = vector(&first, &first, NONCE, 5_000_000);
    let (receiver, other) = (Address::new_unique(), Address::new_unique());
    let withdraw = create_withdraw_instruction(&vector, &receiver, 5_000_000);
    let (transaction, _) = advance(
        &first,
        (&key, &first),
        &mut seed,
        &next_key,
        NONCE,
        &[withdraw],
    );
    let accounts = [
        (vector, account),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
        (other, Account::new(1_000_000, 0, &Address::default())),
    ];
    let mut changed = transaction.clone();
    for meta in &mut changed[2].accounts {
        if meta.pubkey == receiver {
            meta.pubkey = other;
        }
    }
    let result = process_transaction(&mollusk, &changed, &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
    let result = process_transaction(&mollusk, &transaction, &accounts, &[Check::success()]);
    println!(
        "winternitz advance + withdraw: {} CUs",
        result.compute_units_consumed
    );
}
