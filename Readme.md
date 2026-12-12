# Winternitz for Vector

[![mainnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-winternitz/badges/mainnet.json)](https://github.com/blueshift-gg/vector-winternitz/actions/workflows/badges.yml)
[![devnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-winternitz/badges/devnet.json)](https://github.com/blueshift-gg/vector-winternitz/actions/workflows/badges.yml)
[![audit](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-winternitz/badges/audit.json)](https://github.com/blueshift-gg/vector-winternitz/actions/workflows/badges.yml)
[![formal verification](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-winternitz/badges/formal-verification.json)](https://github.com/blueshift-gg/vector-winternitz/actions/workflows/badges.yml)

A [Vector](https://github.com/blueshift-gg/vector) account controlled by one-time keys: post-quantum security from a hash function alone. Each key signs once, and names the next. The account and its address never change. Verified onchain by [`solana-winternitz`](https://github.com/blueshift-gg/solana-winternitz) (DKKW25 target-sum Winternitz with Keccak-256).

> [!WARNING]
> Unaudited, and not deployed. The program ID is a placeholder.

| | |
|---|---|
| Program ID | `9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv` |
| Identity | the 41-byte public key that signs next |
| Signature | 849 bytes |
| Next key | 41 bytes, in every `Verify` |
| The key signs | the SHA-256 of `"vector:" \|\| message` |
| Compute units | 38.3K, with the `Advance` and a withdraw |

## Use it

Generate the next key first, save it, then sign with the current one:

```rust
use solana_vector_sdk::{execute, Options};

let mut signer = solana_vector_winternitz_sdk::signer(&first_public_key, &next_public_key, |digest| {
    Ok(key.sign(digest)?.to_bytes())
});
let executed = execute(
    &mut [signer.at(nonce)],
    &fee_payer,
    &instructions,
    &Options::default(),
)?;
```

```ts
import { execute } from "@blueshift-gg/vector";
import { winternitzSigner } from "@blueshift-gg/vector/winternitz";

const signer = winternitzSigner(firstPublicKey, nextPublicKey, (digest) => key.sign(digest).toBytes());
const { instructions } = await execute({ signers: [{ signer, nonce }], feePayer, instructions: actions });
```

The account is always named by the *first* key. Sign with a persistent signer that records a key as used before it signs: `SigningKey` of `solana-winternitz`, or of `@blueshift-gg/solana-winternitz/signer`.

`initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## Rotation

Every `Verify` carries a next key, and the message covers it. `Advance` stores it in the same transaction, so a key that landed a signature can't sign again. If any instruction fails, the key and the nonce both stay. The program's one error is `Custom(0)`, `KeyReused`: the next key is the key that just signed.

## Signing safely

**A signature is spent when it leaves the signer, not when it lands.** Two signatures by the same key give an attacker what they need to forge a third: about 2^45 Keccak-256 hashes for two random ones (2^35 to 2^57, depending on the pair), within reach of a GPU farm. The program can't see what you sign offchain. So:

- **Only ever rebroadcast.** If a transaction fails, expires or is dropped, send the same bytes again. Never sign a changed or refreshed one with the same key.
- **Save before you sign.** Persist the next key, and that this one is used, before a signature leaves the signer. Never sign from a lost or restored record.
- **Don't let it expire.** With every other scheme, set an expiry. Here, an expired signature has used up its key, and strands the account. Use none, or a generous one. The price is that a transaction nobody landed can be sent later.
- **One transaction in flight.** Never sign over two nonces at once, such as the vector's own and a [nonce account](https://github.com/blueshift-gg/vector/blob/master/docs/signing.md#run-transactions-in-parallel)'s.
- **Sign last** among several signers. If another's nonce moves first, the transaction is void and its key is spent.
- **Use fresh keys.** The program accepts any next key, including an old one, and a malformed one locks the account.
- **Closing gives up the address.** Anyone can create the account again, and it starts over at its first key, which has already signed. Never sign for it again.

A permanently failing transaction can't be repaired by signing another. Simulate before you sign.

## This repository

```text
program/    the verifier: one `verify` function on solana-vector-verifier
sdk/        solana-vector-winternitz-sdk: its address, lengths and signer. The program takes its ID from here
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
cargo test --workspace

# The exact bytes that are deployed, in Docker.
solana-verify build --library-name vector_winternitz
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
