# Winternitz for Vector

A [Vector](https://github.com/blueshift-gg/vector) account controlled by one-time keys: post-quantum security from a hash function alone. Each key signs once, and names the next. The account and its address never change. Verified onchain by [`solana-winternitz`](https://github.com/blueshift-gg/solana-winternitz) (DKKW25 target-sum Winternitz with Keccak-256).

> [!WARNING]
> Unaudited, and not deployed. The program ID is a placeholder.

| | |
|---|---|
| Program ID | `9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv` |
| Identity | the SHA-256 of the 41-byte public key that signs next |
| Signature | 849 bytes |
| Next key | its SHA-256, the next state in every `Verify` |
| The key signs | the SHA-256 of `"vector:" \|\| message` |
| Compute units | 36.6K, with the `Advance` |

## Use it

Generate the next key first, save it, then sign with the current one:

```rust
use vector_signer::{execute, Account, Options};
use vector_winternitz::{NextKey, Winternitz};

let account = Account::new(Winternitz::new(public_key));
let approval = account.at(nonce, NextKey(next_public_key)).sign_with(|message| {
    Ok(key.sign(message.try_into().unwrap())?.to_bytes().to_vec())
});
let executed = execute(
    &mut [approval],
    &fee_payer,
    &instructions,
    &Options::default(),
)?;
```

```ts
import { execute, vector } from "@blueshift-gg/vector";
import { winternitz } from "@blueshift-gg/vector-winternitz";

const account = vector(winternitz(publicKey));
const { instructions } = await execute({
  signers: [{ ...account.at(nonce, { nextKey: nextPublicKey }), sign: (message) => key.sign(message).toBytes() }],
  feePayer,
  instructions: actions,
});
```

The account is named by the key it was created with: for a later key, give its address, `vector(winternitz(nextPublicKey), account.address)` / `Account::from_address(address, Winternitz::new(next_public_key))`. Sign with a persistent signer that records a key as used before it signs: `SigningKey` of `solana-winternitz`, or of `@blueshift-gg/solana-winternitz/signer`.

`account.initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## Rotation

Every `Verify` carries its next state, the hash of the next key, then the key, which the account's hash commits to, and the signature. The account's `state_len` is 32, which the program checks as the account is created, so the state is the whole identity. The message covers it, and `Advance` stores it in the same transaction, so a key that landed a signature can't sign again. If any instruction fails, the key and the nonce both stay. The program's one error is `Custom(0)`, `KeyReused`: the next key is the key that signs.

## Signing safely

**A signature is spent when it leaves the signer, not when it lands.** Two signatures by the same key give an attacker what they need to forge a third: about 2^45 Keccak-256 hashes for two random ones (2^35 to 2^57, depending on the pair), within reach of a GPU farm. The program can't see what you sign offchain. So:

- **Only ever rebroadcast.** If a transaction fails, expires or is dropped, send the same bytes again. Never sign a changed or refreshed one with the same key.
- **Save before you sign.** Persist the next key, and that this one is used, before a signature leaves the signer. Never sign from a lost or restored record.
- **Don't let it expire.** With every other scheme, set an expiry. Here, an expired signature has used up its key, and strands the account. Use none, or a generous one. The price is that a transaction nobody landed can be sent later.
- **One transaction in flight.** Never sign over two nonces at once, such as the vector's own and a nonce account's.
- **Sign last** among several signers. If another's nonce moves first, the transaction is void and its key is spent.
- **Use fresh keys.** The program refuses only the key that signs as the next: it accepts an older one, and a malformed one locks the account.
- **Closing gives up the address.** Anyone can create the account again, and it starts over at its first key, which has already signed. Never sign for it again.

A permanently failing transaction can't be repaired by signing another. Simulate before you sign.

## This repository

```text
program/    the verifier: one `verify` function on vector-interface
sdk/        vector-winternitz: its address, lengths and key. The program takes its ID from here
sdk/ts/     @blueshift-gg/vector-winternitz: the same key in TypeScript, checked against the Rust one by fixtures/sdk.json
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v3 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
