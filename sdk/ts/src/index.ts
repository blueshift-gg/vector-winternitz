import { PublicKey } from "@solana/web3.js";

import { concatBytes } from "@noble/hashes/utils";
import { sha256 as nobleSha256 } from "@noble/hashes/sha256";
import { signedHash, verifierKey, type Key } from "@blueshift-gg/vector";

const sha256 = (...parts: Uint8Array[]): Uint8Array => nobleSha256(concatBytes(...parts));

/** A copy of `bytes`, which came from the caller, if there are `length` of them. */
function exactly(length: number, bytes: Uint8Array, what: string): Uint8Array {
  if (bytes.length !== length) throw new Error(`${what} is ${length} bytes, got ${bytes.length}`);
  return Uint8Array.from(bytes);
}

/** Length of a Winternitz public key. */
export const WINTERNITZ_PUBLIC_KEY_LEN = 41;

/** Length of a Winternitz signature. */
export const WINTERNITZ_SIGNATURE_LEN = 849;

/** The verifier program's own errors, as `ProgramError::Custom(code)`. */
export enum WinternitzError {
  /** The next key is the key that just signed. */
  KeyReused = 0x100,
}

/** The Winternitz verifier. */
export const WINTERNITZ = new PublicKey("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");

/** The identity of a Winternitz key: its SHA-256. */
export const winternitzIdentity = (publicKey: Uint8Array): Uint8Array =>
  sha256(exactly(WINTERNITZ_PUBLIC_KEY_LEN, publicKey, "A Winternitz public key"));

/**
 * A 41-byte public key, which signs once. Each signature names the key that
 * signs after it: `account.at(nonce, { nextKey })`. The account keeps the
 * address of its first key: `vector(winternitz(nextKey), account.address)`.
 *
 * Its private key signs the 32-byte message. Use one that records the key as
 * used before it returns, such as the `SigningKey` of
 * `@blueshift-gg/solana-winternitz/signer`, and never a copy of its key file.
 * The signature spends the key even if the transaction never lands: send the
 * same one again, and never sign another digest with that key.
 */
export function winternitz(publicKey: Uint8Array): Key<{ nextKey: Uint8Array }> {
  const key = exactly(WINTERNITZ_PUBLIC_KEY_LEN, publicKey, "A Winternitz public key");
  return verifierKey({
    verifier: WINTERNITZ,
    identity: winternitzIdentity(key),
    // The key, then the signature.
    signatureLength: WINTERNITZ_PUBLIC_KEY_LEN + WINTERNITZ_SIGNATURE_LEN,
    stateLength: 32,
    // Its verifier refuses the key itself as the next (`KeyReused`).
    update: ({ nextKey }) => {
      if (exactly(WINTERNITZ_PUBLIC_KEY_LEN, nextKey, "A Winternitz public key").every((b, i) => b === key[i])) {
        throw new Error("The next key is this key: a Winternitz key signs once");
      }
      return winternitzIdentity(nextKey);
    },
    message: signedHash,
    encode: (_, signature) => concatBytes(key, signature),
  });
}
