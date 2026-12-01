import { concatBytes, randomBytes } from "@noble/hashes/utils";
import { PrivateKey, PublicKey } from "eciesjs";

import { aeadDecrypt, aeadEncrypt } from "./aead";
import { canonicalPublicKey } from "./keys";
import { ephemeralKeyLength, type Suite } from "./suites";

/**
 * A wrap's random values: the ephemeral key e, on the suite's curve, and the AEAD's nonce.
 * e is eciesjs's key, which computes its public key once, when it's made.
 */
export interface WrapDraw {
  readonly ephemeral: PrivateKey;
  readonly nonce: Uint8Array;
}

/** Zeroes the key it drew if the nonce's draw fails. */
export function drawWrap(suite: Suite): WrapDraw {
  const ephemeral = new PrivateKey(undefined, suite.ellipticCurve);
  try {
    return { ephemeral, nonce: randomBytes(suite.nonceLength) };
  } catch (e) {
    ephemeral.secret.fill(0);
    throw e;
  }
}

/**
 * Wraps a share to a recipient's valid public key with eciesjs's ECIES, from the ephemeral
 * key and nonce in `draw`, adding `ad` as the AEAD's associated data. Returns
 * E ‖ nonce ‖ tag ‖ ciphertext (SPEC.md, "Wrapped shares"). The caller zeroes the ephemeral
 * key's secret, which eciesjs keeps as is, not as a copy.
 */
export function wrapShare(
  suite: Suite,
  recipient: Uint8Array,
  share: Uint8Array,
  ad: Uint8Array,
  draw: WrapDraw
): Uint8Array {
  const curve = suite.ellipticCurve;
  const ephemeral = draw.ephemeral;
  let key: Uint8Array | undefined;
  try {
    key = ephemeral.encapsulate(
      new PublicKey(recipient, curve),
      suite.isHkdfKeyCompressed
    );
    return concatBytes(
      ephemeral.publicKey.toBytes(suite.isEphemeralKeyCompressed),
      draw.nonce,
      aeadEncrypt(suite, key, draw.nonce, ad, share)
    );
  } finally {
    key?.fill(0);
  }
}

/**
 * Unwraps a share with a valid secret key, or returns undefined if the ephemeral key E is
 * invalid or the share doesn't decrypt.
 */
export function unwrapShare(
  suite: Suite,
  secretKey: Uint8Array,
  wrapped: Uint8Array,
  ad: Uint8Array
): Uint8Array | undefined {
  const curve = suite.ellipticCurve;
  const keyLength = ephemeralKeyLength(suite);
  const ephemeralKey = wrapped.subarray(0, keyLength);
  // the suite fixes E's length, so on secp256k1 this also checks its SEC1 form
  if (canonicalPublicKey(curve, ephemeralKey) === undefined) {
    return undefined;
  }

  const ownKey = new PrivateKey(Uint8Array.from(secretKey), curve);
  let key: Uint8Array | undefined;
  try {
    key = new PublicKey(Uint8Array.from(ephemeralKey), curve).decapsulate(
      ownKey,
      suite.isHkdfKeyCompressed
    );
    const nonceEnd = keyLength + suite.nonceLength;
    const nonce = wrapped.subarray(keyLength, nonceEnd);
    try {
      return aeadDecrypt(suite, key, nonce, ad, wrapped.subarray(nonceEnd));
    } catch {
      return undefined;
    }
  } finally {
    key?.fill(0);
    ownKey.secret.fill(0);
  }
}
