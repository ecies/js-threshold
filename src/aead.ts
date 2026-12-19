import { aes256gcm } from "@ecies/ciphers/aes";
import { xchacha20 } from "@ecies/ciphers/chacha";
import { openPayload, sealPayload } from "@ecies/ciphers/payload";

import type { Suite } from "./suites";

function cipher(suite: Suite) {
  return suite.symmetricAlgorithm === "aes-256-gcm" ? aes256gcm : xchacha20;
}

/** Encrypts with the suite's cipher. Returns nonce ‖ tag ‖ ciphertext, as SPEC.md lays them out. */
export function aeadSeal(
  suite: Suite,
  key: Uint8Array,
  nonce: Uint8Array,
  ad: Uint8Array,
  plaintext: Uint8Array
): Uint8Array {
  return sealPayload(cipher(suite), key, nonce, plaintext, ad);
}

/** Decrypts nonce ‖ tag ‖ ciphertext. Throws if it doesn't authenticate. */
export function aeadOpen(
  suite: Suite,
  key: Uint8Array,
  ad: Uint8Array,
  payload: Uint8Array
): Uint8Array {
  return openPayload(cipher(suite), key, suite.nonceLength, payload, ad);
}
