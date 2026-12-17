import { concatBytes } from "@noble/hashes/utils";

import { aeadDecrypt, aeadEncrypt } from "./aead";
import { contentKey } from "./hashes";
import type { Suite } from "./suites";

// SPEC.md, "Key check and content": the content is nonce ‖ tag ‖ ciphertext, under
// contentKey(dk) with AD = header ‖ aad. Both directions zero the content key. encrypt passes
// the plaintext and the aad, and combine the aad, as the copies each made when it checked them.

/** The content that carries `plaintext`. */
export function sealContent(
  suite: Suite,
  dataKey: Uint8Array,
  nonce: Uint8Array,
  header: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array
): Uint8Array {
  const key = contentKey(dataKey);
  try {
    const ad = concatBytes(header, aad);
    return concatBytes(nonce, aeadEncrypt(suite, key, nonce, ad, plaintext));
  } finally {
    key.fill(0);
  }
}

/** The plaintext in `content`, or undefined if it doesn't decrypt. */
export function openContent(
  suite: Suite,
  dataKey: Uint8Array,
  header: Uint8Array,
  aad: Uint8Array,
  content: Uint8Array
): Uint8Array | undefined {
  const key = contentKey(dataKey);
  try {
    const ad = concatBytes(header, aad);
    const nonce = content.subarray(0, suite.nonceLength);
    try {
      return aeadDecrypt(suite, key, nonce, ad, content.subarray(suite.nonceLength));
    } catch {
      return undefined;
    }
  } finally {
    key.fill(0);
  }
}
