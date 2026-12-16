import { concatBytes } from "@noble/hashes/utils";

import { aeadDecrypt, aeadEncrypt } from "./aead";
import { checkBytes } from "./bytes";
import { contentKey } from "./hashes";
import type { Suite } from "./suites";

// SPEC.md, "Key check and content": the content is nonce ‖ tag ‖ ciphertext, under
// contentKey(dk) with AD = header ‖ aad. Both directions zero the content key. They check the
// caller's plaintext and aad here, where they're read: encrypt and combine read them only
// after an await, so a check on entry would let a caller shrink the buffer after it.

/** The content that carries `plaintext`. */
export function sealContent(
  suite: Suite,
  dataKey: Uint8Array,
  nonce: Uint8Array,
  header: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array
): Uint8Array {
  const plaintextBytes = checkBytes(plaintext, "plaintext");
  const aadBytes = checkBytes(aad, "aad");
  const key = contentKey(dataKey);
  try {
    const ad = concatBytes(header, aadBytes);
    return concatBytes(nonce, aeadEncrypt(suite, key, nonce, ad, plaintextBytes));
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
  const aadBytes = checkBytes(aad, "aad");
  const key = contentKey(dataKey);
  try {
    const ad = concatBytes(header, aadBytes);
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
