// the AEAD tag, for both ciphers
export const TAG_LENGTH = 16;
// SHA-256's output: a fingerprint, a commitment or an envelope id
export const DIGEST_LENGTH = 32;
// the data key dk
export const DATA_KEY_LENGTH = 32;
// keyCheck(dk), an HKDF output
export const KEY_CHECK_LENGTH = 32;
// a Shamir share: one byte per data key byte, then the x-coordinate
export const SHAMIR_SHARE_LENGTH = DATA_KEY_LENGTH + 1;
// an x25519 or ed25519 public key
export const CURVE25519_PUBLIC_KEY_LENGTH = 32;
// N, which the envelope keeps in one byte. No two shares of an envelope can name the same
// recipient, so combine can't take more shares than this either.
export const MAX_RECIPIENTS = 255;
