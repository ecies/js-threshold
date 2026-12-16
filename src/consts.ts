// the AEAD tag, for both ciphers
export const TAG_LENGTH = 16;
// a Shamir share: one byte per data key byte, then the x-coordinate
export const SHAMIR_SHARE_LENGTH = 33;
// N, which the envelope keeps in one byte. No two shares of an envelope can name the same
// recipient, so combine can't take more shares than this either.
export const MAX_RECIPIENTS = 255;
