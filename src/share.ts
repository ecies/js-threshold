import { DIGEST_LENGTH, SHAMIR_SHARE_LENGTH } from "./consts";

const SHARE_FORMAT_VERSION = 0x01;
// the version byte, then the envelope id, the index and the Shamir share
const ENVELOPE_ID_OFFSET = 1;
const INDEX_OFFSET = ENVELOPE_ID_OFFSET + DIGEST_LENGTH;
const SHARE_OFFSET = INDEX_OFFSET + 1;
// 67 bytes
export const ENCODED_SHARE_LENGTH = SHARE_OFFSET + SHAMIR_SHARE_LENGTH;

export interface ShareFields {
  readonly envelopeId: Uint8Array;
  /** the recipient index i */
  readonly index: number;
  /** the Shamir share: 32 bytes, then the x-coordinate */
  readonly share: Uint8Array;
}

/** A Shamir share's x-coordinate, its last byte. */
export function xCoordinate(share: Uint8Array): number {
  return share[SHAMIR_SHARE_LENGTH - 1];
}

/** Writes a share in SPEC.md's share format, into a new array. */
export function encodeShare(fields: ShareFields): Uint8Array {
  const out = new Uint8Array(ENCODED_SHARE_LENGTH);
  out[0] = SHARE_FORMAT_VERSION;
  out.set(fields.envelopeId, ENVELOPE_ID_OFFSET);
  out[INDEX_OFFSET] = fields.index;
  out.set(fields.share, SHARE_OFFSET);
  return out;
}

/**
 * Reads a share's fields, as views into `bytes`, or returns undefined if it isn't 67 bytes
 * with version 1. It accepts any index and x-coordinate: `combine` checks the index against
 * N and the x-coordinate against 0 after the envelope id, as SPEC.md orders them, so that a
 * share from another envelope reads as `WrongEnvelope`.
 */
export function decodeShare(bytes: Uint8Array): ShareFields | undefined {
  if (bytes.length !== ENCODED_SHARE_LENGTH || bytes[0] !== SHARE_FORMAT_VERSION) {
    return undefined;
  }
  return {
    envelopeId: bytes.subarray(ENVELOPE_ID_OFFSET, INDEX_OFFSET),
    index: bytes[INDEX_OFFSET],
    share: bytes.subarray(SHARE_OFFSET),
  };
}
