import { equalBytes } from "@noble/ciphers/utils";

import { checkBytes } from "./bytes";
import { parseEnvelope } from "./envelope";
import { ThresholdError } from "./errors";
import { commitment, envelopeId, fingerprint, wrapAD } from "./hashes";
import { publicKeyOf } from "./keys";
import { encodeShare, xCoordinate } from "./share";
import { unwrapShare } from "./wrap";

/**
 * Unwraps the holder's own share of an envelope and checks it against its commitment.
 * Returns it in SPEC.md's 67-byte share format, for the holder to send to `combine`.
 */
export function decryptShare(secretKey: Uint8Array, envelope: Uint8Array): Uint8Array {
  // The secret key's byte check can run the caller's code, such as a constructor getter in its
  // prototype chain, and another thread can write to a SharedArrayBuffer at any time. So the
  // envelope and the secret key are copied when they're checked, and only the copies are read.
  // The key's copy is zeroed on every path.
  const parsed = parseEnvelope(new Uint8Array(checkBytes(envelope, "envelope")));
  const curve = parsed.suite.ellipticCurve;
  const key = new Uint8Array(checkBytes(secretKey, "secretKey"));
  try {
    const ownKey = publicKeyOf(curve, key);
    if (ownKey === undefined) {
      throw new ThresholdError("InvalidArgument", `not a valid ${curve} secret key`);
    }
    const ownFingerprint = fingerprint(ownKey);
    const index = parsed.recipients.findIndex((r) =>
      equalBytes(r.fingerprint, ownFingerprint)
    );
    if (index < 0) {
      throw new ThresholdError(
        "NotARecipient",
        "no recipient has this key's fingerprint"
      );
    }

    const recipient = parsed.recipients[index];
    const ad = wrapAD(index, parsed.prelude);
    const share = unwrapShare(parsed.suite, key, recipient.wrapped, ad);
    if (share === undefined) {
      throw new ThresholdError(
        "ShareDecryptionFailed",
        `recipient ${index}'s wrapped share doesn't decrypt with this key`
      );
    }
    try {
      if (!equalBytes(commitment(share), recipient.commitment)) {
        throw new ThresholdError(
          "CommitmentMismatch",
          `recipient ${index}'s share doesn't match its commitment`
        );
      }
      if (xCoordinate(share) === 0) {
        throw new ThresholdError(
          "MalformedShare",
          `recipient ${index}'s share has x-coordinate 0`
        );
      }
      return encodeShare({ envelopeId: envelopeId(parsed.prelude), index, share });
    } finally {
      share.fill(0);
    }
  } finally {
    key.fill(0);
  }
}
