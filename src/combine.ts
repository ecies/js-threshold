import { equalBytes } from "@noble/ciphers/utils";

import { itemsOf, optionsOf } from "./arguments";
import { checkBytes, readableView } from "./bytes";
import { MAX_RECIPIENTS } from "./consts";
import { openContent } from "./content";
import { parseEnvelope } from "./envelope";
import { type ErrorCode, ThresholdError } from "./errors";
import { commitment, envelopeId, keyCheck } from "./hashes";
import { interpolate } from "./shamir";
import { decodeShare, ENCODED_SHARE_LENGTH, xCoordinate } from "./share";

export interface CombineOptions {
  /** The associated data `encrypt` was given, empty by default. */
  readonly aad?: Uint8Array;
}

/**
 * Opens an envelope with K or more shares from `decryptShare`, in any order. It fails as a
 * whole if any share fails, and a share error names every failing position in `shares`.
 */
export function combine(
  envelope: Uint8Array,
  shares: readonly Uint8Array[],
  options?: CombineOptions
): Uint8Array {
  // The caller's code can run until step 2 ends: a getter in shares, or one the byte check
  // reads, such as a constructor getter in a share's prototype chain. That code could change,
  // detach or shrink a buffer checked before it, and another thread can write to a
  // SharedArrayBuffer at any time. So step 1 checks the aad and the envelope and copies them,
  // and every later step reads only the copies. SPEC.md's combine takes the aad as an
  // argument, so it's checked before the envelope.
  const aad = new Uint8Array(
    checkBytes(optionsOf(options, "options").aad ?? new Uint8Array(), "aad")
  );
  const parsed = parseEnvelope(new Uint8Array(checkBytes(envelope, "envelope")));
  const n = parsed.recipients.length;
  const k = parsed.threshold;

  // Step 2 copies each share as soon as it passes its byte check, and every later check reads
  // only the copies: the next share's check can run the caller's code, and another thread can
  // write to a SharedArrayBuffer at any time. A share that matched its commitment at step 5 is
  // then the share interpolated at step 9. A share that isn't 67 bytes fails step 2's length
  // check, so it isn't copied, whatever its size: an empty array stands in for it. The byte
  // check catches a throw from the caller's code, so the map makes every copy before the try
  // below, which zeroes them all. The caller's shares stay as they were.
  const copies = itemsOf(shares, "shares", MAX_RECIPIENTS).map((share) => {
    const view = readableView(share);
    if (view === undefined) {
      return undefined;
    }
    return view.length === ENCODED_SHARE_LENGTH ? new Uint8Array(view) : new Uint8Array();
  });
  let dataKey: Uint8Array | undefined;
  try {
    rejectAt(
      "InvalidArgument",
      copies.map((copy) => copy === undefined),
      "aren't Uint8Arrays that combine accepts"
    );
    // every one passed the check above
    const decoded = (copies as Uint8Array[]).map((copy) => decodeShare(copy));
    rejectAt(
      "MalformedShare",
      decoded.map((d) => d === undefined),
      "aren't 67 bytes with version 1"
    );
    const fields = decoded.filter((d) => d !== undefined);
    const id = envelopeId(parsed.prelude);
    rejectAt(
      "WrongEnvelope",
      fields.map((f) => !equalBytes(f.envelopeId, id)),
      "are from another envelope"
    );
    rejectAt(
      "MalformedShare",
      fields.map((f) => f.index >= n || xCoordinate(f.share) === 0),
      "name no recipient, or have x-coordinate 0"
    );
    rejectAt(
      "CommitmentMismatch",
      fields.map(
        (f) => !equalBytes(commitment(f.share), parsed.recipients[f.index].commitment)
      ),
      "don't match their commitments"
    );
    const indexes = fields.map((f) => f.index);
    rejectAt(
      "DuplicateShare",
      indexes.map((index, p) => indexes.indexOf(index) < p),
      "repeat an earlier share's index"
    );
    if (fields.length < k) {
      throw new ThresholdError(
        "NotEnoughShares",
        `${fields.length} shares, and the threshold is ${k}`
      );
    }
    const ys = fields.map((f) => f.share);
    const xs = ys.map(xCoordinate);
    if (xs.some((x, p) => xs.indexOf(x) < p)) {
      throw new ThresholdError(
        "InconsistentShares",
        "two shares have the same x-coordinate"
      );
    }

    dataKey = interpolate(ys.slice(0, k));
    if (!equalBytes(keyCheck(dataKey), parsed.keyCheck)) {
      throw new ThresholdError(
        "InconsistentShares",
        "the first K shares don't give the envelope's data key"
      );
    }
    // A share lies on the first K shares' polynomial if swapping it in for the K-th gives the
    // same data key. Both polynomials pass through the first K − 1 shares, so they are the
    // same polynomial if they also agree at x = 0.
    for (const extra of ys.slice(k)) {
      const swapped = interpolate([...ys.slice(0, k - 1), extra]);
      const onPolynomial = equalBytes(swapped, dataKey);
      swapped.fill(0);
      if (!onPolynomial) {
        throw new ThresholdError(
          "InconsistentShares",
          "the shares don't lie on one polynomial of degree K − 1"
        );
      }
    }

    const plaintext = openContent(
      parsed.suite,
      dataKey,
      parsed.header,
      aad,
      parsed.content
    );
    if (plaintext === undefined) {
      throw new ThresholdError(
        "DecryptionFailed",
        "the content doesn't decrypt: the aad is wrong or the envelope was altered"
      );
    }
    return plaintext;
  } finally {
    dataKey?.fill(0);
    for (const copy of copies) {
      copy?.fill(0);
    }
  }
}

/**
 * `combine`, with the plaintext as a promise, which a failure rejects. It runs all of
 * `combine` before it returns, so the event loop runs nothing else in the meantime.
 */
export async function combineAsync(
  envelope: Uint8Array,
  shares: readonly Uint8Array[],
  options?: CombineOptions
): Promise<Uint8Array> {
  return combine(envelope, shares, options);
}

function rejectAt(code: ErrorCode, failing: readonly boolean[], what: string): void {
  const positions = failing.flatMap((fails, p) => (fails ? [p] : []));
  if (positions.length > 0) {
    throw new ThresholdError(
      code,
      `the shares at positions ${positions.join(", ")} ${what}`,
      positions
    );
  }
}
