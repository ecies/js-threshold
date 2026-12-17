import { randomBytes } from "@noble/hashes/utils";
import { Config } from "eciesjs/config";

import { itemsOf, optionsOf } from "./arguments";
import { allDistinct, checkBytes } from "./bytes";
import { DATA_KEY_LENGTH, MAX_RECIPIENTS } from "./consts";
import { sealContent } from "./content";
import { encodeEnvelope } from "./envelope";
import { ThresholdError } from "./errors";
import { commitment, fingerprint, keyCheck, wrapAD } from "./hashes";
import { canonicalPublicKey } from "./keys";
import { drawShares } from "./shamir";
import { type Suite, type SuiteConfig, suiteFor } from "./suites";
import { drawWrap, type WrapDraw, wrapShare } from "./wrap";

export interface EncryptOptions {
  /** Associated data, empty by default. It isn't stored: `combine` must be given the same bytes. */
  readonly aad?: Uint8Array;
  /**
   * The curve, the ECIES options and the cipher, as eciesjs's `Config` fields. A missing field
   * takes the default of eciesjs's `Config`, so the default is suite 0x01.
   */
  readonly config?: Partial<SuiteConfig>;
}

/**
 * Encrypts `plaintext` so that any `threshold` of the `recipients`, together, can open it.
 * Recipient i, in this order, gets the share at index i.
 */
export function encrypt(
  recipients: readonly Uint8Array[],
  threshold: number,
  plaintext: Uint8Array,
  options?: EncryptOptions
): Uint8Array {
  return encryptWith(randomDraws, recipients, threshold, plaintext, options);
}

/**
 * `encrypt`, with the envelope as a promise, which a failure rejects. It runs all of `encrypt`
 * before it returns, so the event loop runs nothing else in the meantime.
 */
export async function encryptAsync(
  recipients: readonly Uint8Array[],
  threshold: number,
  plaintext: Uint8Array,
  options?: EncryptOptions
): Promise<Uint8Array> {
  return encrypt(recipients, threshold, plaintext, options);
}

/**
 * Every random value `encrypt` uses. The data key, the shares and the ephemeral keys are
 * secret, and `encryptWith` zeroes them.
 */
export interface Draws {
  readonly dataKey: Uint8Array;
  /** the data key's N shares with threshold K, one per recipient, in order */
  readonly shares: readonly Uint8Array[];
  /** each recipient's wrap, in order */
  readonly wraps: readonly WrapDraw[];
  readonly contentNonce: Uint8Array;
}

/** Where `encrypt`'s random values come from, once its inputs are valid. */
export type Draw = (suite: Suite, n: number, threshold: number) => Draws;

// If the random generator fails partway, this zeroes the secret values drawn so far. Once
// they're all drawn, seal zeroes them.
const randomDraws: Draw = (suite, n, threshold) => {
  const dataKey = randomBytes(DATA_KEY_LENGTH);
  const shares: Uint8Array[] = [];
  const wraps: WrapDraw[] = [];
  try {
    shares.push(...drawShares(dataKey, n, threshold));
    for (let i = 0; i < n; i++) {
      wraps.push(drawWrap(suite));
    }
    return { dataKey, shares, wraps, contentNonce: randomBytes(suite.nonceLength) };
  } catch (e) {
    zeroSecrets({ dataKey, shares, wraps });
    throw e;
  }
};

// the data key, the shares and the ephemeral keys
function zeroSecrets(draws: Pick<Draws, "dataKey" | "shares" | "wraps">): void {
  draws.dataKey.fill(0);
  for (const share of draws.shares) {
    share.fill(0);
  }
  for (const wrap of draws.wraps) {
    wrap.ephemeral.secret.fill(0);
  }
}

/**
 * `encrypt`, with its random values from `draw`. Tests pass fixed ones to pin the bytes; the
 * package exports `encrypt` and `encryptAsync`, which draw them at random.
 */
export function encryptWith(
  draw: Draw,
  recipients: readonly Uint8Array[],
  threshold: number,
  plaintext: Uint8Array,
  options?: EncryptOptions
): Uint8Array {
  // Read before anything is drawn, so a getter that throws leaves nothing to zero.
  const { aad, config } = optionsOf(options, "options");
  // The caller's code can run until every input is checked: a getter in config or recipients,
  // or one the byte check reads, such as a constructor getter in a recipient's prototype
  // chain. That code could change, detach or shrink a buffer checked before it, so the aad and
  // the plaintext are checked first and copied, and only the copies are read. The plaintext's
  // copy is zeroed on every path.
  const aadBytes = new Uint8Array(checkBytes(aad ?? new Uint8Array(), "aad"));
  const plaintextBytes = new Uint8Array(checkBytes(plaintext, "plaintext"));
  try {
    // a field set to undefined is missing, so it takes the default too
    const given = Object.entries(optionsOf(config, "config")).filter(
      ([, v]) => v !== undefined
    );
    const suite = suiteFor({ ...new Config(), ...Object.fromEntries(given) });
    if (suite === undefined) {
      throw new ThresholdError("InvalidArgument", "config matches no suite");
    }
    const items = itemsOf(recipients, "recipients", MAX_RECIPIENTS);
    const n = items.length;
    // Checked first, so nothing below converts it: the message would throw a TypeError for a
    // Symbol and run an object's toString.
    if (typeof threshold !== "number") {
      throw new ThresholdError("InvalidArgument", "threshold must be a number");
    }
    // itemsOf has refused more than MAX_RECIPIENTS, so 2 ≤ K ≤ N ≤ 255 holds with this
    if (!Number.isInteger(threshold) || threshold < 2 || threshold > n) {
      throw new ThresholdError("InvalidArgument", `threshold ${threshold} of ${n}`);
    }
    const curve = suite.ellipticCurve;
    // canonicalPublicKey reads an x25519 or ed25519 key to check it, then again to copy it.
    // Another thread can write to a SharedArrayBuffer between the two, so each key is copied
    // when it's checked, and only the copy is read.
    const keys = items.map((recipient, i) => {
      const copy = new Uint8Array(checkBytes(recipient, `recipient ${i}`));
      const key = canonicalPublicKey(curve, copy);
      if (key === undefined) {
        throw new ThresholdError(
          "InvalidArgument",
          `recipient ${i} isn't a valid ${curve} key`
        );
      }
      return key;
    });
    if (!allDistinct(keys)) {
      throw new ThresholdError(
        "InvalidArgument",
        "two recipients have the same public key"
      );
    }

    const draws = draw(suite, n, threshold);
    return seal(suite, threshold, keys, draws, plaintextBytes, aadBytes);
  } finally {
    plaintextBytes.fill(0);
  }
}

// SPEC.md's steps 3 to 6, from valid inputs and the draws. It zeroes the secret draws on every
// path, success or failure.
function seal(
  suite: Suite,
  threshold: number,
  keys: readonly Uint8Array[],
  draws: Draws,
  plaintext: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  const { dataKey, shares, wraps, contentNonce } = draws;
  try {
    return encodeEnvelope(
      {
        suite,
        threshold,
        keyCheck: keyCheck(dataKey),
        recipients: keys.map((k, i) => ({
          fingerprint: fingerprint(k),
          commitment: commitment(shares[i]),
        })),
      },
      (prelude) =>
        shares.map((share, i) =>
          wrapShare(suite, keys[i], share, wrapAD(i, prelude), wraps[i])
        ),
      (header) => sealContent(suite, dataKey, contentNonce, header, aad, plaintext)
    );
  } finally {
    zeroSecrets(draws);
  }
}
