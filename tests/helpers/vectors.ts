// Generates vectors/v1.json, SPEC.md's test vectors, from a fixed seed. Each envelope is built
// by SPEC.md's steps in helpers/reference.ts, independent of src/, and each expected error
// comes from SPEC.md's procedures. tests/vectors.test.ts checks src/ against the file.
//
// To write the file again: pnpm exec vitest run tests/vectors.test.ts --update

import { ED25519_TORSION_SUBGROUP, ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { combine as interpolate } from "shamir-secret-sharing";

import type { ErrorCode } from "../../src";
import type { Suite } from "../../src/suites";
import {
  affineMultiply,
  bigEndian32,
  build,
  canonicalKeyOf,
  concat,
  curveB,
  decryptShareBySpec,
  type Ephemeral,
  ed25519Scalar,
  encryptInputFaults,
  ephemeralOf,
  type Reading,
  sec1,
  secp256k1PointOf,
} from "./reference";
import { hex, SPEC_SUITES } from "./spec-suites";

export interface RecipientVector {
  readonly secretKey: string;
  /** pk*, the canonical form */
  readonly publicKey: string;
}

export interface WrapVector {
  /** the ephemeral secret key e */
  readonly ephemeralKey: string;
  readonly nonce: string;
}

/** An honest envelope: encrypt's inputs and draws, the envelope they give, and its opening. */
export interface EnvelopeVector {
  readonly name: string;
  readonly suite: number;
  readonly threshold: number;
  readonly recipients: readonly RecipientVector[];
  readonly plaintext: string;
  readonly aad: string;
  readonly dataKey: string;
  /** share_i, 33 bytes each */
  readonly shares: readonly string[];
  readonly wraps: readonly WrapVector[];
  readonly contentNonce: string;
  readonly envelope: string;
  /** what decryptShare returns to each recipient, in the share format */
  readonly decryptedShares: readonly string[];
}

/** An input that must fail, and the error SPEC.md names for it. */
export type FailureVector =
  | {
      readonly name: string;
      readonly operation: "encrypt";
      readonly suite: number;
      /** each public key as the caller passes it */
      readonly recipients: readonly string[];
      readonly threshold: number;
      readonly plaintext: string;
      readonly aad: string;
      readonly error: ErrorCode;
    }
  | {
      readonly name: string;
      readonly operation: "decryptShare";
      readonly envelope: string;
      readonly secretKey: string;
      readonly error: ErrorCode;
    }
  | {
      readonly name: string;
      readonly operation: "combine";
      readonly envelope: string;
      readonly shares: readonly string[];
      readonly aad: string;
      readonly error: ErrorCode;
      /** for a share error: every failing position in `shares` */
      readonly positions?: readonly number[];
    };

export interface Vectors {
  readonly description: string;
  readonly envelopes: readonly EnvelopeVector[];
  readonly failures: readonly FailureVector[];
}

const ascii = (s: string) => new TextEncoder().encode(s);
const EMPTY = new Uint8Array(0);
const PLAINTEXT = ascii("the production env file");
const AAD = ascii("prod/app.env");
const SEED = ascii("ecies-threshold/v1/test-vectors");

// `length` bytes for `label`, from the seed
const draw = (label: string, length: number): Uint8Array =>
  hkdf(sha256, SEED, EMPTY, ascii(label), length);

const range = (n: number) => Array.from({ length: n }, (_, i) => i);

function secretKey(curve: Suite["ellipticCurve"], label: string): Uint8Array {
  const key = draw(label, 32);
  if (curve === "secp256k1" && !secp256k1.utils.isValidSecretKey(key)) {
    throw new Error(`${label}: not a valid secp256k1 secret key`);
  }
  return key;
}

// multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, SPEC.md's field
function gfMul(a: number, b: number): number {
  let product = 0;
  let x = a;
  let y = b;
  for (let bit = 0; bit < 8; bit++) {
    if (y & 1) {
      product ^= x;
    }
    x = ((x << 1) & 0xff) ^ (x & 0x80 ? 0x1b : 0);
    y >>= 1;
  }
  return product;
}

/**
 * SPEC.md's split of the data key into N shares with threshold K. The x-coordinates come
 * from `xLabel` and the polynomials' other coefficients from `coefficientLabel`.
 */
async function split(
  dataKey: Uint8Array,
  n: number,
  k: number,
  xLabel: string,
  coefficientLabel: string
): Promise<Uint8Array[]> {
  // N = 255 takes every non-zero byte, which 255 draws almost never give, so this draws
  // HKDF-SHA256's longest output. A shorter draw for the same label is a prefix of it.
  const xs: number[] = [];
  for (const x of draw(xLabel, 255 * 32)) {
    if (x !== 0 && !xs.includes(x) && xs.length < n) {
      xs.push(x);
    }
  }
  if (xs.length < n) {
    throw new Error(`${xLabel}: fewer than ${n} distinct non-zero bytes`);
  }
  // f_t's coefficient of x^j, for j from 1 to K − 1, is at t·(K − 1) + j − 1
  const coefficients = draw(coefficientLabel, 32 * (k - 1));
  const shares = xs.map((x) => {
    const share = new Uint8Array(33);
    for (let t = 0; t < 32; t++) {
      // f_t(x) = dk[t] + x·(c_1 + x·(c_2 + … + x·c_{K−1})), by Horner's rule
      let y = 0;
      for (let j = k - 1; j >= 1; j--) {
        y = gfMul(y, x) ^ coefficients[t * (k - 1) + j - 1];
      }
      share[t] = gfMul(y, x) ^ dataKey[t];
    }
    share[32] = x;
    return share;
  });
  const recovered = await interpolate(shares.slice(0, k));
  if (bytesToHex(recovered) !== bytesToHex(dataKey)) {
    throw new Error(`${xLabel}: shamir-secret-sharing doesn't recover the data key`);
  }
  return shares;
}

interface Shape {
  readonly suite: Suite;
  readonly threshold: number;
  readonly n: number;
  readonly plaintext: Uint8Array;
  readonly aad: Uint8Array;
}

interface Draws {
  readonly dataKey: Uint8Array;
  readonly shares: readonly Uint8Array[];
  readonly ephemeralKeys: readonly Uint8Array[];
  readonly wrapNonces: readonly Uint8Array[];
  readonly contentNonce: Uint8Array;
}

async function drawsFor(shape: Shape, label: string): Promise<Draws> {
  const { suite, threshold, n } = shape;
  const dataKey = draw(`${label}/data key`, 32);
  return {
    dataKey,
    shares: await split(
      dataKey,
      n,
      threshold,
      `${label}/x-coordinates`,
      `${label}/coefficients`
    ),
    ephemeralKeys: range(n).map((i) =>
      secretKey(suite.ellipticCurve, `${label}/wrap ${i}/ephemeral key`)
    ),
    wrapNonces: range(n).map((i) => draw(`${label}/wrap ${i}/nonce`, suite.nonceLength)),
    contentNonce: draw(`${label}/content nonce`, suite.nonceLength),
  };
}

/** An envelope with its shape and its recipients' secret keys. */
interface Built {
  readonly name: string;
  readonly shape: Shape;
  readonly secretKeys: readonly Uint8Array[];
  readonly envelope: Uint8Array;
}

interface Dishonest {
  /** the shares the commitments cover, in place of the wrapped ones */
  readonly committed?: readonly Uint8Array[];
  /** E, S and Z for wrapped share 0, in place of e's */
  readonly ephemeral0?: Ephemeral;
}

/** Builds an envelope by SPEC.md's steps, or as a dishonest encryptor would. */
async function buildFrom(
  name: string,
  shape: Shape,
  secretKeys: readonly Uint8Array[],
  draws: Draws,
  { committed, ephemeral0 }: Dishonest = {}
): Promise<Built> {
  const { suite } = shape;
  const publicKeys = secretKeys.map((sk) => canonicalKeyOf(suite, sk));
  const ephemerals = draws.ephemeralKeys.map((e, i) =>
    ephemeralOf(suite, e, publicKeys[i])
  );
  const envelope = await build({
    suite,
    threshold: shape.threshold,
    recipients: publicKeys,
    plaintext: shape.plaintext,
    aad: shape.aad,
    dataKey: draws.dataKey,
    shares: draws.shares,
    committed,
    ephemerals:
      ephemeral0 === undefined ? ephemerals : [ephemeral0, ...ephemerals.slice(1)],
    wrapNonces: draws.wrapNonces,
    contentNonce: draws.contentNonce,
  });
  return { name, shape, secretKeys, envelope };
}

// each holder's share, by SPEC.md's unwrapping steps
const sharesOf = (b: Built) =>
  b.secretKeys.map((sk) => decryptShareBySpec(b.shape.suite, sk, b.envelope));

function nameOf({ suite, threshold, n, plaintext, aad }: Shape): string {
  const parts = [hex(suite.id), `${threshold}-of-${n}`];
  if (plaintext.length === 0) {
    parts.push("empty plaintext");
  }
  if (aad.length === 0) {
    parts.push("no aad");
  }
  return parts.join(", ");
}

async function honest(shape: Shape): Promise<{ built: Built; vector: EnvelopeVector }> {
  const name = nameOf(shape);
  const curve = shape.suite.ellipticCurve;
  const secretKeys = range(shape.n).map((i) =>
    secretKey(curve, `${name}/recipient ${i}`)
  );
  const draws = await drawsFor(shape, name);
  const built = await buildFrom(name, shape, secretKeys, draws);
  const vector: EnvelopeVector = {
    name,
    suite: shape.suite.id,
    threshold: shape.threshold,
    recipients: secretKeys.map((sk) => ({
      secretKey: bytesToHex(sk),
      publicKey: bytesToHex(canonicalKeyOf(shape.suite, sk)),
    })),
    plaintext: bytesToHex(shape.plaintext),
    aad: bytesToHex(shape.aad),
    dataKey: bytesToHex(draws.dataKey),
    shares: draws.shares.map(bytesToHex),
    wraps: draws.ephemeralKeys.map((e, i) => ({
      ephemeralKey: bytesToHex(e),
      nonce: bytesToHex(draws.wrapNonces[i]),
    })),
    contentNonce: bytesToHex(draws.contentNonce),
    envelope: bytesToHex(built.envelope),
    decryptedShares: sharesOf(built).map(bytesToHex),
  };
  return { built, vector };
}

const suiteOf = (id: number): Suite => {
  const suite = SPEC_SUITES.find((s) => s.id === id);
  if (suite === undefined) {
    throw new Error(`no suite ${hex(id)}`);
  }
  return suite;
};

// every suite as 2-of-3, then each curve as 2-of-2 with nothing to encrypt, and as 3-of-5,
// then 0x01 with K and N at their limit
const SHAPES: readonly Shape[] = [
  ...SPEC_SUITES.map((suite) => ({
    suite,
    threshold: 2,
    n: 3,
    plaintext: PLAINTEXT,
    aad: AAD,
  })),
  ...[0x01, 0x11, 0x21].map((id) => ({
    suite: suiteOf(id),
    threshold: 2,
    n: 2,
    plaintext: EMPTY,
    aad: EMPTY,
  })),
  ...[0x0c, 0x13, 0x23].map((id) => ({
    suite: suiteOf(id),
    threshold: 3,
    n: 5,
    plaintext: PLAINTEXT,
    aad: EMPTY,
  })),
  { suite: suiteOf(0x01), threshold: 255, n: 255, plaintext: PLAINTEXT, aad: AAD },
];

// a copy of `bytes` with `change` applied
function edited(bytes: Uint8Array, change: (copy: Uint8Array) => void): Uint8Array {
  const copy = Uint8Array.from(bytes);
  change(copy);
  return copy;
}

const flipped = (bytes: Uint8Array, offset: number) =>
  edited(bytes, (b) => {
    b[offset] ^= 0x01;
  });

// where entry i and wrapped share i start, and where the header ends
function layout({ suite, n }: Shape) {
  const prelude = 36 + 64 * n;
  return {
    fingerprint: (i: number) => 36 + 64 * i,
    commitment: (i: number) => 36 + 64 * i + 32,
    wrapped: (i: number) => prelude + i * suite.wrappedLength,
    header: prelude + n * suite.wrappedLength,
  };
}

// draws for another envelope to the base's holders
const drawsOf = (base: Built, label: string) =>
  drawsFor(base.shape, `${base.name}, ${label}`);

/** Another envelope to the base's holders, with other draws, as `dishonest` asks. */
async function variant(
  base: Built,
  label: string,
  change: (draws: Draws) => Draws = (d) => d,
  dishonest: Dishonest = {}
): Promise<Built> {
  const draws = change(await drawsOf(base, label));
  return buildFrom(base.name, base.shape, base.secretKeys, draws, dishonest);
}

class Failures {
  readonly list: FailureVector[] = [];

  // Inputs to the base's suite that break `fault`, one rule of encrypt's step 1, and no
  // other, so every other check passes them.
  encrypt(
    base: Built,
    what: string,
    recipients: readonly Uint8Array[],
    threshold: number,
    fault: string
  ): void {
    const { suite } = base.shape;
    const faults = encryptInputFaults(suite, recipients, threshold);
    if (faults.length !== 1 || faults[0] !== fault) {
      throw new Error(`${what}: breaks [${faults.join("; ")}], not only ${fault}`);
    }
    this.list.push({
      name: `${hex(suite.id)}: ${what}`,
      operation: "encrypt",
      suite: suite.id,
      recipients: recipients.map(bytesToHex),
      threshold,
      plaintext: bytesToHex(PLAINTEXT),
      aad: bytesToHex(AAD),
      error: "InvalidArgument",
    });
  }

  decryptShare(
    base: Built,
    what: string,
    error: ErrorCode,
    envelope: Uint8Array,
    secretKey: Uint8Array = base.secretKeys[0]
  ): void {
    this.list.push({
      name: `${base.name}: ${what}`,
      operation: "decryptShare",
      envelope: bytesToHex(envelope),
      secretKey: bytesToHex(secretKey),
      error,
    });
  }

  combine(
    base: Built,
    what: string,
    error: ErrorCode,
    shares: readonly Uint8Array[],
    {
      envelope = base.envelope,
      aad = base.shape.aad,
      positions,
    }: { envelope?: Uint8Array; aad?: Uint8Array; positions?: readonly number[] } = {}
  ): void {
    this.list.push({
      name: `${base.name}: ${what}`,
      operation: "combine",
      envelope: bytesToHex(envelope),
      shares: shares.map(bytesToHex),
      aad: bytesToHex(aad),
      error,
      ...(positions === undefined ? {} : { positions }),
    });
  }

  // a parse failure, through decryptShare and through combine
  parse(base: Built, what: string, error: ErrorCode, envelope: Uint8Array): void {
    this.decryptShare(base, what, error, envelope);
    const shares = sharesOf(base).slice(0, base.shape.threshold);
    this.combine(base, what, error, shares, { envelope });
  }
}

function parseFailures(f: Failures, base: Built): void {
  const env = base.envelope;
  const at = layout(base.shape);
  const n = base.shape.n;
  const content = at.header + base.shape.suite.nonceLength + 16;
  f.parse(base, "3 bytes", "MalformedEnvelope", env.slice(0, 3));
  f.parse(base, "version 0x02 in 3 bytes", "MalformedEnvelope", Uint8Array.of(2, 1, 2));
  f.parse(
    base,
    "version 0x02",
    "UnsupportedVersion",
    edited(env, (b) => (b[0] = 2))
  );
  f.parse(
    base,
    "suite 0x00",
    "UnsupportedSuite",
    edited(env, (b) => (b[1] = 0))
  );
  f.parse(
    base,
    "threshold 1",
    "MalformedEnvelope",
    edited(env, (b) => (b[2] = 1))
  );
  f.parse(
    base,
    `threshold ${n + 1} of ${n}`,
    "MalformedEnvelope",
    edited(env, (b) => (b[2] = n + 1))
  );
  f.parse(
    base,
    "one byte short of the header, nonce and tag",
    "MalformedEnvelope",
    env.slice(0, content - 1)
  );
  f.parse(
    base,
    "entry 1 with entry 0's fingerprint",
    "MalformedEnvelope",
    edited(env, (b) =>
      b.set(env.subarray(at.fingerprint(0), at.fingerprint(0) + 32), at.fingerprint(1))
    )
  );
  f.parse(
    base,
    "entry 1 with entry 0's commitment",
    "MalformedEnvelope",
    edited(env, (b) =>
      b.set(env.subarray(at.commitment(0), at.commitment(0) + 32), at.commitment(1))
    )
  );
}

const GROUP_ORDER = bigEndian32(secp256k1.Point.Fn.ORDER);
const SECP256K1_PRIME = secp256k1.Point.Fp.ORDER;

// secp256k1 points with x = 1 and with y = 1, so adding p to that coordinate still fits in
// 32 bytes
function pointsAtOne() {
  const xIsOne = secp256k1.Point.fromBytes(concat(Uint8Array.of(0x02), bigEndian32(1n)));
  // x is a cube root of 1 − 7 modulo p
  const yIsOne = secp256k1.Point.fromAffine({
    x: 0x1fe1e5ef3fceb5c135ab7741333ce5a6e80d68167653f6b2b24bcbcfaaaff507n,
    y: 1n,
  });
  yIsOne.assertValidity();
  return { x: xIsOne, y: yIsOne };
}

// `point` uncompressed, with p added to one coordinate
function plusPrime(
  point: typeof secp256k1.Point.BASE,
  coordinate: "x" | "y"
): Uint8Array {
  const { x, y } = point.toAffine();
  const p = SECP256K1_PRIME;
  return concat(
    Uint8Array.of(0x04),
    bigEndian32(coordinate === "x" ? x + p : x),
    bigEndian32(coordinate === "y" ? y + p : y)
  );
}

// `point` compressed, with p added to x
const compressedPlusPrime = (point: typeof secp256k1.Point.BASE): Uint8Array =>
  concat(
    point.toBytes(true).subarray(0, 1),
    bigEndian32(point.toAffine().x + SECP256K1_PRIME)
  );

function parses(parse: () => unknown): boolean {
  try {
    parse();
    return true;
  } catch {
    return false;
  }
}

async function decryptShareFailures(
  f: Failures,
  secp: Built,
  x: Built,
  ed: Built,
  compressedE: readonly Built[]
): Promise<void> {
  const env = secp.envelope;
  const at = layout(secp.shape);
  f.decryptShare(secp, "secret key 0", "InvalidArgument", env, new Uint8Array(32));
  f.decryptShare(
    secp,
    "secret key equal to the group order",
    "InvalidArgument",
    env,
    GROUP_ORDER
  );
  f.decryptShare(
    secp,
    "a key that isn't a recipient's",
    "NotARecipient",
    env,
    secretKey("secp256k1", `${secp.name}/not a recipient`)
  );
  f.decryptShare(
    secp,
    "wrapped share 0's ciphertext altered",
    "ShareDecryptionFailed",
    flipped(env, at.wrapped(1) - 1)
  );

  // Entry 0 and wrapped share 0 from another envelope to the same holders. The wrap is bound
  // to that envelope's prelude, so it doesn't unwrap in this one.
  const other = await variant(secp, "another envelope");
  const copied = edited(env, (b) => {
    b.set(
      other.envelope.subarray(at.fingerprint(0), at.commitment(0) + 32),
      at.fingerprint(0)
    );
    b.set(other.envelope.subarray(at.wrapped(0), at.wrapped(1)), at.wrapped(0));
  });
  f.decryptShare(
    secp,
    "entry 0 copied from another envelope",
    "ShareDecryptionFailed",
    copied
  );

  // E's last byte changed: an uncompressed point off the curve
  const offCurve = flipped(env, at.wrapped(0) + 64);
  if (
    parses(() =>
      secp256k1.Point.fromBytes(offCurve.subarray(at.wrapped(0), at.wrapped(0) + 65))
    )
  ) {
    throw new Error("the altered E still lies on the curve");
  }
  f.decryptShare(secp, "E off the curve", "ShareDecryptionFailed", offCurve);

  // Wrapped share 0 sealed under the key that E gives with the holder's secret key, by
  // SPEC.md's steps: on x25519 and ed25519, S is E as given, X25519 masks bit 255 and reduces
  // u, and ed25519's s is reduced. An implementation that derives the key that way, but
  // checks E neither itself nor in its ECIES library, unwraps it. Each share must open by
  // those steps without E's checks.
  const unwrapsWithoutChecks = (
    base: Built,
    what: string,
    envelope: Uint8Array,
    reading: Reading = {}
  ) => {
    const { suite } = base.shape;
    if (!parses(() => decryptShareBySpec(suite, base.secretKeys[0], envelope, reading))) {
      throw new Error(`${base.name}: ${what}: doesn't open by SPEC.md's steps`);
    }
    f.decryptShare(base, what, "ShareDecryptionFailed", envelope);
  };

  // A secp256k1 E that breaks one of E's rules reads, without that rule's check, as a point,
  // given here as S and Z in the HKDF input's form. One vector re-encodes that point as S, as
  // SPEC.md's Unwrapping and eciesjs do. Where E has S's length but other bytes, another
  // takes S as E's bytes. Each opens under its own S only, and under its own reading: not
  // with E's checks, nor under the readings in `notUnder`.
  const badSecpE = async (
    base: Built,
    what: string,
    wrappedAs: string,
    E: Uint8Array,
    { S: reEncoded, Z }: { readonly S: Uint8Array; readonly Z: Uint8Array },
    reading: Reading,
    notUnder: readonly Reading[] = []
  ) => {
    const { suite } = base.shape;
    if (parses(() => secp256k1.Point.fromBytes(E))) {
      throw new Error(`${base.name}: ${what}: E still parses`);
    }
    const isReEncoded = bytesToHex(E) === bytesToHex(reEncoded);
    const sWays = E.length === reEncoded.length && !isReEncoded ? [false, true] : [false];
    for (const sAsGiven of sWays) {
      const label = isReEncoded
        ? what
        : `${what} and S ${sAsGiven ? "as given" : "re-encoded"}`;
      const S = sAsGiven ? E : reEncoded;
      const { envelope } = await variant(base, label, undefined, {
        ephemeral0: { E, S, Z },
      });
      const holder = base.secretKeys[0];
      const other = { ...reading, sAsGiven: !sAsGiven };
      if (
        !isReEncoded &&
        parses(() => decryptShareBySpec(suite, holder, envelope, other))
      ) {
        throw new Error(`${base.name}: ${label}: opens under the other S too`);
      }
      unwrapsWithoutChecks(base, `${label}, ${wrappedAs}`, envelope, {
        ...reading,
        sAsGiven,
      });
      for (const wrong of [{}, ...notUnder]) {
        if (
          parses(() =>
            decryptShareBySpec(suite, holder, envelope, { ...wrong, sAsGiven })
          )
        ) {
          throw new Error(`${base.name}: ${label}: opens without its reading too`);
        }
      }
    }
  };

  // S and Z for an E that reads as `point`, on the curve
  const keysOf = (base: Built, point: typeof secp256k1.Point.BASE) => {
    const compressed = base.shape.suite.isHkdfKeyCompressed;
    const S = point.toBytes(compressed);
    return { S, Z: secp256k1.getSharedSecret(base.secretKeys[0], S, compressed) };
  };

  // A coordinate of p or more, read modulo p: x or y in an uncompressed E, and x in a
  // compressed one.
  const atOne = pointsAtOne();
  for (const base of [secp, ...compressedE]) {
    const compressed = base.shape.suite.isEphemeralKeyCompressed;
    const coordinates: readonly ("x" | "y")[] = compressed ? ["x"] : ["x", "y"];
    for (const coordinate of coordinates) {
      const point = atOne[coordinate];
      await badSecpE(
        base,
        `E with ${coordinate} = p + 1`,
        `the share wrapped as if ${coordinate} were 1`,
        compressed ? compressedPlusPrime(point) : plusPrime(point, coordinate),
        keysOf(base, point),
        { aboveP: true }
      );
    }
  }

  // Off the curve. 5³ + 7 = 132 isn't a square modulo p, so no point has x = 5, and the
  // square root (x³ + 7)^((p + 1)/4) gives a root of −132 instead. So (5, y) lies on
  // y² = x³ − 257, where formulas that don't use b, such as the affine ones, multiply it.
  // It's E uncompressed, and the point that a compressed x = 5 reads as.
  // The compressed vectors' names say y is that root itself, and their E's prefix 0x02 says
  // y is even.
  const Fp = secp256k1.Point.Fp;
  const root = Fp.pow(132n, (Fp.ORDER + 1n) / 4n);
  const atFive = { x: 5n, y: root };
  if (atFive.y & 1n) {
    throw new Error("y at x = 5 is odd, so the prefix 0x02 doesn't give it");
  }
  if (Fp.sqr(atFive.y) !== Fp.neg(132n)) {
    throw new Error("(5, y) isn't on y² = x³ − 257");
  }
  // the affine formulas give noble's product on the curve, and stay on the point's curve off it
  const [sk] = secp.secretKeys;
  if (
    bytesToHex(sec1(affineMultiply(atOne.x.toAffine(), sk), true)) !==
    bytesToHex(secp256k1.getSharedSecret(sk, atOne.x.toBytes(true), true))
  ) {
    throw new Error("the affine formulas don't give noble's product");
  }
  const atFiveKeysOf = (base: Built) => {
    const compressed = base.shape.suite.isHkdfKeyCompressed;
    const product = affineMultiply(atFive, base.secretKeys[0]);
    if (curveB(product) !== curveB(atFive)) {
      throw new Error("sk·(5, y) isn't on y² = x³ − 257");
    }
    return { S: sec1(atFive, compressed), Z: sec1(product, compressed) };
  };
  const byFormulas = "by formulas that don't use b";
  await badSecpE(
    secp,
    "E off the curve at x = 5",
    `the share wrapped under sk·E ${byFormulas}`,
    sec1(atFive, false),
    atFiveKeysOf(secp),
    { offCurve: true }
  );
  for (const base of compressedE) {
    await badSecpE(
      base,
      "E with no point at x = 5",
      `the share wrapped as if y were 132^((p + 1)/4), ${byFormulas}`,
      sec1(atFive, true),
      atFiveKeysOf(base),
      { offCurve: true }
    );
  }

  // E's form, with the point at x = 1, whose y is even: the hybrid prefix 0x06 in 65 bytes,
  // read as 0x04, and 0x04 in 33 bytes. A decoder that takes y's parity from the prefix's low
  // bit reads that 0x04 as 0x02. One that takes every prefix but 0x02 as odd reads it as
  // 0x03, the point with odd y.
  const xIsOne = atOne.x;
  await badSecpE(
    secp,
    "E with the hybrid prefix 0x06",
    "the share wrapped as if the prefix were 0x04",
    edited(xIsOne.toBytes(false), (b) => {
      b[0] = 0x06;
    }),
    keysOf(secp, xIsOne),
    { anyPrefix: "low bit" }
  );
  // A decoder that takes a hybrid prefix checks it against y's parity, so it refuses 0x07
  // with this even y, and the 0x06 vector covers 0x07.
  const oddPrefixEvenY = edited(xIsOne.toBytes(false), (b) => {
    b[0] = 0x07;
  });
  if (parses(() => secp256k1PointOf(oddPrefixEvenY, { anyPrefix: "low bit" }))) {
    throw new Error("the reader takes a hybrid prefix that doesn't match y's parity");
  }
  const parities = [
    { y: "even", point: xIsOne, prefix: "0x02", anyPrefix: "low bit" },
    { y: "odd", point: xIsOne.negate(), prefix: "0x03", anyPrefix: "0x02 is even" },
  ] as const;
  for (const row of parities) {
    const { y, point, prefix, anyPrefix } = row;
    const notUnder = parities
      .filter((r) => r !== row)
      .map((r) => ({ anyPrefix: r.anyPrefix }));
    for (const base of compressedE) {
      await badSecpE(
        base,
        `E with the prefix 0x04 in 33 bytes for ${y} y`,
        `the share wrapped as if the prefix were ${prefix}`,
        edited(xIsOne.toBytes(true), (b) => {
          b[0] = 0x04;
        }),
        keysOf(base, point),
        { anyPrefix },
        notUnder
      );
    }
  }

  const zero = new Uint8Array(32);
  unwrapsWithoutChecks(
    x,
    "E of small order (u = 0), the share wrapped under Z = 0",
    (
      await variant(x, "E of small order", undefined, {
        ephemeral0: { E: zero, S: zero, Z: zero },
      })
    ).envelope
  );
  const xKey = await drawsOf(x, "E with bit 255 set");
  const honestX = ephemeralOf(
    x.shape.suite,
    xKey.ephemeralKeys[0],
    canonicalKeyOf(x.shape.suite, x.secretKeys[0])
  );
  const highBit = edited(honestX.E, (b) => {
    b[31] |= 0x80;
  });
  unwrapsWithoutChecks(
    x,
    "E with bit 255 set, the share wrapped as if it were clear",
    (
      await variant(x, "E with bit 255 set", undefined, {
        ephemeral0: { E: highBit, S: highBit, Z: honestX.Z },
      })
    ).envelope
  );
  // u = p + 9 has bit 255 clear, but X25519 reduces it to 9, the base point, so Z is the
  // holder's own public key
  const aboveThePrime = edited(new Uint8Array(32), (b) => {
    b.fill(0xff);
    b[0] = 0xf6;
    b[31] = 0x7f;
  });
  unwrapsWithoutChecks(
    x,
    "E above the prime (u = p + 9), the share wrapped as if it were 9",
    (
      await variant(x, "E above the prime", undefined, {
        ephemeral0: {
          E: aboveThePrime,
          S: aboveThePrime,
          Z: canonicalKeyOf(x.shape.suite, x.secretKeys[0]),
        },
      })
    ).envelope
  );

  const identity = edited(new Uint8Array(32), (b) => {
    b[0] = 1;
  });
  unwrapsWithoutChecks(
    ed,
    "E the identity point, the share wrapped under Z = the identity",
    (
      await variant(ed, "E the identity point", undefined, {
        ephemeral0: { E: identity, S: identity, Z: identity },
      })
    ).envelope
  );
  const edKey = await drawsOf(ed, "E with a small-order component");
  const torsion = ed25519.Point.fromHex(ED25519_TORSION_SUBGROUP[1]);
  const mixed = ed25519.Point.BASE.multiply(ed25519Scalar(edKey.ephemeralKeys[0])).add(
    torsion
  );
  if (mixed.isTorsionFree()) {
    throw new Error("E + T is still in the prime-order subgroup");
  }
  const holderPoint = mixed.multiply(ed25519Scalar(ed.secretKeys[0]));
  unwrapsWithoutChecks(
    ed,
    "E with a small-order component, the share wrapped under Z = [s]·E with s reduced",
    (
      await variant(ed, "E with a small-order component", undefined, {
        ephemeral0: { E: mixed.toBytes(), S: mixed.toBytes(), Z: holderPoint.toBytes() },
      })
    ).envelope
  );

  // a dishonest encryptor's envelopes
  f.decryptShare(
    secp,
    "commitment 0 over another share",
    "CommitmentMismatch",
    (
      await variant(secp, "commitment 0 over another share", undefined, {
        committed: (
          await drawsOf(secp, "commitment 0 over another share")
        ).shares.map((s, i) => (i === 0 ? flipped(s, 0) : s)),
      })
    ).envelope
  );
  f.decryptShare(
    secp,
    "share 0 with x-coordinate 0",
    "MalformedShare",
    (
      await variant(secp, "share 0 with x-coordinate 0", (d) => ({
        ...d,
        shares: d.shares.map((s, i) => (i === 0 ? edited(s, (b) => (b[32] = 0)) : s)),
      }))
    ).envelope
  );
}

async function combineFailures(f: Failures, base: Built): Promise<void> {
  const [s0, s1, s2] = sharesOf(base);
  const n = base.shape.n;
  f.combine(
    base,
    "share 0 with version 0x02 and share 1 a byte short",
    "MalformedShare",
    [edited(s0, (b) => (b[0] = 2)), s1.slice(0, 66), s2],
    { positions: [0, 1] }
  );
  const other = sharesOf(await variant(base, "another envelope"));
  f.combine(base, "share 1 from another envelope", "WrongEnvelope", [s0, other[1]], {
    positions: [1],
  });
  // each step checks every share before the next step: share 0's commitment comes later
  f.combine(
    base,
    "share 0 altered and share 1 from another envelope",
    "WrongEnvelope",
    [flipped(s0, 34), other[1]],
    { positions: [1] }
  );
  f.combine(
    base,
    `share 1 naming index ${n}`,
    "MalformedShare",
    [s0, edited(s1, (b) => (b[33] = n))],
    { positions: [1] }
  );
  f.combine(
    base,
    "share 0 with x-coordinate 0",
    "MalformedShare",
    [edited(s0, (b) => (b[66] = 0)), s1],
    { positions: [0] }
  );
  f.combine(base, "share 1 altered", "CommitmentMismatch", [s0, flipped(s1, 34)], {
    positions: [1],
  });
  f.combine(
    base,
    "an altered copy of share 0 at position 1",
    "CommitmentMismatch",
    [s0, flipped(s0, 34)],
    { positions: [1] }
  );
  f.combine(base, "share 0 twice", "DuplicateShare", [s0, s1, s0], { positions: [2] });
  f.combine(base, "one share", "NotEnoughShares", [s2]);
  f.combine(base, "the wrong aad", "DecryptionFailed", [s0, s1], {
    aad: ascii("prod/other.env"),
  });
  f.combine(base, "the ciphertext altered", "DecryptionFailed", [s0, s1], {
    envelope: flipped(base.envelope, base.envelope.length - 1),
  });

  // a dishonest encryptor's envelopes: every share matches its commitment
  const sameX = await variant(base, "shares 0 and 1 on one x-coordinate", (d) => ({
    ...d,
    shares: d.shares.map((s, i) =>
      i === 1 ? edited(s, (b) => (b[32] = d.shares[0][32])) : s
    ),
  }));
  f.combine(
    base,
    "shares 0 and 1 on one x-coordinate",
    "InconsistentShares",
    sharesOf(sameX).slice(0, 2),
    { envelope: sameX.envelope }
  );

  const otherShares = (await drawsOf(base, "the other data key")).shares;
  const otherKey = await variant(base, "shares of another data key", (d) => ({
    ...d,
    shares: otherShares,
  }));
  f.combine(
    base,
    "shares of another data key",
    "InconsistentShares",
    sharesOf(otherKey).slice(0, 2),
    { envelope: otherKey.envelope }
  );

  // share 2 on another polynomial through the same data key, at its own x-coordinate
  const label = `${base.name}, share 2 on another polynomial`;
  const draws = await drawsFor(base.shape, label);
  const second = await split(
    draws.dataKey,
    n,
    base.shape.threshold,
    `${label}/x-coordinates`,
    `${label}/other coefficients`
  );
  const offPolynomial = await buildFrom(base.name, base.shape, base.secretKeys, {
    ...draws,
    shares: draws.shares.map((s, i) => (i === 2 ? second[2] : s)),
  });
  f.combine(
    base,
    "share 2 on another polynomial",
    "InconsistentShares",
    sharesOf(offPolynomial),
    { envelope: offPolynomial.envelope }
  );

  // shares on a polynomial of degree K: no K of them give the data key, and only
  // interpolating through more would (SPEC.md, "Recovery")
  const degreeLabel = `${base.name}, shares of degree K`;
  const degreeDraws = await drawsFor(base.shape, degreeLabel);
  const degreeK = await buildFrom(base.name, base.shape, base.secretKeys, {
    ...degreeDraws,
    shares: await split(
      degreeDraws.dataKey,
      n,
      base.shape.threshold + 1,
      `${degreeLabel}/x-coordinates`,
      `${degreeLabel}/coefficients of degree K`
    ),
  });
  f.combine(
    base,
    `all ${n} shares on a polynomial of degree K`,
    "InconsistentShares",
    sharesOf(degreeK),
    { envelope: degreeK.envelope }
  );
}

const NOT_SEC1 = "not a 33- or 65-byte SEC1 point";

// Each vector breaks one rule of encrypt's step 1. A bad key takes the place of one of the
// base envelope's recipients, and is made from that recipient's key where it can be, so a
// port that repairs it finds no duplicate either. It replaces the last recipient on
// secp256k1, the first on x25519 and the middle one on ed25519, so a check that skips any
// one position fails some vector.
function encryptFailures(f: Failures, secp: Built, x: Built, ed: Built): void {
  const keysOf = (b: Built) =>
    b.secretKeys.map((sk) => canonicalKeyOf(b.shape.suite, sk));
  const badKey =
    (b: Built, at: number) => (what: string, key: Uint8Array, fault: string) => {
      const recipients = keysOf(b).map((k, i) => (i === at ? key : k));
      f.encrypt(b, `recipient ${at} ${what}`, recipients, 2, `recipient ${at}: ${fault}`);
    };
  const badSecp = badKey(secp, 2);
  const badX = badKey(x, 0);
  const badEd = badKey(ed, 1);

  const keys = keysOf(secp);
  f.encrypt(secp, "threshold 1 of 3", keys, 1, "K below 2");
  f.encrypt(secp, "threshold 0 of 3", keys, 0, "K below 2");
  f.encrypt(secp, "threshold 4 of 3", keys, 4, "K above N");
  // An N kept in one byte reads 256 recipients as 0, which K ≤ N refuses anyway, and 258 as 2
  for (const n of [256, 258]) {
    const many = range(n).map((i) =>
      canonicalKeyOf(
        secp.shape.suite,
        secretKey("secp256k1", `${secp.name}, ${n} recipients/recipient ${i}`)
      )
    );
    f.encrypt(secp, `${n} recipients, threshold 2`, many, 2, "N above 255");
  }

  const atOne = pointsAtOne();
  const above = "a coordinate not below p";
  badSecp("compressed, with x = p + 1", compressedPlusPrime(atOne.x), above);
  badSecp("uncompressed, with x = p + 1", plusPrime(atOne.x, "x"), above);
  badSecp("uncompressed, with y = p + 1", plusPrime(atOne.y, "y"), above);
  badSecp(
    "compressed, with x = 5, which no point has",
    concat(Uint8Array.of(0x02), bigEndian32(5n)),
    "not on the curve"
  );
  const uncompressed = secp256k1.Point.fromBytes(keys[2]).toBytes(false);
  badSecp("uncompressed, off the curve", flipped(uncompressed, 64), "not on the curve");
  badSecp(
    "with the hybrid prefix",
    edited(uncompressed, (b) => (b[0] = 0x06 | (b[64] & 1))),
    NOT_SEC1
  );
  badSecp(
    "compressed, with prefix 0x05",
    edited(keys[2], (b) => (b[0] = 0x05)),
    NOT_SEC1
  );
  badSecp(
    "compressed, with a trailing 0x00",
    concat(keys[2], Uint8Array.of(0)),
    NOT_SEC1
  );
  badSecp(
    "uncompressed, with a trailing 0x00",
    concat(uncompressed, Uint8Array.of(0)),
    NOT_SEC1
  );
  badSecp("as 64 bytes, without a prefix", uncompressed.slice(1), NOT_SEC1);
  badSecp("as its 32-byte x", keys[2].slice(1), NOT_SEC1);
  badSecp("as 0x00, the point at infinity", Uint8Array.of(0), NOT_SEC1);
  badSecp("as 0 bytes", EMPTY, NOT_SEC1);

  // x25519
  const xKey = keysOf(x)[0];
  badX("of 31 bytes", xKey.slice(0, 31), "not 32 bytes");
  badX("of 33 bytes", concat(xKey, Uint8Array.of(0)), "not 32 bytes");
  badX(
    "with bit 255 set",
    edited(xKey, (b) => (b[31] |= 0x80)),
    "u not below p"
  );
  badX(
    "with u = p + 9, which X25519 reduces to 9",
    hexToBytes(`f6${"ff".repeat(30)}7f`),
    "u not below p"
  );
  for (const [what, u] of [
    ["with u = 0, of small order", "00".repeat(32)],
    ["with u = 1, of small order", `01${"00".repeat(31)}`],
    [
      "with a u of order 8",
      "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    ],
    [
      "with the other u of order 8",
      "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    ],
    ["with u = p − 1, of small order", `ec${"ff".repeat(30)}7f`],
  ] as const) {
    badX(what, hexToBytes(u), "small order");
  }

  // ed25519. No key breaks only the canonical encoding: every y + p below 2^255 that
  // decodes is of small order or outside the prime-order subgroup.
  const edKey = keysOf(ed)[1];
  badEd("of 33 bytes", concat(edKey, Uint8Array.of(0)), "not 32 bytes");
  badEd(
    "with y = 2, which no point has",
    hexToBytes(`02${"00".repeat(31)}`),
    "not on the curve"
  );
  badEd("as the identity point", hexToBytes(`01${"00".repeat(31)}`), "small order");
  badEd(
    "plus a point of order 8",
    ed25519.Point.fromBytes(edKey)
      .add(ed25519.Point.fromHex(ED25519_TORSION_SUBGROUP[1]))
      .toBytes(),
    "outside the prime-order subgroup"
  );

  // the same recipient twice, as given and in the other SEC1 form
  const twice = "recipients 0 and 2: the same pk*";
  f.encrypt(
    secp,
    "recipient 2 equal to recipient 0",
    [...keys.slice(0, 2), keys[0]],
    2,
    twice
  );
  f.encrypt(
    secp,
    "recipient 2 as recipient 0's key, uncompressed",
    [...keys.slice(0, 2), secp256k1.Point.fromBytes(keys[0]).toBytes(false)],
    2,
    twice
  );
}

/** The vectors, as vectors/v1.json holds them. */
export async function generateVectors(): Promise<Vectors> {
  const built = await Promise.all(SHAPES.map(honest));
  const byName = (name: string) => {
    const found = built.find((b) => b.vector.name === name);
    if (found === undefined) {
      throw new Error(`no envelope ${name}`);
    }
    return found.built;
  };
  const failures = new Failures();
  const secp = byName("0x01, 2-of-3");
  const x = byName("0x11, 2-of-3");
  const ed = byName("0x21, 2-of-3");
  parseFailures(failures, secp);
  await decryptShareFailures(failures, secp, x, ed, [
    byName("0x04, 2-of-3"),
    byName("0x0a, 2-of-3"),
  ]);
  await combineFailures(failures, secp);
  encryptFailures(failures, secp, x, ed);
  return {
    description:
      "SPEC.md's test vectors for envelope version 1, in hex. Generated by tests/helpers/vectors.ts.",
    envelopes: built.map((b) => b.vector),
    failures: failures.list,
  };
}

/** The file's text: two-space JSON and a final newline. */
export const serialize = (vectors: Vectors): string =>
  `${JSON.stringify(vectors, null, 2)}\n`;
