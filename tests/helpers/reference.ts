// SPEC.md's procedures, written from its text on noble and shamir-secret-sharing directly,
// independent of src/. The builder lets a test play a dishonest encryptor; the opener runs
// the unwrapping steps without E's checks on x25519 and ed25519, and on secp256k1 skips the
// checks a Reading names, as an implementation without them would. encryptInputFaults lists
// the rules of encrypt's step 1 that an input breaks.

import { gcm } from "@noble/ciphers/aes";
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { hkdf } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256, sha512 } from "@noble/hashes/sha2";
import { bytesToHex, hexToBytes, randomBytes } from "@noble/hashes/utils";
import { combine, split } from "shamir-secret-sharing";

import type { Suite } from "../../src/suites";

export const concat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
};

const ascii = (s: string) => new TextEncoder().encode(s);
const EMPTY = new Uint8Array(0);
const hashOf = (domain: string, data: Uint8Array) => sha256(concat(ascii(domain), data));
const kdf = (ikm: Uint8Array, info: Uint8Array) => hkdf(sha256, ikm, EMPTY, info, 32);

export const fingerprint = (pk: Uint8Array) =>
  hashOf("ecies-threshold/v1/fingerprint", pk);
export const commitment = (share: Uint8Array) =>
  hashOf("ecies-threshold/v1/share", share);
export const envelopeId = (prelude: Uint8Array) =>
  hashOf("ecies-threshold/v1/envelope-id", prelude);
export const wrapAD = (i: number, prelude: Uint8Array) =>
  concat(ascii("ecies-threshold/v1/wrap"), Uint8Array.of(i), prelude);
export const contentKey = (dk: Uint8Array) =>
  kdf(dk, ascii("ecies-threshold/v1/content"));
export const keyCheck = (dk: Uint8Array) =>
  kdf(dk, ascii("ecies-threshold/v1/key-check"));
// the PRK both are expanded from: RFC 5869's HKDF-Extract(salt, IKM) is HMAC-Hash(salt, IKM)
export const prkOf = (dk: Uint8Array) => hmac(sha256, EMPTY, dk);

function aead(suite: Suite, key: Uint8Array, nonce: Uint8Array, ad: Uint8Array) {
  return suite.symmetricAlgorithm === "aes-256-gcm"
    ? gcm(key, nonce, ad)
    : xchacha20poly1305(key, nonce, ad);
}

// SPEC.md puts the tag before the ciphertext; noble puts it after
function seal(
  suite: Suite,
  key: Uint8Array,
  nonce: Uint8Array,
  ad: Uint8Array,
  pt: Uint8Array
) {
  const out = aead(suite, key, nonce, ad).encrypt(pt);
  return concat(out.subarray(out.length - 16), out.subarray(0, out.length - 16));
}

function open(
  suite: Suite,
  key: Uint8Array,
  nonce: Uint8Array,
  ad: Uint8Array,
  sealed: Uint8Array
) {
  return aead(suite, key, nonce, ad).decrypt(
    concat(sealed.subarray(16), sealed.subarray(0, 16))
  );
}

// ed25519's s: SHA-512 of the secret key, clamped, read little-endian, reduced mod the order
export function ed25519Scalar(secretKey: Uint8Array): bigint {
  const h = sha512(secretKey).slice(0, 32);
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  let s = 0n;
  for (let i = 31; i >= 0; i--) {
    s = (s << 8n) | BigInt(h[i]);
  }
  return s % ed25519.Point.Fn.ORDER;
}

/** A wrap's ephemeral key E, sender point S and shared point Z. */
export interface Ephemeral {
  readonly E: Uint8Array;
  readonly S: Uint8Array;
  readonly Z: Uint8Array;
}

/** E, S and Z for the ephemeral secret key e and the recipient's key pk. */
export function ephemeralOf(suite: Suite, e: Uint8Array, pk: Uint8Array): Ephemeral {
  if (suite.ellipticCurve === "secp256k1") {
    return {
      E: secp256k1.getPublicKey(e, suite.isEphemeralKeyCompressed),
      S: secp256k1.getPublicKey(e, suite.isHkdfKeyCompressed),
      Z: secp256k1.getSharedSecret(e, pk, suite.isHkdfKeyCompressed),
    };
  }
  if (suite.ellipticCurve === "x25519") {
    const E = x25519.getPublicKey(e);
    return { E, S: E, Z: x25519.getSharedSecret(e, pk) };
  }
  const E = ed25519.getPublicKey(e);
  return { E, S: E, Z: ed25519.Point.fromBytes(pk).multiply(ed25519Scalar(e)).toBytes() };
}

/** E, S and Z for a fresh ephemeral key e and the recipient's key pk. */
export function freshEphemeral(suite: Suite, pk: Uint8Array): Ephemeral {
  const curves = { secp256k1, x25519, ed25519 };
  return ephemeralOf(suite, curves[suite.ellipticCurve].utils.randomSecretKey(), pk);
}

/** wrapped_i = E ‖ nonce ‖ tag ‖ ct, with k = HKDF(S ‖ Z) and AD = wrapAD_i. */
export function wrap(
  suite: Suite,
  { E, S, Z }: Ephemeral,
  i: number,
  prelude: Uint8Array,
  share: Uint8Array,
  nonce: Uint8Array = randomBytes(suite.nonceLength)
): Uint8Array {
  const k = kdf(concat(S, Z), EMPTY);
  return concat(E, nonce, seal(suite, k, nonce, wrapAD(i, prelude), share));
}

export interface Build {
  readonly suite: Suite;
  readonly threshold: number;
  /** each recipient's canonical public key pk* */
  readonly recipients: readonly Uint8Array[];
  readonly plaintext: Uint8Array;
  readonly aad?: Uint8Array;
  /** what keyCheck and the content key derive from; random by default */
  readonly dataKey?: Uint8Array;
  /** the shares to wrap; by default a split of the data key */
  readonly shares?: readonly Uint8Array[];
  /** the shares the commitments cover; by default the wrapped ones */
  readonly committed?: readonly Uint8Array[];
  /** E, S and Z per recipient; by default fresh ones */
  readonly ephemerals?: readonly (Ephemeral | undefined)[];
  /** each wrap's nonce; random by default */
  readonly wrapNonces?: readonly Uint8Array[];
  /** the content's nonce; random by default */
  readonly contentNonce?: Uint8Array;
}

/** An envelope laid out as SPEC.md's encrypt builds it, from whatever parts the test chose. */
export async function build(b: Build): Promise<Uint8Array> {
  const { suite, threshold, recipients } = b;
  const n = recipients.length;
  const dataKey = b.dataKey ?? randomBytes(32);
  const shares = b.shares ?? (await split(dataKey, n, threshold));
  const committed = b.committed ?? shares;
  const table = recipients.flatMap((pk, i) => [
    fingerprint(pk),
    commitment(committed[i]),
  ]);
  const prelude = concat(
    Uint8Array.of(0x01, suite.id, threshold, n),
    keyCheck(dataKey),
    ...table
  );
  const wrapped = shares.map((share, i) => {
    const ephemeral = b.ephemerals?.[i] ?? freshEphemeral(suite, recipients[i]);
    return wrap(suite, ephemeral, i, prelude, share, b.wrapNonces?.[i]);
  });
  const header = concat(prelude, ...wrapped);
  const nonce = b.contentNonce ?? randomBytes(suite.nonceLength);
  const ad = concat(header, b.aad ?? EMPTY);
  return concat(header, nonce, seal(suite, contentKey(dataKey), nonce, ad, b.plaintext));
}

/** pk*, from a secret key. */
export function canonicalKeyOf(suite: Suite, secretKey: Uint8Array): Uint8Array {
  if (suite.ellipticCurve === "secp256k1") {
    return secp256k1.getPublicKey(secretKey, true);
  }
  return suite.ellipticCurve === "x25519"
    ? x25519.getPublicKey(secretKey)
    : ed25519.getPublicKey(secretKey);
}

const bigEndian = (bytes: Uint8Array) =>
  bytes.reduce((n, b) => (n << 8n) | BigInt(b), 0n);
const littleEndian = (bytes: Uint8Array) => bigEndian(Uint8Array.from(bytes).reverse());
export const bigEndian32 = (n: bigint) => hexToBytes(n.toString(16).padStart(64, "0"));
const littleEndian32 = (n: bigint) => bigEndian32(n).reverse();

function power(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = base % modulus;
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) {
      result = (result * b) % modulus;
    }
    b = (b * b) % modulus;
  }
  return result;
}

// secp256k1's field prime (SEC 2), and the prime of x25519's and ed25519's field
const SECP256K1_PRIME = 2n ** 256n - 2n ** 32n - 977n;
const CURVE25519_PRIME = 2n ** 255n - 19n;
// ed25519's group order (RFC 8032)
const ED25519_ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;
const BIT_255 = 2n ** 255n;
// The u-coordinates below the prime whose points have small order, on Curve25519 or its
// twist: 0, 1, the two of order 8, and p − 1. They're libsodium's list without the
// non-canonical values.
const X25519_SMALL_ORDER = [
  "00".repeat(32),
  `01${"00".repeat(31)}`,
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
  `ec${"ff".repeat(30)}7f`,
].map((h) => littleEndian(hexToBytes(h)));

/** The rules a public key breaks, and its pk* when it breaks none. */
interface KeyCheck {
  readonly faults: readonly string[];
  readonly canonical?: Uint8Array;
}

const checked = (faults: string[], key: Uint8Array): KeyCheck =>
  faults.length > 0 ? { faults } : { faults, canonical: key };

// a SEC1 point, 33 bytes compressed or 65 uncompressed, with coordinates below the prime,
// on y² = x³ + 7
function secp256k1KeyCheck(key: Uint8Array): KeyCheck {
  const isCompressed = key.length === 33 && (key[0] === 0x02 || key[0] === 0x03);
  if (!isCompressed && !(key.length === 65 && key[0] === 0x04)) {
    return { faults: ["not a 33- or 65-byte SEC1 point"] };
  }
  const p = SECP256K1_PRIME;
  const x = bigEndian(key.subarray(1, 33));
  const y = isCompressed ? undefined : bigEndian(key.subarray(33));
  const faults: string[] = [];
  if (x >= p || (y !== undefined && y >= p)) {
    faults.push("a coordinate not below p");
  }
  // on the curve, with the coordinates taken modulo p: a compressed x needs x³ + 7 to be
  // a square (Euler's criterion)
  const curve = (x ** 3n + 7n) % p;
  const isOnCurve =
    y === undefined ? power(curve, (p - 1n) / 2n, p) <= 1n : (y * y) % p === curve;
  if (!isOnCurve) {
    faults.push("not on the curve");
  }
  const parity = y === undefined ? key[0] : 0x02 | Number(y & 1n);
  return checked(faults, concat(Uint8Array.of(parity), key.subarray(1, 33)));
}

// 32 bytes, u below the prime, and not of small order. X25519 clears bit 255 and reduces
// u modulo the prime, so that's the u whose order counts.
function x25519KeyCheck(key: Uint8Array): KeyCheck {
  if (key.length !== 32) {
    return { faults: ["not 32 bytes"] };
  }
  const u = littleEndian(key);
  const faults: string[] = [];
  if (u >= CURVE25519_PRIME) {
    faults.push("u not below p");
  }
  if (X25519_SMALL_ORDER.includes((u % BIT_255) % CURVE25519_PRIME)) {
    faults.push("small order");
  }
  return checked(faults, key);
}

// 32 bytes, RFC 8032's canonical encoding, on the curve, in the prime-order subgroup, and
// not of small order
function ed25519KeyCheck(key: Uint8Array): KeyCheck {
  if (key.length !== 32) {
    return { faults: ["not 32 bytes"] };
  }
  const faults: string[] = [];
  if (littleEndian(key) % BIT_255 >= CURVE25519_PRIME) {
    faults.push("y not below p");
  }
  let point: InstanceType<typeof ed25519.Point>;
  try {
    // ZIP 215 decoding takes y modulo p, so the point's other rules can still be judged
    point = ed25519.Point.fromBytes(key, true);
  } catch {
    return { faults: [...faults, "not on the curve"] };
  }
  if (point.toAffine().x === 0n && key[31] & 0x80) {
    faults.push("x = 0 with the sign bit set");
  }
  // in the prime-order subgroup: [L]·P, written [L − 1]·P + P, is the identity
  const timesOrder = point.multiplyUnsafe(ED25519_ORDER - 1n).add(point);
  if (!timesOrder.is0()) {
    faults.push("outside the prime-order subgroup");
  }
  if (point.multiplyUnsafe(8n).is0()) {
    faults.push("small order");
  }
  return checked(faults, key);
}

/**
 * The rules of encrypt's step 1 that these inputs break, by SPEC.md's text: K and N's
 * limits, each recipient key's rules ("Keys and fingerprints"), and distinct pk*. The suite
 * is given, so the config's rule isn't one of them.
 */
export function encryptInputFaults(
  suite: Suite,
  recipients: readonly Uint8Array[],
  threshold: number
): string[] {
  const n = recipients.length;
  const faults: string[] = [];
  if (threshold < 2) {
    faults.push("K below 2");
  }
  if (threshold > n) {
    faults.push("K above N");
  }
  if (n > 255) {
    faults.push("N above 255");
  }
  const keyCheck = {
    secp256k1: secp256k1KeyCheck,
    x25519: x25519KeyCheck,
    ed25519: ed25519KeyCheck,
  }[suite.ellipticCurve];
  const seen = new Map<string, number>();
  for (const [i, key] of recipients.entries()) {
    const { faults: keyFaults, canonical } = keyCheck(key);
    faults.push(...keyFaults.map((fault) => `recipient ${i}: ${fault}`));
    if (canonical !== undefined) {
      const first = seen.get(bytesToHex(canonical));
      if (first !== undefined) {
        faults.push(`recipients ${first} and ${i}: the same pk*`);
      }
      seen.set(bytesToHex(canonical), first ?? i);
    }
  }
  return faults;
}

function layout(suite: Suite, envelope: Uint8Array) {
  const n = envelope[3];
  const p = 36 + 64 * n;
  const h = p + n * suite.wrappedLength;
  return {
    threshold: envelope[2],
    n,
    prelude: envelope.subarray(0, p),
    header: envelope.subarray(0, h),
  };
}

/** A point (x, y) modulo secp256k1's prime: on secp256k1, or on another curve y² = x³ + b. */
export interface AffinePoint {
  readonly x: bigint;
  readonly y: bigint;
}

const fp = (n: bigint) => ((n % SECP256K1_PRIME) + SECP256K1_PRIME) % SECP256K1_PRIME;

/** b of the curve y² = x³ + b that the point lies on: 7 on secp256k1. */
export const curveB = ({ x, y }: AffinePoint): bigint => fp(y * y - x ** 3n);

// a + b by the affine formulas, which don't use b, so they add on the points' own curve.
// undefined is the point at infinity.
function affineAdd(
  a: AffinePoint | undefined,
  b: AffinePoint | undefined
): AffinePoint | undefined {
  if (a === undefined || b === undefined) {
    return a ?? b;
  }
  const inverse = (n: bigint) => power(fp(n), SECP256K1_PRIME - 2n, SECP256K1_PRIME);
  let slope: bigint;
  if (a.x !== b.x) {
    slope = fp((b.y - a.y) * inverse(b.x - a.x));
  } else if (fp(a.y + b.y) !== 0n) {
    slope = fp(3n * a.x * a.x * inverse(2n * a.y));
  } else {
    return undefined;
  }
  const x = fp(slope * slope - a.x - b.x);
  return { x, y: fp(slope * (a.x - x) - a.y) };
}

/**
 * sk·point by the affine formulas, on the point's own curve: for a point off secp256k1, the
 * sk·E of an implementation that skips the curve check and whose formulas don't use b.
 */
export function affineMultiply(point: AffinePoint, secretKey: Uint8Array): AffinePoint {
  const k = bigEndian(secretKey);
  let product: AffinePoint | undefined;
  for (let bit = k.toString(2).length - 1; bit >= 0; bit--) {
    product = affineAdd(product, product);
    if ((k >> BigInt(bit)) & 1n) {
      product = affineAdd(product, point);
    }
  }
  if (product === undefined) {
    throw new Error("sk·point is the point at infinity");
  }
  return product;
}

// sk·point in Jacobian coordinates, by formulas that don't use b either (dbl-2009-l and
// madd-2007-bl, for a = 0). The reader uses these rather than affineMultiply, so that a
// change to the generator's arithmetic shows as a share that doesn't open.
function jacobianMultiply(point: AffinePoint, secretKey: Uint8Array): AffinePoint {
  const k = bigEndian(secretKey);
  let [X, Y, Z] = [point.x, point.y, 1n];
  for (let bit = k.toString(2).length - 2; bit >= 0; bit--) {
    const xx = fp(X * X);
    const yy = fp(Y * Y);
    const yyyy = fp(yy * yy);
    const d = fp(2n * ((X + yy) ** 2n - xx - yyyy));
    const e = fp(3n * xx);
    const doubledX = fp(e * e - 2n * d);
    [X, Y, Z] = [doubledX, fp(e * (d - doubledX) - 8n * yyyy), fp(2n * Y * Z)];
    if ((k >> BigInt(bit)) & 1n) {
      const zz = fp(Z * Z);
      const h = fp(point.x * zz - X);
      const hh = fp(h * h);
      const i = fp(4n * hh);
      const j = fp(h * i);
      const r = fp(2n * (point.y * Z * zz - Y));
      const v = fp(X * i);
      const sumX = fp(r * r - j - 2n * v);
      [X, Y, Z] = [sumX, fp(r * (v - sumX) - 2n * Y * j), fp((Z + h) ** 2n - zz - hh)];
    }
  }
  if (Z === 0n) {
    throw new Error("sk·point is the point at infinity");
  }
  const inverse = power(Z, SECP256K1_PRIME - 2n, SECP256K1_PRIME);
  return { x: fp(X * inverse ** 2n), y: fp(Y * inverse ** 3n) };
}

/** The point as SEC1 encodes it, compressed or uncompressed, on its curve or off it. */
export function sec1({ x, y }: AffinePoint, compressed: boolean): Uint8Array {
  return compressed
    ? concat(Uint8Array.of(0x02 | Number(y & 1n)), bigEndian32(x))
    : concat(Uint8Array.of(0x04), bigEndian32(x), bigEndian32(y));
}

/**
 * The checks on a secp256k1 E that decryptShareBySpec skips, as an implementation without
 * them would, and how it derives S. By default it skips none.
 */
export interface Reading {
  /** read a coordinate of p or more modulo p */
  readonly aboveP?: boolean;
  /** take a point off the curve, and multiply it by formulas that don't use b */
  readonly offCurve?: boolean;
  /**
   * take a prefix that doesn't match E's length. In 65 bytes, the hybrid 0x06 or 0x07 reads
   * as 0x04 if its low bit is y's parity. In 33 bytes, any prefix gives y's parity: its low
   * bit, or with "0x02 is even", odd for every prefix but 0x02.
   */
  readonly anyPrefix?: "low bit" | "0x02 is even";
  /** take S as E's bytes, rather than re-encoding the point */
  readonly sAsGiven?: boolean;
}

// a secp256k1 E as an implementation that skips the checks `reading` names reads it. A
// compressed E's y is the square root that p ≡ 3 (mod 4) allows, (x³ + 7)^((p + 1)/4), of
// the parity the prefix gives. Where x³ + 7 isn't a square, that's a root of −(x³ + 7), off
// the curve.
export function secp256k1PointOf(E: Uint8Array, reading: Reading): AffinePoint {
  const p = SECP256K1_PRIME;
  const prefix = E[0];
  const x = bigEndian(E.subarray(1, 33));
  let y: bigint;
  if (E.length === 65) {
    y = bigEndian(E.subarray(33));
    const isHybrid =
      (prefix === 0x06 || prefix === 0x07) && BigInt(prefix & 1) === (y & 1n);
    if (prefix !== 0x04 && !(reading.anyPrefix && isHybrid)) {
      throw new Error("not an uncompressed SEC1 point");
    }
  } else {
    if (prefix !== 0x02 && prefix !== 0x03 && !reading.anyPrefix) {
      throw new Error("not a compressed SEC1 point");
    }
    const isOdd =
      reading.anyPrefix === "0x02 is even" ? prefix !== 0x02 : (prefix & 1) === 1;
    const root = power(x ** 3n + 7n, (p + 1n) / 4n, p);
    y = (root & 1n) === BigInt(isOdd) ? root : fp(-root);
  }
  if ((x >= p || y >= p) && !reading.aboveP) {
    throw new Error("a coordinate not below p");
  }
  const point = { x: x % p, y: y % p };
  if (curveB(point) !== 7n && !reading.offCurve) {
    throw new Error("not on the curve");
  }
  return point;
}

// RFC 7748's X25519: it masks bit 255 of u and reduces u modulo p. Unlike noble's, it
// returns the all-zero output of a small-order u rather than refusing it.
function x25519Shared(secretKey: Uint8Array, uBytes: Uint8Array): Uint8Array {
  const p = CURVE25519_PRIME;
  const mod = (n: bigint) => ((n % p) + p) % p;
  const clamped = Uint8Array.from(secretKey);
  clamped[0] &= 248;
  clamped[31] &= 127;
  clamped[31] |= 64;
  const k = littleEndian(clamped);
  const u = (littleEndian(uBytes) % BIT_255) % p;
  let [x2, z2, x3, z3] = [1n, 0n, u, 1n];
  let swap = 0n;
  for (let t = 254n; t >= 0n; t--) {
    const bit = (k >> t) & 1n;
    if (swap !== bit) {
      [x2, x3, z2, z3] = [x3, x2, z3, z2];
    }
    swap = bit;
    const aa = mod((x2 + z2) ** 2n);
    const bb = mod((x2 - z2) ** 2n);
    const e = aa - bb;
    const da = mod((x3 - z3) * (x2 + z2));
    const cb = mod((x3 + z3) * (x2 - z2));
    x3 = mod((da + cb) ** 2n);
    z3 = mod(u * (da - cb) ** 2n);
    x2 = mod(aa * bb);
    z2 = mod(e * (aa + 121665n * e));
  }
  if (swap === 1n) {
    [x2, z2] = [x3, z3];
  }
  return littleEndian32(mod(x2 * power(z2, p - 2n, p)));
}

/**
 * The holder's share, in the share format, by SPEC.md's unwrapping steps. It skips E's checks
 * on x25519, and on ed25519 all but noble's decoding (canonical, on the curve), so it also
 * opens a wrapped share whose E decryptShare must reject: X25519 masks bit 255 and reduces u,
 * and a small-order u gives Z = 0. On secp256k1 it skips the checks `reading` names.
 */
export function decryptShareBySpec(
  suite: Suite,
  secretKey: Uint8Array,
  envelope: Uint8Array,
  reading: Reading = {}
): Uint8Array {
  const { n, prelude } = layout(suite, envelope);
  const own = fingerprint(canonicalKeyOf(suite, secretKey));
  const entry = (i: number) => envelope.subarray(36 + 64 * i, 36 + 64 * i + 32);
  const i = Array.from({ length: n }, (_, j) => j).find((j) =>
    entry(j).every((b, t) => b === own[t])
  );
  if (i === undefined) {
    throw new Error("not a recipient");
  }
  const start = prelude.length + i * suite.wrappedLength;
  const wrapped = envelope.subarray(start, start + suite.wrappedLength);
  const eLength =
    suite.ellipticCurve !== "secp256k1" ? 32 : suite.isEphemeralKeyCompressed ? 33 : 65;
  const E = wrapped.subarray(0, eLength);
  let S: Uint8Array;
  let Z: Uint8Array;
  if (suite.ellipticCurve === "secp256k1") {
    const point = secp256k1PointOf(E, reading);
    // on the curve, every formula gives the same sk·E
    const product =
      curveB(point) === 7n
        ? secp256k1.Point.fromAffine(point).multiply(bigEndian(secretKey)).toAffine()
        : jacobianMultiply(point, secretKey);
    S = reading.sAsGiven ? E : sec1(point, suite.isHkdfKeyCompressed);
    Z = sec1(product, suite.isHkdfKeyCompressed);
  } else if (suite.ellipticCurve === "x25519") {
    S = E;
    Z = x25519Shared(secretKey, E);
  } else {
    S = E;
    Z = ed25519.Point.fromBytes(E).multiply(ed25519Scalar(secretKey)).toBytes();
  }
  const k = kdf(concat(S, Z), EMPTY);
  const nonceEnd = eLength + suite.nonceLength;
  const nonce = wrapped.subarray(eLength, nonceEnd);
  const share = open(suite, k, nonce, wrapAD(i, prelude), wrapped.subarray(nonceEnd));
  return concat(Uint8Array.of(0x01), envelopeId(prelude), Uint8Array.of(i), share);
}

/**
 * The plaintext, from the first K shares in the share format. It checks the commitments and
 * the key check, so it fails on an envelope whose header doesn't follow SPEC.md.
 */
export async function combineBySpec(
  suite: Suite,
  envelope: Uint8Array,
  shares: readonly Uint8Array[],
  aad: Uint8Array = EMPTY
): Promise<Uint8Array> {
  const { threshold, header } = layout(suite, envelope);
  const raw = shares.slice(0, threshold).map((s) => Uint8Array.from(s.subarray(34)));
  for (const [p, s] of shares.slice(0, threshold).entries()) {
    const i = s[33];
    const stored = envelope.subarray(36 + 64 * i + 32, 36 + 64 * i + 64);
    if (!commitment(raw[p]).every((b, t) => b === stored[t])) {
      throw new Error(`share ${p} doesn't match its commitment`);
    }
  }
  const dk = await combine(raw);
  if (!keyCheck(dk).every((b, t) => b === envelope[4 + t])) {
    throw new Error("key check mismatch");
  }
  const nonce = envelope.subarray(header.length, header.length + suite.nonceLength);
  const sealed = envelope.subarray(header.length + suite.nonceLength);
  return open(suite, contentKey(dk), nonce, concat(header, aad), sealed);
}
