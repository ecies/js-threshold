// SPEC.md's procedures, written from its text on noble and shamir-secret-sharing directly,
// independent of src/. The builder lets a test play a dishonest encryptor; the opener runs
// the honest path without SPEC.md's checks, or, for a secp256k1 E, the path of an
// implementation that takes S as E's bytes. encryptInputFaults lists the rules of encrypt's
// step 1 that an input breaks.

import { gcm } from "@noble/ciphers/aes";
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { hkdf } from "@noble/hashes/hkdf";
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
const contentKey = (dk: Uint8Array) => kdf(dk, ascii("ecies-threshold/v1/content"));
export const keyCheck = (dk: Uint8Array) =>
  kdf(dk, ascii("ecies-threshold/v1/key-check"));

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

// a secp256k1 E as an implementation without E's check might read it: each coordinate
// modulo p. The prefix byte must still match the length.
function lenientSecp256k1Point(E: Uint8Array) {
  const p = SECP256K1_PRIME;
  if (E.length === 65) {
    if (E[0] !== 0x04) {
      throw new Error("not an uncompressed SEC1 point");
    }
    const point = secp256k1.Point.fromAffine({
      x: bigEndian(E.subarray(1, 33)) % p,
      y: bigEndian(E.subarray(33)) % p,
    });
    point.assertValidity();
    return point;
  }
  const x = bigEndian(E.subarray(1)) % p;
  return secp256k1.Point.fromBytes(
    concat(E.subarray(0, 1), hexToBytes(x.toString(16).padStart(64, "0")))
  );
}

/**
 * The holder's share, in the share format, by SPEC.md's unwrapping steps. It skips the
 * checks, so it also opens a wrapped share whose E decryptShare must reject: it reads a
 * secp256k1 coordinate modulo p. With `sAsGiven`, it takes a secp256k1 S as E's bytes
 * rather than re-encoding the point.
 */
export function decryptShareBySpec(
  suite: Suite,
  secretKey: Uint8Array,
  envelope: Uint8Array,
  sAsGiven = false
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
    const point = lenientSecp256k1Point(E);
    S = sAsGiven ? E : point.toBytes(suite.isHkdfKeyCompressed);
    Z = point.multiply(bigEndian(secretKey)).toBytes(suite.isHkdfKeyCompressed);
  } else if (suite.ellipticCurve === "x25519") {
    S = E;
    Z = x25519.getSharedSecret(secretKey, E);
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
