import { randomBytes } from "@noble/hashes/utils";

// SPEC.md's secret sharing, in GF(2^8) with the reduction polynomial x⁸ + x⁴ + x³ + x + 1, the
// AES field. Addition is XOR.

const REDUCTION = 0x11b;
// the non-zero x-coordinates, 1 to 255
const X_COORDINATES = 255;

// a·b. It masks where a table lookup or a branch would depend on a or b, so neither the memory
// it reads nor the path it takes does. JavaScript gives no constant-time guarantees, so this
// only keeps the source from adding such a dependence.
function multiply(a: number, b: number): number {
  let product = 0;
  let shifted = a;
  for (let bit = 0; bit < 8; bit++) {
    // All ones if this bit of b is set, all zeros if not. The masks are 0 − bit, since −bit is
    // −0 for a clear bit, which V8 stores as a heap number where it stores −1 as a small
    // integer.
    product ^= shifted & (0 - ((b >> bit) & 1));
    // shifted·x, reduced if the shift carried into bit 8
    shifted = (shifted << 1) ^ (REDUCTION & (0 - (shifted >> 7)));
  }
  return product;
}

// 1/a for a ≠ 0: a^254, since a^255 = 1 for every non-zero a
function inverse(a: number): number {
  let result = 1;
  let power = a;
  // a^254 = a^2 · a^4 · … · a^128
  for (let bit = 1; bit < 8; bit++) {
    power = multiply(power, power);
    result = multiply(result, power);
  }
  return result;
}

/**
 * N shares of `secret` with threshold K, at random x-coordinates and from random coefficients.
 * It zeroes the coefficients before it returns, since with them one share gives the secret.
 */
export function drawShares(
  secret: Uint8Array,
  n: number,
  threshold: number
): Uint8Array[] {
  const xCoordinates = drawXCoordinates(n);
  const coefficients = randomBytes(secret.length * (threshold - 1));
  try {
    return split(secret, threshold, xCoordinates, coefficients);
  } finally {
    coefficients.fill(0);
  }
}

// The first N of a Fisher–Yates shuffle of 1 to 255. Each pick reduces 32 random bits modulo the
// values left, so no x-coordinate is more than 1 + 2^−24 times as likely as another. One draw
// covers every pick.
function drawXCoordinates(n: number): Uint8Array {
  const values = Uint8Array.from({ length: X_COORDINATES }, (_, i) => i + 1);
  const random = randomBytes(4 * n);
  const view = new DataView(random.buffer, random.byteOffset, random.byteLength);
  for (let i = 0; i < n; i++) {
    const j = i + (view.getUint32(4 * i) % (X_COORDINATES - i));
    [values[i], values[j]] = [values[j], values[i]];
  }
  return values.slice(0, n);
}

/**
 * The shares of `secret` with threshold K, one at each of `xCoordinates`. Byte t of a share is
 * f_t(x), and its last byte is x. f_t's constant term is `secret[t]`, and its coefficient of x^j
 * is `coefficients[t·(K − 1) + j − 1]`.
 */
export function split(
  secret: Uint8Array,
  threshold: number,
  xCoordinates: Uint8Array,
  coefficients: Uint8Array
): Uint8Array[] {
  const degree = threshold - 1;
  return Array.from(xCoordinates, (x) => {
    const share = new Uint8Array(secret.length + 1);
    for (let t = 0; t < secret.length; t++) {
      // Horner's rule: f_t(x) = secret[t] + x·(c_1 + x·(c_2 + … + x·c_{K−1}))
      let y = 0;
      for (let j = degree; j >= 1; j--) {
        y = multiply(y, x) ^ coefficients[t * degree + j - 1];
      }
      share[t] = multiply(y, x) ^ secret[t];
    }
    share[secret.length] = x;
    return share;
  });
}

/**
 * f_t(0) for each t, through `shares` by Lagrange interpolation: the secret, if they're K shares
 * of one split. Their x-coordinates must be distinct and non-zero, which combine checks first.
 */
export function interpolate(shares: readonly Uint8Array[]): Uint8Array {
  const length = shares[0].length - 1;
  const xs = shares.map((share) => share[length]);
  // Share j's weight at x = 0 is Π_{m ≠ j} x_m / (x_j + x_m). The x-coordinates aren't secret,
  // so only the multiplications by a share's bytes below touch secret values.
  const weights = xs.map((xj, j) => {
    let numerator = 1;
    let denominator = 1;
    for (const [m, xm] of xs.entries()) {
      if (m !== j) {
        numerator = multiply(numerator, xm);
        denominator = multiply(denominator, xj ^ xm);
      }
    }
    return multiply(numerator, inverse(denominator));
  });
  const secret = new Uint8Array(length);
  for (let t = 0; t < length; t++) {
    let y = 0;
    for (const [j, share] of shares.entries()) {
      y ^= multiply(share[t], weights[j]);
    }
    secret[t] = y;
  }
  return secret;
}
