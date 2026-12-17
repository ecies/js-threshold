import { randomBytes } from "@noble/hashes/utils";
import {
  combine as upstreamCombine,
  split as upstreamSplit,
} from "shamir-secret-sharing";
import { describe, expect, it } from "vitest";

import { drawShares, interpolate, split } from "../src/shamir";
import { SLOW_TEST_TIMEOUT } from "./helpers/timeouts";

// Shares worked by hand from FIPS 197's (2001) products in the AES field, SPEC.md's:
// {57}·{83} = {c1} (section 4.2), and {57}·{13} = {fe}, {57}·{02} = {ae}, {57}·{04} = {47},
// {57}·{08} = {8e} and {57}·{10} = {07} (section 4.2.1). {57}·{40} = {1c} is two more doublings of {07}, and
// {83}·{02} = {1d} and {13}·{02} = {26} are one doubling each. Multiplication commutes.
// Each share is f_0(x) ‖ … ‖ f_t(x) ‖ x, and f_t's coefficient of x^j is at t·(K − 1) + j − 1.

// K = 2: f_0(x) = {10} + {83}·x and f_1(x) = {20} + {13}·x
const TWO = {
  secret: Uint8Array.of(0x10, 0x20),
  coefficients: Uint8Array.of(0x83, 0x13),
  shares: [
    // x = {57}: {10} + {c1}, {20} + {fe}
    Uint8Array.of(0xd1, 0xde, 0x57),
    // x = {02}: {10} + {1d}, {20} + {26}
    Uint8Array.of(0x0d, 0x06, 0x02),
  ],
};

// K = 3: f_0(x) = {01} + {57}·x, f_1(x) = {02} + {57}·x² and f_2(x) = {03} + {57}·x + {57}·x²,
// so swapping a polynomial's two coefficients changes f_0 and f_1
const THREE = {
  secret: Uint8Array.of(0x01, 0x02, 0x03),
  coefficients: Uint8Array.of(0x57, 0x00, 0x00, 0x57, 0x57, 0x57),
  shares: [
    // x = {02}, x² = {04}: {01} + {ae}, {02} + {47}, {03} + {ae} + {47}
    Uint8Array.of(0xaf, 0x45, 0xea, 0x02),
    // x = {04}, x² = {10}: {01} + {47}, {02} + {07}, {03} + {47} + {07}
    Uint8Array.of(0x46, 0x05, 0x43, 0x04),
    // x = {08}, x² = {40}: {01} + {8e}, {02} + {1c}, {03} + {8e} + {1c}
    Uint8Array.of(0x8f, 0x1e, 0x91, 0x08),
  ],
};

const xCoordinatesOf = (shares: readonly Uint8Array[]) =>
  Uint8Array.from(shares, (share) => share[share.length - 1]);

describe("split", () => {
  it("evaluates each byte's polynomial at each x-coordinate, in SPEC.md's field", () => {
    expect(split(TWO.secret, 2, xCoordinatesOf(TWO.shares), TWO.coefficients)).toEqual(
      TWO.shares
    );
    expect(
      split(THREE.secret, 3, xCoordinatesOf(THREE.shares), THREE.coefficients)
    ).toEqual(THREE.shares);
  });
});

describe("interpolate", () => {
  it("gives the secret back from K shares, in any order", () => {
    expect(interpolate(TWO.shares)).toEqual(TWO.secret);
    expect(interpolate([TWO.shares[1], TWO.shares[0]])).toEqual(TWO.secret);
    expect(interpolate(THREE.shares)).toEqual(THREE.secret);
    expect(interpolate([THREE.shares[1], THREE.shares[2], THREE.shares[0]])).toEqual(
      THREE.secret
    );
  });
});

describe("drawShares", () => {
  // The generator is a system boundary, so these swap in one that fills each call from
  // `fills`, in order, and records the arrays it filled.
  const withRandom = <T>(fills: readonly Uint8Array[], run: () => T) => {
    const source = globalThis.crypto;
    const original = source.getRandomValues;
    const drawn: Uint8Array[] = [];
    source.getRandomValues = (array) => {
      const bytes = array as unknown as Uint8Array;
      bytes.set(fills[drawn.length]);
      drawn.push(bytes);
      return array;
    };
    try {
      return { result: run(), drawn };
    } finally {
      source.getRandomValues = original;
    }
  };
  const secret = Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i);
  const coefficients = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  // Each pick swaps position i with i + (r mod (255 − i)) in 1, 2, …, 255, with r read as a
  // big-endian 32-bit number. r = 0 keeps 1 at position 0. r = 253 swaps position 1 with 254,
  // so 255 comes second. r = 2^32 − 1 is 80 mod 253, so position 2 swaps with 82, which holds 83.
  const picks = Uint8Array.of(0, 0, 0, 0, 0, 0, 0, 253, 0xff, 0xff, 0xff, 0xff);

  it("picks each x-coordinate from 32 random bits, then draws the coefficients", () => {
    const { result, drawn } = withRandom([picks, coefficients], () =>
      drawShares(secret, 3, 2)
    );
    expect(drawn.map((array) => array.length)).toEqual([12, 32]);
    expect(xCoordinatesOf(result)).toEqual(Uint8Array.of(1, 255, 83));
    expect(result).toEqual(split(secret, 2, Uint8Array.of(1, 255, 83), coefficients));
  });

  it("zeroes the coefficients it drew", () => {
    const { drawn } = withRandom([picks, coefficients], () => drawShares(secret, 3, 2));
    expect(drawn[1]).toEqual(new Uint8Array(32));
  });

  it("takes each of 1 to 255 once for 255 shares", () => {
    const xs = xCoordinatesOf(drawShares(randomBytes(32), 255, 2));
    // a typed array sorts numerically
    expect(xs.slice().sort()).toEqual(Uint8Array.from({ length: 255 }, (_, i) => i + 1));
  });
});

// shamir-secret-sharing 0.0.4 is the implementation the package used before its own
describe("split and interpolate agree with shamir-secret-sharing 0.0.4", () => {
  const SHAPES = [
    [2, 2],
    [2, 5],
    [3, 5],
    [5, 9],
    [16, 20],
    [255, 255],
  ] as const;
  // The first K, the last K, and the first K in reverse. At K = N, only all N, since
  // shamir-secret-sharing's combine takes O(K²) operations per byte, each checking its
  // arguments.
  const subsets = (shares: Uint8Array[], k: number) =>
    k === shares.length
      ? [shares]
      : [shares.slice(0, k), shares.slice(-k), shares.slice(0, k).reverse()];

  it(
    "its combine opens split's shares, and interpolate opens its split's",
    async () => {
      for (const [k, n] of SHAPES) {
        const secret = randomBytes(32);
        const theirs = await upstreamSplit(secret, n, k);
        const ours = split(secret, k, xCoordinatesOf(theirs), randomBytes(32 * (k - 1)));
        for (const subset of subsets(ours, k)) {
          expect(await upstreamCombine(subset), `${k} of ${n}, ours`).toEqual(secret);
        }
        for (const subset of subsets(theirs, k)) {
          expect(interpolate(subset), `${k} of ${n}, theirs`).toEqual(secret);
        }
      }
    },
    SLOW_TEST_TIMEOUT
  );
});
