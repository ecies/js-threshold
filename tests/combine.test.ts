import { Buffer } from "node:buffer";
import { Worker } from "node:worker_threads";

import { combine as interpolate, split } from "shamir-secret-sharing";
import { describe, expect, it } from "vitest";

import {
  type CombineOptions,
  combine,
  decryptShare,
  type ErrorCode,
  encrypt,
  ThresholdError,
} from "../src";
import { codeOf, thresholdErrorOf } from "./helpers/errors";
import { keyPairs } from "./helpers/keys";
import { build, concat, contentKey } from "./helpers/reference";
import { SPEC_SUITES } from "./helpers/spec-suites";
import { SLOW_TEST_TIMEOUT } from "./helpers/timeouts";

const PLAINTEXT = new TextEncoder().encode("secret");
const SUITE = SPEC_SUITES[0]; // 0x01: secp256k1, AES-256-GCM, W = 130

function opened(n = 3, k = 2, aad?: Uint8Array) {
  const holders = keyPairs("secp256k1", n);
  const envelope = encrypt(
    holders.map((h) => h.publicKey),
    k,
    PLAINTEXT,
    { aad }
  );
  const shares = holders.map((h) => decryptShare(h.secretKey, envelope));
  return { envelope, shares };
}

const withByte = (bytes: Uint8Array, offset: number, value: number) => {
  const out = Uint8Array.from(bytes);
  out[offset] = value;
  return out;
};

// es2021's lib doesn't type resizable buffers
const ResizableBuffer = ArrayBuffer as unknown as new (
  byteLength: number,
  options: { maxByteLength: number }
) => ArrayBuffer & { resize(byteLength: number): void };

// this envelope's id and the share's index, with share bytes no holder had; x stays as it was
const garbled = (share: Uint8Array, index = share[33]) => {
  const out = withByte(share, 33, index);
  out.fill(0x5a, 34, 66);
  return out;
};

async function positionsOf(f: () => unknown) {
  const e = await thresholdErrorOf(f);
  return { code: e.code, positions: e.positions };
}

// what `f` returns, or what it throws, so that a test fails on its assertion either way
function returnedOrThrown(f: () => unknown): unknown {
  try {
    return f();
  } catch (e) {
    return e;
  }
}

describe("combine rejects shares, naming every failing position", () => {
  it("InvalidArgument: not a Uint8Array that can be read in full", async () => {
    const { envelope, shares } = opened();
    const [s0, s1, s2] = shares;
    const detached = Uint8Array.from(s2);
    (detached.buffer as ArrayBuffer & { transfer(): ArrayBuffer }).transfer();
    // the plain array and the Uint16Array are 67 long with version 1, so they pass the shape
    // check unless they're refused first
    const input = [
      s0,
      Array.from(s1) as unknown as Uint8Array,
      s2,
      Uint16Array.from(s0) as unknown as Uint8Array,
      detached,
    ];
    expect(await positionsOf(() => combine(envelope, input))).toEqual({
      code: "InvalidArgument",
      positions: [1, 3, 4],
    });
  });

  // A caller that sets shares[i] for each holder who answers leaves a hole for each who
  // doesn't. The garbled share would fail at step 5, if the holes didn't fail first.
  it("InvalidArgument: a hole, as for undefined", async () => {
    const { envelope, shares } = opened();
    const [, s1, s2] = shares;
    const input: Uint8Array[] = [];
    input[1] = s1;
    input[3] = garbled(s2);
    input.length = 5;

    expect(await positionsOf(() => combine(envelope, input))).toEqual({
      code: "InvalidArgument",
      positions: [0, 2, 4],
    });
  });

  it("MalformedShare: not 67 bytes with version 1", async () => {
    const { envelope, shares } = opened();
    const [s0, s1, s2] = shares;
    const input = [
      s0,
      s1.subarray(1),
      s2,
      concat(s0, Uint8Array.of(0)),
      withByte(s1, 0, 0x02),
      new Uint8Array(0),
    ];
    expect(await positionsOf(() => combine(envelope, input))).toEqual({
      code: "MalformedShare",
      positions: [1, 3, 4, 5],
    });
  });

  it("WrongEnvelope: from another envelope", async () => {
    const { envelope, shares } = opened();
    const other = opened();
    const input = [shares[0], other.shares[1], shares[2], other.shares[0]];
    expect(await positionsOf(() => combine(envelope, input))).toEqual({
      code: "WrongEnvelope",
      positions: [1, 3],
    });
  });

  it("MalformedShare: an index of N or more, or x-coordinate 0", async () => {
    const { envelope, shares } = opened();
    const [s0, s1, s2] = shares;
    const input = [withByte(s0, 33, 3), s1, withByte(s2, 66, 0), withByte(s1, 33, 255)];
    expect(await positionsOf(() => combine(envelope, input))).toEqual({
      code: "MalformedShare",
      positions: [0, 2, 3],
    });
  });

  it("CommitmentMismatch: not the share its index names", async () => {
    const { envelope, shares } = opened();
    const [s0, s1, s2] = shares;
    const input = [garbled(s0), s1, garbled(s2)];
    expect(await positionsOf(() => combine(envelope, input))).toEqual({
      code: "CommitmentMismatch",
      positions: [0, 2],
    });
  });

  it("CommitmentMismatch, not DuplicateShare, for a forged share that claims an honest holder's index", async () => {
    const { envelope, shares } = opened();
    const [s0, s1] = shares;
    expect(await positionsOf(() => combine(envelope, [garbled(s1, 0), s0, s1]))).toEqual({
      code: "CommitmentMismatch",
      positions: [0],
    });
  });

  it("DuplicateShare: the positions that repeat an earlier share's index", async () => {
    const { envelope, shares } = opened();
    const [s0, s1] = shares;
    expect(await positionsOf(() => combine(envelope, [s0, s1, s0]))).toEqual({
      code: "DuplicateShare",
      positions: [2],
    });
    expect(await positionsOf(() => combine(envelope, [s1, s1, s1]))).toEqual({
      code: "DuplicateShare",
      positions: [1, 2],
    });
  });

  it("opens with the others once the named shares are dropped", async () => {
    const { envelope, shares } = opened();
    const input = [garbled(shares[0]), shares[1], shares[2]];
    const { positions = [] } = await thresholdErrorOf(() => combine(envelope, input));

    const rest = input.filter((_, p) => !positions.includes(p));
    expect(combine(envelope, rest)).toEqual(PLAINTEXT);
  });
});

describe("combine", () => {
  it("rejects no shares as NotEnoughShares", async () => {
    const { envelope } = opened();
    expect(await codeOf(() => combine(envelope, []))).toBe("NotEnoughShares");
  });

  it("runs SPEC.md's share checks in order", async () => {
    const { envelope, shares } = opened();
    const [s0, s1] = shares;
    const other = opened().shares[0];
    const badIndex = withByte(s0, 33, 9);
    const notBytes = "prod/app.env" as unknown as Uint8Array;
    const cases: [Uint8Array[], ErrorCode][] = [
      [[s0.subarray(1), notBytes], "InvalidArgument"], // bytes before shape
      [[other, s0.subarray(1)], "MalformedShare"], // shape before envelope id
      [[badIndex, other], "WrongEnvelope"], // envelope id before index
      [[garbled(s0), badIndex], "MalformedShare"], // index before commitment
      [[s0, s0, garbled(s1)], "CommitmentMismatch"], // commitment before duplicates
    ];
    for (const [input, code] of cases) {
      expect(await codeOf(() => combine(envelope, input))).toBe(code);
    }

    // duplicates before the count: 2 shares of a 3-of-3 envelope are too few as well
    const threeOfThree = opened(3, 3);
    const [t0] = threeOfThree.shares;
    expect(await positionsOf(() => combine(threeOfThree.envelope, [t0, t0]))).toEqual({
      code: "DuplicateShare",
      positions: [1],
    });
  });

  it("checks the envelope at step 1, before the shares", async () => {
    const { envelope, shares } = opened();
    const malformed = [shares[0].subarray(1)];
    const notBytes = "prod/app.env" as unknown as Uint8Array;
    expect({
      "not bytes": await codeOf(() => combine(notBytes, malformed)),
      "too short": await codeOf(() => combine(envelope.subarray(0, 40), malformed)),
      "too short, with a share that isn't bytes": await codeOf(() =>
        combine(envelope.subarray(0, 40), [notBytes])
      ),
      "too short, with shares that aren't an array": await codeOf(() =>
        combine(envelope.subarray(0, 40), notBytes as unknown as Uint8Array[])
      ),
    }).toEqual({
      "not bytes": "InvalidArgument",
      "too short": "MalformedEnvelope",
      "too short, with a share that isn't bytes": "MalformedEnvelope",
      "too short, with shares that aren't an array": "MalformedEnvelope",
    });
  });

  // SPEC.md's combine takes the aad as an argument, which the options carry
  it("reads and checks its options before the envelope", async () => {
    const { envelope, shares } = opened();
    const tooShort = envelope.subarray(0, 40);
    const notBytes = "prod/app.env" as unknown as Uint8Array;
    const notOptions = "prod/app.env" as unknown as CombineOptions;
    const throwing = {
      get aad(): Uint8Array {
        throw new Error("no aad");
      },
    };
    expect(await codeOf(() => combine(tooShort, shares, notOptions))).toBe(
      "InvalidArgument"
    );
    expect(() => combine(tooShort, shares, throwing)).toThrow("no aad");
    // before the envelope's byte check too, which would fail with InvalidArgument
    expect(() => combine(notBytes, shares, throwing)).toThrow("no aad");
  });

  it("checks the aad at step 1, before the envelope and the shares", async () => {
    const { envelope, shares } = opened();
    const notBytes = "prod/app.env" as unknown as Uint8Array;
    const cases: Record<string, [Uint8Array, Uint8Array[]]> = {
      "an envelope that isn't bytes": [notBytes, shares.slice(0, 2)],
      "an envelope too short": [envelope.subarray(0, 40), shares.slice(0, 2)],
      "a share that isn't bytes": [envelope, [shares[0], notBytes]],
      "a share too short": [envelope, [shares[0], shares[1].subarray(1)]],
      "one share": [envelope, [shares[0]]],
      "two valid shares": [envelope, shares.slice(0, 2)],
    };
    const errors: Record<string, [ErrorCode, string]> = {};
    for (const [name, [input, given]] of Object.entries(cases)) {
      const e = await thresholdErrorOf(() => combine(input, given, { aad: notBytes }));
      errors[name] = [e.code, e.message];
    }
    expect(errors).toEqual(
      Object.fromEntries(
        Object.keys(cases).map((name) => [
          name,
          ["InvalidArgument", "aad must be a Uint8Array"],
        ])
      )
    );
  });

  // A Buffer's slice() is a view, not a copy, and a small Buffer is a view into a shared pool.
  // combine reads each share at step 2, after it parses the envelope at step 1, so a getter
  // there runs the caller's code during the call.
  it("opens the envelope it was called with when its Buffer is overwritten during the call", async () => {
    const { envelope, shares } = opened();
    const bytes = Buffer.from(envelope);
    const input = [shares[0]];
    Object.defineProperty(input, 1, {
      get: () => {
        bytes.fill(0);
        return shares[1];
      },
      enumerable: true,
    });
    expect(combine(bytes, input)).toEqual(PLAINTEXT);
  });

  // It zeroes its copies of the shares, whether it opens the envelope or not.
  it("leaves the shares it was given as they were, whether it opens the envelope or not", async () => {
    const { envelope, shares } = opened(3, 2);
    const before = shares.map((share) => Uint8Array.from(share));
    const rejected = await codeOf(() => combine(envelope, shares, { aad: PLAINTEXT }));
    const afterRejecting = shares.map((share) => Uint8Array.from(share));
    const opening = returnedOrThrown(() => combine(envelope, shares));
    expect({ rejected, afterRejecting, opening, afterOpening: shares }).toEqual({
      rejected: "DecryptionFailed",
      afterRejecting: before,
      opening: PLAINTEXT,
      afterOpening: before,
    });
  });

  // #28: another thread can write to a share in a SharedArrayBuffer at any time. A worker flips
  // one byte of y back and forth while combine runs, until each outcome it allows has come up
  // often. A share that matched its commitment at step 5 must give the data key at step 10.
  it(
    "interpolates the bytes it checked, while another thread writes to a share",
    async () => {
      const { envelope, shares } = opened();
      const shared = new Uint8Array(new SharedArrayBuffer(shares[1].length));
      shared.set(shares[1]);
      // a share is version (1) ‖ envelope id (32) ‖ index (1) ‖ y (32) ‖ x (1)
      const worker = new Worker(new URL("./helpers/flip-byte.mjs", import.meta.url), {
        workerData: { buffer: shared.buffer, offset: 39 },
      });
      const counts: Record<string, number> = {};
      try {
        await new Promise((resolve) => worker.once("message", resolve));
        const deadline = Date.now() + 30_000;
        while (
          ((counts.opened ?? 0) < 200 || (counts.CommitmentMismatch ?? 0) < 200) &&
          Date.now() < deadline
        ) {
          let outcome = "opened";
          try {
            combine(envelope, [shares[0], shared]);
          } catch (e) {
            outcome = e instanceof ThresholdError ? e.code : `threw ${e}`;
          }
          counts[outcome] = (counts[outcome] ?? 0) + 1;
        }
      } finally {
        await worker.terminate();
      }

      expect({
        outcomes: Object.keys(counts).sort(),
        "opened 200 times": (counts.opened ?? 0) >= 200,
        "CommitmentMismatch 200 times": (counts.CommitmentMismatch ?? 0) >= 200,
      }).toEqual({
        outcomes: ["CommitmentMismatch", "opened"],
        "opened 200 times": true,
        "CommitmentMismatch 200 times": true,
      });
    },
    SLOW_TEST_TIMEOUT
  );

  // A share's byte check reads its constructor, which can run the caller's code after an
  // earlier share passed its own check.
  it("opens with a share whose buffer shrinks after its check, during a later share's", () => {
    const { envelope, shares } = opened();
    const { length } = shares[0];
    const buffer = new ResizableBuffer(length, { maxByteLength: length });
    const first = new Uint8Array(buffer, 0, length);
    first.set(shares[0]);
    const second = Object.setPrototypeOf(Uint8Array.from(shares[1]), {
      get constructor() {
        buffer.resize(0);
        return Uint8Array;
      },
    });

    expect(returnedOrThrown(() => combine(envelope, [first, second]))).toEqual(PLAINTEXT);
  });

  // No envelope has more than 255 recipients, and no two shares may name the same one, so more
  // shares can't open it. A sparse array can be far longer than the shares in it.
  it("rejects more than 255 shares as InvalidArgument, before it reads any", async () => {
    const { envelope, shares } = opened();
    let reads = 0;
    const counted = (length: number) => {
      const out: Uint8Array[] = [];
      for (let i = 0; i < length; i++) {
        Object.defineProperty(out, i, {
          get: () => {
            reads++;
            return shares[0];
          },
          enumerable: true,
        });
      }
      return out;
    };

    const tooMany = await thresholdErrorOf(() => combine(envelope, counted(256)));
    const readsOfTooMany = reads;
    const most = await thresholdErrorOf(() => combine(envelope, counted(255)));

    expect({
      256: [tooMany.code, tooMany.positions, readsOfTooMany],
      255: [most.code, most.positions?.length, reads - readsOfTooMany],
    }).toEqual({
      256: ["InvalidArgument", undefined, 0],
      255: ["DuplicateShare", 254, 255],
    });
  });

  // An element can be a getter that returns another value at each read. The second value
  // here passes the shape check, then fails in noble if it's ever hashed.
  it("reads each share once", async () => {
    const { envelope, shares } = opened();
    const reads = [shares[1], Uint16Array.from(shares[1]) as unknown as Uint8Array];
    const input = [shares[0]];
    Object.defineProperty(input, 1, { get: () => reads.shift(), enumerable: true });

    expect(combine(envelope, input)).toEqual(PLAINTEXT);
  });

  it("opens shares given as an Array subclass", async () => {
    class Shares extends Array<Uint8Array> {}
    const { envelope, shares } = opened();
    expect(combine(envelope, Shares.from(shares.slice(0, 2)))).toEqual(PLAINTEXT);
  });

  it("rejects the wrong aad as DecryptionFailed", async () => {
    const aad = new TextEncoder().encode("prod/app.env");
    const withAad = opened(3, 2, aad);
    const without = opened();
    const cases = [
      [withAad, new TextEncoder().encode("prod/app.env2")],
      [withAad, undefined],
      [without, aad],
    ] as const;
    for (const [{ envelope, shares }, wrong] of cases) {
      const input = shares.slice(0, 2);
      expect(await codeOf(() => combine(envelope, input, { aad: wrong }))).toBe(
        "DecryptionFailed"
      );
    }
    const { envelope, shares } = withAad;
    expect(combine(envelope, shares.slice(1), { aad })).toEqual(PLAINTEXT);
  });

  it(
    "rejects a bit flipped anywhere in the envelope",
    async () => {
      const { envelope, shares } = opened();
      const p = 36 + 64 * 3;
      // what SPEC.md's parse checks and combine's steps make of each flip
      const expected = (offset: number, flipped: Uint8Array): ErrorCode => {
        if (offset === 0) {
          return "UnsupportedVersion";
        }
        if (offset >= p) {
          return "DecryptionFailed"; // the wrapped shares and the content: the content's AD
        }
        const suite = SPEC_SUITES.find((s) => s.id === flipped[1]);
        if (suite === undefined) {
          return "UnsupportedSuite";
        }
        const [k, n] = [flipped[2], flipped[3]];
        const headerLength = 36 + n * (64 + suite.wrappedLength);
        if (k < 2 || k > n || flipped.length < headerLength + suite.nonceLength + 16) {
          return "MalformedEnvelope";
        }
        return "WrongEnvelope"; // the prelude changed, and with it the envelope id
      };

      const mismatches = [];
      for (let offset = 0; offset < envelope.length; offset++) {
        for (let bit = 0; bit < 8; bit++) {
          const flipped = withByte(envelope, offset, envelope[offset] ^ (1 << bit));
          const code = await codeOf(() => combine(flipped, shares.slice(0, 2)));
          if (code !== expected(offset, flipped)) {
            mismatches.push({ offset, bit, code });
          }
        }
      }
      expect(mismatches).toEqual([]);
    },
    SLOW_TEST_TIMEOUT
  );
});

// a 2-of-N envelope that wraps the given shares, under the key check of the given data key
async function builtWith(shares: Uint8Array[], dataKey: Uint8Array) {
  const holders = keyPairs("secp256k1", shares.length);
  const envelope = await build({
    suite: SUITE,
    threshold: 2,
    recipients: holders.map((h) => h.publicKey),
    plaintext: PLAINTEXT,
    dataKey,
    shares,
  });
  return { envelope, shares: holders.map((h) => decryptShare(h.secretKey, envelope)) };
}

describe("combine, on an envelope its encryptor built wrong", () => {
  const dataKey = new Uint8Array(32).fill(7);

  it("rejects two shares with one x-coordinate as InconsistentShares", async () => {
    const raw = await split(dataKey, 3, 2);
    raw[1][32] = raw[0][32];
    const { envelope, shares } = await builtWith(raw, dataKey);
    expect(await codeOf(() => combine(envelope, [shares[0], shares[1]]))).toBe(
      "InconsistentShares"
    );
  });

  it("rejects a share after the first K that repeats an x-coordinate as InconsistentShares", async () => {
    const raw = await split(dataKey, 3, 2);
    raw[2][32] = raw[0][32];
    const { envelope, shares } = await builtWith(raw, dataKey);

    expect(combine(envelope, [shares[0], shares[1]])).toEqual(PLAINTEXT);
    expect(await codeOf(() => combine(envelope, shares))).toBe("InconsistentShares");
  });

  it("rejects shares that don't give the key check's data key as InconsistentShares", async () => {
    const raw = await split(new Uint8Array(32).fill(8), 3, 2);
    const { envelope, shares } = await builtWith(raw, dataKey);
    expect(await codeOf(() => combine(envelope, [shares[2], shares[0]]))).toBe(
      "InconsistentShares"
    );
  });

  it("rejects a share after the first K that isn't on their polynomial as InconsistentShares", async () => {
    const raw = await split(dataKey, 3, 2);
    raw[2][0] ^= 1;
    const { envelope, shares } = await builtWith(raw, dataKey);
    const [s0, s1, s2] = shares;

    expect(combine(envelope, [s0, s1])).toEqual(PLAINTEXT);
    expect(await codeOf(() => combine(envelope, shares))).toBe("InconsistentShares");
    expect(await codeOf(() => combine(envelope, [s2, s0]))).toBe("InconsistentShares");
  });

  it("checks every share after the first K, not just the next one", async () => {
    const raw = await split(dataKey, 4, 2);
    raw[3][0] ^= 1;
    const { envelope, shares } = await builtWith(raw, dataKey);

    expect(combine(envelope, shares.slice(0, 3))).toEqual(PLAINTEXT);
    expect(await codeOf(() => combine(envelope, shares))).toBe("InconsistentShares");
  });

  it("rejects shares of degree K, which only all of them would open, as InconsistentShares", async () => {
    // a 3-of-3 split under a 2-of-3 header: no 2 shares give the data key, all 3 do
    const raw = await split(dataKey, 3, 3);
    expect(await interpolate(raw.map((s) => Uint8Array.from(s)))).toEqual(dataKey);
    const { envelope, shares } = await builtWith(raw, dataKey);
    const [s0, s1, s2] = shares;

    for (const input of [[s0, s1], [s1, s2], [s2, s0], shares]) {
      expect(await codeOf(() => combine(envelope, input))).toBe("InconsistentShares");
    }
  });
});

describe("combine zeroes its secrets", () => {
  const sameBytes = (a: Uint8Array, b: Uint8Array) =>
    a.length === b.length && a.every((byte, i) => byte === b[i]);
  // the share's last 33 bytes: its y-coordinates, then x
  const shamirShare = (share: Uint8Array) => share.subarray(share.length - 33);

  // What combine does, and the bytes of each Uint8Array it zeroes with fill(0), as they were
  // just before. noble zeroes its hash buffers the same way, so a secret it hashed turns up
  // inside longer arrays: the data key and the content key count only as whole arrays.
  function zeroedBy(envelope: Uint8Array, shares: Uint8Array[], aad?: Uint8Array) {
    const zeroed: Uint8Array[] = [];
    const fill = Uint8Array.prototype.fill;
    Uint8Array.prototype.fill = function (
      this: Uint8Array,
      ...args: Parameters<typeof fill>
    ) {
      if (args.length === 1 && args[0] === 0) {
        zeroed.push(Uint8Array.from(this));
      }
      return fill.apply(this, args);
    };
    let outcome: string;
    try {
      combine(envelope, shares, { aad });
      outcome = "opened";
    } catch (e) {
      outcome = e instanceof ThresholdError ? e.code : `threw ${e}`;
    } finally {
      Uint8Array.prototype.fill = fill;
    }
    return { outcome, zeroed };
  }

  // the outcome, how many zeroed arrays are the data key and the content key, and whether a
  // zeroed array ends with each share's Shamir share
  function seen(
    envelope: Uint8Array,
    shares: Uint8Array[],
    dataKey: Uint8Array,
    aad?: Uint8Array
  ) {
    const { outcome, zeroed } = zeroedBy(envelope, shares, aad);
    const key = contentKey(dataKey);
    return {
      outcome,
      "data key": zeroed.filter((z) => sameBytes(z, dataKey)).length,
      "content key": zeroed.filter((z) => sameBytes(z, key)).length,
      "share copies": shares.map((share) =>
        zeroed.some(
          (z) => z.length >= 33 && sameBytes(shamirShare(z), shamirShare(share))
        )
      ),
    };
  }

  it("zeroes the data key, the content key and its copies of the shares, whether it opens the envelope or not", async () => {
    const dataKey = new Uint8Array(32).fill(7);
    const valid = await builtWith(await split(dataKey, 3, 2), dataKey);
    const otherKey = new Uint8Array(32).fill(8);
    const wrongKey = await builtWith(await split(otherKey, 3, 2), dataKey);
    const offPolynomial = await split(dataKey, 3, 2);
    offPolynomial[2][0] ^= 1;
    const wrongShare = await builtWith(offPolynomial, dataKey);
    const [s0, s1] = valid.shares;

    expect({
      "opened, with a share after the first K": seen(
        valid.envelope,
        valid.shares,
        dataKey
      ),
      "the wrong aad, at step 12": seen(valid.envelope, [s0, s1], dataKey, PLAINTEXT),
      "the wrong data key, at step 10": seen(
        wrongKey.envelope,
        wrongKey.shares.slice(0, 2),
        otherKey
      ),
      "a share off the polynomial, at step 11": seen(
        wrongShare.envelope,
        wrongShare.shares,
        dataKey
      ),
    }).toEqual({
      // Two data keys: the first K shares' and the same key from swapping the third share in
      // for the second. Two content keys: noble's hkdf zeroes the block it derives the key in
      // before it returns a copy, and openContent zeroes that copy.
      "opened, with a share after the first K": {
        outcome: "opened",
        "data key": 2,
        "content key": 2,
        "share copies": [true, true, true],
      },
      "the wrong aad, at step 12": {
        outcome: "DecryptionFailed",
        "data key": 1,
        "content key": 2,
        "share copies": [true, true],
      },
      "the wrong data key, at step 10": {
        outcome: "InconsistentShares",
        "data key": 1,
        "content key": 0,
        "share copies": [true, true],
      },
      "a share off the polynomial, at step 11": {
        outcome: "InconsistentShares",
        "data key": 1,
        "content key": 0,
        "share copies": [true, true, true],
      },
    });
  });

  it("zeroes its copies of the shares when it fails at steps 2 to 8, before it interpolates", async () => {
    const dataKey = new Uint8Array(32).fill(7);
    const { envelope, shares } = await builtWith(await split(dataKey, 3, 2), dataKey);
    const [s0, s1] = shares;
    const buffer = new ResizableBuffer(s1.length, { maxByteLength: s1.length });
    const shrunk = new Uint8Array(buffer, 0, s1.length);
    shrunk.set(s1);
    buffer.resize(0);

    expect({
      "a share in a shrunk buffer, at step 2": seen(envelope, [s0, shrunk], dataKey),
      "a share of 68 bytes, at step 2's length check": seen(
        envelope,
        [s0, concat(s1, new Uint8Array(1))],
        dataKey
      ),
      "a share that doesn't match its commitment, at step 5": seen(
        envelope,
        [s0, withByte(s1, 39, s1[39] ^ 1)],
        dataKey
      ),
      "fewer than K shares, at step 7": seen(envelope, [s0], dataKey),
    }).toEqual({
      // the shrunk share fails the byte check, so combine has no copy of it
      "a share in a shrunk buffer, at step 2": {
        outcome: "InvalidArgument",
        "data key": 0,
        "content key": 0,
        "share copies": [true, false],
      },
      // nor of a share that isn't 67 bytes, whatever its size
      "a share of 68 bytes, at step 2's length check": {
        outcome: "MalformedShare",
        "data key": 0,
        "content key": 0,
        "share copies": [true, false],
      },
      "a share that doesn't match its commitment, at step 5": {
        outcome: "CommitmentMismatch",
        "data key": 0,
        "content key": 0,
        "share copies": [true, true],
      },
      "fewer than K shares, at step 7": {
        outcome: "NotEnoughShares",
        "data key": 0,
        "content key": 0,
        "share copies": [true],
      },
    });
  });
});
