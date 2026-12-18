import { ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { randomBytes } from "@noble/hashes/utils";
import { PrivateKey } from "eciesjs";
import { split } from "shamir-secret-sharing";
import { describe, expect, it } from "vitest";

import {
  decryptShare,
  type EncryptOptions,
  encrypt,
  type SuiteConfig,
  ThresholdError,
} from "../src";
import { type Draws, encryptWith } from "../src/encrypt";
import { codeOf, thresholdErrorOf } from "./helpers/errors";
import { type Curve, keyPair, keyPairs } from "./helpers/keys";
import { outcomesWhileFlipping } from "./helpers/race";
import { contentKey, prkOf } from "./helpers/reference";
import { SLOW_TEST_TIMEOUT } from "./helpers/timeouts";

const PLAINTEXT = new TextEncoder().encode("secret");
const fromHex = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
const keysOf = (curve: Curve, n: number) => keyPairs(curve, n).map((h) => h.publicKey);

// encrypt with `bad` as the first of three recipients
const encryptTo = (curve: Curve, bad: Uint8Array) =>
  encrypt([bad, ...keysOf(curve, 2)], 2, PLAINTEXT, { config: { ellipticCurve: curve } });

// "returned", or the code and message of the ThresholdError `f` throws
function outcomeOf(f: () => unknown): string {
  try {
    f();
    return "returned";
  } catch (e) {
    return e instanceof ThresholdError ? `${e.code}: ${e.message}` : `threw ${e}`;
  }
}

// what `f` throws, or undefined if it returns
function thrownBy(f: () => unknown): unknown {
  try {
    f();
  } catch (e) {
    return e;
  }
  return undefined;
}

describe("encrypt rejects with InvalidArgument", () => {
  // A number keeps a message that shows it, even one that isn't an integer.
  it("a threshold below 2, above N, or not an integer", async () => {
    const recipients = keysOf("secp256k1", 3);
    const messages: string[] = [];
    for (const threshold of [-1, 0, 1, 4, 2.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      const e = await thresholdErrorOf(() => encrypt(recipients, threshold, PLAINTEXT));
      messages.push(`${e.code}: ${e.message}`);
    }
    expect(messages).toEqual([
      "InvalidArgument: threshold -1 of 3",
      "InvalidArgument: threshold 0 of 3",
      "InvalidArgument: threshold 1 of 3",
      "InvalidArgument: threshold 4 of 3",
      "InvalidArgument: threshold 2.5 of 3",
      "InvalidArgument: threshold NaN of 3",
      "InvalidArgument: threshold Infinity of 3",
    ]);
  });

  // #22: a threshold that isn't a number was converted at the range check, so a Symbol threw a
  // TypeError there, and an object's valueOf ran there and its toString in the message.
  it("a threshold that isn't a number, without converting it", async () => {
    const recipients = keysOf("secp256k1", 3);
    const ran: string[] = [];
    const thresholds: Record<string, () => unknown> = {
      "Symbol()": () => Symbol(),
      'Symbol("2")': () => Symbol("2"),
      "an object whose valueOf gives 2": () => ({
        valueOf: () => {
          ran.push("valueOf");
          return 2;
        },
        toString: () => {
          ran.push("toString");
          return "two";
        },
      }),
      "an object whose valueOf throws": () => ({
        valueOf: () => {
          ran.push("valueOf");
          throw new Error("from valueOf");
        },
      }),
      'the string "2"': () => "2",
      "2n": () => 2n,
      null: () => null,
      undefined: () => undefined,
      true: () => true,
      "a function with its own valueOf and toString": () =>
        Object.assign(() => 2, {
          valueOf: () => {
            ran.push("valueOf");
            return 2;
          },
          toString: () => {
            ran.push("toString");
            return "two";
          },
        }),
    };
    const outcomes: Record<string, string> = {};
    for (const [name, make] of Object.entries(thresholds)) {
      outcomes[name] = outcomeOf(() => encrypt(recipients, make() as number, PLAINTEXT));
    }
    const refused = "InvalidArgument: threshold must be a number";
    expect({ outcomes, ran }).toEqual({
      outcomes: {
        "Symbol()": refused,
        'Symbol("2")': refused,
        "an object whose valueOf gives 2": refused,
        "an object whose valueOf throws": refused,
        'the string "2"': refused,
        "2n": refused,
        null: refused,
        undefined: refused,
        true: refused,
        "a function with its own valueOf and toString": refused,
      },
      ran: [],
    });
  });

  it("fewer than 2 recipients, or more than 255", async () => {
    for (const n of [0, 1, 256]) {
      const recipients = keysOf("x25519", n);
      const config = { ellipticCurve: "x25519" } as const;
      expect(await codeOf(() => encrypt(recipients, 2, PLAINTEXT, { config }))).toBe(
        "InvalidArgument"
      );
    }
  });

  it("a config that matches no suite", async () => {
    const recipients = keysOf("secp256k1", 2);
    const configs = [
      { symmetricNonceLength: 24 },
      { ellipticCurve: "p256" },
      { symmetricAlgorithm: "aes-128-gcm" },
    ] as unknown as Partial<SuiteConfig>[];
    for (const config of configs) {
      expect(await codeOf(() => encrypt(recipients, 2, PLAINTEXT, { config }))).toBe(
        "InvalidArgument"
      );
    }
  });

  it("a secp256k1 key that isn't a SEC1 point on the curve", async () => {
    const { publicKey } = keyPair("secp256k1");
    const uncompressed = secp256k1.Point.fromBytes(publicKey).toBytes(false);
    const offCurve = Uint8Array.from(uncompressed);
    offCurve[64] ^= 1;
    const hybrid = Uint8Array.from(uncompressed);
    hybrid[0] = 0x06 | (uncompressed[64] & 1);
    const badPrefix = Uint8Array.from(publicKey);
    badPrefix[0] = 0x05;
    for (const bad of [
      offCurve,
      hybrid,
      badPrefix,
      uncompressed.subarray(1), // 64 bytes, no prefix
      publicKey.subarray(1), // 32 bytes
      new Uint8Array(0),
    ]) {
      expect(await codeOf(() => encryptTo("secp256k1", bad))).toBe("InvalidArgument");
    }
  });

  it("an x25519 key that isn't 32 bytes, isn't canonical, or is of small order", async () => {
    const { publicKey } = keyPair("x25519");
    const bit255 = Uint8Array.from(publicKey);
    bit255[31] |= 0x80;
    // u + p, which noble would reduce to u
    let u = 0n;
    for (let i = 31; i >= 0; i--) {
      u = (u << 8n) | BigInt(publicKey[i]);
    }
    const plusP = new Uint8Array(32);
    let v = u + 2n ** 255n - 19n;
    for (let i = 0; i < 32; i++) {
      plusP[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    const plus9 = fromHex(`f6${"ff".repeat(30)}7f`); // p + 9: bit 255 clear, but not below p
    const smallOrder = [
      "00".repeat(32),
      `01${"00".repeat(31)}`,
      "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
      "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
      `ec${"ff".repeat(30)}7f`, // p − 1
    ].map(fromHex);
    for (const bad of [
      publicKey.subarray(1),
      new Uint8Array(33),
      bit255,
      plusP,
      plus9,
      ...smallOrder,
    ]) {
      expect(await codeOf(() => encryptTo("x25519", bad))).toBe("InvalidArgument");
    }
  });

  it("an ed25519 key that isn't a canonical point in the prime-order subgroup", async () => {
    const { publicKey } = keyPair("ed25519");
    const t8 = ed25519.Point.fromBytes(
      fromHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
    );
    const mixedOrder = ed25519.Point.fromBytes(publicKey).add(t8).toBytes();
    const yIsP = fromHex(`ed${"ff".repeat(30)}7f`);
    const signedZero = fromHex(`01${"00".repeat(30)}80`); // the identity, x = 0, sign bit set
    const offCurve = fromHex(`02${"00".repeat(31)}`);
    const smallOrder = [
      `01${"00".repeat(31)}`, // the identity
      `ec${"ff".repeat(30)}7f`, // order 2
      "00".repeat(32), // order 4
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ].map(fromHex);
    for (const bad of [
      publicKey.subarray(1),
      mixedOrder,
      yIsP,
      signedZero,
      offCurve,
      ...smallOrder,
    ]) {
      expect(await codeOf(() => encryptTo("ed25519", bad))).toBe("InvalidArgument");
    }
  });

  it("the same recipient twice, in either secp256k1 form", async () => {
    const [a, b] = keysOf("secp256k1", 2);
    const aUncompressed = secp256k1.Point.fromBytes(a).toBytes(false);
    for (const recipients of [
      [a, b, a],
      [a, b, aUncompressed],
    ]) {
      expect(await codeOf(() => encrypt(recipients, 2, PLAINTEXT))).toBe(
        "InvalidArgument"
      );
    }
  });

  it("more than 255 recipients, before it reads any", async () => {
    const [key] = keysOf("secp256k1", 1);
    let reads = 0;
    const recipients: Uint8Array[] = [];
    for (let i = 0; i < 256; i++) {
      Object.defineProperty(recipients, i, {
        get: () => {
          reads++;
          return key;
        },
        enumerable: true,
      });
    }
    expect([await codeOf(() => encrypt(recipients, 2, PLAINTEXT)), reads]).toEqual([
      "InvalidArgument",
      0,
    ]);
  });

  it("a hole in recipients, as for undefined", async () => {
    const recipients: Uint8Array[] = [];
    [recipients[1], recipients[2]] = keysOf("secp256k1", 2);
    const e = await thresholdErrorOf(() => encrypt(recipients, 2, PLAINTEXT));
    expect([e.code, e.message]).toEqual([
      "InvalidArgument",
      "recipient 0 must be a Uint8Array",
    ]);
  });
});

describe("encrypt accepts", () => {
  it(
    "255 recipients",
    async () => {
      const holders = keyPairs("x25519", 255);
      const envelope = encrypt(
        holders.map((h) => h.publicKey),
        255,
        PLAINTEXT,
        { config: { ellipticCurve: "x25519" } }
      );
      expect(envelope[2]).toBe(255);
      expect(envelope[3]).toBe(255);
      expect(decryptShare(holders[254].secretKey, envelope)[33]).toBe(254);
    },
    SLOW_TEST_TIMEOUT
  );

  it("a secp256k1 key in either SEC1 form, with the same fingerprint", async () => {
    const holders = keyPairs("secp256k1", 2);
    const compressed = holders.map((h) => h.publicKey);
    const uncompressed = compressed.map((pk) =>
      secp256k1.Point.fromBytes(pk).toBytes(false)
    );
    const a = encrypt(compressed, 2, PLAINTEXT);
    const b = encrypt(uncompressed, 2, PLAINTEXT);

    // the recipient table's fingerprints, at 36 and 100
    for (const offset of [36, 100]) {
      expect(b.subarray(offset, offset + 32)).toEqual(a.subarray(offset, offset + 32));
    }
    expect(decryptShare(holders[1].secretKey, b)[33]).toBe(1);
  });

  // An element can be a getter that returns another value at each read. The second value
  // here is a Uint16Array, which no key check takes.
  it("a recipient from a getter, which it reads once", async () => {
    const holders = keyPairs("secp256k1", 2);
    const reads = [
      holders[1].publicKey,
      Uint16Array.from(holders[1].publicKey) as unknown as Uint8Array,
    ];
    const recipients = [holders[0].publicKey];
    Object.defineProperty(recipients, 1, { get: () => reads.shift(), enumerable: true });

    const envelope = encrypt(recipients, 2, PLAINTEXT);
    expect(decryptShare(holders[1].secretKey, envelope)[33]).toBe(1);
  });
});

describe("encrypt, while another thread writes to a recipient's key", () => {
  // Another thread can write to a key in a SharedArrayBuffer at any time. A worker sets and
  // clears bit 255 of recipient 1's x25519 key while encrypt runs; with the bit set, the key
  // isn't canonical. encrypt must refuse the key, or seal for the canonical key it checked,
  // which recipient 1's secret key then finds.
  it(
    "seals for the key it checked, or refuses it",
    async () => {
      const holders = keyPairs("x25519", 2);
      const shared = new Uint8Array(new SharedArrayBuffer(32));
      shared.set(holders[1].publicKey);
      const config = { ellipticCurve: "x25519" } as const;
      const outcomes = await outcomesWhileFlipping(
        shared,
        31,
        0x80,
        () => {
          const envelope = encrypt([holders[0].publicKey, shared], 2, PLAINTEXT, {
            config,
          });
          decryptShare(holders[1].secretKey, envelope);
          return "sealed";
        },
        ["InvalidArgument", "sealed"]
      );

      expect(outcomes).toEqual({
        outcomes: ["InvalidArgument", "sealed"],
        "under 50 times": [],
      });
    },
    SLOW_TEST_TIMEOUT
  );
});

describe("encrypt's random values", () => {
  it("are fresh: no key check, commitment, ephemeral key or nonce repeats, within an envelope or across two", async () => {
    // suite 0x11: a wrapped share is E (32) ‖ nonce (16) ‖ tag and ciphertext, 97 bytes in all
    const recipients = keysOf("x25519", 2);
    const config = { ellipticCurve: "x25519" } as const;
    const prelude = 36 + 64 * 2;
    const header = prelude + 97 * 2;
    const labelled: [string, Uint8Array][] = [];
    for (const e of [0, 1]) {
      const envelope = encrypt(recipients, 2, PLAINTEXT, { config });
      labelled.push([`envelope ${e}'s key check`, envelope.subarray(4, 36)]);
      for (const i of [0, 1]) {
        const entry = 36 + 64 * i;
        const wrap = prelude + 97 * i;
        labelled.push(
          [`envelope ${e}'s commitment ${i}`, envelope.subarray(entry + 32, entry + 64)],
          [`envelope ${e}'s E ${i}`, envelope.subarray(wrap, wrap + 32)],
          [`envelope ${e}'s wrap nonce ${i}`, envelope.subarray(wrap + 32, wrap + 48)]
        );
      }
      labelled.push([
        `envelope ${e}'s content nonce`,
        envelope.subarray(header, header + 16),
      ]);
    }

    const seen = new Map<string, string>();
    const repeats: string[] = [];
    for (const [label, bytes] of labelled) {
      const value = Buffer.from(bytes).toString("hex");
      const first = seen.get(value);
      if (first === undefined) {
        seen.set(value, label);
      } else {
        repeats.push(`${label} repeats ${first}`);
      }
    }
    expect(labelled).toHaveLength(16);
    expect(repeats).toEqual([]);
  });
});

describe("when the random generator fails", () => {
  // The generator is a system boundary, so the test swaps in one that throws at a chosen
  // call. On x25519, eciesjs draws each ephemeral key as 32 bytes, as encrypt draws the data
  // key. At K = 2, the shares' coefficients are 32 bytes too. The x-coordinates take 4 bytes
  // per share, 12 here, and suite 0x11's nonces are 16 bytes, so every 32-byte value drawn is
  // the data key, the coefficients or an ephemeral key.
  const recipients = keysOf("x25519", 3);
  const config = { ellipticCurve: "x25519" } as const;
  const source = globalThis.crypto;
  const encryptFailingAt = (failAt: number) => {
    const drawn: Uint8Array[] = [];
    const original = source.getRandomValues;
    const fill = original.bind(source);
    source.getRandomValues = (array) => {
      if (drawn.length === failAt) {
        throw new Error("no randomness");
      }
      drawn.push(array as unknown as Uint8Array);
      return fill(array);
    };
    try {
      let outcome = "sealed";
      try {
        encrypt(recipients, 2, PLAINTEXT, { config });
      } catch (e) {
        outcome = (e as Error).message;
      }
      return {
        outcome,
        calls: drawn.length,
        secrets: drawn.filter((value) => value.length === 32),
      };
    } finally {
      source.getRandomValues = original;
    }
  };

  it("encrypt zeroes the data key, the coefficients and the ephemeral keys drawn so far, at whichever call it fails", async () => {
    const whole = encryptFailingAt(Number.POSITIVE_INFINITY);
    expect(whole.outcome).toBe("sealed");
    expect(whole.secrets).toHaveLength(5);

    const outcomes: string[] = [];
    const expected: string[] = [];
    // the first call draws the data key, so a failure there leaves nothing drawn
    for (let failAt = 1; failAt < whole.calls; failAt++) {
      const { outcome, secrets } = encryptFailingAt(failAt);
      const nonZero = secrets.filter((value) => value.some((byte) => byte !== 0));
      outcomes.push(`call ${failAt}: ${outcome}, ${nonZero.length} left non-zero`);
      expected.push(`call ${failAt}: no randomness, 0 left non-zero`);
    }
    expect(outcomes).toEqual(expected);
  });

  // split computes the shares rather than drawing them, so this test watches for 33-byte
  // values being zeroed. The last call draws the content nonce, once every share exists.
  it("encrypt zeroes the shares when it fails after split", async () => {
    const whole = encryptFailingAt(Number.POSITIVE_INFINITY);
    const zeroFilled: Uint8Array[] = [];
    const fill = Uint8Array.prototype.fill;
    Uint8Array.prototype.fill = function (
      this: Uint8Array,
      ...args: Parameters<typeof fill>
    ) {
      if (args.length === 1 && args[0] === 0) {
        zeroFilled.push(this);
      }
      return fill.apply(this, args);
    };
    let failed: ReturnType<typeof encryptFailingAt>;
    try {
      failed = encryptFailingAt(whole.calls - 1);
    } finally {
      Uint8Array.prototype.fill = fill;
    }

    expect(failed.outcome).toBe("no randomness");
    expect(zeroFilled.filter((value) => value.length === 33)).toHaveLength(3);
  });
});

describe("encryptWith", () => {
  const recipients = keysOf("secp256k1", 3);
  const drawn = async (): Promise<Draws> => {
    const dataKey = randomBytes(32);
    return {
      dataKey,
      shares: await split(dataKey, 3, 2),
      wraps: recipients.map(() => ({
        ephemeral: new PrivateKey(undefined, "secp256k1"),
        nonce: randomBytes(16),
      })),
      contentNonce: randomBytes(16),
    };
  };
  const secretsOf = (d: Draws) => [
    d.dataKey,
    ...d.shares,
    ...d.wraps.map((w) => w.ephemeral.secret),
  ];
  const zeroed = (values: Uint8Array[]) => values.map((v) => new Uint8Array(v.length));
  const noncesOf = (d: Draws) => [...d.wraps.map((w) => w.nonce), d.contentNonce];

  it("zeroes the data key, the shares and the ephemeral keys it's given, and leaves the nonces", async () => {
    const draws = await drawn();
    const nonces = structuredClone(noncesOf(draws));
    encryptWith(() => draws, recipients, 2, PLAINTEXT);

    expect(secretsOf(draws)).toEqual(zeroed(secretsOf(draws)));
    expect(noncesOf(draws)).toEqual(nonces);
  });

  // The cipher refuses a nonce that isn't a Uint8Array when it's made, so this fails at the
  // content, after every wrap.
  it("zeroes them when sealing the content fails", async () => {
    const draws = await drawn();
    const contentNonce = Array.from(draws.contentNonce) as unknown as Uint8Array;
    expect(() =>
      encryptWith(() => ({ ...draws, contentNonce }), recipients, 2, PLAINTEXT)
    ).toThrow();

    expect(secretsOf(draws)).toEqual(zeroed(secretsOf(draws)));
  });

  // Only wrapShare calls encapsulate, so the error comes from the last wrap, after the others.
  it("zeroes them when a wrap fails", async () => {
    const draws = await drawn();
    const failure = new Error("no shared key");
    Object.assign(draws.wraps[2].ephemeral, {
      encapsulate: () => {
        throw failure;
      },
    });
    expect(thrownBy(() => encryptWith(() => draws, recipients, 2, PLAINTEXT))).toBe(
      failure
    );

    expect(secretsOf(draws)).toEqual(zeroed(secretsOf(draws)));
  });

  // What `f` does, and how many arrays holding exactly `bytes` it zeroes with fill(0)
  function copiesZeroedBy(bytes: Uint8Array, f: () => unknown): [string, number] {
    let zeroed = 0;
    const fill = Uint8Array.prototype.fill;
    Uint8Array.prototype.fill = function (
      this: Uint8Array,
      ...args: Parameters<typeof fill>
    ) {
      if (
        args.length === 1 &&
        args[0] === 0 &&
        this.length === bytes.length &&
        this.every((byte, i) => byte === bytes[i])
      ) {
        zeroed++;
      }
      return fill.apply(this, args);
    };
    try {
      f();
      return ["returned", zeroed];
    } catch (e) {
      return [e instanceof ThresholdError ? e.code : `${(e as Error).name}`, zeroed];
    } finally {
      Uint8Array.prototype.fill = fill;
    }
  }

  // It copies the plaintext when it checks it, before the recipients, and the copy is as
  // secret as the plaintext.
  it("zeroes its copy of the plaintext, whether it seals the envelope or not", async () => {
    const valid = await drawn();
    const failingWrap = await drawn();
    Object.assign(failingWrap.wraps[2].ephemeral, {
      encapsulate: () => {
        throw new Error("no shared key");
      },
    });
    const refusedNonce = await drawn();
    const contentNonce = Array.from(refusedNonce.contentNonce) as unknown as Uint8Array;
    const notDrawn = (): Draws => {
      throw new Error("drawn");
    };
    const notAKey = new Uint8Array(33);

    expect({
      sealed: copiesZeroedBy(PLAINTEXT, () =>
        encryptWith(() => valid, recipients, 2, PLAINTEXT)
      ),
      "a recipient that isn't a key": copiesZeroedBy(PLAINTEXT, () =>
        encryptWith(notDrawn, [notAKey, ...recipients.slice(1)], 2, PLAINTEXT)
      ),
      "a wrap that fails": copiesZeroedBy(PLAINTEXT, () =>
        encryptWith(() => failingWrap, recipients, 2, PLAINTEXT)
      ),
      "a content nonce the cipher refuses": copiesZeroedBy(PLAINTEXT, () =>
        encryptWith(() => ({ ...refusedNonce, contentNonce }), recipients, 2, PLAINTEXT)
      ),
    }).toEqual({
      sealed: ["returned", 1],
      "a recipient that isn't a key": ["InvalidArgument", 1],
      "a wrap that fails": ["Error", 1],
      "a content nonce the cipher refuses": ["Error", 1],
    });
  });

  // The content key is derived from the data key after every wrap. Each key is computed
  // first, since encryptWith zeroes the data key it's given.
  it("zeroes the content key, whether it seals the content or not", async () => {
    const valid = await drawn();
    const refusedNonce = await drawn();
    const contentNonce = Array.from(refusedNonce.contentNonce) as unknown as Uint8Array;
    const validKey = contentKey(valid.dataKey);
    const refusedKey = contentKey(refusedNonce.dataKey);

    expect({
      sealed: copiesZeroedBy(validKey, () =>
        encryptWith(() => valid, recipients, 2, PLAINTEXT)
      ),
      "a content nonce the cipher refuses": copiesZeroedBy(refusedKey, () =>
        encryptWith(() => ({ ...refusedNonce, contentNonce }), recipients, 2, PLAINTEXT)
      ),
    }).toEqual({
      // Two each: noble's hkdf zeroes the block it derives the key in before it returns a copy,
      // and sealContent zeroes that copy.
      sealed: ["returned", 2],
      "a content nonce the cipher refuses": ["Error", 2],
    });
  });

  // #31: the key check and the content key are each expanded from HKDF's PRK, which gives the
  // content key as the data key does. The key check comes before the wraps, and the content
  // key after them. Each PRK is computed first, since encryptWith zeroes the data key it's
  // given.
  it("zeroes the PRK of the key check and of the content key, whether it seals the envelope or not", async () => {
    const valid = await drawn();
    const failingWrap = await drawn();
    Object.assign(failingWrap.wraps[2].ephemeral, {
      encapsulate: () => {
        throw new Error("no shared key");
      },
    });
    const refusedNonce = await drawn();
    const contentNonce = Array.from(refusedNonce.contentNonce) as unknown as Uint8Array;
    const validPrk = prkOf(valid.dataKey);
    const failingPrk = prkOf(failingWrap.dataKey);
    const refusedPrk = prkOf(refusedNonce.dataKey);

    expect({
      sealed: copiesZeroedBy(validPrk, () =>
        encryptWith(() => valid, recipients, 2, PLAINTEXT)
      ),
      "a wrap that fails": copiesZeroedBy(failingPrk, () =>
        encryptWith(() => failingWrap, recipients, 2, PLAINTEXT)
      ),
      "a content nonce the cipher refuses": copiesZeroedBy(refusedPrk, () =>
        encryptWith(() => ({ ...refusedNonce, contentNonce }), recipients, 2, PLAINTEXT)
      ),
    }).toEqual({
      sealed: ["returned", 2],
      // the key check's only
      "a wrap that fails": ["Error", 1],
      "a content nonce the cipher refuses": ["Error", 2],
    });
  });

  // so a getter that throws leaves no secret to zero
  it("draws nothing when reading its options throws", async () => {
    const fixed = await drawn();
    let draws = 0;
    const draw = () => {
      draws++;
      return fixed;
    };
    const options = {
      get aad(): Uint8Array {
        throw new Error("no aad");
      },
    };
    expect(() => encryptWith(draw, recipients, 2, PLAINTEXT, options)).toThrow("no aad");

    expect(draws).toBe(0);
  });

  it("draws nothing when it refuses its options", async () => {
    const fixed = await drawn();
    let draws = 0;
    const draw = () => {
      draws++;
      return fixed;
    };
    const options = new TextEncoder().encode("prod/app.env") as unknown as EncryptOptions;
    expect(await codeOf(() => encryptWith(draw, recipients, 2, PLAINTEXT, options))).toBe(
      "InvalidArgument"
    );

    expect(draws).toBe(0);
  });
});
