import { ed25519, x25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { split } from "shamir-secret-sharing";
import { describe, expect, it } from "vitest";

import { decryptShare, encrypt, ThresholdError } from "../src";
import type { Suite } from "../src/suites";
import { codeOf } from "./helpers/errors";
import { type KeyPair, keyPair, keyPairs } from "./helpers/keys";
import { outcomesWhileFlipping } from "./helpers/race";
import {
  build,
  decryptShareBySpec,
  type Ephemeral,
  ed25519Scalar,
} from "./helpers/reference";
import { configOf, SPEC_SUITES } from "./helpers/spec-suites";
import { SLOW_TEST_TIMEOUT } from "./helpers/timeouts";

const PLAINTEXT = new TextEncoder().encode("secret");
const fromHex = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));

// es2021's lib doesn't type resizable buffers
const ResizableBuffer = ArrayBuffer as unknown as new (
  byteLength: number,
  options: { maxByteLength: number }
) => ArrayBuffer & { resize(byteLength: number): void };

function suiteWithId(id: number): Suite {
  const suite = SPEC_SUITES.find((s) => s.id === id);
  if (suite === undefined) {
    throw new Error(`no suite ${id}`);
  }
  return suite;
}

const SECP256K1 = suiteWithId(0x01);
const X25519 = suiteWithId(0x11);
const ED25519 = suiteWithId(0x21);

function envelopeFor(suite: Suite, n = 3) {
  const holders = keyPairs(suite.ellipticCurve, n);
  const envelope = encrypt(
    holders.map((h) => h.publicKey),
    2,
    PLAINTEXT,
    { config: configOf(suite) }
  );
  return { holders, envelope };
}

const flipped = (bytes: Uint8Array, offset: number) => {
  const out = Uint8Array.from(bytes);
  out[offset] ^= 0x01;
  return out;
};

describe("decryptShare", () => {
  it("rejects a secret key that isn't valid on the envelope's curve as InvalidArgument", async () => {
    const order = fromHex(
      "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
    );
    const cases = [
      [SECP256K1, [new Uint8Array(32), order, new Uint8Array(32).fill(0xff)]],
      [X25519, []],
      [ED25519, []],
    ] as const;
    for (const [suite, curveSpecific] of cases) {
      const { holders, envelope } = envelopeFor(suite);
      const sk = holders[0].secretKey;
      for (const bad of [sk.subarray(1), new Uint8Array(33), ...curveSpecific]) {
        expect(await codeOf(() => decryptShare(bad, envelope))).toBe("InvalidArgument");
      }
    }
  });

  it("parses the envelope before it checks the key", async () => {
    const { envelope } = envelopeFor(X25519);
    const badKey = new Uint8Array(31);
    expect(await codeOf(() => decryptShare(badKey, envelope.subarray(0, 3)))).toBe(
      "MalformedEnvelope"
    );
    const notBytes = "a".repeat(32) as unknown as Uint8Array;
    expect(await codeOf(() => decryptShare(notBytes, envelope.subarray(0, 3)))).toBe(
      "MalformedEnvelope"
    );
  });

  it("rejects a key with no entry as NotARecipient", async () => {
    const { envelope } = envelopeFor(SECP256K1);
    const outsider = keyPair("secp256k1");
    expect(await codeOf(() => decryptShare(outsider.secretKey, envelope))).toBe(
      "NotARecipient"
    );
  });

  it("rejects an entry copied whole into another envelope as ShareDecryptionFailed", async () => {
    const [alice, bob, carol, dave] = keyPairs("secp256k1", 4);
    const keysOf = (...holders: KeyPair[]) => holders.map((h) => h.publicKey);
    const original = encrypt(keysOf(alice, bob, carol), 2, PLAINTEXT);
    const decoy = encrypt(keysOf(alice, dave, carol), 2, PLAINTEXT);
    // alice's entry 0: her fingerprint and commitment, then her wrapped share
    const p = 36 + 64 * 3;
    const forged = Uint8Array.from(decoy);
    forged.set(original.subarray(36, 100), 36);
    forged.set(original.subarray(p, p + SECP256K1.wrappedLength), p);

    expect(await codeOf(() => decryptShare(alice.secretKey, forged))).toBe(
      "ShareDecryptionFailed"
    );
  });

  it.each([SECP256K1, X25519, ED25519])(
    "rejects a changed byte in the holder's wrapped share or in the prelude, on $ellipticCurve",
    async (suite) => {
      const { holders, envelope } = envelopeFor(suite);
      const p = 36 + 64 * 3;
      const offsets = [
        ...Array.from({ length: p - 4 }, (_, i) => 4 + i), // the key check and the table
        ...Array.from({ length: suite.wrappedLength }, (_, i) => p + i), // wrapped_0
      ];
      for (const offset of offsets) {
        // holder 0's own fingerprint, at 36, decides which entry is theirs
        const isOwnFingerprint = offset >= 36 && offset < 68;
        const expected = isOwnFingerprint ? "NotARecipient" : "ShareDecryptionFailed";
        const code = await codeOf(() =>
          decryptShare(holders[0].secretKey, flipped(envelope, offset))
        );
        expect({ offset, code }).toEqual({ offset, code: expected });
      }
    },
    SLOW_TEST_TIMEOUT
  );

  it(
    "ignores the other wrapped shares and the content",
    async () => {
      const { holders, envelope } = envelopeFor(SECP256K1);
      const sk = holders[0].secretKey;
      const share = decryptShare(sk, envelope);
      const p = 36 + 64 * 3;
      for (let offset = p + SECP256K1.wrappedLength; offset < envelope.length; offset++) {
        expect(decryptShare(sk, flipped(envelope, offset))).toEqual(share);
      }
    },
    SLOW_TEST_TIMEOUT
  );

  it("leaves the secret key as it was", async () => {
    const { holders, envelope } = envelopeFor(SECP256K1);
    const sk = holders[0].secretKey;
    const before = Uint8Array.from(sk);
    decryptShare(sk, envelope);
    expect(sk).toEqual(before);
  });

  // What decryptShare does, and how many arrays holding exactly `sk`'s bytes it zeroes with
  // fill(0)
  function keyCopiesZeroed(sk: Uint8Array, envelope: Uint8Array) {
    let zeroed = 0;
    const fill = Uint8Array.prototype.fill;
    Uint8Array.prototype.fill = function (
      this: Uint8Array,
      ...args: Parameters<typeof fill>
    ) {
      if (
        args.length === 1 &&
        args[0] === 0 &&
        this.length === sk.length &&
        this.every((byte, i) => byte === sk[i])
      ) {
        zeroed++;
      }
      return fill.apply(this, args);
    };
    let outcome: string;
    try {
      decryptShare(sk, envelope);
      outcome = "share";
    } catch (e) {
      outcome = e instanceof ThresholdError ? e.code : `threw ${e}`;
    } finally {
      Uint8Array.prototype.fill = fill;
    }
    return { outcome, "copies of the key zeroed": zeroed };
  }

  // It copies the secret key when it checks it, and the copy is as secret as the key.
  it("zeroes its copy of the secret key, whether it gives the share or not", async () => {
    const { holders, envelope } = envelopeFor(X25519);
    const sk = holders[1].secretKey;
    // wrapped share 1's last byte, the end of its tag
    const p = 36 + 64 * 3;
    const altered = flipped(envelope, p + 2 * X25519.wrappedLength - 1);

    expect({
      "gives the share": keyCopiesZeroed(sk, envelope),
      "a key with no entry": keyCopiesZeroed(keyPair("x25519").secretKey, envelope),
      "an altered wrapped share": keyCopiesZeroed(sk, altered),
      "a key of 31 bytes": keyCopiesZeroed(sk.subarray(0, 31), envelope),
    }).toEqual({
      // Two where it unwraps: unwrapShare zeroes the copy it gives eciesjs, too.
      "gives the share": { outcome: "share", "copies of the key zeroed": 2 },
      "a key with no entry": { outcome: "NotARecipient", "copies of the key zeroed": 1 },
      "an altered wrapped share": {
        outcome: "ShareDecryptionFailed",
        "copies of the key zeroed": 2,
      },
      "a key of 31 bytes": { outcome: "InvalidArgument", "copies of the key zeroed": 1 },
    });
  });

  // The secret key's byte check reads its constructor, which can run the caller's code after
  // the envelope passed its own check.
  it("gives the share from an envelope whose buffer shrinks during the secret key's check", async () => {
    const { holders, envelope } = envelopeFor(X25519);
    const { length } = envelope;
    const buffer = new ResizableBuffer(length, { maxByteLength: length });
    const shrinking = new Uint8Array(buffer, 0, length);
    shrinking.set(envelope);
    const secretKey = Object.setPrototypeOf(Uint8Array.from(holders[1].secretKey), {
      get constructor() {
        buffer.resize(0);
        return Uint8Array;
      },
    });

    expect(decryptShare(secretKey, shrinking)).toEqual(
      decryptShare(holders[1].secretKey, envelope)
    );
  });

  // Another thread can write to a secret key in a SharedArrayBuffer at any time. A worker
  // flips bit 0 of byte 1 of an x25519 secret key while decryptShare runs, which gives another
  // valid key. decryptShare must use the key it checked throughout: it gives the share, or
  // finds no entry for the other key.
  it(
    "uses the secret key it checked, while another thread writes to it",
    async () => {
      const { holders, envelope } = envelopeFor(X25519);
      const shared = new Uint8Array(new SharedArrayBuffer(32));
      shared.set(holders[1].secretKey);
      const outcomes = await outcomesWhileFlipping(
        shared,
        1,
        0x01,
        () => {
          decryptShare(shared, envelope);
          return "share";
        },
        ["NotARecipient", "share"]
      );

      expect(outcomes).toEqual({
        outcomes: ["NotARecipient", "share"],
        "under 200 times": [],
      });
    },
    SLOW_TEST_TIMEOUT
  );
});

describe("decryptShare rejects an ephemeral key E that SPEC.md rules out, as ShareDecryptionFailed", () => {
  // An envelope whose wrapped share 0 uses this E, S and Z. When `opens` is set, the share
  // decrypts by SPEC.md's steps without the checks, so only the check on E stops it.
  async function rejects(
    suite: Suite,
    ephemeralFor: (holder: KeyPair) => Ephemeral,
    opens = true
  ) {
    const holders = keyPairs(suite.ellipticCurve, 2);
    const envelope = await build({
      suite,
      threshold: 2,
      recipients: holders.map((h) => h.publicKey),
      plaintext: PLAINTEXT,
      ephemerals: [ephemeralFor(holders[0])],
    });
    if (opens) {
      expect(decryptShareBySpec(suite, holders[0].secretKey, envelope)).toHaveLength(67);
    }
    expect(await codeOf(() => decryptShare(holders[0].secretKey, envelope))).toBe(
      "ShareDecryptionFailed"
    );
  }

  it("the ed25519 identity point, which gives anyone the share", async () => {
    const identity = ed25519.Point.ZERO.toBytes();
    await rejects(ED25519, () => ({ E: identity, S: identity, Z: identity }));
  });

  it("an ed25519 point outside the prime-order subgroup", async () => {
    const t8 = ed25519.Point.fromBytes(
      fromHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
    );
    await rejects(ED25519, (holder) => {
      const e = ed25519.utils.randomSecretKey();
      const point = ed25519.Point.fromBytes(ed25519.getPublicKey(e)).add(t8);
      const E = point.toBytes();
      return { E, S: E, Z: point.multiply(ed25519Scalar(holder.secretKey)).toBytes() };
    });
  });

  it("a non-canonical x25519 u-coordinate, with bit 255 set", async () => {
    await rejects(X25519, (holder) => {
      const e = x25519.utils.randomSecretKey();
      const E = Uint8Array.from(x25519.getPublicKey(e));
      E[31] |= 0x80;
      return { E, S: E, Z: x25519.getSharedSecret(e, holder.publicKey) };
    });
  });

  it("an x25519 point of small order", async () => {
    const E = fromHex(`01${"00".repeat(31)}`);
    await rejects(X25519, () => ({ E, S: E, Z: new Uint8Array(32) }));
  });

  it("a secp256k1 point off the curve", async () => {
    await rejects(
      SECP256K1,
      (holder) => {
        const e = secp256k1.utils.randomSecretKey();
        const E = Uint8Array.from(secp256k1.getPublicKey(e, false));
        E[64] ^= 1;
        return { E, S: E, Z: secp256k1.getSharedSecret(e, holder.publicKey, false) };
      },
      false
    );
  });
});

describe("decryptShare, on an envelope its encryptor built wrong", () => {
  async function builtWith(shares: Uint8Array[], committed?: Uint8Array[]) {
    const holders = keyPairs("secp256k1", 2);
    const envelope = await build({
      suite: SECP256K1,
      threshold: 2,
      recipients: holders.map((h) => h.publicKey),
      plaintext: PLAINTEXT,
      shares,
      committed,
    });
    return { holders, envelope };
  }

  it("rejects a share that doesn't match its commitment as CommitmentMismatch", async () => {
    const shares = await split(new Uint8Array(32).fill(7), 2, 2);
    const committed = [flipped(shares[0], 0), shares[1]];
    const { holders, envelope } = await builtWith(shares, committed);

    expect(await codeOf(() => decryptShare(holders[0].secretKey, envelope))).toBe(
      "CommitmentMismatch"
    );
    expect(decryptShare(holders[1].secretKey, envelope)[33]).toBe(1);
  });

  it("rejects a share whose x-coordinate is 0 as MalformedShare", async () => {
    const shares = await split(new Uint8Array(32).fill(7), 2, 2);
    shares[0][32] = 0;
    const { holders, envelope } = await builtWith(shares);

    expect(await codeOf(() => decryptShare(holders[0].secretKey, envelope))).toBe(
      "MalformedShare"
    );
  });

  it("checks the commitment before the x-coordinate", async () => {
    const shares = await split(new Uint8Array(32).fill(7), 2, 2);
    shares[0][32] = 0;
    const committed = [flipped(shares[0], 0), shares[1]];
    const { holders, envelope } = await builtWith(shares, committed);

    expect(await codeOf(() => decryptShare(holders[0].secretKey, envelope))).toBe(
      "CommitmentMismatch"
    );
  });
});
