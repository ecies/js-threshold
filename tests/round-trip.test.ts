import { Buffer } from "node:buffer";
import { runInNewContext } from "node:vm";
import { Config, ECIES_CONFIG } from "eciesjs/config";
import { describe, expect, it } from "vitest";

import { combine, decryptShare, encrypt, ThresholdError } from "../src";
import { codeOf } from "./helpers/errors";
import { keyPairs } from "./helpers/keys";
import { configOf, hex, SPEC_SUITES } from "./helpers/spec-suites";

const PLAINTEXT = new TextEncoder().encode("the production env file");

// every subset of 0 … n − 1, as positions in index order
const subsets = (n: number) =>
  Array.from({ length: 2 ** n }, (_, mask) =>
    Array.from({ length: n }, (_, i) => i).filter((i) => mask & (1 << i))
  );

describe("encrypt, decryptShare and combine", () => {
  it("open a 2-of-3 envelope with any two holders' shares", async () => {
    const holders = keyPairs("secp256k1", 3);
    const envelope = encrypt(
      holders.map((h) => h.publicKey),
      2,
      PLAINTEXT
    );
    const shares = holders.map((h) => decryptShare(h.secretKey, envelope));

    expect(combine(envelope, [shares[0], shares[1]])).toEqual(PLAINTEXT);
    expect(combine(envelope, [shares[2], shares[0]])).toEqual(PLAINTEXT);
  });

  for (let n = 2; n <= 5; n++) {
    for (let k = 2; k <= n; k++) {
      it(`${k}-of-${n}: every set of K or more shares opens it, in either order, and fewer fail`, async () => {
        const holders = keyPairs("x25519", n);
        const envelope = encrypt(
          holders.map((h) => h.publicKey),
          k,
          PLAINTEXT,
          { config: { ellipticCurve: "x25519" } }
        );
        const shares = holders.map((h) => decryptShare(h.secretKey, envelope));

        for (const subset of subsets(n)) {
          const picked = subset.map((i) => shares[i]);
          for (const input of [picked, [...picked].reverse()]) {
            if (subset.length >= k) {
              expect(combine(envelope, input)).toEqual(PLAINTEXT);
            } else {
              const code = await codeOf(() => combine(envelope, input));
              expect({ subset, code }).toEqual({ subset, code: "NotEnoughShares" });
            }
          }
        }
      });
    }
  }

  for (const suite of SPEC_SUITES) {
    it(`open an envelope on suite ${hex(suite.id)}`, async () => {
      const holders = keyPairs(suite.ellipticCurve, 3);
      const envelope = encrypt(
        holders.map((h) => h.publicKey),
        2,
        PLAINTEXT,
        { config: configOf(suite) }
      );
      const shares = holders.map((h) => decryptShare(h.secretKey, envelope));

      expect(hex(envelope[1])).toBe(hex(suite.id));
      expect(combine(envelope, [shares[1], shares[2]])).toEqual(PLAINTEXT);
    });
  }

  it("pick the suite from Config fields, ignoring the ones eciesjs ignores", async () => {
    const cases = [
      [undefined, 0x01],
      [{ ellipticCurve: "x25519" }, 0x11],
      [
        {
          ellipticCurve: "x25519",
          isEphemeralKeyCompressed: true,
          isHkdfKeyCompressed: true,
        },
        0x11,
      ],
      [{ ellipticCurve: "ed25519", symmetricNonceLength: 12 }, 0x22],
      [{ symmetricAlgorithm: "xchacha20", symmetricNonceLength: 12 }, 0x03],
      [{ isEphemeralKeyCompressed: true, isHkdfKeyCompressed: true }, 0x0a],
      [Object.assign(new Config(), { ellipticCurve: "ed25519" as const }), 0x21],
    ] as const;
    for (const [config, id] of cases) {
      const curve =
        config && "ellipticCurve" in config ? config.ellipticCurve : "secp256k1";
      const recipients = keyPairs(curve, 2).map((h) => h.publicKey);
      const envelope = encrypt(recipients, 2, PLAINTEXT, { config });
      expect({ config, id: hex(envelope[1]) }).toEqual({ config, id: hex(id) });
    }
  });

  it("treat a Config field set to undefined as missing", async () => {
    const recipients = keyPairs("x25519", 2).map((h) => h.publicKey);
    const config = { ellipticCurve: "x25519", symmetricNonceLength: undefined } as const;
    const envelope = encrypt(recipients, 2, PLAINTEXT, { config });
    expect(hex(envelope[1])).toBe(hex(0x11));
  });

  it("ignore eciesjs's global ECIES_CONFIG", async () => {
    const saved = { ...ECIES_CONFIG };
    Object.assign(ECIES_CONFIG, {
      ellipticCurve: "x25519",
      isEphemeralKeyCompressed: true,
      isHkdfKeyCompressed: true,
      symmetricAlgorithm: "xchacha20",
    });
    try {
      const holders = keyPairs("secp256k1", 2);
      const envelope = encrypt(
        holders.map((h) => h.publicKey),
        2,
        PLAINTEXT
      );
      expect(hex(envelope[1])).toBe(hex(0x01));
      const shares = holders.map((h) => decryptShare(h.secretKey, envelope));
      expect(combine(envelope, shares)).toEqual(PLAINTEXT);
    } finally {
      Object.assign(ECIES_CONFIG, saved);
    }
  });

  it("take Buffers, and views that start partway into their buffer", async () => {
    const view = (bytes: Uint8Array) => {
      const backing = Buffer.alloc(bytes.length + 3, 0xee);
      backing.set(bytes, 3);
      return backing.subarray(3);
    };
    const holders = keyPairs("secp256k1", 3);
    const aad = Buffer.from("prod/app.env");
    const envelope = encrypt(
      holders.map((h) => view(h.publicKey)),
      2,
      view(PLAINTEXT),
      { aad: view(aad) }
    );
    const shares = holders.map((h) => decryptShare(view(h.secretKey), view(envelope)));

    const input = [view(shares[0]), view(shares[2])];
    expect(combine(view(envelope), input, { aad })).toEqual(PLAINTEXT);
  });

  it("take a plaintext, aad, envelope and shares from a Uint8Array subclass, another realm, or a SharedArrayBuffer", async () => {
    class Bytes extends Uint8Array {}
    const kinds: Record<string, (bytes: Uint8Array) => Uint8Array> = {
      "a subclass": (bytes) => Bytes.from(bytes),
      "another realm": (bytes) =>
        runInNewContext("Uint8Array.from(source)", { source: bytes }) as Uint8Array,
      "a SharedArrayBuffer": (bytes) => {
        const shared = new Uint8Array(new SharedArrayBuffer(bytes.length));
        shared.set(bytes);
        return shared;
      },
    };
    const holders = keyPairs("x25519", 2);
    const config = { ellipticCurve: "x25519" } as const;
    const aad = new TextEncoder().encode("prod/app.env");

    const opened: Record<string, Uint8Array> = {};
    for (const [kind, make] of Object.entries(kinds)) {
      const envelope = encrypt(
        holders.map((h) => h.publicKey),
        2,
        make(PLAINTEXT),
        { aad: make(aad), config }
      );
      const shares = holders.map((h) => decryptShare(h.secretKey, make(envelope)));
      opened[kind] = combine(make(envelope), shares.map(make), { aad: make(aad) });
    }
    expect(opened).toEqual({
      "a subclass": PLAINTEXT,
      "another realm": PLAINTEXT,
      "a SharedArrayBuffer": PLAINTEXT,
    });
  });

  // noble and @ecies/ciphers take a Uint8Array from this realm, a subclass included, or a plain
  // Uint8Array from any realm. A subclass from another realm, such as a Node Buffer under Jest's
  // jsdom environment, fails there with their own Error, so the package refuses it first.
  it("refuse a Uint8Array subclass from another realm in every byte argument, and take a plain Uint8Array from there", async () => {
    const kinds: Record<string, (bytes: Uint8Array) => Uint8Array> = {
      "a subclass": runInNewContext(
        "class Bytes extends Uint8Array {}; (source) => Bytes.from(source)"
      ),
      "a plain Uint8Array": runInNewContext("(source) => Uint8Array.from(source)"),
    };
    const outcomeOf = (call: () => unknown) => {
      try {
        call();
        return "returned";
      } catch (e) {
        return e instanceof ThresholdError ? `${e.code}: ${e.message}` : `threw ${e}`;
      }
    };
    const aad = new TextEncoder().encode("prod/app.env");

    const outcomes: Record<string, Record<string, string>> = {};
    for (const ellipticCurve of ["secp256k1", "x25519", "ed25519"] as const) {
      const config = { ellipticCurve };
      const holders = keyPairs(ellipticCurve, 2);
      const recipients = holders.map((h) => h.publicKey);
      const envelope = encrypt(recipients, 2, PLAINTEXT, { aad, config });
      const shares = holders.map((h) => decryptShare(h.secretKey, envelope));
      for (const [kind, from] of Object.entries(kinds)) {
        const calls: Record<string, () => unknown> = {
          "encrypt, a recipient": () =>
            encrypt([from(recipients[0]), recipients[1]], 2, PLAINTEXT, { aad, config }),
          "encrypt, plaintext": () =>
            encrypt(recipients, 2, from(PLAINTEXT), { aad, config }),
          "encrypt, aad": () =>
            encrypt(recipients, 2, PLAINTEXT, { aad: from(aad), config }),
          "decryptShare, secretKey": () =>
            decryptShare(from(holders[0].secretKey), envelope),
          "decryptShare, envelope": () =>
            decryptShare(holders[0].secretKey, from(envelope)),
          "combine, envelope": () => combine(from(envelope), shares, { aad }),
          "combine, a share": () =>
            combine(envelope, [shares[0], from(shares[1])], { aad }),
          "combine, aad": () => combine(envelope, shares, { aad: from(aad) }),
        };
        const results: Record<string, string> = {};
        for (const [call, run] of Object.entries(calls)) {
          results[call] = outcomeOf(run);
        }
        outcomes[`${ellipticCurve}, ${kind}`] = results;
      }
    }

    const rule = "must be a plain Uint8Array, or a subclass from this realm";
    const refused = {
      "encrypt, a recipient": `InvalidArgument: recipient 0 ${rule}`,
      "encrypt, plaintext": `InvalidArgument: plaintext ${rule}`,
      "encrypt, aad": `InvalidArgument: aad ${rule}`,
      "decryptShare, secretKey": `InvalidArgument: secretKey ${rule}`,
      "decryptShare, envelope": `InvalidArgument: envelope ${rule}`,
      "combine, envelope": `InvalidArgument: envelope ${rule}`,
      "combine, a share":
        "InvalidArgument: the shares at positions 1 aren't Uint8Arrays that combine accepts",
      "combine, aad": `InvalidArgument: aad ${rule}`,
    };
    const taken = Object.fromEntries(
      Object.keys(refused).map((call) => [call, "returned"])
    );
    expect(outcomes).toEqual({
      "secp256k1, a subclass": refused,
      "secp256k1, a plain Uint8Array": taken,
      "x25519, a subclass": refused,
      "x25519, a plain Uint8Array": taken,
      "ed25519, a subclass": refused,
      "ed25519, a plain Uint8Array": taken,
    });
  });

  // Array.isArray, ArrayBuffer.isView and the ArrayBuffer check read internal slots, which a
  // value from another realm has too. This test needs node:vm, so it runs here and not in
  // entry.test.ts.
  it("refuse another realm's array, Uint8Array or ArrayBuffer, and a SharedArrayBuffer, as options or config", async () => {
    const holders = keyPairs("secp256k1", 2);
    const recipients = holders.map((h) => h.publicKey);
    const envelope = encrypt(recipients, 2, PLAINTEXT);
    const shares = holders.map((h) => decryptShare(h.secretKey, envelope));
    const aad = new TextEncoder().encode("prod/app.env");
    const values: Record<string, unknown> = {
      "another realm's array": runInNewContext("(source) => [source]")(aad),
      "another realm's Uint8Array": runInNewContext(
        "(source) => Uint8Array.from(source)"
      )(aad),
      "another realm's ArrayBuffer": runInNewContext(
        "(source) => Uint8Array.from(source).buffer"
      )(aad),
      "a SharedArrayBuffer": new SharedArrayBuffer(aad.length),
    };
    const outcomeOf = (call: () => unknown) => {
      try {
        call();
        return "returned";
      } catch (e) {
        return e instanceof ThresholdError ? e.code : `threw ${e}`;
      }
    };

    const outcomes: Record<string, Record<string, string>> = {};
    for (const [name, value] of Object.entries(values)) {
      outcomes[name] = {
        "encrypt's options": outcomeOf(() =>
          encrypt(recipients, 2, PLAINTEXT, value as never)
        ),
        "encrypt's config": outcomeOf(() =>
          encrypt(recipients, 2, PLAINTEXT, { config: value as never })
        ),
        "combine's options": outcomeOf(() => combine(envelope, shares, value as never)),
      };
    }

    const allInvalid = {
      "encrypt's options": "InvalidArgument",
      "encrypt's config": "InvalidArgument",
      "combine's options": "InvalidArgument",
    };
    expect(outcomes).toEqual({
      "another realm's array": allInvalid,
      "another realm's Uint8Array": allInvalid,
      "another realm's ArrayBuffer": allInvalid,
      "a SharedArrayBuffer": allInvalid,
    });
  });

  it("take recipients and shares as another realm's arrays", async () => {
    // filled inside the realm: a map() from here would build this realm's Array
    const fromRealm = runInNewContext(
      "(items) => { const copy = []; for (const item of items) copy.push(item); return copy; }"
    ) as <T>(items: T[]) => T[];
    const holders = keyPairs("ed25519", 2);
    const recipients = fromRealm(holders.map((h) => h.publicKey));
    const config = { ellipticCurve: "ed25519" } as const;
    const envelope = encrypt(recipients, 2, PLAINTEXT, { config });
    const shares = fromRealm(holders.map((h) => decryptShare(h.secretKey, envelope)));

    expect({
      "arrays from another realm": [recipients, shares].map(
        (items) =>
          Array.isArray(items) && Object.getPrototypeOf(items) !== Array.prototype
      ),
      opened: combine(envelope, shares),
    }).toEqual({ "arrays from another realm": [true, true], opened: PLAINTEXT });
  });

  // Each input's snapshot is taken before the first call that's given it, so it can't hold a
  // change that call made.
  it("leave their inputs as they were", async () => {
    const holders = keyPairs("ed25519", 3);
    const recipients = holders.map((h) => h.publicKey);
    const secretKeys = holders.map((h) => h.secretKey);
    const plaintext = Uint8Array.from(PLAINTEXT);
    const aad = new TextEncoder().encode("prod/app.env");
    const config = { ellipticCurve: "ed25519" } as const;
    const before = structuredClone({ recipients, secretKeys, plaintext, aad, config });

    const envelope = encrypt(recipients, 2, plaintext, { aad, config });
    const envelopeBefore = structuredClone(envelope);
    const shares = secretKeys.map((sk) => decryptShare(sk, envelope));
    const sharesBefore = structuredClone(shares);
    const opened = combine(envelope, shares, { aad });
    const refused = await codeOf(() =>
      combine(envelope, [shares[0], shares[0]], { aad })
    );

    expect({
      opened,
      refused,
      inputs: { recipients, secretKeys, plaintext, aad, config, envelope, shares },
    }).toEqual({
      opened: PLAINTEXT,
      refused: "DuplicateShare",
      inputs: { ...before, envelope: envelopeBefore, shares: sharesBefore },
    });
  });

  it("make SPEC.md's sizes: 2-of-3 on suite 0x01 has 650 bytes of overhead", async () => {
    const holders = keyPairs("secp256k1", 3);
    for (const plaintext of [new Uint8Array(0), PLAINTEXT]) {
      const envelope = encrypt(
        holders.map((h) => h.publicKey),
        2,
        plaintext
      );
      expect(envelope.length).toBe(650 + plaintext.length);
      const shares = holders.map((h) => decryptShare(h.secretKey, envelope));
      expect(shares.map((s) => s.length)).toEqual([67, 67, 67]);
      expect(combine(envelope, shares)).toEqual(plaintext);
    }
  });
});
