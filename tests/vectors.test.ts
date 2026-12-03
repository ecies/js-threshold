import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { hexToBytes } from "@noble/hashes/utils";
import { PrivateKey } from "eciesjs";
import { describe, expect, it } from "vitest";

import { combine, decryptShare, encrypt } from "../src";
import { type Draws, encryptWith } from "../src/encrypt";
import { thresholdErrorOf } from "./helpers/errors";
import { configOf, hex, SPEC_SUITES } from "./helpers/spec-suites";
import { SLOW_TEST_TIMEOUT } from "./helpers/timeouts";
import {
  type FailureVector,
  generateVectors,
  serialize,
  type Vectors,
} from "./helpers/vectors";

const FILE = "../vectors/v1.json";
const vectors: Vectors = JSON.parse(
  readFileSync(fileURLToPath(new URL(FILE, import.meta.url)), "utf8")
);
const isBun = "Bun" in globalThis;

const bytes = hexToBytes;

function suiteOf(id: number) {
  const suite = SPEC_SUITES.find((s) => s.id === id);
  if (suite === undefined) {
    throw new Error(`no suite ${id}`);
  }
  return suite;
}

describe.each(vectors.envelopes)("$name", (v) => {
  const suite = suiteOf(v.suite);
  const options = { aad: bytes(v.aad), config: configOf(suite) };

  // the 255-of-255 vector makes each of these hundreds of curve operations
  it(
    "encryptWith builds the envelope from the vector's draws, byte for byte",
    async () => {
      const asked: unknown[] = [];
      const envelope = await encryptWith(
        async (s, n, threshold) => {
          asked.push(s.id, n, threshold);
          const draws: Draws = {
            dataKey: bytes(v.dataKey),
            shares: v.shares.map(bytes),
            wraps: v.wraps.map((w) => ({
              ephemeral: new PrivateKey(bytes(w.ephemeralKey), suite.ellipticCurve),
              nonce: bytes(w.nonce),
            })),
            contentNonce: bytes(v.contentNonce),
          };
          return draws;
        },
        v.recipients.map((r) => bytes(r.publicKey)),
        v.threshold,
        bytes(v.plaintext),
        options
      );
      expect(asked).toEqual([v.suite, v.recipients.length, v.threshold]);
      expect(envelope).toEqual(bytes(v.envelope));
    },
    SLOW_TEST_TIMEOUT
  );

  it(
    "decryptShare gives each holder the vector's share",
    () => {
      const shares = v.recipients.map((r) =>
        decryptShare(bytes(r.secretKey), bytes(v.envelope))
      );
      expect(shares).toEqual(v.decryptedShares.map(bytes));
    },
    SLOW_TEST_TIMEOUT
  );

  it(
    "combine opens it with the first K shares, and with all N in reverse",
    async () => {
      const shares = v.decryptedShares.map(bytes);
      const envelope = bytes(v.envelope);
      const { aad } = options;
      expect(await combine(envelope, shares.slice(0, v.threshold), { aad })).toEqual(
        bytes(v.plaintext)
      );
      expect(await combine(envelope, [...shares].reverse(), { aad })).toEqual(
        bytes(v.plaintext)
      );
    },
    SLOW_TEST_TIMEOUT
  );
});

type EncryptFailure = Extract<FailureVector, { operation: "encrypt" }>;

function run(f: FailureVector): unknown {
  switch (f.operation) {
    case "encrypt":
      return encrypt(f.recipients.map(bytes), f.threshold, bytes(f.plaintext), {
        aad: bytes(f.aad),
        config: configOf(suiteOf(f.suite)),
      });
    case "decryptShare":
      return decryptShare(bytes(f.secretKey), bytes(f.envelope));
    case "combine":
      return combine(bytes(f.envelope), f.shares.map(bytes), { aad: bytes(f.aad) });
  }
}

describe("failures", () => {
  it.each(vectors.failures)("$name: $operation fails with $error", async (f) => {
    const error = await thresholdErrorOf(() => run(f));
    const positions = f.operation === "combine" ? f.positions : undefined;
    expect({ code: error.code, positions: error.positions }).toEqual({
      code: f.error,
      positions,
    });
  });

  // The vectors can't show which suite run encrypts with: the suites on one curve refuse the
  // same keys, and each x25519 or ed25519 vector also holds a key the other curves refuse.
  // With an envelope vector's keys in place of its own, run builds that suite.
  const encrypts = vectors.failures.filter(
    (f): f is EncryptFailure => f.operation === "encrypt"
  );
  const firstOfEachSuite = encrypts
    .filter((f, i) => encrypts.findIndex((g) => g.suite === f.suite) === i)
    .map((f) => ({ f, suite: hex(f.suite) }));
  it.each(firstOfEachSuite)(
    "encrypt vectors run under their own suite, $suite",
    async ({ f }) => {
      const honest = vectors.envelopes.find((v) => v.suite === f.suite);
      const recipients = (honest?.recipients ?? []).map((r) => r.publicKey);
      const envelope = (await run({ ...f, recipients, threshold: 2 })) as Uint8Array;
      expect(envelope[1]).toBe(f.suite);
    }
  );
});

// Bun's expect has no toMatchFileSnapshot. The checks above still run on Bun.
it.skipIf(isBun)(
  `${FILE.slice(3)} is what tests/helpers/vectors.ts generates`,
  async () => {
    await expect(serialize(await generateVectors())).toMatchFileSnapshot(FILE);
  },
  SLOW_TEST_TIMEOUT
);
