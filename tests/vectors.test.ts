import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { hexToBytes } from "@noble/hashes/utils";
import { PrivateKey } from "eciesjs";
import { describe, expect, it } from "vitest";

import { combine, decryptShare } from "../src";
import { type Draws, encryptWith } from "../src/encrypt";
import { thresholdErrorOf } from "./helpers/errors";
import { configOf, SPEC_SUITES } from "./helpers/spec-suites";
import { generateVectors, serialize, type Vectors } from "./helpers/vectors";

const FILE = "../vectors/v1.json";
const vectors: Vectors = JSON.parse(
  readFileSync(fileURLToPath(new URL(FILE, import.meta.url)), "utf8")
);
const isBun = "Bun" in globalThis;

const bytes = hexToBytes;

describe.each(vectors.envelopes)("$name", (v) => {
  const suite = SPEC_SUITES.find((s) => s.id === v.suite);
  if (suite === undefined) {
    throw new Error(`no suite ${v.suite}`);
  }
  const options = { aad: bytes(v.aad), config: configOf(suite) };

  it("encryptWith builds the envelope from the vector's draws, byte for byte", async () => {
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
  });

  it("decryptShare gives each holder the vector's share", () => {
    const shares = v.recipients.map((r) =>
      decryptShare(bytes(r.secretKey), bytes(v.envelope))
    );
    expect(shares).toEqual(v.decryptedShares.map(bytes));
  });

  it("combine opens it with the first K shares, and with all N in reverse", async () => {
    const shares = v.decryptedShares.map(bytes);
    const envelope = bytes(v.envelope);
    const { aad } = options;
    expect(await combine(envelope, shares.slice(0, v.threshold), { aad })).toEqual(
      bytes(v.plaintext)
    );
    expect(await combine(envelope, [...shares].reverse(), { aad })).toEqual(
      bytes(v.plaintext)
    );
  });
});

describe("failures", () => {
  it.each(vectors.failures)("$name: $operation fails with $error", async (f) => {
    const error = await thresholdErrorOf(() =>
      f.operation === "decryptShare"
        ? decryptShare(bytes(f.secretKey), bytes(f.envelope))
        : combine(bytes(f.envelope), f.shares.map(bytes), { aad: bytes(f.aad) })
    );
    const positions = f.operation === "combine" ? f.positions : undefined;
    expect({ code: error.code, positions: error.positions }).toEqual({
      code: f.error,
      positions,
    });
  });
});

// Bun's expect has no toMatchFileSnapshot. The checks above still run on Bun.
it.skipIf(isBun)(
  `${FILE.slice(3)} is what tests/helpers/vectors.ts generates`,
  async () => {
    await expect(serialize(await generateVectors())).toMatchFileSnapshot(FILE);
  }
);
