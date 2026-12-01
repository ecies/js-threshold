import { randomBytes } from "@noble/hashes/utils";
import { PrivateKey } from "eciesjs";
import { split } from "shamir-secret-sharing";
import { describe, expect, it } from "vitest";

import { combine, decryptShare, encrypt } from "../src";
import { type Draws, encryptWith } from "../src/encrypt";
import { keyPair, keyPairs } from "./helpers/keys";
import {
  build,
  combineBySpec,
  decryptShareBySpec,
  ephemeralOf,
} from "./helpers/reference";
import { configOf, hex, SPEC_SUITES } from "./helpers/spec-suites";

const PLAINTEXT = new TextEncoder().encode("the production env file");
const AAD = new TextEncoder().encode("prod/app.env");

// The reference in helpers/reference.ts follows SPEC.md's text. These tests pin what a round
// trip can't: the domain strings, the associated data and the HKDF inputs.
describe.each(SPEC_SUITES)("suite $id", (suite) => {
  it(`${hex(suite.id)}: encrypt's envelope opens by SPEC.md's steps`, async () => {
    const holders = keyPairs(suite.ellipticCurve, 3);
    const envelope = await encrypt(
      holders.map((h) => h.publicKey),
      2,
      PLAINTEXT,
      { aad: AAD, config: configOf(suite) }
    );

    expect(envelope[1]).toBe(suite.id);
    const bySpec = holders.map((h) => decryptShareBySpec(suite, h.secretKey, envelope));
    expect(await combineBySpec(suite, envelope, [bySpec[2], bySpec[0]], AAD)).toEqual(
      PLAINTEXT
    );
  });

  it(`${hex(suite.id)}: an envelope laid out by SPEC.md's steps opens with decryptShare and combine`, async () => {
    const holders = keyPairs(suite.ellipticCurve, 3);
    const envelope = await build({
      suite,
      threshold: 2,
      recipients: holders.map((h) => h.publicKey),
      plaintext: PLAINTEXT,
      aad: AAD,
    });

    const shares = holders.map((h) => decryptShare(h.secretKey, envelope));
    expect(shares).toEqual(
      holders.map((h) => decryptShareBySpec(suite, h.secretKey, envelope))
    );
    const opened = await combine(envelope, [shares[1], shares[2]], { aad: AAD });
    expect(opened).toEqual(PLAINTEXT);
  });

  it(`${hex(suite.id)}: encryptWith lays out the bytes SPEC.md's steps give for the same random values`, async () => {
    const curve = suite.ellipticCurve;
    const recipients = keyPairs(curve, 3).map((h) => h.publicKey);
    const dataKey = randomBytes(32);
    const shares = await split(dataKey, 3, 2);
    const ephemerals = recipients.map(() => keyPair(curve).secretKey);
    const wrapNonces = recipients.map(() => randomBytes(suite.nonceLength));
    const contentNonce = randomBytes(suite.nonceLength);
    const bySpec = await build({
      suite,
      threshold: 2,
      recipients,
      plaintext: PLAINTEXT,
      aad: AAD,
      dataKey,
      shares,
      ephemerals: ephemerals.map((e, i) => ephemeralOf(suite, e, recipients[i])),
      wrapNonces,
      contentNonce,
    });

    const asked: unknown[] = [];
    const envelope = await encryptWith(
      async (s, n, threshold) => {
        asked.push(s.id, n, threshold);
        // copies, since encryptWith zeroes the secret values it's given
        const draws: Draws = {
          dataKey: dataKey.slice(),
          shares: shares.map((share) => share.slice()),
          wraps: ephemerals.map((e, i) => ({
            ephemeral: new PrivateKey(e.slice(), curve),
            nonce: wrapNonces[i],
          })),
          contentNonce,
        };
        return draws;
      },
      recipients,
      2,
      PLAINTEXT,
      { aad: AAD, config: configOf(suite) }
    );
    expect(asked).toEqual([suite.id, 3, 2]);
    expect(envelope).toEqual(bySpec);
  });
});
