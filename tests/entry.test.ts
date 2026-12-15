import { describe, expect, it } from "vitest";

import { combine, decryptShare, encrypt, ThresholdError } from "../src";

// The browser tests run a copy of this file against the built package, so it imports
// nothing but the entry: the keys are fixed, in hex.
const fromHex = (hex: string) =>
  Uint8Array.from(hex.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));

// es2021's lib types neither resizable buffers nor transfer()
type Resizable = ArrayBuffer & { resize(byteLength: number): void };
const ResizableBuffer = ArrayBuffer as unknown as new (
  byteLength: number,
  options: { maxByteLength: number }
) => Resizable;
const resizableView = (bytes: Uint8Array) => {
  const buffer = new ResizableBuffer(bytes.length, { maxByteLength: bytes.length });
  const view = new Uint8Array(buffer, 0, bytes.length);
  view.set(bytes);
  return { buffer, view };
};
const utf8 = (text: string) => new TextEncoder().encode(text);

// arguments that untyped callers might pass as bytes; each call makes a new one
const NOT_READABLE_BYTES: Record<string, () => Uint8Array> = {
  "a string": () => "hello" as unknown as Uint8Array,
  "a plain array": () => Array.from(utf8("hello")) as unknown as Uint8Array,
  "a Uint16Array": () => new Uint16Array(3) as unknown as Uint8Array,
  "a Uint16Array whose constructor claims to be Uint8Array": () =>
    Object.defineProperty(new Uint16Array(3), "constructor", {
      value: { name: "Uint8Array" },
    }) as unknown as Uint8Array,
  "a view whose buffer shrank below it": () => {
    const { buffer, view } = resizableView(utf8("hello"));
    buffer.resize(0);
    return view;
  },
  "a view whose buffer was detached": () => {
    const view = utf8("hello");
    (view.buffer as ArrayBuffer & { transfer(): ArrayBuffer }).transfer();
    return view;
  },
};

// the ThresholdError code `promise` rejects with, or what it did instead
const outcomeOf = (promise: Promise<unknown>): Promise<string> =>
  promise.then(
    () => "resolved",
    (e: unknown) => (e instanceof ThresholdError ? e.code : `threw ${e}`)
  );

// each NOT_READABLE_BYTES case's outcome, by name
const outcomesOf = async (call: (bytes: Uint8Array) => Promise<unknown>) => {
  const outcomes: Record<string, string> = {};
  for (const [name, make] of Object.entries(NOT_READABLE_BYTES)) {
    outcomes[name] = await outcomeOf(call(make()));
  }
  return outcomes;
};
const ALL_INVALID_ARGUMENT = Object.fromEntries(
  Object.keys(NOT_READABLE_BYTES).map((name) => [name, "InvalidArgument"])
);

const HOLDERS = {
  secp256k1: [
    [
      "243ff8d1390defb2ad4d898e22df843986641d8fa99dbe555ae14a9b85501c35",
      "02dbd0dd8ddeb707f31761225d30a79d15c0715311e14242cd37592850a09a0461",
    ],
    [
      "8a86754a7b738f8d718cf4fada1c04c563ca75a45c89a7314a4744d386d165cf",
      "03ad9eb031bb19b6f907ecab10aa65dc3bf7701fd60aebd454727d2dccc24a70b0",
    ],
  ],
  x25519: [
    [
      "21907d2344d3f74c525ce3d867780624cd0f127c5eda480e76d8fd4382449af1",
      "1aa0752842de5a73f59474ec6237d111bf0b686ad7fd09ef5573c8c5d900b134",
    ],
    [
      "5be88de251e226bf5f2bcf0a80d2f82a53f0011caa9334a32fb59138fbf700d3",
      "691c2d2be0aa1197a83de5b6f4e8bbe8a57cf9a9bf16e97e0d5f9e49abaf022d",
    ],
  ],
  ed25519: [
    [
      "a2be45404fec87c71d3d7e1b851176960fd16b6fb8f90d752858284bf395a167",
      "6a8371a3d05b24ad1a7308779482a2fbf2bd18b275931bbae9182920f1be2fb8",
    ],
    [
      "96c675b49b1e492900b2a3f725c80c3f0f71442898179d8ab0f646d3d5b372c5",
      "70057665ae14f925d15848852b42f588bc32e9fb6c2e17a4966ac3463f945c86",
    ],
  ],
} as const;

describe("the package entry", () => {
  for (const ellipticCurve of ["secp256k1", "x25519", "ed25519"] as const) {
    for (const symmetricAlgorithm of ["aes-256-gcm", "xchacha20"] as const) {
      it(`opens a 2-of-2 envelope on ${ellipticCurve} with ${symmetricAlgorithm}`, async () => {
        const holders = HOLDERS[ellipticCurve];
        const plaintext = new TextEncoder().encode("hello");
        const aad = new TextEncoder().encode("label");
        const envelope = await encrypt(
          holders.map(([, pk]) => fromHex(pk)),
          2,
          plaintext,
          { aad, config: { ellipticCurve, symmetricAlgorithm } }
        );
        const shares = holders.map(([sk]) => decryptShare(fromHex(sk), envelope));

        expect(await combine(envelope, shares, { aad })).toEqual(plaintext);
      });
    }
  }

  // A secret key must be 32 bytes, so the values with a length are 32 long: shorter ones fail
  // on their length whether or not they are bytes.
  it("decryptShare rejects a secret key that isn't a Uint8Array with InvalidArgument, on each curve", async () => {
    const outcomes: Record<string, Record<string, string>> = {};
    for (const ellipticCurve of ["secp256k1", "x25519", "ed25519"] as const) {
      const holders = HOLDERS[ellipticCurve];
      const envelope = await encrypt(
        holders.map(([, pk]) => fromHex(pk)),
        2,
        utf8("hello"),
        { config: { ellipticCurve } }
      );
      const secretKey = fromHex(holders[0][0]);
      const notBytes: Record<string, unknown> = {
        "a 32-character string": "a".repeat(32),
        "a plain array of its bytes": Array.from(secretKey),
        "a Uint16Array of its bytes": Uint16Array.from(secretKey),
        undefined: undefined,
      };
      outcomes[ellipticCurve] = {};
      for (const [name, value] of Object.entries(notBytes)) {
        outcomes[ellipticCurve][name] = await outcomeOf(
          (async () => decryptShare(value as Uint8Array, envelope))()
        );
      }
    }

    const allInvalid = {
      "a 32-character string": "InvalidArgument",
      "a plain array of its bytes": "InvalidArgument",
      "a Uint16Array of its bytes": "InvalidArgument",
      undefined: "InvalidArgument",
    };
    expect(outcomes).toEqual({
      secp256k1: allInvalid,
      x25519: allInvalid,
      ed25519: allInvalid,
    });
  });

  for (const symmetricAlgorithm of ["aes-256-gcm", "xchacha20"] as const) {
    const holders = HOLDERS.x25519;
    const recipients = () => holders.map(([, pk]) => fromHex(pk));
    const config = { ellipticCurve: "x25519", symmetricAlgorithm } as const;

    const sharesOf = (envelope: Uint8Array) =>
      holders.map(([sk]) => decryptShare(fromHex(sk), envelope));

    it(`seals and opens with views into resizable buffers, with ${symmetricAlgorithm}`, async () => {
      const plaintext = utf8("hello");
      const envelope = await encrypt(recipients(), 2, resizableView(plaintext).view, {
        aad: resizableView(utf8("label")).view,
        config,
      });

      const aad = resizableView(utf8("label")).view;
      expect(await combine(envelope, sharesOf(envelope), { aad })).toEqual(plaintext);
    });

    it(`encrypt rejects a plaintext that isn't a readable Uint8Array with InvalidArgument, with ${symmetricAlgorithm}`, async () => {
      const outcomes = await outcomesOf((plaintext) =>
        encrypt(recipients(), 2, plaintext, { config })
      );
      expect(outcomes).toEqual(ALL_INVALID_ARGUMENT);
    });

    it(`encrypt rejects an aad that isn't a readable Uint8Array with InvalidArgument, with ${symmetricAlgorithm}`, async () => {
      const outcomes = await outcomesOf((aad) =>
        encrypt(recipients(), 2, utf8("hello"), { aad, config })
      );
      expect(outcomes).toEqual(ALL_INVALID_ARGUMENT);
    });

    it(`combine rejects an aad that isn't a readable Uint8Array with InvalidArgument, with ${symmetricAlgorithm}`, async () => {
      const envelope = await encrypt(recipients(), 2, utf8("hello"), {
        aad: utf8("hello"),
        config,
      });
      const shares = sharesOf(envelope);

      const outcomes = await outcomesOf((aad) => combine(envelope, shares, { aad }));
      expect(outcomes).toEqual(ALL_INVALID_ARGUMENT);
    });

    // encrypt and combine await before they read these bytes, so a caller can shrink the
    // buffer after the call
    it(`rejects a plaintext or aad whose buffer shrinks while the call runs, with ${symmetricAlgorithm}`, async () => {
      const plaintext = resizableView(utf8("hello"));
      const sealingPlaintext = encrypt(recipients(), 2, plaintext.view, { config });
      plaintext.buffer.resize(0);

      const aad = resizableView(utf8("label"));
      const sealingAad = encrypt(recipients(), 2, utf8("hello"), {
        aad: aad.view,
        config,
      });
      aad.buffer.resize(0);

      const envelope = await encrypt(recipients(), 2, utf8("hello"), {
        aad: utf8("label"),
        config,
      });
      const shares = sharesOf(envelope);
      const openingAad = resizableView(utf8("label"));
      const opening = combine(envelope, shares, { aad: openingAad.view });
      openingAad.buffer.resize(0);

      expect({
        "encrypt's plaintext": await outcomeOf(sealingPlaintext),
        "encrypt's aad": await outcomeOf(sealingAad),
        "combine's aad": await outcomeOf(opening),
      }).toEqual({
        "encrypt's plaintext": "InvalidArgument",
        "encrypt's aad": "InvalidArgument",
        "combine's aad": "InvalidArgument",
      });
    });

    it(`decryptShare and combine reject an envelope that isn't a readable Uint8Array with InvalidArgument, with ${symmetricAlgorithm}`, async () => {
      const envelope = await encrypt(recipients(), 2, utf8("hello"), { config });
      const shares = sharesOf(envelope);
      const [secretKey] = holders[0];

      expect({
        decryptShare: await outcomesOf(async (bytes) =>
          decryptShare(fromHex(secretKey), bytes)
        ),
        combine: await outcomesOf((bytes) => combine(bytes, shares)),
      }).toEqual({
        decryptShare: ALL_INVALID_ARGUMENT,
        combine: ALL_INVALID_ARGUMENT,
      });
    });

    it(`combine rejects a share that isn't a readable Uint8Array with InvalidArgument, with ${symmetricAlgorithm}`, async () => {
      const envelope = await encrypt(recipients(), 2, utf8("hello"), { config });
      const [share] = sharesOf(envelope);

      const outcomes = await outcomesOf((bytes) => combine(envelope, [share, bytes]));
      expect(outcomes).toEqual(ALL_INVALID_ARGUMENT);
    });

    // combine awaits before it reads the key check, the header and the content, so a caller
    // can change the envelope's buffer after the call
    it(`combine opens the envelope it was called with when its buffer changes during the call, with ${symmetricAlgorithm}`, async () => {
      const envelope = await encrypt(recipients(), 2, utf8("hello"), { config });
      const shares = sharesOf(envelope);
      // what combine returns, decoded, or the code it rejects with
      const openedAfter = async (bytes: Uint8Array, change: () => void) => {
        const opening = combine(bytes, shares);
        change();
        return opening.then(
          (plaintext) => new TextDecoder().decode(plaintext),
          (e: unknown) => (e instanceof ThresholdError ? e.code : `threw ${e}`)
        );
      };

      const outcomes: Record<string, string> = {};
      // the key check is bytes 4 to 36, the recipient table follows it, and the content ends
      // the envelope
      const cuts = {
        "into the content": envelope.length - 1,
        "into the recipient table": 100,
        "into the key check": 10,
        "to 0 bytes": 0,
      };
      for (const [where, length] of Object.entries(cuts)) {
        const fixed = resizableView(envelope);
        outcomes[`a fixed-length view, cut ${where}`] = await openedAfter(
          fixed.view,
          () => fixed.buffer.resize(length)
        );
        const tracking = resizableView(envelope);
        outcomes[`a length-tracking view, cut ${where}`] = await openedAfter(
          new Uint8Array(tracking.buffer),
          () => tracking.buffer.resize(length)
        );
      }
      for (const [what, offset] of Object.entries({
        "a key check bit": 4,
        "a bit of the last byte": envelope.length - 1,
      })) {
        const bytes = Uint8Array.from(envelope);
        outcomes[`${what}, flipped`] = await openedAfter(bytes, () => {
          bytes[offset] ^= 1;
        });
      }

      expect(outcomes).toEqual({
        "a fixed-length view, cut into the content": "hello",
        "a length-tracking view, cut into the content": "hello",
        "a fixed-length view, cut into the recipient table": "hello",
        "a length-tracking view, cut into the recipient table": "hello",
        "a fixed-length view, cut into the key check": "hello",
        "a length-tracking view, cut into the key check": "hello",
        "a fixed-length view, cut to 0 bytes": "hello",
        "a length-tracking view, cut to 0 bytes": "hello",
        "a key check bit, flipped": "hello",
        "a bit of the last byte, flipped": "hello",
      });
    });
  }

  it("throws a ThresholdError with a code", async () => {
    const error = await combine(new Uint8Array(3), []).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ThresholdError);
    expect((error as ThresholdError).code).toBe("MalformedEnvelope");
  });
});
