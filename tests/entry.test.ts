import { describe, expect, it } from "vitest";

import {
  type CombineOptions,
  combine,
  decryptShare,
  type EncryptOptions,
  encrypt,
  ThresholdError,
} from "../src";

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
  // noble reads its constructor's name, and throws a TypeError
  "a Uint8Array with no prototype": () => Object.setPrototypeOf(utf8("hello"), null),
  // the package reads its constructor's name too, and a throw there is a refusal
  "a Uint8Array whose constructor getter throws": () =>
    Object.setPrototypeOf(utf8("hello"), {
      get constructor() {
        throw new Error("constructor getter");
      },
    }),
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

// helpers/timeouts.ts's SLOW_TEST_TIMEOUT, which this file can't import, for a test that runs
// hundreds of curve operations
const SLOW_TEST_TIMEOUT = 60_000;

// subarray() calls this with (buffer, byteOffset, length), so super() views the whole buffer
class LengthOnly extends Uint8Array {
  constructor(length: number) {
    super(length);
  }
}

// Bytes that pass the byte checks, since each is instanceof Uint8Array, but give other bytes
// to code that reads them through the value's own methods: subarray() builds its view
// through the value's constructor and Symbol.species, and Uint8Array.from() runs its
// Symbol.iterator.
const ODD_BYTES: Record<string, (bytes: Uint8Array) => Uint8Array> = {
  "a Uint8Array whose constructor is Uint16Array": (bytes) =>
    Object.defineProperty(Uint8Array.from(bytes), "constructor", { value: Uint16Array }),
  "a subclass whose constructor takes a length only": (bytes) => {
    const out = new LengthOnly(bytes.length);
    out.set(bytes);
    return out;
  },
  "a Uint8Array whose iterator yields zeros": (bytes) =>
    Object.defineProperty(Uint8Array.from(bytes), Symbol.iterator, {
      value: () => new Uint8Array(bytes.length)[Symbol.iterator](),
    }),
  // own properties that hide the typed arrays' getters, for code that builds a view from them
  "a Uint8Array whose own buffer and offsets point at zeros": (bytes) =>
    Object.defineProperties(Uint8Array.from(bytes), {
      buffer: { value: new ArrayBuffer(bytes.length + 8) },
      byteOffset: { value: 8 },
      byteLength: { value: bytes.length },
      length: { value: bytes.length },
    }),
  // an own length that differs from its real one, for code that sizes a copy by length
  "a Uint8Array whose own length is one more": (bytes) =>
    Object.defineProperty(Uint8Array.from(bytes), "length", { value: bytes.length + 1 }),
};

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

  it(
    "encrypt, decryptShare and combine read the bytes themselves of a Uint8Array whose own methods give other bytes, on each curve",
    async () => {
      const aad = utf8("prod/app.env");
      // the text a call's envelope opens to, or the plaintext it opens; else what it threw
      const textOf = (call: () => Promise<Uint8Array>): Promise<string> =>
        call().then(
          (plaintext) => new TextDecoder().decode(plaintext),
          (e: unknown) => (e instanceof ThresholdError ? e.code : `threw ${e}`)
        );

      const outcomes: Record<string, Record<string, string>> = {};
      for (const ellipticCurve of ["secp256k1", "x25519", "ed25519"] as const) {
        const config = { ellipticCurve };
        const secretKeys = HOLDERS[ellipticCurve].map(([sk]) => fromHex(sk));
        const recipients = HOLDERS[ellipticCurve].map(([, pk]) => fromHex(pk));
        const envelope = await encrypt(recipients, 2, utf8("hello"), { aad, config });
        const shares = secretKeys.map((sk) => decryptShare(sk, envelope));
        const opened = (sealed: Uint8Array) =>
          combine(
            sealed,
            secretKeys.map((sk) => decryptShare(sk, sealed)),
            { aad }
          );

        for (const [kind, odd] of Object.entries(ODD_BYTES)) {
          const calls: Record<string, () => Promise<Uint8Array>> = {
            "encrypt, a recipient": async () =>
              opened(
                await encrypt([odd(recipients[0]), recipients[1]], 2, utf8("hello"), {
                  aad,
                  config,
                })
              ),
            "encrypt, plaintext": async () =>
              opened(await encrypt(recipients, 2, odd(utf8("hello")), { aad, config })),
            "encrypt, aad": async () =>
              opened(
                await encrypt(recipients, 2, utf8("hello"), { aad: odd(aad), config })
              ),
            "decryptShare, secretKey": async () =>
              combine(envelope, [decryptShare(odd(secretKeys[0]), envelope), shares[1]], {
                aad,
              }),
            "decryptShare, envelope": async () =>
              combine(envelope, [decryptShare(secretKeys[0], odd(envelope)), shares[1]], {
                aad,
              }),
            "combine, envelope": async () => combine(odd(envelope), shares, { aad }),
            "combine, a share": async () =>
              combine(envelope, [shares[0], odd(shares[1])], { aad }),
            "combine, aad": async () => combine(envelope, shares, { aad: odd(aad) }),
          };
          const texts: Record<string, string> = {};
          for (const [call, run] of Object.entries(calls)) {
            texts[call] = await textOf(run);
          }
          outcomes[`${ellipticCurve}, ${kind}`] = texts;
        }
      }

      const allHello = {
        "encrypt, a recipient": "hello",
        "encrypt, plaintext": "hello",
        "encrypt, aad": "hello",
        "decryptShare, secretKey": "hello",
        "decryptShare, envelope": "hello",
        "combine, envelope": "hello",
        "combine, a share": "hello",
        "combine, aad": "hello",
      };
      expect(outcomes).toEqual(
        Object.fromEntries(Object.keys(outcomes).map((name) => [name, allHello]))
      );
      expect(Object.keys(outcomes)).toHaveLength(15);
    },
    SLOW_TEST_TIMEOUT
  );

  // An untyped caller is most likely to pass the aad itself where the options go, as a
  // Uint8Array or as the ArrayBuffer that WebCrypto and Response.arrayBuffer() give.
  it("encrypt and combine reject bytes, a buffer, a string, a number or an array as options or config with InvalidArgument", async () => {
    const holders = HOLDERS.secp256k1;
    const recipients = holders.map(([, pk]) => fromHex(pk));
    const envelope = await encrypt(recipients, 2, utf8("hello"));
    const shares = holders.map(([sk]) => decryptShare(fromHex(sk), envelope));
    const notObjects: Record<string, unknown> = {
      "the aad bytes": utf8("label"),
      "the aad's ArrayBuffer": utf8("label").buffer,
      "a DataView of the aad": new DataView(utf8("label").buffer),
      "a string": "label",
      "a number": 1,
      "an array": [utf8("label")],
    };

    const outcomes: Record<string, Record<string, string>> = {};
    for (const [name, value] of Object.entries(notObjects)) {
      outcomes[name] = {
        "encrypt's options": await outcomeOf(
          encrypt(recipients, 2, utf8("hello"), value as EncryptOptions)
        ),
        "encrypt's config": await outcomeOf(
          encrypt(recipients, 2, utf8("hello"), {
            config: value as EncryptOptions["config"],
          })
        ),
        "combine's options": await outcomeOf(
          combine(envelope, shares, value as CombineOptions)
        ),
      };
    }

    const allInvalid = {
      "encrypt's options": "InvalidArgument",
      "encrypt's config": "InvalidArgument",
      "combine's options": "InvalidArgument",
    };
    expect(outcomes).toEqual({
      "the aad bytes": allInvalid,
      "the aad's ArrayBuffer": allInvalid,
      "a DataView of the aad": allInvalid,
      "a string": allInvalid,
      "a number": allInvalid,
      "an array": allInvalid,
    });
  });

  // A module namespace, as in `import * as options from "./options.js"`, has the
  // Symbol.toStringTag "Module", and a class instance can have one too.
  it("encrypt and combine take options, and a config, with a Symbol.toStringTag", async () => {
    const holders = HOLDERS.x25519;
    const recipients = holders.map(([, pk]) => fromHex(pk));
    const tagged = <T extends object>(fields: T) => ({
      ...fields,
      [Symbol.toStringTag]: "Module",
    });
    const aad = utf8("label");
    const envelope = await encrypt(
      recipients,
      2,
      utf8("hello"),
      tagged({ aad, config: tagged({ ellipticCurve: "x25519" as const }) })
    );
    const shares = holders.map(([sk]) => decryptShare(fromHex(sk), envelope));

    // suite 0x11 is x25519 with AES-256-GCM, and an envelope sealed with an aad opens only
    // with that aad
    expect({
      suite: envelope[1],
      "without the aad": await outcomeOf(combine(envelope, shares)),
      "with the aad": new TextDecoder().decode(
        await combine(envelope, shares, tagged({ aad }))
      ),
    }).toEqual({
      suite: 0x11,
      "without the aad": "DecryptionFailed",
      "with the aad": "hello",
    });
  });

  // A function is an object, and the option types take one with their fields, such as a class
  // with static fields.
  it("encrypt and combine take a function with fields as options, and as a config", async () => {
    const holders = HOLDERS.x25519;
    const recipients = holders.map(([, pk]) => fromHex(pk));
    const asFunction = <T extends object>(fields: T) =>
      Object.assign(() => undefined, fields);
    const aad = utf8("label");
    const envelope = await encrypt(
      recipients,
      2,
      utf8("hello"),
      asFunction({ aad, config: asFunction({ ellipticCurve: "x25519" as const }) })
    );
    const shares = holders.map(([sk]) => decryptShare(fromHex(sk), envelope));

    // suite 0x11 is x25519 with AES-256-GCM
    expect({
      suite: envelope[1],
      "without the aad": await outcomeOf(combine(envelope, shares)),
      "with the aad": new TextDecoder().decode(
        await combine(envelope, shares, asFunction({ aad }))
      ),
    }).toEqual({
      suite: 0x11,
      "without the aad": "DecryptionFailed",
      "with the aad": "hello",
    });
  });

  it("encrypt and combine read null options, a null config and a null aad as left out", async () => {
    const holders = HOLDERS.secp256k1;
    const recipients = holders.map(([, pk]) => fromHex(pk));
    const opened = async (envelope: Uint8Array, options?: CombineOptions) => {
      const shares = holders.map(([sk]) => decryptShare(fromHex(sk), envelope));
      return new TextDecoder().decode(await combine(envelope, shares, options));
    };
    const withNull = (options: object) => options as EncryptOptions & CombineOptions;

    const nullOptions = await encrypt(
      recipients,
      2,
      utf8("hello"),
      null as unknown as EncryptOptions
    );
    const nullFields = await encrypt(
      recipients,
      2,
      utf8("hello"),
      withNull({ aad: null, config: null })
    );

    // suite 0x01, the default, is the envelope's second byte, and an envelope sealed with an
    // empty aad opens without one
    expect({
      "null options": [nullOptions[1], await opened(nullOptions)],
      "a null aad and config": [nullFields[1], await opened(nullFields)],
      "combine's null options": await opened(
        nullOptions,
        null as unknown as CombineOptions
      ),
      "combine's null aad": await opened(nullOptions, withNull({ aad: null })),
    }).toEqual({
      "null options": [0x01, "hello"],
      "a null aad and config": [0x01, "hello"],
      "combine's null options": "hello",
      "combine's null aad": "hello",
    });
  });

  it("encrypt rejects recipients, and combine shares, that aren't an array with InvalidArgument", async () => {
    const holders = HOLDERS.secp256k1;
    const recipients = holders.map(([, pk]) => fromHex(pk));
    const envelope = await encrypt(recipients, 2, utf8("hello"));
    const shares = holders.map(([sk]) => decryptShare(fromHex(sk), envelope));
    const notArrays = (items: Uint8Array[]): Record<string, unknown> => ({
      "a string": "abc",
      null: null,
      undefined: undefined,
      "a Set of them": new Set(items),
      "an array-like object": Object.assign({ length: items.length }, items),
      "the first one alone": items[0],
    });

    const outcomes: Record<string, Record<string, string>> = { encrypt: {}, combine: {} };
    for (const [name, value] of Object.entries(notArrays(recipients))) {
      outcomes.encrypt[name] = await outcomeOf(
        encrypt(value as Uint8Array[], 2, utf8("hello"))
      );
    }
    for (const [name, value] of Object.entries(notArrays(shares))) {
      outcomes.combine[name] = await outcomeOf(combine(envelope, value as Uint8Array[]));
    }

    const allInvalid = {
      "a string": "InvalidArgument",
      null: "InvalidArgument",
      undefined: "InvalidArgument",
      "a Set of them": "InvalidArgument",
      "an array-like object": "InvalidArgument",
      "the first one alone": "InvalidArgument",
    };
    expect(outcomes).toEqual({ encrypt: allInvalid, combine: allInvalid });
  });

  // A Proxy of an array passes Array.isArray, and its length can be an object whose valueOf
  // gives the length check one number and the code after it another.
  it("encrypt and combine reject recipients, or shares, whose length isn't a number, before they read any", async () => {
    const holders = HOLDERS.secp256k1;
    const recipients = holders.map(([, pk]) => fromHex(pk));
    const envelope = await encrypt(recipients, 2, utf8("hello"));
    const shares = holders.map(([sk]) => decryptShare(fromHex(sk), envelope));
    let reads = 0;
    const shifting = (items: Uint8Array[]) => {
      const lengths = [items.length, 1000];
      return new Proxy(items, {
        get(target, key, receiver) {
          if (key === "length") {
            return { valueOf: () => lengths.shift() ?? 1000 };
          }
          reads++;
          return Reflect.get(target, key, receiver);
        },
      });
    };

    const outcomes = {
      encrypt: await outcomeOf(encrypt(shifting(recipients), 2, utf8("hello"))),
      combine: await outcomeOf(combine(envelope, shifting(shares))),
    };
    expect({ outcomes, reads }).toEqual({
      outcomes: { encrypt: "InvalidArgument", combine: "InvalidArgument" },
      reads: 0,
    });
  });

  // A second read could pass the limit with one number and read up to another.
  it("encrypt and combine read the length of recipients, or shares, once", async () => {
    const holders = HOLDERS.secp256k1;
    const recipients = holders.map(([, pk]) => fromHex(pk));
    const envelope = await encrypt(recipients, 2, utf8("hello"));
    const shares = holders.map(([sk]) => decryptShare(fromHex(sk), envelope));
    const lengthReads = { encrypt: 0, combine: 0 };
    const shifting = (items: Uint8Array[], call: "encrypt" | "combine") =>
      new Proxy(items, {
        get(target, key, receiver) {
          if (key === "length") {
            lengthReads[call]++;
            return lengthReads[call] === 1 ? target.length : 1000;
          }
          return Reflect.get(target, key, receiver);
        },
      });

    const outcomes = {
      encrypt: await outcomeOf(
        encrypt(shifting(recipients, "encrypt"), 2, utf8("hello"))
      ),
      combine: await outcomeOf(combine(envelope, shifting(shares, "combine"))),
    };
    expect({ outcomes, lengthReads }).toEqual({
      outcomes: { encrypt: "resolved", combine: "resolved" },
      lengthReads: { encrypt: 1, combine: 1 },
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

    // encrypt awaits before it reads these bytes, so a caller can shrink the buffer after the
    // call. combine reads its aad before it returns its promise, so a shrink after the call
    // comes too late to change what it read.
    it(`rejects a plaintext or aad whose buffer shrinks while encrypt runs, and opens with the aad combine was called with, with ${symmetricAlgorithm}`, async () => {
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
        "combine's aad": "resolved",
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

    // combine reads each share at step 2, after it parses the envelope at step 1, so a getter
    // there changes the envelope's buffer during the call
    it(`combine opens the envelope it was called with when its buffer changes during the call, with ${symmetricAlgorithm}`, async () => {
      const envelope = await encrypt(recipients(), 2, utf8("hello"), { config });
      const shares = sharesOf(envelope);
      // what combine returns, decoded, or the code it rejects with, when reading the second
      // share makes the change
      const openedAfter = async (bytes: Uint8Array, change: () => void) => {
        const input = [shares[0]];
        Object.defineProperty(input, 1, {
          get: () => {
            change();
            return shares[1];
          },
          enumerable: true,
        });
        return combine(bytes, input).then(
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
