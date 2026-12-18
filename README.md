# @ecies/threshold

[![License](https://img.shields.io/github/license/ecies/js-threshold.svg)](https://github.com/ecies/js-threshold)
[![NPM Package](https://img.shields.io/npm/v/@ecies/threshold.svg)](https://www.npmjs.com/package/@ecies/threshold)
[![CI](https://img.shields.io/github/actions/workflow/status/ecies/js-threshold/ci.yml)](https://github.com/ecies/js-threshold/actions)
[![Codecov](https://img.shields.io/codecov/c/github/ecies/js-threshold.svg)](https://codecov.io/gh/ecies/js-threshold)

K-of-N threshold envelope encryption built on [eciesjs](https://github.com/ecies/js).

A random data key is split with Shamir's secret sharing, and each share is encrypted with ECIES to one recipient. Any K recipients together can recover the data key and decrypt; fewer than K cannot.

## Install

```bash
npm install @ecies/threshold
```

## Quick start

The key pairs here come from eciesjs (`npm install eciesjs`), but any secp256k1 key pair works. For x25519 or ed25519 keys, see [Suites](#suites).

```js
import { combine, decryptShare, encrypt } from "@ecies/threshold";
import { PrivateKey } from "eciesjs";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// three admins, each with their own key pair
const admins = [new PrivateKey(), new PrivateKey(), new PrivateKey()];
const recipients = admins.map((sk) => sk.publicKey.toBytes());

// any two of the three can open it
const aad = encoder.encode("prod/app.env");
const envelope = encrypt(recipients, 2, encoder.encode("API_KEY=sk-123"), { aad });

// each admin unwraps their own share, on their own machine
const alice = decryptShare(admins[0].secret, envelope);
const carol = decryptShare(admins[2].secret, envelope);

// the combiner needs the envelope and any two shares, never a secret key
const plaintext = combine(envelope, [alice, carol], { aad });
console.log(decoder.decode(plaintext)); // API_KEY=sk-123
```

## Access control, not threshold decryption

`combine` reassembles the data key wherever it runs, and decrypts there. Recipients keep their own key pairs, and only the data key is split.

- **Fits:** dual control, break-glass access, and K-of-N approval to open production secrets or env files.
- **Doesn't fit:** secrets that must never exist in one place, such as a signing key in custody. Those need threshold decryption, where the key is never reassembled. This package doesn't do that.

## API

Each key, envelope, share, `plaintext` and `aad` is a byte array: a `Uint8Array` that can be read in full. A `Buffer` or another subclass works, and so does a plain `Uint8Array` from another realm, such as an iframe. A subclass from another realm fails with `InvalidArgument`, since noble refuses it. A Node `Buffer` under Jest's jsdom environment is one.

`options`, `options.aad` and `options.config` can each be left out. A `null` counts as left out too, though the TypeScript types don't allow it.

### `encrypt(recipients, threshold, plaintext, options?): Uint8Array`

Encrypts `plaintext` so that any `threshold` of the `recipients`, together, can open it. Returns the envelope.

- `recipients`: the N public keys, with 2 ≤ N ≤ 255. They must be distinct, even across encodings. Recipient i gets share i.
- `threshold`: K, an integer with 2 ≤ K ≤ N.
- `options.aad`: associated data, empty by default. It isn't stored, so `combine` must be given the same bytes.
- `options.config`: the curve, the ECIES options and the cipher, as fields of eciesjs's `Config`. See [Suites](#suites).

### `decryptShare(secretKey, envelope): Uint8Array`

Unwraps the holder's own share and checks it against its commitment. Returns a 67-byte share for the holder to send to whoever runs `combine`.

A share is a secret, since K of them open the envelope. Send it over a confidential channel, for example ECIES-encrypted to the combiner's key.

### `combine(envelope, shares, options?): Uint8Array`

Opens the envelope with K or more shares from `decryptShare`, in any order, and returns the plaintext. `options.aad` is the `aad` that `encrypt` was given. It fails as a whole if any share fails.

### `encryptAsync` and `combineAsync`

`encryptAsync(recipients, threshold, plaintext, options?): Promise<Uint8Array>` and `combineAsync(envelope, shares, options?): Promise<Uint8Array>` take the same arguments as `encrypt` and `combine`, and return the same result as a promise. A failure rejects the promise instead of throwing. They do all the work before they return, as `encrypt` and `combine` do, so they block the event loop for as long. To keep it free, run them in a worker.

### Errors

Each failure below throws a `ThresholdError`, and its `code` says why. For a share that `combine` rejects, `positions` lists every failing position in `shares`.

| `code` | Cause |
|---|---|
| `InvalidArgument` | An argument is invalid: `options` or a config that isn't an object, or is an array, an `ArrayBuffer`, a `SharedArrayBuffer` or a view of one, a config that matches no suite, `recipients` or `shares` that isn't an array, more than 255 shares, a K that isn't an integer, K or N out of range, an invalid or repeated public key, an invalid secret key, or a key, `envelope`, share, `plaintext` or `aad` that isn't a byte array. A hole in `recipients` or `shares` counts as an element that isn't a byte array. A browser page that isn't cross-origin isolated has no `SharedArrayBuffer` global, so there a `SharedArrayBuffer` passes as `options` or a config. |
| `MalformedEnvelope` | The envelope is too short, its K is out of range, or two of its recipient entries repeat a fingerprint or commitment. |
| `UnsupportedVersion` | The envelope's version isn't 1. |
| `UnsupportedSuite` | The envelope's suite isn't one this version knows. |
| `NotARecipient` | `decryptShare`: no entry belongs to the secret key. |
| `ShareDecryptionFailed` | `decryptShare`: the holder's wrapped share doesn't decrypt with the key. It was altered, crafted or copied from another envelope. |
| `CommitmentMismatch` | `decryptShare`: the envelope was built wrong, and the share must not be handed in. `combine`: a share doesn't match its commitment, so its holder handed in a bad share or it was altered on its way. |
| `MalformedShare` | A share has the wrong length, version, index or x-coordinate. |
| `WrongEnvelope` | `combine`: a share is from another envelope. |
| `DuplicateShare` | `combine`: two shares name the same recipient. |
| `NotEnoughShares` | `combine`: fewer than K shares. |
| `InconsistentShares` | `combine`: shares that match their commitments don't give the envelope's data key. Only the envelope's creator can cause this. |
| `DecryptionFailed` | `combine`: the `aad` is wrong, or the envelope was altered. |

## Suites

`options.config` picks one of 18 suites: a curve, the ECIES options and a cipher. The envelope records its suite, so `decryptShare` and `combine` take no config. A field left out takes the default of eciesjs's `Config`, so the default suite is `0x01`: secp256k1 and AES-256-GCM with a 16-byte nonce.

```js
// x25519 with XChaCha20-Poly1305: suite 0x13. The recipients are x25519 public keys,
// such as new PrivateKey(undefined, "x25519").publicKey.toBytes()
const envelope = encrypt(recipients, 2, plaintext, {
  config: { ellipticCurve: "x25519", symmetricAlgorithm: "xchacha20" },
});
```

- **secp256k1** (`0x01`–`0x0c`): the ephemeral key compressed or not, and the HKDF input compressed or not, each with AES-256-GCM and a 16- or 12-byte nonce, or XChaCha20-Poly1305.
- **x25519** (`0x11`–`0x13`) and **ed25519** (`0x21`–`0x23`): each with the same three ciphers.

[SPEC.md's suite table](./SPEC.md#suites) lists them all.

## Sizes

A share from `decryptShare` is 67 bytes. An envelope is its plaintext plus an overhead that grows with N and doesn't depend on K:

```text
overhead = 36 + N × (64 + W) + nonce + 16
```

`W` is the size of the suite's wrapped share: the ephemeral key, the nonce, a 16-byte tag and the 33-byte encrypted share. The overhead in bytes, for some of the suites:

| Suite | Per recipient | 2-of-3 | 3-of-5 | 5-of-10 |
|---|---|---|---|---|
| `0x01` secp256k1, AES-256-GCM (default) | 194 | 650 | 1,038 | 2,008 |
| `0x02` secp256k1, AES-256-GCM, 12-byte nonce | 190 | 634 | 1,014 | 1,964 |
| `0x03` secp256k1, XChaCha20-Poly1305 | 202 | 682 | 1,086 | 2,096 |
| `0x04` secp256k1, compressed ephemeral key, AES-256-GCM | 162 | 554 | 878 | 1,688 |
| `0x11` x25519, AES-256-GCM | 161 | 551 | 873 | 1,678 |
| `0x13` x25519, XChaCha20-Poly1305 | 169 | 583 | 921 | 1,766 |
| `0x21` ed25519, AES-256-GCM | 161 | 551 | 873 | 1,678 |

At the limit, 255 recipients with suite `0x01`, the overhead is 49,538 bytes.

## Threat model

- **Fewer than K holders** learn nothing about the data key from their shares. The header adds commitments and a key check, but with K − 1 shares, finding the data key still takes about 2^256 guesses.
- **The combiner** sees the data key and the plaintext.
- **A dishonest holder** who hands in a bad share is caught by its commitment, and `combine` names its position.
- **A dishonest encryptor** can't make different groups of K holders read different plaintexts, or give a holder a share that doesn't match its commitment without that holder's `decryptShare` failing. It can make an envelope that some or all groups of K holders can't open, though each holder's `decryptShare` succeeds.
- **A tampered header** fails the content's authentication, since the header is the content's associated data. Each wrapped share is bound to its envelope, so an entry copied into another envelope doesn't unwrap.
- **An invalid ephemeral key** in a wrapped share is refused, so whoever sends a holder envelopes can't use one to probe the holder's secret key.
- **No sender authentication:** anyone with the recipients' public keys can make a valid envelope.
- **No revocation:** encrypting again to a new set of recipients doesn't affect copies of old envelopes. Rotate the secrets when someone leaves.
- **Recipient privacy:** the envelope holds a fingerprint of each recipient's public key, so anyone with a candidate key can test whether it's a recipient.
- **Side channels:** the secret sharing's arithmetic uses no table index or branch that depends on a secret byte, but JavaScript makes no constant-time guarantees. Zeroing secrets in memory is best effort.

[SPEC.md's security considerations](./SPEC.md#security-considerations) give the details.

## Runtimes

Node 16 or later, Bun, Deno 2.7.10 or later, and browsers. CI runs the tests on Node 22, 24 and 26, Bun and Deno, runs the public API's tests in Chromium, Firefox and WebKit, and checks that the package loads on Node 16.

## Specification and test vectors

[SPEC.md](./SPEC.md) specifies the envelope and share formats and the steps that create and open them. [`vectors/v1.json`](./vectors/v1.json) holds its test vectors, for implementations in other languages to check themselves against.

## License

[MIT](./LICENSE)
