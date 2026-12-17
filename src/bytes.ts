import { ThresholdError } from "./errors";

// The typed arrays' own getters read a typed array's internal slots. A property set on the
// value or its prototype doesn't change what they return, and they run none of the caller's
// code.
const ownGetter = (key: PropertyKey) =>
  (
    Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      key
    ) as PropertyDescriptor
  ).get as (this: unknown) => unknown;
// a typed array's own type name, and undefined for anything else
const typedArrayName = ownGetter(Symbol.toStringTag) as (
  this: unknown
) => string | undefined;
const bufferOf = ownGetter("buffer") as (this: Uint8Array) => ArrayBufferLike;
const byteOffsetOf = ownGetter("byteOffset") as (this: Uint8Array) => number;
const lengthOf = ownGetter("length") as (this: Uint8Array) => number;

// noble's isBytes, which @ecies/ciphers copies: a Uint8Array from this realm, a subclass such
// as Buffer included, or a typed array whose constructor is named Uint8Array, as a plain
// Uint8Array from another realm is. A subclass from another realm is neither. Reading
// `constructor` can run the caller's getter, so a throw counts as a refusal.
function nobleTakes(value: object): boolean {
  try {
    return value instanceof Uint8Array || value.constructor.name === "Uint8Array";
  } catch {
    return false;
  }
}

// What's wrong with `value` as bytes, or undefined if it's a Uint8Array that can be read in full
function unreadable(value: unknown): string | undefined {
  if (typedArrayName.call(value) !== "Uint8Array") {
    return "must be a Uint8Array";
  }
  if (!nobleTakes(value as object)) {
    return "must be a plain Uint8Array, or a subclass from this realm";
  }
  // A view whose buffer was detached, or shrank below it, reads as 0 bytes. The typed arrays'
  // own iterator throws on such a view, and on no other, when values() makes it and when it's
  // stepped. It's stepped too, as in @ecies/ciphers 0.2.7: once this is hot, JavaScriptCore's
  // JIT stops refusing an out-of-bounds view in values() alone.
  try {
    Uint8Array.prototype.values.call(value).next();
  } catch {
    return "is detached or out of bounds";
  }
  return undefined;
}

// A plain Uint8Array from this realm over the same bytes as `bytes`, with nothing copied. The
// caller's value can give other bytes to code that reads it through its own methods:
// subarray() builds its view through the value's constructor and Symbol.species, and
// Uint8Array.from() runs its Symbol.iterator. The package and noble's key functions do
// both.
function plainView(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(
    bufferOf.call(bytes),
    byteOffsetOf.call(bytes),
    lengthOf.call(bytes)
  );
}

/**
 * A plain view of `value`'s bytes, if it's a Uint8Array that noble takes and that can be read
 * in full; otherwise InvalidArgument. A Buffer passes, and so do another subclass from this
 * realm and a plain Uint8Array from another realm. A subclass from another realm fails, since
 * noble would refuse it. Read the bytes through the view, not through `value`: the view is a
 * plain Uint8Array from this realm, so the value's own constructor, Symbol.species and
 * Symbol.iterator don't change what's read. Copy the bytes, and read only the copy, if they're
 * read more than once or after the caller's code runs again. A getter among the arguments can
 * detach the buffer or shrink it, and the view then reads as 0 bytes. Another thread can write
 * to a SharedArrayBuffer at any time, so two reads of the view can differ.
 */
export function checkBytes(value: unknown, name: string): Uint8Array {
  const problem = unreadable(value);
  if (problem !== undefined) {
    throw new ThresholdError("InvalidArgument", `${name} ${problem}`);
  }
  return plainView(value as Uint8Array);
}

/**
 * The view `checkBytes` gives, or undefined where it would throw, for a caller that lists
 * every failing value.
 */
export function readableView(value: unknown): Uint8Array | undefined {
  return unreadable(value) === undefined ? plainView(value as Uint8Array) : undefined;
}

/**
 * Whether no two values are equal. It compares hex strings, so it doesn't run in constant
 * time: use it only on public values, such as header fields and public keys.
 */
export function allDistinct(values: readonly Uint8Array[]): boolean {
  const seen = new Set<string>();
  for (const value of values) {
    const key = Array.from(value, (b) => b.toString(16).padStart(2, "0")).join("");
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
  }
  return true;
}
