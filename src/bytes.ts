import { ThresholdError } from "./errors";

// The typed arrays' Symbol.toStringTag getter returns a typed array's own type name, and
// undefined for anything else. A `constructor` or Symbol.toStringTag set on the value doesn't
// change it, and it runs none of the caller's code.
const typedArrayName = (
  Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(Uint8Array.prototype),
    Symbol.toStringTag
  ) as PropertyDescriptor
).get as (this: unknown) => string | undefined;

/**
 * Throws InvalidArgument unless `value` is a Uint8Array that can be read in full. A Buffer
 * passes, and so do a subclass and a Uint8Array from another realm. Call it in the same
 * synchronous run as the read: across an await, the caller can detach the buffer or shrink it.
 */
export function checkBytes(value: unknown, name: string): asserts value is Uint8Array {
  if (typedArrayName.call(value) !== "Uint8Array") {
    throw new ThresholdError("InvalidArgument", `${name} must be a Uint8Array`);
  }
  // A view whose buffer was detached, or shrank below it, reads as 0 bytes. The typed arrays'
  // own iterator throws on such a view, and on no other, when values() makes it and when it's
  // stepped. It's stepped too, as in @ecies/ciphers 0.2.7: once this is hot, JavaScriptCore's
  // JIT stops refusing an out-of-bounds view in values() alone.
  try {
    Uint8Array.prototype.values.call(value).next();
  } catch {
    throw new ThresholdError("InvalidArgument", `${name} is detached or out of bounds`);
  }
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
