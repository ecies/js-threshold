import { ThresholdError } from "./errors";

// The byteLength getters of ArrayBuffer and SharedArrayBuffer throw for anything that isn't
// one, from any realm, and run none of the caller's code. A browser page that isn't
// cross-origin isolated has no SharedArrayBuffer global, so there a SharedArrayBuffer, such as
// a shared WebAssembly.Memory's buffer, counts as options.
const bufferByteLengths = [ArrayBuffer, globalThis.SharedArrayBuffer]
  .filter((type) => type !== undefined)
  .map(
    (type) =>
      (
        Object.getOwnPropertyDescriptor(
          type.prototype,
          "byteLength"
        ) as PropertyDescriptor
      ).get as (this: unknown) => number
  );

function isBuffer(value: object): boolean {
  return bufferByteLengths.some((byteLength) => {
    try {
      byteLength.call(value);
      return true;
    } catch {
      return false;
    }
  });
}

/**
 * `options` itself if it's an object, or no options for null or undefined. A value that isn't
 * an object fails with InvalidArgument, and so do an array, an ArrayBuffer, a
 * SharedArrayBuffer and a view of one, such as the aad bytes passed in its place. Any other
 * object counts, a function, a module namespace and an object from another realm included,
 * and a field it doesn't have is left out.
 */
export function optionsOf<T extends object>(
  options: T | null | undefined,
  name: string
): T {
  if (options === undefined || options === null) {
    return {} as T;
  }
  if (
    (typeof options !== "object" && typeof options !== "function") ||
    Array.isArray(options) ||
    ArrayBuffer.isView(options) ||
    isBuffer(options)
  ) {
    throw new ThresholdError(
      "InvalidArgument",
      `${name} must be an object other than an array, an ArrayBuffer, a SharedArrayBuffer or a view of one`
    );
  }
  return options;
}

/**
 * The items of an array argument, each read once, so that a getter can't give a check one
 * value and the code after it another. A hole reads as undefined. Anything but an array, and
 * an array longer than `max` or with a length that isn't a number, fail with InvalidArgument
 * before any item is read: a sparse array can be far longer than the items it holds.
 */
export function itemsOf(value: unknown, name: string, max: number): unknown[] {
  if (!Array.isArray(value)) {
    throw new ThresholdError("InvalidArgument", `${name} must be an array`);
  }
  // A real array's length is a number. A Proxy of one can give any value, such as an object
  // whose valueOf gives each conversion another number, so such a length is refused, not
  // converted.
  const { length } = value;
  if (typeof length !== "number" || length > max) {
    throw new ThresholdError("InvalidArgument", `${name} must have at most ${max} items`);
  }
  return Array.from({ length }, (_, i) => value[i]);
}
