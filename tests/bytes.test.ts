import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// Bun runs on JavaScriptCore. Once checkBytes is hot there, the JIT can stop refusing an
// out-of-bounds view in values() alone, which is why checkBytes steps the iterator. What other
// tests ran in the same process decides whether it does, so this test warms the check in a
// new Bun process. V8 refuses either way, so the test runs on Bun only.
const isBun = "Bun" in globalThis;

const script = (bytesPath: string) => `
import { checkBytes } from ${JSON.stringify(bytesPath)};

const outOfBounds = () => {
  const buffer = new ArrayBuffer(5, { maxByteLength: 5 });
  const view = new Uint8Array(buffer, 0, 5);
  buffer.resize(0);
  return view;
};
const outcome = (view) => {
  try {
    checkBytes(view, "aad");
    return "accepted";
  } catch (e) {
    return e.code + ": " + e.message;
  }
};

// one refusal before the warm-up, after which the JIT drops the check most reliably
outcome(outOfBounds());
const readable = new Uint8Array(5);
for (let i = 0; i < 100000; i++) {
  checkBytes(readable, "aad");
}
const detached = new Uint8Array(5);
detached.buffer.transfer();
console.log(JSON.stringify([outcome(outOfBounds()), outcome(detached)]));
`;

describe("checkBytes", () => {
  it.skipIf(!isBun)(
    "still refuses an out-of-bounds or detached view after 100,000 readable ones, on Bun",
    () => {
      const bytesPath = fileURLToPath(new URL("../src/bytes.ts", import.meta.url));
      const run = spawnSync(process.execPath, ["--eval", script(bytesPath)], {
        encoding: "utf8",
      });

      expect(run.stderr).toBe("");
      expect(JSON.parse(run.stdout)).toEqual([
        "InvalidArgument: aad is detached or out of bounds",
        "InvalidArgument: aad is detached or out of bounds",
      ]);
    }
  );
});
