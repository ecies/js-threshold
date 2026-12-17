import { Worker } from "node:worker_threads";

import { ThresholdError } from "../../src";

const TIMES = 50;

/**
 * Runs `call` again and again while a worker flips the bits of `mask` in `bytes[offset]` back
 * and forth. `bytes` must view a SharedArrayBuffer. An outcome is the label `call` returns, or
 * the code of the ThresholdError it throws. It stops once each of `wanted` has come up `TIMES`
 * times, or after 30 seconds, and gives every outcome that came up and the wanted ones that
 * came up fewer times.
 */
export async function outcomesWhileFlipping(
  bytes: Uint8Array,
  offset: number,
  mask: number,
  call: () => string,
  wanted: readonly string[]
) {
  const worker = new Worker(new URL("./flip-byte.mjs", import.meta.url), {
    workerData: { buffer: bytes.buffer, offset: bytes.byteOffset + offset, mask },
  });
  const counts: Record<string, number> = {};
  try {
    await new Promise((resolve) => worker.once("message", resolve));
    const deadline = Date.now() + 30_000;
    while (wanted.some((w) => (counts[w] ?? 0) < TIMES) && Date.now() < deadline) {
      let outcome: string;
      try {
        outcome = call();
      } catch (e) {
        outcome = e instanceof ThresholdError ? e.code : `threw ${e}`;
      }
      counts[outcome] = (counts[outcome] ?? 0) + 1;
    }
  } finally {
    await worker.terminate();
  }
  return {
    outcomes: Object.keys(counts).sort(),
    [`under ${TIMES} times`]: wanted.filter((w) => (counts[w] ?? 0) < TIMES),
  };
}
