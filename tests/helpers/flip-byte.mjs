// A worker that flips the bits of a mask in one byte of a SharedArrayBuffer back and forth
// until it's terminated, for race.ts. It's JavaScript, since Node runs a worker's file as it is.
import { parentPort, workerData } from "node:worker_threads";

const { offset, mask } = workerData;
const bytes = new Uint8Array(workerData.buffer);
const original = bytes[offset];
parentPort.postMessage("flipping");
// Atomics.store, since an engine may merge two plain writes to one place into the second
for (;;) {
  Atomics.store(bytes, offset, original ^ mask);
  Atomics.store(bytes, offset, original);
}
