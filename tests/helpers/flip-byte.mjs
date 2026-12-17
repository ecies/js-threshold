// A worker that flips one byte of a SharedArrayBuffer back and forth until it's terminated,
// for combine.test.ts. It's JavaScript, since Node runs a worker's file as it is.
import { parentPort, workerData } from "node:worker_threads";

const bytes = new Uint8Array(workerData.buffer);
const original = bytes[workerData.offset];
parentPort.postMessage("flipping");
// Atomics.store, since an engine may merge two plain writes to one place into the second
for (;;) {
  Atomics.store(bytes, workerData.offset, original ^ 1);
  Atomics.store(bytes, workerData.offset, original);
}
