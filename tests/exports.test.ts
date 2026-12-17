import { describe, expect, it } from "vitest";

import * as entry from "../src";

describe("the package entry", () => {
  // encryptWith takes its random values from the caller, so it stays internal
  it("exports encrypt, decryptShare, combine, their async forms and ThresholdError, and nothing else", () => {
    expect(Object.keys(entry).sort()).toEqual([
      "ThresholdError",
      "combine",
      "combineAsync",
      "decryptShare",
      "encrypt",
      "encryptAsync",
    ]);
  });
});
