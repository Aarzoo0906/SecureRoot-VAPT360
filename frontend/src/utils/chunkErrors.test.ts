import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isChunkLoadError } from "./chunkErrors.ts";

describe("isChunkLoadError", () => {
  it("recognises failed dynamic imports in every major browser", () => {
    for (const message of [
      "Failed to fetch dynamically imported module: http://127.0.0.1:5173/src/components/dashboard/charts/DashboardCharts.tsx",
      "error loading dynamically imported module: http://x/chunk.js",
      "Importing a module script failed.",
      "504 Outdated Optimize Dep",
      "Loading chunk DashboardCharts-DjQwDJrv failed.",
    ]) {
      assert.equal(isChunkLoadError(new TypeError(message)), true, message);
    }
  });
  it("does not treat render errors or non-errors as chunk failures", () => {
    assert.equal(isChunkLoadError(new TypeError("Cannot read properties of undefined (reading 'map')")), false);
    assert.equal(isChunkLoadError(null), false);
    assert.equal(isChunkLoadError({ message: "Failed to fetch dynamically imported module" }), false);
    assert.equal(isChunkLoadError("Importing a module script failed."), true);
  });
});
