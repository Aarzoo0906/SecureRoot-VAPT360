import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { errorMessage, resolveState } from "./loadState.ts";

describe("resolveState (stale-response protection)", () => {
  it("is loading before anything was stored", () => {
    assert.deepEqual(resolveState(null, "k1"), { kind: "loading" });
  });

  it("shows a result only for the key that produced it", () => {
    const stored = { key: "k1", result: { kind: "ready" as const, data: [1, 2] } };
    assert.deepEqual(resolveState(stored, "k1"), stored.result);
    assert.deepEqual(resolveState(stored, "k2"), { kind: "loading" }); // filters changed: never show k1 rows under k2
  });

  it("keeps errors keyed too", () => {
    const stored = { key: "k1", result: { kind: "error" as const, message: "boom", error: new Error("boom") } };
    assert.equal(resolveState(stored, "k1").kind, "error");
    assert.equal(resolveState(stored, "k2").kind, "loading");
  });
});

describe("errorMessage", () => {
  it("uses the Error message and falls back for anything else", () => {
    assert.equal(errorMessage(new Error("Finding not found")), "Finding not found");
    assert.equal(errorMessage(new Error("")), "Unexpected error");
    assert.equal(errorMessage("string"), "Unexpected error");
    assert.equal(errorMessage(undefined), "Unexpected error");
  });
});
