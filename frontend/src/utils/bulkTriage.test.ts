import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  MAX_BULK_FINDINGS, SELECTION_CAP_MESSAGE, blockedTransitions, buildBulkRequest, bulkReasonRequired, pageSelectionState,
  selectionAfterResult, setPageSelection, summariseBulkResult, toggleSelection,
} from "./bulkTriage.ts";

const ids = (n: number, prefix = "id") => Array.from({ length: n }, (_, i) => `${prefix}${i}`);

describe("toggleSelection", () => {
  it("adds, removes and ignores duplicates", () => {
    assert.deepEqual(toggleSelection([], "a", true), { selection: ["a"], capped: false });
    assert.deepEqual(toggleSelection(["a"], "a", true), { selection: ["a"], capped: false });
    assert.deepEqual(toggleSelection(["a", "b"], "a", false), { selection: ["b"], capped: false });
    assert.deepEqual(toggleSelection(["b"], "a", false), { selection: ["b"], capped: false });
  });

  it("refuses to go past the cap", () => {
    const result = toggleSelection(ids(MAX_BULK_FINDINGS), "extra", true);
    assert.equal(result.capped, true);
    assert.equal(result.selection.length, MAX_BULK_FINDINGS);
    assert.equal(toggleSelection(["a", "b"], "c", true, 2).capped, true);
  });

  it("does not mutate its input", () => {
    const start = ["a"];
    toggleSelection(start, "b", true);
    toggleSelection(start, "a", false);
    assert.deepEqual(start, ["a"]);
  });
});

describe("setPageSelection", () => {
  it("selects the page and keeps picks from other pages", () => {
    assert.deepEqual(setPageSelection(["x"], ["a", "b"], true), { selection: ["x", "a", "b"], capped: false });
    assert.deepEqual(setPageSelection(["a"], ["a", "b"], true), { selection: ["a", "b"], capped: false });
  });

  it("clears only the page", () => {
    assert.deepEqual(setPageSelection(["x", "a", "b"], ["a", "b"], false), { selection: ["x"], capped: false });
  });

  it("fills up to the cap and reports it", () => {
    const result = setPageSelection(ids(199, "old"), ["a", "b", "c"], true);
    assert.equal(result.capped, true);
    assert.equal(result.selection.length, 200);
    assert.equal(result.selection[199], "a");
  });
});

describe("pageSelectionState", () => {
  it("is none / some / all", () => {
    assert.equal(pageSelectionState([], []), "none");
    assert.equal(pageSelectionState(["a"], []), "none");
    assert.equal(pageSelectionState(["x"], ["a", "b"]), "none");
    assert.equal(pageSelectionState(["a"], ["a", "b"]), "some");
    assert.equal(pageSelectionState(["b", "a", "x"], ["a", "b"]), "all");
  });
});

describe("bulkReasonRequired", () => {
  it("matches the single-finding form's closing verdicts", () => {
    assert.equal(bulkReasonRequired("false_positive"), true);
    assert.equal(bulkReasonRequired("accepted_risk"), true);
    assert.equal(bulkReasonRequired("resolved"), true);
    for (const s of ["open", "confirmed", "in_progress", ""] as const) assert.equal(bulkReasonRequired(s), false, s);
  });
});

describe("buildBulkRequest", () => {
  it("adds an accepted-risk expiry at the end of that local day and refuses past dates (2026-11-26)", () => {
    const now = new Date(2026, 10, 26, 12, 0, 0);
    const ok = buildBulkRequest(["a"], "accepted_risk", "Compensating control in place", "2026-12-31", now);
    assert.equal(ok.ok, true);
    if (ok.ok) assert.equal(ok.body.risk_accepted_until, new Date(2026, 11, 31, 23, 59, 59, 999).toISOString());
    const past = buildBulkRequest(["a"], "accepted_risk", "Compensating control in place", "2026-11-01", now);
    assert.equal(past.ok, false);
    const none = buildBulkRequest(["a"], "accepted_risk", "Compensating control in place", "", now);
    assert.equal(none.ok && "risk_accepted_until" in none.body, false);
    const other = buildBulkRequest(["a"], "confirmed", "", "2026-12-31", now);
    assert.equal(other.ok && "risk_accepted_until" in other.body, false);   // only for accepted_risk
  });
  it("builds the body, de-duplicates ids and drops an empty reason", () => {
    assert.deepEqual(buildBulkRequest(["a", "b", "a"], "confirmed", "  "), { ok: true, body: { finding_ids: ["a", "b"], status: "confirmed" } });
    assert.deepEqual(buildBulkRequest(["a"], "false_positive", "  scanner noise  "),
      { ok: true, body: { finding_ids: ["a"], status: "false_positive", reason: "scanner noise" } });
  });

  it("refuses an empty selection, no status, or too many ids", () => {
    assert.deepEqual(buildBulkRequest([], "confirmed", ""), { ok: false, message: "Select at least one finding." });
    assert.deepEqual(buildBulkRequest(["a"], "", ""), { ok: false, message: "Choose a new status." });
    assert.deepEqual(buildBulkRequest(ids(201), "confirmed", ""), { ok: false, message: SELECTION_CAP_MESSAGE });
  });

  it("requires a reason of at least 3 characters for closing verdicts", () => {
    for (const status of ["false_positive", "accepted_risk", "resolved"] as const) {
      const missing = buildBulkRequest(["a"], status, "");
      assert.equal(missing.ok, false, status);
      if (!missing.ok) assert.match(missing.message, /reason is required/);
    }
    const short = buildBulkRequest(["a"], "accepted_risk", "ok");
    assert.equal(short.ok, false);
    if (!short.ok) assert.match(short.message, /at least 3/);
  });

  it("refuses an over-long reason", () => {
    assert.equal(buildBulkRequest(["a"], "resolved", "x".repeat(1001)).ok, false);
  });
});

describe("blockedTransitions", () => {
  it("counts rows the lifecycle would refuse, not rows already there", () => {
    const rows = [{ status: "open" as const }, { status: "resolved" as const }, { status: "false_positive" as const }, { status: "confirmed" as const }];
    assert.equal(blockedTransitions(rows, "false_positive"), 1); // resolved -> false_positive is not allowed
    assert.equal(blockedTransitions(rows, "open"), 1);           // only confirmed cannot reopen; open is already open
    assert.equal(blockedTransitions(rows, ""), 0);
  });
});

describe("bulk results", () => {
  const result = {
    changed: 2, failed: 2,
    results: [
      { id: "aaaaaaaa-1", ok: true, changed: true },
      { id: "bbbbbbbb-2", ok: true, changed: true },
      { id: "cccccccc-3", ok: true, changed: false },
      { id: "dddddddd-4", ok: false, error: "Finding not found" },
      { id: "eeeeeeee-5", ok: false, error: null },
    ],
  };

  it("summarises changed / unchanged / failed with labels", () => {
    const s = summariseBulkResult(result, { "dddddddd-4": "SQL injection" });
    assert.equal(s.changed, 2);
    assert.equal(s.unchanged, 1);
    assert.equal(s.failed, 2);
    assert.equal(s.text, "2 findings changed, 1 already had that status, 2 failed.");
    assert.deepEqual(s.failures, [
      { id: "dddddddd-4", label: "SQL injection", error: "Finding not found" },
      { id: "eeeeeeee-5", label: "Finding eeeeeeee", error: "Not changed (the server gave no detail)" },
    ]);
  });

  it("uses singular wording", () => {
    assert.equal(summariseBulkResult({ changed: 1, failed: 0, results: [{ id: "a", ok: true, changed: true }] }).text, "1 finding changed, 0 failed.");
  });

  it("keeps only failed ids selected", () => {
    const selection = ["aaaaaaaa-1", "bbbbbbbb-2", "cccccccc-3", "dddddddd-4", "eeeeeeee-5", "other"];
    assert.deepEqual(selectionAfterResult(selection, result), ["dddddddd-4", "eeeeeeee-5", "other"]);
  });
});
