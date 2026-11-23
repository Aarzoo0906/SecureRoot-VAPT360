import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ApiError } from "../services/api.ts";
import { ALLOWED_TRANSITIONS, REASON_REQUIRED as SERVICE_REASON_REQUIRED } from "../services/findings.ts";
import {
  ALLOWED, MAX_COMMENT_LENGTH, NONE_RECORDED, NOT_PROVIDED, REASON_REQUIRED, cvssText, factText, isStaleConflict,
  metadataRows, normaliseComment, reasonProblem, shortHash, transitionOptions,
} from "./findingReview.ts";

describe("normaliseComment (mirrors backend finding_comment_service)", () => {
  it("rejects empty and whitespace-only text", () => {
    for (const raw of ["", "   ", "\n\t \r\n"]) {
      const r = normaliseComment(raw);
      assert.equal(r.ok, false, JSON.stringify(raw));
    }
  });
  it("rejects control characters instead of dropping them", () => {
    for (const raw of ["a\x00b", "bell\x07", "esc\x1b[31m", "del\x7f"]) assert.equal(normaliseComment(raw).ok, false);
  });
  it("normalises line endings, trailing spaces and blank-line runs exactly like the server", () => {
    const r = normaliseComment("  line one   \r\nline two\r\n\r\n\r\n\r\n\r\n\tindented  ");
    assert.deepEqual(r, { ok: true, text: "line one\nline two\n\n\n\tindented" });
  });
  it("keeps HTML verbatim as text (rendering escapes it)", () => {
    const html = "<script>alert(1)</script>";
    assert.deepEqual(normaliseComment(html), { ok: true, text: html });
  });
  it("enforces the 4000-character limit with a count", () => {
    assert.equal(normaliseComment("x".repeat(MAX_COMMENT_LENGTH)).ok, true);
    const r = normaliseComment("x".repeat(MAX_COMMENT_LENGTH + 1));
    assert.equal(r.ok, false);
    if (r.ok === false) assert.match(r.message, /4000/);
  });
});

describe("factText distinguishes unavailable from empty", () => {
  it("null/undefined -> not provided; empty list/string -> none recorded; values verbatim", () => {
    assert.equal(factText(null), NOT_PROVIDED);
    assert.equal(factText(undefined), NOT_PROVIDED);
    assert.equal(factText(null, "Unknown project"), "Unknown project");
    assert.equal(factText([]), NONE_RECORDED);
    assert.equal(factText(""), NONE_RECORDED);
    assert.equal(factText(["CVE-2026-0001", "CVE-2026-0002"]), "CVE-2026-0001, CVE-2026-0002");
    assert.equal(factText("CWE-79"), "CWE-79");
    assert.equal(factText(0), "0");
  });
  it("never invents CVSS data", () => {
    assert.equal(cvssText(null, null, null), NOT_PROVIDED);
    assert.equal(cvssText("7.5", null, null), "7.5 (version not provided)");
    assert.equal(cvssText(9.8, "3.1", "CVSS:3.1/AV:N"), "9.8 (CVSS 3.1) CVSS:3.1/AV:N");
  });
});

describe("transitionOptions", () => {
  it("mirrors the service table and the backend lifecycle exactly", () => {
    assert.deepEqual(ALLOWED, ALLOWED_TRANSITIONS);
    assert.deepEqual([...REASON_REQUIRED], [...SERVICE_REASON_REQUIRED]);
  });
  it("offers nothing to viewers", () => {
    assert.deepEqual(transitionOptions("open", false), []);
  });
  it("flags reasons and confirmation for closing verdicts and reopening only", () => {
    const open = transitionOptions("open", true);
    assert.deepEqual(open.map((o) => o.status), ["confirmed", "in_progress", "resolved", "accepted_risk", "false_positive"]);
    const by = Object.fromEntries(open.map((o) => [o.status, o]));
    assert.equal(by.confirmed.reasonRequired, false); assert.equal(by.confirmed.needsConfirmation, false);
    assert.equal(by.in_progress.needsConfirmation, false);
    for (const s of ["resolved", "accepted_risk", "false_positive"]) {
      assert.equal(by[s].reasonRequired, true, s); assert.equal(by[s].needsConfirmation, true, s);
    }
    const resolved = transitionOptions("resolved", true);
    assert.deepEqual(resolved, [{ status: "open", reasonRequired: false, needsConfirmation: true }]);
  });
});

describe("reasonProblem", () => {
  it("requires a reason only where the backend does, and >= 3 characters when given", () => {
    assert.match(reasonProblem("resolved", "") ?? "", /required/);
    assert.match(reasonProblem("false_positive", "  ") ?? "", /required/);
    assert.equal(reasonProblem("confirmed", ""), null);
    assert.match(reasonProblem("confirmed", "ok") ?? "", /at least 3/);
    assert.equal(reasonProblem("accepted_risk", "compensating control"), null);
  });
});

describe("isStaleConflict", () => {
  it("is true only for a 409 ApiError", () => {
    assert.equal(isStaleConflict(new ApiError("changed", 409, "finding status changed")), true);
    assert.equal(isStaleConflict(new ApiError("bad", 422)), false);
    assert.equal(isStaleConflict(new ApiError("forbidden", 403)), false);
    assert.equal(isStaleConflict(new Error("409")), false);
  });
});

describe("evidence helpers", () => {
  it("sorts metadata rows and handles absence", () => {
    assert.deepEqual(metadataRows({ zeta: 1, alpha: "x", mid: true }), [["alpha", "x"], ["mid", "true"], ["zeta", "1"]]);
    assert.deepEqual(metadataRows(null), []);
    assert.deepEqual(metadataRows({}), []);
  });
  it("shortens hashes and reports a missing one", () => {
    assert.equal(shortHash("a".repeat(58) + "bcdef0"), "aaaaaaaaaaaa…bcdef0");
    assert.equal(shortHash(null), NOT_PROVIDED);
  });
});
