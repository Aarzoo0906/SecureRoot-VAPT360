/**
 * Static guard for the finding review UI (Day 24). The repository has no DOM
 * test runner, so this checks the source for the patterns that would let
 * analyst- or scanner-controlled text execute or escape its container.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

// Code only: block and line comments are stripped so documentation that
// *mentions* a banned pattern (e.g. "never downloads") does not count.
const stripComments = (src: string) => src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
const read = (rel: string) => stripComments(readFileSync(new URL(rel, import.meta.url), "utf8"));
const FILES = {
  comments: read("./FindingComments.tsx"),
  evidence: read("./EvidencePanel.tsx"),
  page: read("../../pages/Findings.tsx"),
};

describe("finding review rendering safety", () => {
  for (const [name, src] of Object.entries(FILES)) {
    it(`${name}: never injects HTML or evaluates text`, () => {
      for (const banned of ["dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function"]) {
        assert.ok(!src.includes(banned), `${name} contains ${banned}`);
      }
    });
  }
  it("renders comment bodies as text nodes", () => {
    assert.match(FILES.comments, /\{c\.body\}/);
  });
  it("comments are append-only in the UI: no edit or delete calls", () => {
    assert.ok(!/method:\s*"(PATCH|PUT|DELETE)"/.test(FILES.comments));
    assert.ok(!/deleteComment|updateComment|editComment/.test(FILES.comments));
  });
  it("evidence UI offers no download, file path or raw-output access", () => {
    for (const banned of ["download", "href={", "window.open", "raw_output"]) {
      assert.ok(!FILES.evidence.includes(banned), `evidence panel contains ${banned}`);
    }
  });
  it("hides comment and status controls behind role checks", () => {
    assert.match(FILES.page, /<FindingComments findingId=\{f\.id\} canComment=\{canComment\}/);
    assert.match(FILES.page, /canComment=\{can\(user\?\.role, "comment"\)\}/);
    assert.match(FILES.page, /canChange \? \(\s*<StatusForm/);
    assert.match(FILES.comments, /canComment \? \(/);
  });
  it("status changes send expected_status and reload on a stale conflict", () => {
    assert.match(FILES.page, /expected_status: finding\.status/);
    assert.match(FILES.page, /isStaleConflict\(error\)[\s\S]{0,200}onStale\(\)/);
  });
});
