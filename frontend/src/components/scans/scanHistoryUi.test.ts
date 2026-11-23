/**
 * Static guards for the Day 26 UI (no DOM test runner in this repository):
 * reruns are confirmed and role-gated, categories are text-labelled, the
 * comparison never offers to change a finding's status.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
const read = (rel: string) => strip(readFileSync(new URL(rel, import.meta.url), "utf8"));
const drawer = read("./JobDetailDrawer.tsx");
const comparison = read("./JobComparison.tsx");
const page = read("../../pages/ScanJobs.tsx");

describe("scan history UI guards", () => {
  it("rerun goes through a confirmation dialog and is role-gated", () => {
    assert.match(drawer, /setRerunOpen\(true\)/);
    assert.match(drawer, /<ConfirmDialog open=\{rerunOpen\}/);
    assert.match(drawer, /onConfirm=\{confirmRerun\}/);
    assert.match(drawer, /onRerun && canRerun\(j, user\)/);
    assert.match(page, /onRerun=\{canQueue \?/);
  });
  it("comparison is read-only: no status or comment calls", () => {
    for (const banned of ["updateStatus", "addComment", "method: \"PATCH\"", "method: \"POST\""]) {
      assert.ok(!comparison.includes(banned), banned);
    }
  });
  it("categories carry text labels and pressed state, not colour only", () => {
    assert.match(comparison, /CATEGORY_META\[k\]\.label/);
    assert.match(comparison, /CATEGORY_META\[i\.category\]\.label/);
    assert.match(comparison, /aria-pressed=/);
    assert.match(comparison, /not verified as fixed/);
  });
  it("findings open from the comparison, history uses server pagination", () => {
    assert.match(comparison, /onOpenFinding\(i\.finding_id\)/);
    assert.match(page, /<Pagination total=\{page\.total\}/);
    assert.match(page, /searchProjectScanJobs\(/);
  });
  it("no HTML injection sinks", () => {
    for (const src of [drawer, comparison, page]) assert.ok(!src.includes("dangerouslySetInnerHTML"));
  });
});
