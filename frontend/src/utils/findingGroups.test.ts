import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { NO_CWE_KEY, NO_CWE_LABEL, groupByCwe, toggleCollapsed } from "./findingGroups.ts";

const row = (id: string, cwe_id: string | null) => ({ id, cwe_id });

describe("groupByCwe", () => {
  it("returns no groups for no rows", () => {
    assert.deepEqual(groupByCwe([]), []);
  });

  it("groups with counts, largest first, No CWE last, rows in original order", () => {
    const groups = groupByCwe([row("a", "CWE-79"), row("b", null), row("c", "CWE-89"), row("d", "CWE-79"), row("e", ""), row("f", "CWE-22")]);
    assert.deepEqual(groups.map((g) => [g.label, g.count]), [["CWE-79", 2], ["CWE-22", 1], ["CWE-89", 1], [NO_CWE_LABEL, 2]]);
    assert.deepEqual(groups[0].items.map((r) => r.id), ["a", "d"]);
    assert.equal(groups[3].key, NO_CWE_KEY);
    assert.deepEqual(groups[3].items.map((r) => r.id), ["b", "e"]);
  });

  it("orders equal-sized groups by CWE number, not text", () => {
    const groups = groupByCwe([row("a", "CWE-200"), row("b", "CWE-22"), row("c", "CWE-1021")]);
    assert.deepEqual(groups.map((g) => g.key), ["CWE-22", "CWE-200", "CWE-1021"]);
  });

  it("merges case and whitespace variants of the same CWE", () => {
    const groups = groupByCwe([row("a", "cwe-79"), row("b", " CWE-79 ")]);
    assert.equal(groups.length, 1);
    assert.equal(groups[0].count, 2);
  });

  it("keeps a lone No CWE group", () => {
    assert.deepEqual(groupByCwe([row("a", null)]).map((g) => g.label), [NO_CWE_LABEL]);
  });
});

describe("toggleCollapsed", () => {
  it("adds and removes without mutating", () => {
    const start = new Set<string>();
    const once = toggleCollapsed(start, "CWE-79");
    assert.deepEqual([...once], ["CWE-79"]);
    assert.equal(start.size, 0);
    assert.deepEqual([...toggleCollapsed(once, "CWE-79")], []);
  });
});
