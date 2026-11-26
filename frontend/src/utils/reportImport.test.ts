import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MAX_IMPORT_BYTES, checkImportFile, importSummaryRows } from "./reportImport.ts";

describe("checkImportFile", () => {
  it("accepts a non-empty .xml file up to 10 MB", () => {
    assert.deepEqual(checkImportFile({ name: "scan.XML", size: 1200 }), { ok: true });
    assert.deepEqual(checkImportFile({ name: "scan.xml", size: MAX_IMPORT_BYTES }), { ok: true });
  });
  it("refuses missing, wrong-type, empty and oversized files", () => {
    assert.equal(checkImportFile(null).ok, false);
    assert.equal(checkImportFile({ name: "scan.pdf", size: 10 }).ok, false);
    assert.equal(checkImportFile({ name: "scan.xml", size: 0 }).ok, false);
    assert.equal(checkImportFile({ name: "scan.xml", size: MAX_IMPORT_BYTES + 1 }).ok, false);
  });
});

describe("importSummaryRows", () => {
  it("labels known counters in a fixed order and skips absent ones", () => {
    assert.deepEqual(importSummaryRows({ created_count: 3, findings_reported: 5, scanner: "greenbone", failed_count: null }), [
      { label: "Results in the report", value: "5" },
      { label: "New findings", value: "3" },
    ]);
  });
});
