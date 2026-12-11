import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { SbomComponent, SbomDependency, SbomDocumentSummary } from "../services/sbom.ts";
import {
  checkSelectedFile, componentMatches, computeOverview, dependencyMatches, detailTab, documentMatches, documentTitle, formatBytes,
  formatLabel, importStatusView, licenseSummary, MIB, relationshipLabel, SBOM_ABSOLUTE_MAX_BYTES, SBOM_DEFAULT_MAX_BYTES, shortHash,
} from "./sbom.ts";

const doc = (over: Partial<SbomDocumentSummary> = {}): SbomDocumentSummary => ({
  id: crypto.randomUUID(), project_id: "p", asset_id: null, file_name: "bom.json", media_type: "application/json", file_size: 100,
  document_sha256: "a".repeat(64), original_format: "cyclonedx", serialization: "json", specification_version: "1.6",
  document_name: "acme-portal", import_status: "completed", validation_status: "valid", component_count: 3, dependency_count: 2,
  imported_by_id: null, imported_at: "2026-11-27T10:00:00Z", archived_at: null, ...over,
});

describe("file checks (size only; format is the server's decision)", () => {
  it("uses the published limits", () => {
    assert.equal(SBOM_DEFAULT_MAX_BYTES, 20 * MIB);
    assert.equal(SBOM_ABSOLUTE_MAX_BYTES, 50 * MIB);
  });

  it("refuses empty and oversized files, warns above the default limit", () => {
    assert.deepEqual(checkSelectedFile({ size: 0 }), { ok: false, level: "error", message: "The file is empty." });
    assert.equal(checkSelectedFile({ size: 50 * MIB + 1 }).ok, false);
    assert.equal(checkSelectedFile({ size: 50 * MIB + 1 }).level, "error");
    const warn = checkSelectedFile({ size: 25 * MIB });
    assert.equal(warn.ok, true);
    assert.equal(warn.level, "warning");
    assert.match(warn.message ?? "", /default 20\.0 MiB limit/);
    assert.deepEqual(checkSelectedFile({ size: 5 * MIB }), { ok: true, level: null, message: null });
  });

  it("formats sizes", () => {
    assert.equal(formatBytes(512), "512 B");
    assert.equal(formatBytes(2048), "2.0 KiB");
    assert.equal(formatBytes(20 * MIB), "20.0 MiB");
    assert.equal(formatBytes(-1), "—");
  });
});

describe("labels", () => {
  it("formats and serializations", () => {
    assert.equal(formatLabel("cyclonedx", "xml"), "CycloneDX XML");
    assert.equal(formatLabel("spdx", "tag_value"), "SPDX Tag-Value");
    assert.equal(formatLabel("spdx", null), "SPDX");
    assert.equal(formatLabel(null, null), "Not detected");
  });

  it("import status views", () => {
    assert.deepEqual(importStatusView({ import_status: "completed", validation_status: "valid" }), { label: "Imported", tone: "success" });
    assert.deepEqual(importStatusView({ import_status: "completed", validation_status: "valid_with_warnings" }), { label: "Imported with warnings", tone: "warning" });
    assert.deepEqual(importStatusView({ import_status: "failed", validation_status: "invalid" }), { label: "Failed", tone: "critical" });
    assert.deepEqual(importStatusView({ import_status: "failed", validation_status: "not_validated" }), { label: "Unsupported", tone: "critical" });
  });

  it("titles, hashes, relationships, licences and tabs", () => {
    assert.equal(documentTitle(doc({ document_name: null })), "bom.json");
    assert.equal(documentTitle(doc({ document_name: "  " })), "bom.json");
    assert.equal(shortHash("0123456789abcdef0123"), "0123456789ab…0123");
    assert.equal(relationshipLabel("depends_on"), "depends on");
    assert.equal(licenseSummary([{ value: "MIT" }, { value: "MIT" }, { value: "NOASSERTION" }, { value: "Apache-2.0" }]), "MIT, Apache-2.0");
    assert.equal(licenseSummary([]), "—");
    assert.equal(detailTab("dependencies"), "dependencies");
    assert.equal(detailTab("../etc"), "overview");
    assert.equal(detailTab(undefined), "overview");
  });
});

describe("search (client-side, on rows the server returned)", () => {
  it("documents by name, file name, hash, format and version", () => {
    const d = doc({ document_name: "Acme Portal", file_name: "portal.cdx.json" });
    for (const q of ["acme", "PORTAL.CDX", "aaaa", "cyclonedx", "1.6", ""]) assert.ok(documentMatches(d, q), q);
    assert.ok(!documentMatches(d, "spdx"));
  });

  it("components and dependencies", () => {
    const c = { name: "lodash", version: "4.17.21", group_name: null, purl: "pkg:npm/lodash@4.17.21", cpe: null, supplier: null,
                source_reference: "ref-1", licenses: [{ kind: "id", value: "MIT" }] } as unknown as SbomComponent;
    for (const q of ["lod", "4.17", "pkg:npm", "mit", "ref-1"]) assert.ok(componentMatches(c, q), q);
    assert.ok(!componentMatches(c, "react"));
    const d = { source_reference: "app", target_reference: "pkg:npm/lodash@4.17.21", relationship_type: "depends_on" } as SbomDependency;
    for (const q of ["app", "lodash", "depends"]) assert.ok(dependencyMatches(d, q), q);
    assert.ok(!dependencyMatches(d, "contains"));
  });
});

describe("overview (no invented statistics)", () => {
  it("is exact when every document was returned", () => {
    const recent = [doc(), doc({ validation_status: "valid_with_warnings" }), doc({ original_format: "spdx", serialization: "tag_value" }),
                    doc({ import_status: "failed", validation_status: "invalid", original_format: null, serialization: null })];
    const o = computeOverview({ total: 4, completed: 3, failed: 1, recent });
    assert.equal(o.exact, true);
    assert.equal(o.withWarnings, 1);
    assert.deepEqual(o.statusSlices, [{ key: "valid", label: "Imported", value: 2 }, { key: "warnings", label: "Imported with warnings", value: 1 },
                                      { key: "failed", label: "Failed", value: 1 }]);
    assert.deepEqual(o.formats, [{ label: "CycloneDX JSON", value: 2 }, { label: "SPDX Tag-Value", value: 1 }]);   // failed imports not counted
    assert.equal(o.latest.length, 4);
  });

  it("never mixes sampled and exact counts when the project has more documents than were returned", () => {
    const recent = Array.from({ length: 200 }, (_, i) => doc({ validation_status: i < 10 ? "valid_with_warnings" : "valid" }));
    const o = computeOverview({ total: 500, completed: 450, failed: 50, recent });
    assert.equal(o.exact, false);
    assert.equal(o.sample, 200);
    assert.equal(o.withWarnings, 10);
    assert.deepEqual(o.statusSlices, [{ key: "completed", label: "Imported", value: 450 }, { key: "failed", label: "Failed", value: 50 }]);
  });

  it("counts statuses other than completed/failed separately and keeps only five latest", () => {
    const recent = Array.from({ length: 7 }, () => doc());
    const o = computeOverview({ total: 8, completed: 7, failed: 0, recent });
    assert.equal(o.other, 1);
    assert.equal(o.latest.length, 5);
    assert.ok(o.statusSlices.some((s) => s.key === "other" && s.value === 1));
  });

  it("an empty project has no slices or formats", () => {
    const o = computeOverview({ total: 0, completed: 0, failed: 0, recent: [] });
    assert.deepEqual([o.statusSlices, o.formats, o.latest], [[], [], []]);
  });
});
