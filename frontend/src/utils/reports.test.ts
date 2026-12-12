import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  ALL_SEVERITIES, ALL_STATUSES, MAX_REPORT_ASSETS, buildReportRequest, defaultReportOptions, describeOptions, hasErrors,
  safeDownloadName, supplyChainPreviewRows, toggle, validateReportOptions,
} from "./reports.ts";

describe("report options", () => {
  it("defaults to the whole project and validates clean", () => {
    const o = defaultReportOptions();
    assert.deepEqual(o.severities, [...ALL_SEVERITIES]);
    assert.deepEqual(o.statuses, [...ALL_STATUSES]);
    assert.equal(o.assetIds, null);
    assert.equal(hasErrors(validateReportOptions(o)), false);
    assert.deepEqual(buildReportRequest(o), {}); // backend defaults = everything
  });
  it("rejects empty severity, status and asset selections", () => {
    const e = validateReportOptions({ ...defaultReportOptions(), severities: [], statuses: [], assetIds: [] });
    assert.ok(e.severities && e.statuses && e.assets);
  });
  it("rejects unknown values and too many assets", () => {
    const bad = validateReportOptions({ ...defaultReportOptions(), severities: ["catastrophic" as never], statuses: ["reopened" as never] });
    assert.ok(bad.severities && bad.statuses);
    const many = validateReportOptions({ ...defaultReportOptions(), assetIds: Array.from({ length: MAX_REPORT_ASSETS + 1 }, (_, i) => `a${i}`) });
    assert.match(many.assets ?? "", /at most 200/);
  });
  it("validates the detection window", () => {
    assert.ok(validateReportOptions({ ...defaultReportOptions(), detectedFrom: "2026-11-10", detectedTo: "2026-11-01" }).dates);
    assert.ok(validateReportOptions({ ...defaultReportOptions(), detectedFrom: "2026-02-30" }).dates);
    assert.ok(validateReportOptions({ ...defaultReportOptions(), detectedTo: "13/11/2026" }).dates);
    assert.equal(validateReportOptions({ ...defaultReportOptions(), detectedFrom: "2026-11-01", detectedTo: "2026-11-01" }).dates, undefined);
  });
  it("sends only non-default values, in canonical order, without duplicates", () => {
    const body = buildReportRequest({
      ...defaultReportOptions(), severities: ["low", "critical"], statuses: ["resolved", "open"], assetIds: ["a1", "a1", "a2"],
      detectedFrom: "2026-11-01", includeEvidence: false, includeComments: false, includeStatusHistory: false, classification: "Restricted",
    });
    assert.deepEqual(body, {
      severities: ["critical", "low"], statuses: ["open", "resolved"], asset_ids: ["a1", "a2"], detected_from: "2026-11-01",
      include_evidence: false, include_comments: false, include_status_history: false, classification: "Restricted",
    });
  });
  it("toggle adds and removes", () => {
    assert.deepEqual(toggle(["a", "b"], "a"), ["b"]);
    assert.deepEqual(toggle(["b"], "a"), ["b", "a"]);
  });
  it("describes the selection for review", () => {
    const lines = describeOptions({ ...defaultReportOptions(), assetIds: ["a1"], includeComments: false }, 3);
    assert.ok(lines.includes("All severities") && lines.includes("1 of 3 asset(s)"));
    assert.ok(lines.some((l) => l.includes("comments excluded")));
  });
  it("sends the framework mapping options only when they differ from the default", () => {
    const base = defaultReportOptions();
    assert.equal(base.includeFrameworkMapping, true);
    assert.equal(base.frameworks, null);
    assert.deepEqual(buildReportRequest({ ...base, includeFrameworkMapping: false, frameworks: ["pci_dss"] }),
      { include_framework_mapping: false });
    assert.deepEqual(buildReportRequest({ ...base, frameworks: ["pci_dss", "gdpr", "pci_dss"] }), { frameworks: ["pci_dss", "gdpr"] });
  });
  it("needs at least one framework when the mapping is restricted", () => {
    const base = defaultReportOptions();
    assert.ok(validateReportOptions({ ...base, frameworks: [] }).frameworks);
    assert.equal(validateReportOptions({ ...base, frameworks: [], includeFrameworkMapping: false }).frameworks, undefined);
    assert.ok(describeOptions({ ...base, frameworks: ["gdpr"] }, 1).some((l) => l.includes("1 selected (indicative)")));
    assert.ok(describeOptions({ ...base, includeFrameworkMapping: false }, 1).includes("Framework and compliance mapping excluded"));
  });
});

describe("safeDownloadName", () => {
  const day = new Date(2026, 10, 13);
  it("keeps a well-formed server filename", () => {
    assert.equal(safeDownloadName("AutoInspect-Report-Acme-Web-20261113.pdf", "Web", day), "AutoInspect-Report-Acme-Web-20261113.pdf");
  });
  it("never keeps a path or a suspicious name", () => {
    assert.equal(safeDownloadName("../../evil.pdf", "Web", day), "AutoInspect-Report-Web-20261113.pdf");
    assert.equal(safeDownloadName("C:\\temp\\x.pdf", "Web", day), "AutoInspect-Report-Web-20261113.pdf");
    assert.equal(safeDownloadName("report.exe", "Web", day), "AutoInspect-Report-Web-20261113.pdf");
    assert.equal(safeDownloadName("a..b.pdf", "Web", day), "AutoInspect-Report-Web-20261113.pdf");
  });
  it("builds a safe local name from the project when the header is missing", () => {
    // Non-ASCII is dropped, never transliterated into something misleading.
    assert.equal(safeDownloadName(null, "Acme / Prod <API> ünï", day), "AutoInspect-Report-Acme-Prod-API-n-20261113.pdf");
    assert.equal(safeDownloadName(null, "../..", day), "AutoInspect-Report-project-20261113.pdf");
  });
});

describe("supplyChainPreviewRows", () => {
  it("lists SBOM and container matches separately and labels the sum as a record count", () => {
    const rows = supplyChainPreviewRows({
      sbom_documents: 3, container_images: 1, components: 1154, sbom_vulnerability_matches: 55,
      container_vulnerability_matches: 58, combined_records: 113, analysis_available: true, severity_filter_applies: false,
    });
    assert.deepEqual(rows.map(([label]) => label), [
      "SBOM documents", "Container images", "Components", "SBOM vulnerability matches", "Container vulnerability matches",
      "Combined records (not unique)",
    ]);
    assert.deepEqual(rows.map(([, n]) => n), [3, 1, 1154, 55, 58, 113]);
    assert.ok(!rows.some(([label]) => /finding/i.test(label)), "intelligence is never labelled as findings");
  });
});
