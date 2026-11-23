import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ApiError } from "../services/api.ts";
import type { ReportRecord } from "../services/reports.ts";
import {
  formatBytes, isReportExpired, organizationReportQuery, reportBadge, reportDownloadError, reportModulesFromParameters,
  sortReportsNewestFirst, validateReportDateFilter,
} from "./reportHistory.ts";
import { buildReportRequest, defaultReportOptions, describeOptions, validateReportOptions } from "./reports.ts";

const rec = (over: Partial<ReportRecord> = {}): ReportRecord => ({
  id: "r1", reference: "VAPT-1", project_id: "p1", report_type: "pdf", status: "completed", title: "Report", filename: "a.pdf",
  generated_by_id: null, generated_at: "2026-11-20T10:00:00Z", finding_count: 3, size_bytes: 2048, sha256: "x", expires_at: null,
  parameters: {}, ...over,
});
const NOW = new Date("2026-11-23T12:00:00Z");

describe("report history status", () => {
  it("uses the server status and the expiry date", () => {
    assert.equal(isReportExpired(rec(), NOW), false);
    assert.equal(isReportExpired(rec({ status: "expired" }), NOW), true);
    assert.equal(isReportExpired(rec({ expires_at: "2026-11-22T00:00:00Z" }), NOW), true);
    assert.equal(isReportExpired(rec({ expires_at: "2026-12-22T00:00:00Z" }), NOW), false);
    assert.equal(isReportExpired(rec({ expires_at: "not a date" }), NOW), false);
    assert.equal(reportBadge(rec({ status: "expired" }), NOW), "Expired");
    assert.equal(reportBadge(rec(), NOW), "Completed");
  });
  it("explains a 410 as expiry by retention, not as a generic failure", () => {
    assert.match(reportDownloadError(new ApiError("Gone", 410)), /expired under the retention policy/);
    assert.match(reportDownloadError(new ApiError("x", 403)), /role cannot/);
    assert.match(reportDownloadError(new ApiError("x", 404)), /no longer exists/);
    assert.equal(reportDownloadError(new ApiError("Unable to reach the backend API")), "Unable to reach the backend API");
  });
});

describe("report history display", () => {
  it("formats sizes without guessing", () => {
    assert.equal(formatBytes(512), "512 B");
    assert.equal(formatBytes(1536), "1.5 KB");
    assert.equal(formatBytes(5 * 1024 * 1024), "5.0 MB");
    assert.equal(formatBytes(200 * 1024), "200 KB");
    assert.equal(formatBytes(-1), "—");
    assert.equal(formatBytes(Number.NaN), "—");
  });
  it("sorts newest first", () => {
    const rows = [rec({ id: "a", generated_at: "2026-11-01T00:00:00Z" }), rec({ id: "b", generated_at: "2026-11-21T00:00:00Z" }), rec({ id: "c", generated_at: "2026-11-10T00:00:00Z" })];
    assert.deepEqual(sortReportsNewestFirst(rows).map((r) => r.id), ["b", "c", "a"]);
  });
  it("reads the categories a report was limited to", () => {
    assert.equal(reportModulesFromParameters({}), null);
    assert.equal(reportModulesFromParameters({ modules: [] }), null);
    assert.deepEqual(reportModulesFromParameters({ modules: ["web", 3, "api"] }), ["web", "api"]);
    assert.equal(reportModulesFromParameters(null), null);
  });
});

describe("organisation report filters", () => {
  it("validates the date pair", () => {
    assert.equal(validateReportDateFilter({ projectId: "", from: "", to: "" }), null);
    assert.equal(validateReportDateFilter({ projectId: "", from: "2026-11-01", to: "2026-11-01" }), null);
    assert.match(validateReportDateFilter({ projectId: "", from: "2026-11-10", to: "2026-11-01" }) ?? "", /on or before/);
    assert.match(validateReportDateFilter({ projectId: "", from: "2026-02-30", to: "" }) ?? "", /valid dates/);
  });
  it("builds an inclusive whole-day query and drops empty values", () => {
    assert.deepEqual(organizationReportQuery({ projectId: "", from: "", to: "" }), { limit: 100, offset: 0 });
    assert.deepEqual(organizationReportQuery({ projectId: "p1", from: "2026-11-01", to: "2026-11-02" }, 50, 50), {
      limit: 50, offset: 50, project_id: "p1", generated_from: "2026-11-01T00:00:00Z", generated_to: "2026-11-02T23:59:59.999Z",
    });
    assert.deepEqual(organizationReportQuery({ projectId: "", from: "bogus", to: "" }), { limit: 100, offset: 0 });
  });
});

describe("assessment categories in the generator", () => {
  it("sends nothing when all four are selected", () => {
    assert.equal(buildReportRequest(defaultReportOptions()).modules, undefined);
  });
  it("sends the selected categories in canonical order", () => {
    assert.deepEqual(buildReportRequest({ ...defaultReportOptions(), modules: ["network", "web"] }).modules, ["web", "network"]);
  });
  it("requires at least one known category", () => {
    assert.ok(validateReportOptions({ ...defaultReportOptions(), modules: [] }).modules);
    assert.ok(validateReportOptions({ ...defaultReportOptions(), modules: ["cloud" as never] }).modules);
    assert.equal(validateReportOptions(defaultReportOptions()).modules, undefined);
  });
  it("describes the selection", () => {
    assert.ok(describeOptions(defaultReportOptions(), 1).includes("All assessment categories"));
    assert.ok(describeOptions({ ...defaultReportOptions(), modules: ["api", "mobile"] }, 1).includes("Categories: API, Mobile application"));
  });
});
