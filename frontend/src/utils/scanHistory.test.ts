import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ApiError } from "../services/api.ts";
import type { ScanJob } from "../services/scanJobs.ts";
import {
  CATEGORY_META, CATEGORY_TABS, DEFAULT_HISTORY_FILTERS, canRerun, compatibleBaselines, comparisonErrorMessage, comparisonUnavailableReason,
  findingCountText, historyFilterError, historyParams, isFiltered, rerunErrorMessage, severityChangeText,
} from "./scanHistory.ts";

const job = (over: Partial<ScanJob> = {}): ScanJob => ({
  id: "j1", project_id: "p1", asset_id: "a1", profile_id: "pr1", module: "network", scanner: "nmap-discovery", status: "completed",
  config: {}, requested_by_id: "u1", authorization_id: null, scope_approval_id: null, queue_reference: null, worker_id: null,
  queued_at: "2026-11-10T10:00:00Z", started_at: "2026-11-10T10:01:00Z", finished_at: "2026-11-10T10:05:00Z", cancelled_at: null,
  cancelled_by_id: null, error_message: null, created_at: "2026-11-10T10:00:00Z", updated_at: "2026-11-10T10:05:00Z", finding_count: 3, ...over,
});

describe("history filters", () => {
  it("default filters send only paging and order", () => {
    assert.deepEqual(historyParams(DEFAULT_HISTORY_FILTERS, "u1", 0), { limit: 25, offset: 0, order: "desc" });
    assert.equal(isFiltered(DEFAULT_HISTORY_FILTERS), false);
  });
  it("maps every filter to the server parameters", () => {
    const p = historyParams({ statuses: ["failed"], assetId: "a1", module: "web", scanner: "zap-baseline", mineOnly: true,
      from: "2026-11-01", to: "2026-11-10", order: "asc" }, "u9", 50);
    assert.deepEqual(p, { limit: 25, offset: 50, order: "asc", status: ["failed"], asset_id: "a1", module: "web", scanner: "zap-baseline",
      requested_by_id: "u9", queued_from: "2026-11-01", queued_to: "2026-11-10" });
  });
  it("'only my jobs' needs a signed-in user", () => {
    assert.equal(historyParams({ ...DEFAULT_HISTORY_FILTERS, mineOnly: true }, null, 0).requested_by_id, undefined);
  });
  it("validates the date range", () => {
    assert.match(historyFilterError({ ...DEFAULT_HISTORY_FILTERS, from: "2026-11-10", to: "2026-11-01" }) ?? "", /on or before/);
    assert.match(historyFilterError({ ...DEFAULT_HISTORY_FILTERS, from: "10/11/2026" }) ?? "", /YYYY-MM-DD/);
    assert.equal(historyFilterError({ ...DEFAULT_HISTORY_FILTERS, from: "2026-11-01", to: "2026-11-01" }), null);
  });
  it("never invents a finding count", () => {
    assert.equal(findingCountText(job({ finding_count: 1 })), "1 finding");
    assert.equal(findingCountText(job({ finding_count: 0 })), "0 findings");
    assert.equal(findingCountText(job({ status: "failed", finding_count: null })), "—");
    assert.equal(findingCountText(job({ finding_count: null })), "not recorded");
  });
});

describe("rerun", () => {
  it("is offered for finished jobs to analysts and admins only", () => {
    for (const s of ["completed", "failed", "cancelled"] as const) assert.equal(canRerun(job({ status: s }), { role: "analyst" }), true);
    for (const s of ["queued", "running"] as const) assert.equal(canRerun(job({ status: s }), { role: "admin" }), false);
    assert.equal(canRerun(job(), { role: "viewer" }), false);
    assert.equal(canRerun(job(), null), false);
  });
  it("explains refusals with the server's reason", () => {
    assert.match(rerunErrorMessage(new ApiError("x", 409, "Scan not authorized (expired): authorization expired at 2026-11-01")),
      /current authorization and scope, not the old job's/);
    assert.equal(rerunErrorMessage(new ApiError("x", 409, "The asset's target changed since the original job")), "The asset's target changed since the original job");
    assert.match(rerunErrorMessage(new ApiError("x", 403, "Insufficient permissions")), /cannot rerun/);
    assert.match(rerunErrorMessage(new ApiError("x", 404, "Scan job not found")), /no longer exists/);
  });
});

describe("comparison helpers", () => {
  it("labels every category in text with a non-colour symbol", () => {
    for (const k of [...CATEGORY_TABS, "persisting" as const]) {
      assert.ok(CATEGORY_META[k].label.length > 2 && CATEGORY_META[k].symbol && CATEGORY_META[k].description);
    }
    assert.match(CATEGORY_META.no_longer_observed.description, /not verified as fixed/);
    assert.ok(!/resolved/i.test(CATEGORY_META.no_longer_observed.label));
  });
  it("describes severity changes", () => {
    assert.equal(severityChangeText({ baseline_severity: "low", target_severity: "high" }), "Low → High");
    assert.equal(severityChangeText({ baseline_severity: "medium", target_severity: "medium" }), "Medium");
    assert.equal(severityChangeText({ baseline_severity: null, target_severity: "critical" }), "Critical (not in baseline)");
    assert.equal(severityChangeText({ baseline_severity: "low", target_severity: null }), "Low in baseline (not in this scan)");
  });
  it("offers only earlier completed scans of the same asset, module and scanner, newest first", () => {
    const target = job({ id: "t", finished_at: "2026-11-10T10:05:00Z" });
    const cands = [
      job({ id: "old", finished_at: "2026-11-01T00:00:00Z" }), job({ id: "newer-base", finished_at: "2026-11-05T00:00:00Z" }),
      job({ id: "later", finished_at: "2026-11-11T00:00:00Z" }), job({ id: "failed", status: "failed" }),
      job({ id: "other-asset", asset_id: "a2", finished_at: "2026-11-02T00:00:00Z" }), job({ id: "zap", scanner: "zap-baseline", module: "web" }),
      target,
    ];
    assert.deepEqual(compatibleBaselines(target, cands).map((j) => j.id), ["newer-base", "old"]);
    assert.deepEqual(compatibleBaselines(job({ status: "failed" }), cands), []);
  });
  it("explains why a comparison is unavailable", () => {
    assert.match(comparisonUnavailableReason(job({ status: "running" }), []) ?? "", /Only completed/);
    assert.match(comparisonUnavailableReason(job(), []) ?? "", /no baseline/);
    assert.equal(comparisonUnavailableReason(job(), [job({ id: "b" })]), null);
  });
  it("surfaces incompatible-comparison reasons and hides cross-project detail", () => {
    assert.match(comparisonErrorMessage(new ApiError("x", 409, "These scans cannot be compared: different scanners")), /different scanners/);
    assert.match(comparisonErrorMessage(new ApiError("x", 404, "Scan job not found")), /not part of this project/);
    assert.match(comparisonErrorMessage(new ApiError("x", 422, "The baseline must be the earlier scan")), /earlier scan/);
  });
});
