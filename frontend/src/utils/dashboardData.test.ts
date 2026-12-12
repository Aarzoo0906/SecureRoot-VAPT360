import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { AssetRisk, DashboardSummary, ScannerHealth, TrendDay } from "../services/dashboard.ts";
import {
  DEFAULT_FILTERS, activityLabel, buildDashboardQuery, countUpValue, customRangeError, dashboardQueryString, deriveKpis,
  formatSeconds, heatCellLabel, heatLevel, heatOpacity, heatmapRows, isTrendEmpty, resolveRange, scanDays,
  scannerHealthTone, scannerModeLabel, scoreTone, securityScoreTooltip, severityDistribution, shapeScanDays, shapeTrend,
  timeAgo, trendDays, trendTotals, RESTRICTED_NOTE, type DashboardFilterState,
} from "./dashboardData.ts";

const TODAY = new Date("2026-11-23T15:30:00Z");

const summary = (over: Partial<DashboardSummary> = {}): DashboardSummary => ({
  projects: 3, assets: 14, assets_added_7d: 2, scans_total: 40, scans_7d: 6, scans_running: 1,
  scans_by_status: { queued: 2, running: 1, completed: 33, failed: 3, cancelled: 1 },
  findings_total: 120, findings_active: 57, findings_active_critical: 4, findings_active_high: 11,
  findings_active_by_severity: { critical: 4, high: 11, medium: 20, low: 12, informational: 10 },
  findings_resolved: 50, findings_resolved_7d: 5, security_score: 0,
  recent_jobs: [], generated_at: "2026-11-23T15:00:00Z", ...over,
});

const viewer = (): DashboardSummary => summary({
  assets: null, assets_added_7d: null, scans_total: null, scans_7d: null, scans_running: null, scans_by_status: null, recent_jobs: null,
});

describe("filters → query", () => {
  it("presets end today and cover N UTC days", () => {
    assert.deepEqual(resolveRange(DEFAULT_FILTERS, TODAY), { date_from: "2026-10-25", date_to: "2026-11-23", days: 30 });
    assert.deepEqual(resolveRange({ ...DEFAULT_FILTERS, preset: "7" }, TODAY), { date_from: "2026-11-17", date_to: "2026-11-23", days: 7 });
    assert.equal(resolveRange({ ...DEFAULT_FILTERS, preset: "90" }, TODAY).date_from, "2026-08-26");
  });
  it("applies a valid custom range and counts days back to today", () => {
    const f: DashboardFilterState = { ...DEFAULT_FILTERS, preset: "custom", from: "2026-11-01", to: "2026-11-10" };
    assert.deepEqual(resolveRange(f, TODAY), { date_from: "2026-11-01", date_to: "2026-11-10", days: 23 });
  });
  it("rejects bad custom ranges and falls back to 30 days", () => {
    assert.match(customRangeError("", "2026-11-10", TODAY) ?? "", /both/);
    assert.match(customRangeError("2026-11-12", "2026-11-10", TODAY) ?? "", /on or before/);
    assert.match(customRangeError("2026-11-01", "2026-12-01", TODAY) ?? "", /future/);
    assert.match(customRangeError("2026-02-30", "2026-03-01", TODAY) ?? "", /both/);
    assert.equal(customRangeError("2026-11-01", "2026-11-23", TODAY), null);
    assert.equal(resolveRange({ ...DEFAULT_FILTERS, preset: "custom", from: "x", to: "" }, TODAY).days, 30);
  });
  it("builds the query with only the filters that are set", () => {
    assert.deepEqual(buildDashboardQuery(DEFAULT_FILTERS, null, TODAY), { date_from: "2026-10-25", date_to: "2026-11-23" });
    assert.deepEqual(
      buildDashboardQuery({ ...DEFAULT_FILTERS, preset: "7", module: "api", severity: "critical" }, "p-1", TODAY),
      { date_from: "2026-11-17", date_to: "2026-11-23", project_id: "p-1", module: "api", severity: "critical" },
    );
  });
  it("serialises a deterministic query string (sorted, encoded, empties dropped)", () => {
    assert.equal(dashboardQueryString({ severity: "high", date_from: "2026-11-01", project_id: undefined }), "?date_from=2026-11-01&severity=high");
    assert.equal(dashboardQueryString({ module: "web" }, { limit: 12 }), "?limit=12&module=web");
    assert.equal(dashboardQueryString({}), "");
    assert.equal(dashboardQueryString({ project_id: "a b&c" }), "?project_id=a%20b%26c");
  });
  it("clamps chart windows to the server's limits", () => {
    assert.equal(trendDays({ date_from: "", date_to: "", days: 3 }), 7);
    assert.equal(trendDays({ date_from: "", date_to: "", days: 900 }), 365);
    assert.equal(scanDays({ date_from: "", date_to: "", days: 400 }), 180);
  });
});

describe("KPI derivation", () => {
  it("maps the summary to eight cards in order with their targets", () => {
    const k = deriveKpis(summary());
    assert.deepEqual(k.map((c) => c.id), ["score", "assets", "scans", "running", "critical", "high", "open", "resolved"]);
    assert.deepEqual(k.map((c) => c.value), [0, 14, 40, 1, 4, 11, 57, 50]);
    assert.deepEqual(k.map((c) => c.page), ["vulnerabilities", "assets", "scan-history", "scan-history", "vulnerabilities", "vulnerabilities", "vulnerabilities", "vulnerabilities"]);
  });
  it("shows weekly change only from real *_7d fields", () => {
    const k = Object.fromEntries(deriveKpis(summary()).map((c) => [c.id, c]));
    assert.equal(k.assets.weekly, "+2 added this week");
    assert.equal(k.scans.weekly, "+6 queued this week");
    assert.equal(k.resolved.weekly, "+5 resolved this week");
    for (const id of ["score", "running", "critical", "high", "open"]) assert.equal(k[id].weekly, null, id);
    assert.ok(deriveKpis(summary()).every((c) => !/%/.test(`${c.note}${c.weekly ?? ""}`)), "no percentage changes");
  });
  it("viewers: operational figures are null with a role note, never 0", () => {
    const k = Object.fromEntries(deriveKpis(viewer()).map((c) => [c.id, c]));
    for (const id of ["assets", "scans", "running"]) {
      assert.equal(k[id].value, null, id);
      assert.equal(k[id].restricted, true, id);
      assert.equal(k[id].note, RESTRICTED_NOTE, id);
      assert.equal(k[id].weekly, null, id);
    }
    assert.equal(k.critical.value, 4);
    assert.match(k.assets.ariaLabel, /Not available for your role/);
  });
  it("fields an older backend lacks are 'not provided', not zero", () => {
    const old = summary({ security_score: undefined, findings_resolved: undefined, scans_running: undefined });
    const k = Object.fromEntries(deriveKpis(old).map((c) => [c.id, c]));
    assert.equal(k.score.value, null);
    assert.equal(k.resolved.value, null);
    assert.equal(k.running.value, null);
    assert.equal(k.running.restricted, false);
    assert.match(k.running.note, /Not provided/);
  });
});

describe("security score", () => {
  it("tooltip states the exact formula and that it is not a certification", () => {
    const t = securityScoreTooltip();
    assert.match(t, /100 − min\(100, 10 × critical \+ 5 × high \+ 2 × medium \+ 0\.5 × low\)/);
    assert.match(t, /active/);
    assert.match(t, /not a certification/);
  });
  it("tones by band", () => {
    assert.deepEqual([95, 75, 50, 10].map(scoreTone), ["good", "fair", "poor", "bad"]);
  });
});

describe("severity distribution", () => {
  it("returns counts and percentages in severity order", () => {
    const d = severityDistribution(summary())!;
    assert.deepEqual(d.map((s) => s.severity), ["critical", "high", "medium", "low", "informational"]);
    assert.deepEqual(d.map((s) => s.count), [4, 11, 20, 12, 10]);
    assert.equal(d[2].percent, 35.1);
  });
  it("is null (not zeros) when the server sent no breakdown", () => {
    assert.equal(severityDistribution(summary({ findings_active_by_severity: undefined })), null);
    assert.equal(severityDistribution(summary({ findings_active_by_severity: {} })), null);
  });
});

describe("heatmap", () => {
  it("intensity: 0 for none, 1..4 on a square-root scale, monotonic", () => {
    assert.equal(heatLevel(0, 10), 0);
    assert.equal(heatLevel(5, 0), 0);
    assert.equal(heatLevel(1, 100), 1);
    assert.equal(heatLevel(100, 100), 4);
    assert.equal(heatLevel(250, 100), 4);
    let prev = 0;
    for (let c = 1; c <= 100; c++) { const l = heatLevel(c, 100); assert.ok(l >= prev && l >= 1 && l <= 4); prev = l; }
    assert.ok(heatOpacity(0) === 0 && heatOpacity(4) > heatOpacity(1));
  });
  it("cell labels are full sentences", () => {
    assert.equal(heatCellLabel(3, "critical", "Payments API"), "3 critical findings on Payments API");
    assert.equal(heatCellLabel(1, "low", "web-01"), "1 low finding on web-01");
  });
  it("rows carry five cells and the global max; missing counts are 0", () => {
    const a = (id: string, counts: AssetRisk["counts"]): AssetRisk => ({ asset_id: id, asset_name: id, asset_target: id, asset_type: "url",
      project_id: "p", project_name: "P", counts, weighted: 0 });
    const { rows, max } = heatmapRows([a("x", { critical: 8, high: 2 }), a("y", { low: 1 })]);
    assert.equal(max, 8);
    assert.equal(rows[0].cells.length, 5);
    assert.deepEqual(rows[1].cells.map((c) => c.count), [0, 0, 0, 1, 0]);
    assert.equal(rows[0].cells[0].level, 4);
  });
});

describe("trend shaping", () => {
  const rows: TrendDay[] = [
    { day: "2026-11-22", new: 2, resolved: 1, reopened: 0, open: 9 },
    { day: "2026-11-20", new: 1, resolved: 0, reopened: 1, open: 8 },
    { day: "2026-11-10", new: 5, resolved: 0, reopened: 0, open: 3 },
  ];
  it("keeps the selected range, sorts by day and labels the axis", () => {
    const p = shapeTrend(rows, { date_from: "2026-11-15", date_to: "2026-11-23" });
    assert.deepEqual(p.map((x) => x.day), ["2026-11-20", "2026-11-22"]);
    assert.equal(p[0].label, "Nov 20");
  });
  it("totals new/resolved/reopened and takes the last open backlog", () => {
    const t = trendTotals(shapeTrend(rows, { date_from: "2026-11-01", date_to: "2026-11-30" }));
    assert.deepEqual(t, { new: 8, resolved: 1, reopened: 1, openEnd: 9 });
    assert.equal(trendTotals([]).openEnd, null);
  });
  it("empty detection", () => {
    assert.equal(isTrendEmpty([{ day: "2026-11-01", new: 0, resolved: 0, reopened: 0, open: 0 }]), true);
    assert.equal(isTrendEmpty(rows), false);
    assert.equal(shapeScanDays([{ day: "2026-11-01", completed: 1, failed: 0, other: 0 }], { date_from: "2026-11-02", date_to: "2026-11-03" }).length, 0);
  });
});

describe("labels and formatting", () => {
  const h = (over: Partial<ScannerHealth>): ScannerHealth => ({ scanner: "zap-baseline", display_name: "ZAP", module: "web", execution_mode: "container",
    available: true, last_run_at: null, last_success_at: null, last_status: null, last_error: null, version: null, ...over });
  it("honesty labels for import-only and static analysis", () => {
    assert.equal(scannerModeLabel(h({ scanner: "greenbone-import", execution_mode: "import" })), "Import only");
    assert.equal(scannerModeLabel(h({ scanner: "openapi-checks" })), "Static specification analysis");
    assert.equal(scannerModeLabel(h({})), null);
  });
  it("health tone", () => {
    assert.equal(scannerHealthTone(h({ available: false })), "off");
    assert.equal(scannerHealthTone(h({})), "idle");
    assert.equal(scannerHealthTone(h({ last_run_at: "2026-11-20T00:00:00Z", last_status: "succeeded" })), "ok");
    assert.equal(scannerHealthTone(h({ last_run_at: "2026-11-20T00:00:00Z", last_status: "execution_failed" })), "error");
    assert.equal(scannerHealthTone(h({ last_run_at: "2026-11-20T00:00:00Z", last_status: "partial" })), "warn");
  });
  it("durations, relative times, activity labels", () => {
    assert.deepEqual([formatSeconds(null), formatSeconds(42), formatSeconds(125), formatSeconds(3720)], ["—", "42s", "2m 5s", "1h 2m"]);
    assert.equal(timeAgo("2026-11-23T15:25:00Z", TODAY), "5 min ago");
    assert.equal(timeAgo(null, TODAY), "—");
    assert.equal(activityLabel({ event_type: "execution.failed" }), "Scan failed");
    assert.equal(activityLabel({ event_type: "custom.thing_done" }), "custom thing done");
  });
  it("count-up eases to exactly the target", () => {
    assert.equal(countUpValue(57, 0), 0);
    assert.equal(countUpValue(57, 1), 57);
    assert.ok(countUpValue(57, 0.5) > 28);
    assert.equal(countUpValue(72.5, 1), 72.5);
    assert.ok(Number.isInteger(countUpValue(57, 0.37)));
  });
});

describe("dashboard wiring (no fake data)", () => {
  const read = (p: string) => readFileSync(new URL(p, import.meta.url), "utf8");
  it("the page and widgets use the dashboard service, not demo data", () => {
    const page = read("../pages/Dashboard.tsx");
    assert.doesNotMatch(page, /demoData|DemoNotice|Math\.random/);
    for (const f of ["KpiCards", "AssetHeatmap", "ScanActivityWidget", "TrendWidget", "TopVulnerabilities", "ProjectOverview", "ScannerHealthList", "RecentActivity"]) {
      assert.doesNotMatch(read(`../components/dashboard/${f}.tsx`), /demoData|Math\.random/, f);
    }
  });
  it("Recharts is only imported by the lazily loaded chart module", () => {
    const lazy = read("../components/dashboard/LazyCharts.tsx");
    // Loaded per attempt by a hook (2026-11-26): Retry downloads again. A
    // module-level React.lazy() would replay a rejected import forever.
    assert.match(lazy, /loadCharts\(\)\.then\(/);
    assert.doesNotMatch(lazy, /^const \w+ = lazy\(/m);
    assert.match(lazy, /import\("\.\/charts\/DashboardCharts"\)/);
    assert.doesNotMatch(lazy, /from "recharts"/);
    assert.match(read("../components/dashboard/charts/DashboardCharts.tsx"), /from "recharts"/);
    for (const f of ["../pages/Dashboard.tsx", "../components/dashboard/TrendWidget.tsx", "../components/dashboard/ScanActivityWidget.tsx"]) {
      assert.doesNotMatch(read(f), /recharts|charts\/DashboardCharts/, f);
    }
  });
});

describe("simplified view helpers", async () => {
  const { ageInDays, closureStats, shapeClosure } = await import("./dashboardData.ts");
  const day = (d: string, n: number, r: number, re: number, open: number) => ({ day: d, new: n, resolved: r, reopened: re, open });
  it("computes opened, closed, rate and net change", () => {
    assert.deepEqual(closureStats([day("2026-12-01", 4, 1, 0, 3), day("2026-12-02", 1, 2, 1, 3)]), { opened: 6, closed: 3, rate: 50, net: 3 });
  });
  it("gives no rate when nothing was opened", () => {
    assert.deepEqual(closureStats([day("2026-12-01", 0, 2, 0, 1)]), { opened: 0, closed: 2, rate: null, net: -2 });
    assert.equal(closureStats([]).rate, null);
  });
  it("shapes per-day opened against closed", () => {
    assert.deepEqual(shapeClosure([{ ...day("2026-12-01", 2, 1, 1, 5), label: "Dec 1" }]), [{ label: "Dec 1", day: "2026-12-01", opened: 3, closed: 1 }]);
  });
  it("counts whole days and refuses unreadable dates", () => {
    const now = new Date("2026-12-12T12:00:00Z");
    assert.equal(ageInDays("2026-12-02T13:00:00Z", now), 9);
    assert.equal(ageInDays("2027-01-01T00:00:00Z", now), 0);
    assert.equal(ageInDays(null, now), null);
    assert.equal(ageInDays("not a date", now), null);
  });
});
