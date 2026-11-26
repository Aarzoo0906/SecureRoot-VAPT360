import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { PlatformOverview } from "../services/platform.ts";
import {
  activityRows, activitySeries, actorTypeLabel, auditPage, auditRequests, dayLabel, eventTypeLabel, eventTypeOptions, filterAuditEvents,
  hasActivity, hasUsers, isChunkLoadError, normaliseOverview, outcomeTone, overviewKpis, relativeTime, shortLabel, UNNAMED_ACTOR,
  usageCounts, usersSeries, workerHealth,
} from "./platformOverview.ts";

const days = (n: number, start = "2026-11-13") => Array.from({ length: n }, (_, i) => {
  const d = new Date(`${start}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + i);
  return { day: d.toISOString().slice(0, 10), events: 0, organizations_created: 0 };
});

const FULL: PlatformOverview = {
  organizations: 3, active_organizations: 2, suspended_organizations: 1, users: 10, projects: 7, scan_jobs: 42, open_findings: 19,
  worker_status: "operational", healthy_workers: 2, active_users: 8, pending_invitations: 1,
  recent_organizations: [{ id: "o1", name: "Acme", slug: "acme", status: "active", created_at: "2026-11-25T10:00:00Z", users: 4 }],
  recent_activity: [{ occurred_at: "2026-11-26T09:00:00Z", event_type: "organization.created", detail: "organisation acme created", actor_name: "Root" }],
  daily_activity: days(14),
  users_by_organization: [{ name: "Acme", users: 4, active_users: 3 }],
};

describe("normaliseOverview", () => {
  it("keeps every server figure", () => {
    const v = normaliseOverview(FULL);
    assert.equal(v.organizations, 3);
    assert.equal(v.activeUsers, 8);
    assert.equal(v.pendingInvitations, 1);
    assert.equal(v.dailyActivity.length, 14);
    assert.equal(v.recentOrganizations[0].name, "Acme");
  });
  it("treats fields an older backend does not send as unknown (null / empty), never 0", () => {
    const { active_users: _a, pending_invitations: _p, recent_activity: _r, daily_activity: _d, ...old } = FULL;
    void _a; void _p; void _r; void _d;
    const v = normaliseOverview(old);
    assert.equal(v.activeUsers, null);
    assert.equal(v.pendingInvitations, null);
    assert.deepEqual(v.recentActivity, []);
    assert.deepEqual(v.dailyActivity, []);
    assert.equal(normaliseOverview(null).organizations, null);
  });
});

describe("KPIs", () => {
  it("lists platform administration figures only", () => {
    const kpis = overviewKpis(normaliseOverview(FULL));
    assert.deepEqual(kpis.map((k) => k.label), [
      "Organisations", "Active organisations", "Suspended organisations", "Users", "Active users", "Pending invitations", "Worker health",
    ]);
    assert.ok(!kpis.some((k) => /finding|vulnerab/i.test(k.label)));
    assert.equal(kpis.find((k) => k.key === "active-users")?.hint, "80% of all users");
    assert.equal(kpis.find((k) => k.key === "suspended-organizations")?.tone, "warning");
    assert.equal(kpis.find((k) => k.key === "workers")?.value, "Operational");
  });
  it("shows a missing figure as null and does not compute a share from it", () => {
    const kpis = overviewKpis(normaliseOverview({ ...FULL, active_users: undefined as unknown as number }));
    const active = kpis.find((k) => k.key === "active-users");
    assert.equal(active?.value, null);
    assert.equal(active?.hint, "Accounts that can sign in");
  });
  it("puts projects, scan jobs and open findings in the counts-only row", () => {
    assert.deepEqual(usageCounts(normaliseOverview(FULL)).map((k) => [k.label, k.value]),
      [["Projects", 7], ["Scan jobs", 42], ["Open findings", 19]]);
  });
  it("describes worker health", () => {
    assert.deepEqual(workerHealth("operational", 1), { tone: "success", label: "Operational", hint: "1 healthy worker reporting" });
    assert.equal(workerHealth("stale", 0).tone, "warning");
    assert.equal(workerHealth("unavailable", 0).tone, "danger");
    assert.equal(workerHealth(null, null).label, "Unknown");
    assert.equal(workerHealth("rebooting", 3).label, "rebooting");
  });
});

describe("chart series", () => {
  it("labels days in UTC and keeps them oldest first", () => {
    assert.equal(dayLabel("2026-11-26"), "26 Nov");
    assert.equal(dayLabel("2026-01-05"), "5 Jan");
    assert.equal(dayLabel("nope"), "nope");
    const s = activitySeries([{ day: "2026-11-26", events: 3, organizations_created: 1 }, { day: "2026-11-25", events: 1, organizations_created: 0 }]);
    assert.deepEqual(s.map((p) => p.day), ["2026-11-25", "2026-11-26"]);
    assert.deepEqual(s[1], { day: "2026-11-26", label: "26 Nov", events: 3, organizationsCreated: 1 });
  });
  it("detects an empty 14-day window", () => {
    assert.equal(hasActivity(activitySeries(days(14))), false);
    const d = days(14);
    d[3].organizations_created = 1;
    assert.equal(hasActivity(activitySeries(d)), true);
  });
  it("maps users per organisation and shortens long axis labels", () => {
    const s = usersSeries([{ name: "A very long organisation name Ltd", users: 5, active_users: 2 }]);
    assert.equal(s[0].name, "A very long organisation name Ltd");
    assert.equal(s[0].label, shortLabel("A very long organisation name Ltd"));
    assert.ok(s[0].label.endsWith("…") && s[0].label.length === 14);
    assert.equal(hasUsers(s), true);
    assert.equal(hasUsers(usersSeries([{ name: "x", users: 0, active_users: 0 }])), false);
  });
});

describe("activity", () => {
  const now = new Date("2026-11-26T12:00:00Z");
  it("labels event types in British English", () => {
    assert.equal(eventTypeLabel("organization.created"), "Organisation created");
    assert.equal(eventTypeLabel("platform.user_status_changed"), "Platform user status changed");
  });
  it("gives relative times", () => {
    assert.equal(relativeTime("2026-11-26T11:59:30Z", now), "just now");
    assert.equal(relativeTime("2026-11-26T11:00:00Z", now), "1 h ago");
    assert.equal(relativeTime("2026-11-25T11:00:00Z", now), "yesterday");
    assert.equal(relativeTime("2026-11-20T12:00:00Z", now), "6 days ago");
    assert.equal(relativeTime("garbage", now), "—");
  });
  it("names the actor or says there is none", () => {
    const rows = activityRows([
      { occurred_at: "2026-11-26T11:55:00Z", event_type: "organization.updated", detail: "organisation acme updated", actor_name: "Root" },
      { occurred_at: "2026-11-26T11:55:00Z", event_type: "organization.updated", detail: "", actor_name: null },
    ], now);
    assert.equal(rows[0].actor, "Root");
    assert.equal(rows[0].when, "5 min ago");
    assert.equal(rows[1].actor, UNNAMED_ACTOR);
    assert.equal(rows[1].detail, "—");
    assert.notEqual(rows[0].key, rows[1].key);
  });
});

describe("platform audit log", () => {
  it("asks for one extra row and splits at the backend limit", () => {
    assert.deepEqual(auditRequests(100), [{ offset: 0, limit: 101 }]);
    assert.deepEqual(auditRequests(500), [{ offset: 0, limit: 500 }, { offset: 500, limit: 1 }]);
    assert.deepEqual(auditRequests(700), [{ offset: 0, limit: 500 }, { offset: 500, limit: 201 }]);
  });
  it("reports whether more events exist and drops duplicates", () => {
    const e = (id: string) => ({ id });
    assert.deepEqual(auditPage([[e("a"), e("b"), e("c")]], 2), { rows: [e("a"), e("b")], hasMore: true });
    assert.deepEqual(auditPage([[e("a"), e("b")], [e("b")]], 5), { rows: [e("a"), e("b")], hasMore: false });
  });
  it("filters loaded events by type and outcome", () => {
    const rows = [
      { event_type: "organization.created", outcome: "success" },
      { event_type: "worker.started", outcome: "success" },
      { event_type: "organization.created", outcome: "failure" },
    ];
    assert.equal(filterAuditEvents(rows, {}).length, 3);
    assert.equal(filterAuditEvents(rows, { eventType: "organization.created" }).length, 2);
    assert.equal(filterAuditEvents(rows, { eventType: "organization.created", outcome: "failure" }).length, 1);
    assert.deepEqual(eventTypeOptions(rows).map((o) => o.value), ["organization.created", "worker.started"]);
    assert.equal(eventTypeOptions(rows)[0].label, "Organisation created (organization.created)");
  });
  it("tones outcomes and labels actor types", () => {
    assert.equal(outcomeTone("success"), "success");
    assert.equal(outcomeTone("denied"), "danger");
    assert.equal(outcomeTone("other"), "info");
    assert.equal(actorTypeLabel("worker"), "Worker");
    assert.equal(actorTypeLabel("robot"), "robot");
  });
});

describe("isChunkLoadError", () => {
  it("recognises failed dynamic imports across browsers", () => {
    assert.equal(isChunkLoadError(new TypeError("Failed to fetch dynamically imported module: http://x/assets/PlatformCharts.js")), true);
    assert.equal(isChunkLoadError(new TypeError("Importing a module script failed.")), true);
    assert.equal(isChunkLoadError(new Error("error loading dynamically imported module")), true);
    assert.equal(isChunkLoadError(new Error("Cannot read properties of undefined")), false);
    assert.equal(isChunkLoadError(null), false);
  });
});
