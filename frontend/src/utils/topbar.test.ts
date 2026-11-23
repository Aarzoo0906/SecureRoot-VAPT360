import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, it } from "node:test";
import type { AppNotification, SearchHit } from "../services/search.ts";
import { outcomeLabel, outcomeText } from "./scans.ts";
import {
  groupHits, notificationHash, readLastRead, searchHitHash, shouldSearch, unreadCount, writeLastRead,
} from "./topbar.ts";

const hit = (over: Partial<SearchHit>): SearchHit => ({ kind: "finding", id: "f1", title: "T", subtitle: null, project_id: "p", ...over });
const note = (over: Partial<AppNotification>): AppNotification => ({
  id: "n", kind: "finding_new", title: "New critical finding", detail: "d", severity: "critical",
  occurred_at: "2026-11-17T10:00:00Z", project_id: "p", link_page: "vulnerabilities", link_id: "f1", ...over,
});

describe("global search", () => {
  it("searches only for 2–100 characters", () => {
    assert.equal(shouldSearch("a"), false);
    assert.equal(shouldSearch(" ab "), true);
    assert.equal(shouldSearch("x".repeat(101)), false);
  });
  it("groups hits findings-first and links to the record", () => {
    const groups = groupHits([hit({ kind: "client", id: "c" }), hit({ kind: "finding", id: "f" }), hit({ kind: "asset", id: "a" })]);
    assert.deepEqual(groups.map((g) => g.kind), ["finding", "asset", "client"]);
    assert.equal(searchHitHash(hit({ kind: "asset", id: "a1" })), "#/assets/a1");
    assert.equal(searchHitHash(hit({ kind: "finding", id: "f1" })), "#/vulnerabilities/f1");
  });
});

describe("notifications", () => {
  it("counts unread against the last-read time", () => {
    const items = [note({ occurred_at: "2026-11-17T10:00:00Z" }), note({ id: "2", occurred_at: "2026-11-17T08:00:00Z" })];
    assert.equal(unreadCount(items, null), 2);
    assert.equal(unreadCount(items, "2026-11-17T09:00:00Z"), 1);
    assert.equal(notificationHash(note({})), "#/vulnerabilities/f1");
  });
  it("survives blocked or broken storage", () => {
    const throwing = { getItem: () => { throw new Error("blocked"); }, setItem: () => { throw new Error("blocked"); } };
    assert.equal(readLastRead(throwing), null);
    assert.doesNotThrow(() => writeLastRead(throwing, "2026-11-17T09:00:00Z"));
    assert.equal(readLastRead({ getItem: () => "not a date" }), null);
    const mem = new Map<string, string>();
    const store = { getItem: (k: string) => mem.get(k) ?? null, setItem: (k: string, v: string) => void mem.set(k, v) };
    writeLastRead(store, "2026-11-17T09:00:00Z");
    assert.equal(readLastRead(store), "2026-11-17T09:00:00Z");
  });
});

describe("job outcome wording", () => {
  it("never makes a failure or partial run read like a clean success", () => {
    assert.equal(outcomeText({ status: "completed", outcome: "succeeded", cancel_requested_at: null }), "Succeeded");
    assert.match(outcomeText({ status: "completed", outcome: "partial", cancel_requested_at: null }) ?? "", /not proof/);
    assert.equal(outcomeText({ status: "failed", outcome: "target_unreachable", cancel_requested_at: null }), "Target unreachable");
    assert.match(outcomeText({ status: "running", outcome: null, cancel_requested_at: "2026-11-17T09:00:00Z" }) ?? "", /Cancellation requested/);
    assert.equal(outcomeText({ status: "queued", outcome: null, cancel_requested_at: null }), null);
    for (const label of Object.values(outcomeLabel)) assert.ok(label.length > 0);
  });
});

describe("top bar wiring", () => {
  const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
  const topbar = strip(readFileSync(new URL("../components/layout/Topbar.tsx", import.meta.url), "utf8"));
  const drawer = readFileSync(new URL("../components/scans/JobDetailDrawer.tsx", import.meta.url), "utf8");
  it("has working search and notifications, no disabled placeholders", () => {
    assert.match(topbar, /<GlobalSearch \/>/);
    assert.match(topbar, /<NotificationsMenu \/>/);
    assert.doesNotMatch(topbar, /coming soon|not yet available/i);
  });
  it("explains running-job cancellation and shows the outcome", () => {
    assert.match(drawer, /outcomeText\(job\)/);
    assert.match(drawer, /The job is running\. The worker stops the scanner/);
    assert.doesNotMatch(drawer, /Only queued jobs can be cancelled/);
  });
});

// --------------------------------------------------------------------------
// Service calls
// --------------------------------------------------------------------------
const realFetch = globalThis.fetch;
const { tokenStore } = await import("../services/api.ts");
const auth = await import("../services/auth.ts");
const search = await import("../services/search.ts");

describe("services", () => {
  const urls: string[] = [];
  beforeEach(() => { urls.length = 0; tokenStore.set("old-token"); });
  afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

  it("password change replaces this tab's token with the fresh one", async () => {
    globalThis.fetch = async () => new Response(JSON.stringify({ access_token: "fresh-token", token_type: "bearer", expires_in: 900 }),
      { status: 200, headers: { "Content-Type": "application/json" } });
    await auth.changePassword("Old-Password-123", "New-Password-456");
    assert.equal(tokenStore.get(), "fresh-token");
  });
  it("search and notification endpoints", async () => {
    globalThis.fetch = async (input) => {
      urls.push(String(input));
      return new Response(JSON.stringify({ results: [], items: [], unread: 0 }), { status: 200, headers: { "Content-Type": "application/json" } });
    };
    await search.searchPlatform("web app");
    await search.listNotifications();
    await search.notificationCount("2026-11-17T09:00:00Z");
    assert.equal(urls[0], "http://127.0.0.1:8000/api/v1/search?q=web+app");
    assert.equal(urls[1], "http://127.0.0.1:8000/api/v1/notifications");
    assert.match(urls[2], /\/api\/v1\/notifications\/count\?since=2026-11-17T09%3A00%3A00Z$/);
  });
});
