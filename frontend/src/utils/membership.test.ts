import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  addMemberBlockedReason, addableUsers, allowedMemberRoles, defaultMemberRole, directoryOptionLabel, memberRoleDescription, originNote,
  platformRoleLabel,
} from "./membership.ts";
import type { DirectoryUser, ProjectMember } from "../services/projectMembers.ts";

const user = (over: Partial<DirectoryUser>): DirectoryUser => ({ id: "u", email: "u@example.com", full_name: "U", role: "analyst", is_active: true, ...over });
const member = (over: Partial<ProjectMember>): ProjectMember => ({
  id: "m", project_id: "p", user_id: "u", user_email: "u@example.com", user_full_name: "U", user_global_role: "analyst", user_is_active: true,
  role: "analyst", effective_role: "analyst", origin: "manual", created_by_id: null, created_at: "", updated_at: "", ...over });

describe("membership rules (mirror of the server)", () => {
  it("never offers a role above the global role, and nothing for admins", () => {
    assert.deepEqual(allowedMemberRoles("analyst"), ["analyst", "viewer"]);
    assert.deepEqual(allowedMemberRoles("viewer"), ["viewer"]);
    assert.deepEqual(allowedMemberRoles("admin"), []);
  });
  it("offers only active non-admin users who are not members yet, sorted", () => {
    const users = [user({ id: "a", email: "zed@x" }), user({ id: "b", email: "amy@x" }), user({ id: "c", role: "admin" }),
      user({ id: "d", is_active: false }), user({ id: "e", email: "member@x" })];
    assert.deepEqual(addableUsers(users, [member({ user_id: "e" })]).map((u) => u.id), ["b", "a"]);
  });
  it("flags backfilled grants for review", () => {
    assert.match(originNote({ origin: "backfill" }) ?? "", /review/);
    assert.equal(originNote({ origin: "manual" }), null);
  });
});

describe("membership UI guards", () => {
  const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
  const panel = strip(readFileSync(new URL("../components/projects/ProjectMembersPanel.tsx", import.meta.url), "utf8"));
  const page = strip(readFileSync(new URL("../pages/Projects.tsx", import.meta.url), "utf8"));
  it("renders the panel only for administrators", () => {
    assert.match(page, /\{canManageMembers && <ProjectMembersPanel /);
    assert.match(page, /const canManageMembers = can\(user\?\.role, "manageMembers"\)/);
  });
  it("confirms removal and offers only allowed roles", () => {
    assert.match(panel, /<ConfirmDialog open=\{removing !== null\}/);
    assert.match(panel, /allowedMemberRoles\(m\.user_global_role\)/);
    assert.ok(!panel.includes("dangerouslySetInnerHTML"));
  });
});

// --------------------------------------------------------------------------
// Service calls
// --------------------------------------------------------------------------
type Recorded = { url: string; method: string; body: unknown };
const calls: Recorded[] = [];
let next: () => Response = () => new Response("[]", { status: 200 });
const realFetch = globalThis.fetch;
const { ApiError, tokenStore } = await import("../services/api.ts");
const svc = await import("../services/projectMembers.ts");
const B = "http://127.0.0.1:8000/api/v1";

describe("project members service", () => {
  beforeEach(() => {
    calls.length = 0; tokenStore.set("tok");
    globalThis.fetch = async (input, init) => {
      calls.push({ url: String(input), method: init?.method ?? "GET", body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined });
      return next();
    };
  });
  afterEach(() => { globalThis.fetch = realFetch; tokenStore.clear(); });

  it("lists, adds, changes and removes with the right verbs and bodies", async () => {
    next = () => new Response("[]", { status: 200, headers: { "Content-Type": "application/json" } });
    await svc.listMembers("p 1");
    assert.equal(calls[0].url, `${B}/projects/p%201/members`);
    next = () => new Response(JSON.stringify(member({})), { status: 201, headers: { "Content-Type": "application/json" } });
    await svc.addMember("p1", "u1", "viewer");
    assert.deepEqual([calls[1].method, calls[1].body], ["POST", { user_id: "u1", role: "viewer" }]);
    next = () => new Response(JSON.stringify(member({})), { status: 200, headers: { "Content-Type": "application/json" } });
    await svc.changeMemberRole("p1", "u1", "analyst");
    assert.deepEqual([calls[2].method, calls[2].url, calls[2].body], ["PATCH", `${B}/projects/p1/members/u1`, { role: "analyst" }]);
    next = () => new Response(null, { status: 204 });
    await svc.removeMember("p1", "u1");
    assert.equal(calls[3].method, "DELETE");
  });
  it("surfaces refusals (non-admin, elevation, duplicate) as ApiError", async () => {
    for (const [status, detail] of [[403, "Insufficient permissions"], [422, "A user with the global role 'viewer' can only be a viewer member"],
      [409, "This user is already a member of the project"]] as const) {
      next = () => new Response(JSON.stringify({ detail }), { status, headers: { "Content-Type": "application/json" } });
      await assert.rejects(svc.addMember("p1", "u1", "analyst"), (e: unknown) => e instanceof ApiError && e.status === status);
    }
  });
});

describe("membership form helpers", () => {
  it("defaults the project role to the highest the platform role allows", () => {
    assert.equal(defaultMemberRole("analyst"), "analyst");
    assert.equal(defaultMemberRole("viewer"), "viewer");
    assert.equal(defaultMemberRole("admin"), null);
  });
  it("labels each person with name, e-mail and platform role", () => {
    assert.equal(directoryOptionLabel(user({ full_name: "Priya Nair", email: "priya@x", role: "analyst" })), "Priya Nair — priya@x (Security Analyst)");
    assert.equal(platformRoleLabel.viewer, "Viewer");
    assert.ok(memberRoleDescription.viewer.includes("cannot change"));
  });
  it("explains why Add member is unavailable, step by step", () => {
    const ready = { directoryReady: true, candidates: 2, selected: null, role: null, busy: false };
    assert.match(addMemberBlockedReason({ ...ready, directoryReady: false }) ?? "", /Loading/);
    assert.match(addMemberBlockedReason({ ...ready, candidates: 0 }) ?? "", /invite them from Team Members/);
    assert.match(addMemberBlockedReason(ready) ?? "", /Choose the person/);
    const viewer = user({ role: "viewer" });
    assert.match(addMemberBlockedReason({ ...ready, selected: viewer, role: "analyst" }) ?? "", /project role/);   // never elevate
    assert.equal(addMemberBlockedReason({ ...ready, selected: viewer, role: "viewer" }), null);
    assert.equal(addMemberBlockedReason({ ...ready, selected: user({}), role: "analyst" }), null);
    assert.match(addMemberBlockedReason({ ...ready, selected: user({}), role: "analyst", busy: true }) ?? "", /Saving/);
  });
  it("member list refreshes after add and shows identity, project role and account status", () => {
    const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "");
    const panel = strip(readFileSync(new URL("../components/projects/ProjectMembersPanel.tsx", import.meta.url), "utf8"));
    assert.match(panel, /members\.reload\(\)/);
    assert.match(panel, /m\.user_full_name/);
    assert.match(panel, /m\.user_email/);
    assert.match(panel, /Inactive account/);
    assert.match(panel, /role="alert"/);      // failures stay visible
  });
});

describe("directory request", () => {
  it("asks for up to 200 users", () => {
    const src = readFileSync(new URL("../services/projectMembers.ts", import.meta.url), "utf8");
    assert.match(src, /query: \{ limit: 200 \}/);
  });
});
