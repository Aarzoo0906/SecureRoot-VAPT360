import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { CAPABILITIES, accessErrorView, can, canInProject, isReadOnlyRole, projectWritable, type Capability } from "./permissions.ts";
import { canRerun } from "./scanHistory.ts";
import { canCancel } from "./scans.ts";

/** The full matrix, written out so a change to any cell is a visible diff. */
const MATRIX: Record<string, Record<Capability, boolean>> = {
  admin: {
    manageClients: true, manageProjects: true, manageAssets: true, manageAuthorizations: true, runScans: true, uploadArtifacts: true,
    importResults: true, triageFindings: true, comment: true, generateReports: true, manageMembers: true, manageRegistries: true,
  },
  analyst: {
    manageClients: false, manageProjects: false, manageAssets: false, manageAuthorizations: false, runScans: true, uploadArtifacts: true,
    importResults: true, triageFindings: true, comment: true, generateReports: true, manageMembers: false, manageRegistries: false,
  },
  viewer: {
    manageClients: false, manageProjects: false, manageAssets: false, manageAuthorizations: false, runScans: false, uploadArtifacts: false,
    importResults: false, triageFindings: false, comment: false, generateReports: false, manageMembers: false, manageRegistries: false,
  },
  super_admin: {
    manageClients: false, manageProjects: false, manageAssets: false, manageAuthorizations: false, runScans: false, uploadArtifacts: false,
    importResults: false, triageFindings: false, comment: false, generateReports: false, manageMembers: false, manageRegistries: false,
  },
};

describe("capability matrix (role × action)", () => {
  it("lists every capability once", () => {
    assert.equal(new Set(CAPABILITIES).size, CAPABILITIES.length);
    for (const role of Object.keys(MATRIX)) assert.deepEqual(Object.keys(MATRIX[role]).sort(), [...CAPABILITIES].sort(), role);
  });

  for (const [role, row] of Object.entries(MATRIX)) {
    for (const capability of CAPABILITIES) {
      it(`${role} ${row[capability] ? "may" : "may not"} ${capability}`, () => {
        assert.equal(can(role, capability), row[capability]);
      });
    }
  }

  it("signed-out and unknown roles may do nothing", () => {
    for (const capability of CAPABILITIES) {
      assert.equal(can(null, capability), false, capability);
      assert.equal(can(undefined, capability), false, capability);
      assert.equal(can("", capability), false, capability);
      assert.equal(can("auditor", capability), false, capability);
      assert.equal(can("ADMIN", capability), false, capability);
    }
  });
});

describe("read-only role", () => {
  it("is the viewer only", () => {
    assert.equal(isReadOnlyRole("viewer"), true);
    for (const role of ["admin", "analyst", "super_admin", null, undefined, "auditor"]) assert.equal(isReadOnlyRole(role), false, String(role));
  });
});

describe("forbidden / not-found mapping", () => {
  it("a viewer's 403 reads as read-only access", () => {
    const view = accessErrorView(403, "viewer");
    assert.equal(view?.kind, "read-only");
    assert.match(view?.title ?? "", /read-only access/i);
  });
  it("a viewer's 404 reads as not found (unassigned or missing project data)", () => {
    const view = accessErrorView(404, "viewer");
    assert.equal(view?.kind, "not-found");
    assert.equal(view?.title, "Not found");
    assert.match(view?.message ?? "", /not a member/);
  });
  it("other statuses keep the generic error state", () => {
    for (const status of [null, undefined, 400, 401, 409, 422, 500, 503]) assert.equal(accessErrorView(status, "viewer"), null, String(status));
  });
  it("writers' errors are unchanged", () => {
    for (const role of ["admin", "analyst", "super_admin", null]) {
      assert.equal(accessErrorView(403, role), null, String(role));
      assert.equal(accessErrorView(404, role), null, String(role));
    }
  });
});

describe("scan job actions follow the matrix", () => {
  const job = (status: "queued" | "completed") => ({ id: "j", status, requested_by_id: "me", cancel_requested_at: null }) as unknown as Parameters<typeof canCancel>[0];
  it("viewers can neither cancel nor rerun", () => {
    assert.equal(canCancel(job("queued"), { id: "me", role: "viewer" }), false);
    assert.equal(canRerun(job("completed"), { role: "viewer" }), false);
  });
  it("analysts and admins keep their behaviour", () => {
    assert.equal(canCancel(job("queued"), { id: "me", role: "analyst" }), true);
    assert.equal(canCancel(job("queued"), { id: "other", role: "analyst" }), false);
    assert.equal(canCancel(job("queued"), { id: "other", role: "admin" }), true);
    assert.equal(canRerun(job("completed"), { role: "analyst" }), true);
    assert.equal(canRerun(job("completed"), { role: "admin" }), true);
  });
});

describe("project-level write access (D-03)", () => {
  const write = { my_access: "write" as const };
  const read = { my_access: "read" as const };

  it("needs both the global capability and project write access", () => {
    assert.ok(canInProject("admin", "runScans", write));
    assert.ok(canInProject("analyst", "uploadArtifacts", write));
    // a global analyst who is only a viewer on the selected project: hidden (the API answers 403)
    assert.ok(!canInProject("analyst", "runScans", read));
    assert.ok(!canInProject("admin", "runScans", read));
    // project write never grants what the global role does not allow
    assert.ok(!canInProject("viewer", "runScans", write));
    assert.ok(!canInProject("analyst", "manageAssets", write));
    assert.ok(!canInProject("super_admin", "runScans", write));
  });

  it("missing or unknown project access is never write", () => {
    for (const project of [null, undefined, {}, { my_access: null }, { my_access: "owner" as never }]) {
      assert.ok(!projectWritable(project), JSON.stringify(project));
      assert.ok(!canInProject("admin", "runScans", project), JSON.stringify(project));
    }
  });

  it("the answer follows the selected project, not the user", () => {
    const projects = { a: read, b: write };
    assert.deepEqual(Object.fromEntries(Object.entries(projects).map(([k, p]) => [k, canInProject("analyst", "runScans", p)])),
                     { a: false, b: true });
  });
});
