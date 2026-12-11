import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { UserProjectAccess, UserProjectAssignment } from "../services/organization.ts";
import {
  assignmentRows, canViewUserProjects, LIMITED_HINT, NO_ASSIGNMENTS, originLabel, PLATFORM_NAMES_HIDDEN, projectIdLabel,
  projectStatusText, sortAssignments, toAssignmentRow, userProjectsKey, userProjectsSummary,
} from "./userProjects.ts";

const ORG = "22222222-2222-4222-8222-222222222222";
const assignment = (over: Partial<UserProjectAssignment> = {}): UserProjectAssignment => ({
  project_id: "33333333-3333-4333-8333-333333333333", project_name: "Web App Pentest", project_code: "WEB-01",
  project_status: "active", organization_id: ORG, organization_name: "Acme", project_role: "analyst",
  effective_role: "analyst", origin: "manual", assigned_at: "2026-11-20T10:00:00Z", ...over,
});
const access = (over: Partial<UserProjectAccess> = {}): UserProjectAccess => ({
  user_id: "11111111-1111-4111-8111-111111111111", email: "ana@acme.test", full_name: "Ana Analyst", account_role: "analyst",
  is_active: true, organization_id: ORG, organization_name: "Acme", organization_wide_access: false,
  organization_project_count: 4, assignments: [], ...over,
});

describe("canViewUserProjects", () => {
  it("allows only the Organisation Admin in organisation scope", () => {
    assert.equal(canViewUserProjects("admin", "organization"), true);
    for (const role of ["analyst", "viewer", "super_admin", null, undefined, "unknown"]) {
      assert.equal(canViewUserProjects(role, "organization"), false, String(role));
    }
  });
  it("allows only the Super Admin in platform scope", () => {
    assert.equal(canViewUserProjects("super_admin", "platform"), true);
    for (const role of ["admin", "analyst", "viewer", null, undefined]) {
      assert.equal(canViewUserProjects(role, "platform"), false, String(role));
    }
  });
});

describe("summary", () => {
  it("describes organisation-wide access for Organisation Admins with the project count", () => {
    assert.equal(userProjectsSummary(access({ account_role: "admin", organization_wide_access: true, organization_project_count: 4 })),
      "All 4 projects in Acme through the Organisation Admin role");
    assert.equal(userProjectsSummary(access({ organization_wide_access: true, organization_project_count: 1 })),
      "All 1 project in Acme through the Organisation Admin role");
    assert.match(userProjectsSummary(access({ organization_wide_access: true, organization_project_count: 0 })), /No projects in Acme yet/);
  });
  it("uses the exact empty text for analysts/viewers without memberships", () => {
    assert.equal(userProjectsSummary(access()), "No project assignments.");
    assert.equal(NO_ASSIGNMENTS, "No project assignments.");
  });
  it("counts explicit assignments otherwise", () => {
    assert.equal(userProjectsSummary(access({ assignments: [assignment()] })), "Assigned to 1 project");
    assert.equal(userProjectsSummary(access({ assignments: [assignment(), assignment({ project_id: "x" })] })), "Assigned to 2 projects");
  });
});

describe("assignment rows", () => {
  it("labels project with code, status and roles", () => {
    const row = toAssignmentRow(assignment());
    assert.equal(row.projectLabel, "Web App Pentest (WEB-01)");
    assert.equal(row.statusLabel, "Active");
    assert.equal(row.projectRoleLabel, "Security Analyst");
    assert.equal(row.effectiveRoleLabel, "Security Analyst");
    assert.equal(row.limited, false);
    assert.equal(row.originLabel, "Manual");
    assert.equal(row.organizationName, "Acme");
  });
  it("omits a missing code", () => {
    assert.equal(toAssignmentRow(assignment({ project_code: null })).projectLabel, "Web App Pentest");
    assert.equal(toAssignmentRow(assignment({ project_code: null })).projectCode, null);
  });
  it("flags a membership limited by the account role", () => {
    const row = toAssignmentRow(assignment({ project_role: "analyst", effective_role: "viewer" }));
    assert.equal(row.limited, true);
    assert.equal(row.projectRoleLabel, "Security Analyst");
    assert.equal(row.effectiveRoleLabel, "Viewer");
    assert.equal(LIMITED_HINT, "limited by account role");
  });
  it("never lists organisation-wide access as memberships", () => {
    assert.deepEqual(assignmentRows(access({ organization_wide_access: true, assignments: [assignment()] })), []);
    assert.equal(assignmentRows(access({ assignments: [assignment()] })).length, 1);
  });
});

describe("platform scope: minimum visibility (migration d5f7a9c1e3b2)", () => {
  const PID = "9f8e7d6c-1111-4222-8333-444455556666";
  it("labels a platform row by project UUID when the server sends no name or code", () => {
    const row = toAssignmentRow(assignment({ project_id: PID, project_name: null, project_code: null }), "platform");
    assert.equal(row.projectLabel, "Project ID 9f8e7d6c");
    assert.equal(projectIdLabel(PID), "Project ID 9f8e7d6c");
    assert.equal(row.projectId, PID);
    assert.equal(row.nameHidden, true);
    assert.equal(row.projectName, null);
    assert.equal(row.projectCode, null);
  });
  it("never shows a name or code in platform scope, even if a response carried them", () => {
    const row = toAssignmentRow(assignment({ project_id: PID }), "platform");
    assert.equal(row.projectName, null);
    assert.equal(row.projectCode, null);
    assert.equal(row.nameHidden, true);
    assert.ok(!row.projectLabel.includes("Web App Pentest") && !row.projectLabel.includes("WEB-01"));
    for (const r of assignmentRows(access({ assignments: [assignment({ project_id: PID })] }), "platform")) {
      assert.ok(!JSON.stringify(r).includes("Web App Pentest") && !JSON.stringify(r).includes("WEB-01"));
    }
  });
  it("labels by UUID in organisation scope only when the name is missing; never shows a code without a name", () => {
    const row = toAssignmentRow(assignment({ project_id: PID, project_name: null, project_code: "WEB-01" }));
    assert.equal(row.projectLabel, "Project ID 9f8e7d6c");
    assert.equal(row.projectCode, null);
    assert.equal(toAssignmentRow(assignment()).nameHidden, false);
  });
  it("sorts platform rows by organisation then project id, ignoring any names", () => {
    const input = [
      assignment({ project_id: "c", project_name: "alpha", organization_name: "Acme" }),
      assignment({ project_id: "a", project_name: "zeta", organization_name: "Acme" }),
      assignment({ project_id: "b", project_name: null, organization_name: "Beta" }),
    ];
    assert.deepEqual(sortAssignments(input, "platform").map((a) => a.project_id), ["a", "c", "b"]);
    assert.deepEqual(sortAssignments(input).map((a) => a.project_id), ["c", "a", "b"]);   // organisation scope: by name
  });
  it("explains why names are hidden", () => {
    assert.equal(PLATFORM_NAMES_HIDDEN, "Project names and codes are tenant data and are not shown at platform level.");
  });
});

describe("labels and sorting", () => {
  it("maps every project status and keeps unknown values", () => {
    assert.deepEqual(["planning", "active", "on_hold", "completed", "archived"].map(projectStatusText),
      ["Planning", "Active", "On hold", "Completed", "Archived"]);
    assert.equal(projectStatusText("paused"), "paused");
  });
  it("labels origins", () => {
    assert.equal(originLabel("manual"), "Manual");
    assert.equal(originLabel("backfill"), "Migrated");
    assert.equal(originLabel("invitation"), "Invitation");
    assert.equal(originLabel("other"), "other");
  });
  it("sorts by organisation then project name, case-insensitively, without mutating", () => {
    const input = [
      assignment({ project_id: "1", project_name: "zeta", organization_name: "Beta" }),
      assignment({ project_id: "2", project_name: "Bravo", organization_name: "Acme" }),
      assignment({ project_id: "3", project_name: "alpha", organization_name: "Acme" }),
    ];
    assert.deepEqual(sortAssignments(input).map((a) => a.project_id), ["3", "2", "1"]);
    assert.deepEqual(input.map((a) => a.project_id), ["1", "2", "3"]);
  });
  it("builds a scope-specific cache key", () => {
    assert.equal(userProjectsKey("organization", "abc"), "user-projects:organization:abc");
    assert.equal(userProjectsKey("platform", null), "user-projects:platform:");
  });
});
