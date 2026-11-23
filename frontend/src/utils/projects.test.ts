import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  EMPTY_PROJECT_FORM, currentProjectAction, filterProjects, formFromProject, formatDate, isValidDateString, normaliseProjectCode,
  projectErrorMessage, sortProjects, toProjectCreateBody, toProjectUpdateBody, validateProjectForm,
} from "./projects.ts";
import { PROJECT_PRIORITIES, PROJECT_TYPES, projectPriorityLabel, projectTypeLabel } from "../services/projects.ts";
import type { Project } from "../services/projects.ts";

const base = { code: null, project_type: null, priority: "medium" as const, description: null, start_date: null, end_date: null, created_by_id: null, created_at: "2026-11-11T10:00:00Z", updated_at: "2026-11-11T10:00:00Z" };
const p1 = { ...base, id: "p1", client_id: "c1", name: "Q4 web assessment", status: "active" as const, description: "External web app" };
const p2 = { ...base, id: "p2", client_id: "c2", name: "Annual network review", status: "planning" as const, start_date: "2026-12-01", end_date: "2026-12-15" };
const names = new Map([["c1", "Acme"], ["c2", "Contoso"]]);

describe("dates", () => {
  it("isValidDateString accepts real dates only", () => {
    assert.ok(isValidDateString("2026-11-11"));
    assert.ok(isValidDateString("2028-02-29"));
    for (const bad of ["2026-02-30", "2026-13-01", "11/11/2026", "2026-11-1", "", "2026-11-11T10:00"]) assert.ok(!isValidDateString(bad), bad);
  });
  it("formatDate renders or dashes", () => {
    assert.equal(formatDate(null), "—");
    assert.equal(formatDate("bad"), "—");
    assert.match(formatDate("2026-11-11"), /11.*Nov.*2026/);
  });
});

describe("validateProjectForm", () => {
  it("requires a name and, on create, a client", () => {
    assert.equal(validateProjectForm(EMPTY_PROJECT_FORM).name, "Project name is required.");
    assert.equal(validateProjectForm({ ...EMPTY_PROJECT_FORM, name: "x" }, { requireClient: true, clientId: "" }).client_id, "Choose the client this project belongs to.");
    assert.deepEqual(validateProjectForm({ ...EMPTY_PROJECT_FORM, name: "x" }, { requireClient: true, clientId: "c1" }), {});
  });
  it("rejects end before start, accepts equal and open-ended ranges", () => {
    assert.equal(validateProjectForm({ ...EMPTY_PROJECT_FORM, name: "x", start_date: "2026-12-10", end_date: "2026-12-01" }).end_date, "End date must be on or after the start date.");
    assert.deepEqual(validateProjectForm({ ...EMPTY_PROJECT_FORM, name: "x", start_date: "2026-12-10", end_date: "2026-12-10" }), {});
    assert.deepEqual(validateProjectForm({ ...EMPTY_PROJECT_FORM, name: "x", start_date: "", end_date: "2026-12-10" }), {});
  });
  it("flags malformed dates and long fields", () => {
    const e = validateProjectForm({ ...EMPTY_PROJECT_FORM, name: "x".repeat(201), start_date: "2026-02-30", end_date: "soon", description: "d".repeat(10_001) });
    assert.ok(e.name && e.start_date && e.end_date && e.description);
  });
});

describe("request bodies", () => {
  it("create body always carries status and omits empty optionals", () => {
    assert.deepEqual(toProjectCreateBody({ ...EMPTY_PROJECT_FORM, name: " Q4 ", status: "active", start_date: "2026-11-01" }),
      { name: "Q4", status: "active", priority: "medium", start_date: "2026-11-01" });
  });
  it("formFromProject maps nulls to empty strings", () => {
    assert.deepEqual(formFromProject(p1), {
      name: p1.name, code: "", project_type: "", priority: "medium", description: "External web app", status: "active", start_date: "", end_date: "",
    });
  });
  it("update body is a diff; cleared dates become null; status change included", () => {
    assert.deepEqual(toProjectUpdateBody(p2, formFromProject(p2)), {});
    const body = toProjectUpdateBody(p2, { ...formFromProject(p2), status: "active", end_date: "", description: "scoped" });
    assert.deepEqual(body, { status: "active", description: "scoped", end_date: null });
  });
});

describe("filtering and sorting", () => {
  it("filters by query over name/description/client name, by status and client", () => {
    assert.deepEqual(filterProjects([p1, p2], { query: "acme", status: "", clientId: "" }, names).map((p) => p.id), ["p1"]);
    assert.deepEqual(filterProjects([p1, p2], { query: "web app", status: "", clientId: "" }, names).map((p) => p.id), ["p1"]);
    assert.deepEqual(filterProjects([p1, p2], { query: "", status: "planning", clientId: "" }, names).map((p) => p.id), ["p2"]);
    assert.deepEqual(filterProjects([p1, p2], { query: "", status: "", clientId: "c2" }, names).map((p) => p.id), ["p2"]);
    assert.deepEqual(filterProjects([p1, p2], { query: "zzz", status: "", clientId: "" }, names), []);
  });
  it("sorts by client name then project name", () => {
    assert.deepEqual(sortProjects([p2, p1], names).map((p) => p.id), ["p1", "p2"]);
  });
});

describe("projectErrorMessage", () => {
  it("tells the three 409 cases apart", () => {
    assert.match(projectErrorMessage(409, "A project with this name already exists for this client", "create"), /already exists/);
    assert.match(projectErrorMessage(409, "end_date must be on or after start_date", "update"), /End date must be on or after/);
    assert.match(projectErrorMessage(409, "Project has 2 asset(s), 0 scan job(s) and 1 authorization record(s); archive it instead of deleting", "delete"), /cannot be deleted.*2 asset/);
  });
  it("maps the other statuses without leaking server text for 5xx", () => {
    assert.match(projectErrorMessage(404, null, "create"), /client no longer exists/);
    assert.ok(!projectErrorMessage(500, "sqlalchemy.exc.OperationalError", "create").includes("sqlalchemy"));
    for (const s of [400, 401, 403, 422, null]) assert.ok(projectErrorMessage(s, null, "update").length > 10, String(s));
  });
});

describe("project code, type and priority", () => {
  const coded: Project = {
    ...base, id: "pc", client_id: "c1", name: "Nexa portal", status: "active", code: "NEXA-VAPT-001", project_type: "web_application", priority: "high",
  };
  it("the form offers every active type and priority with the expected labels", () => {
    assert.deepEqual(PROJECT_TYPES.map((t) => projectTypeLabel[t]), [
      "Web Application Security Assessment", "API Security Assessment", "Network Security Assessment",
      "Mobile Application Security Assessment", "Infrastructure Security Assessment", "Other",
    ]);
    assert.ok(!PROJECT_TYPES.includes("cloud"), "retired cloud type is not selectable");
    assert.equal(projectTypeLabel.cloud, "Cloud Security Assessment (retired)", "historical projects still display");
    assert.deepEqual(PROJECT_PRIORITIES.map((p) => projectPriorityLabel[p]), ["Low", "Medium", "High", "Critical"]);
    assert.equal(EMPTY_PROJECT_FORM.priority, "medium");
    assert.equal(EMPTY_PROJECT_FORM.project_type, "");
  });
  it("validates the code like the backend and normalises it to upper case", () => {
    assert.equal(normaliseProjectCode("  nexa-vapt-001 "), "NEXA-VAPT-001");
    assert.deepEqual(validateProjectForm({ ...EMPTY_PROJECT_FORM, name: "x", code: "nexa-vapt-001" }), {});
    assert.deepEqual(validateProjectForm({ ...EMPTY_PROJECT_FORM, name: "x", code: "" }), {});
    for (const bad of ["A", "-ABC", "ABC-", "AB C", "ABC/1", "X".repeat(51)])
      assert.ok(validateProjectForm({ ...EMPTY_PROJECT_FORM, name: "x", code: bad }).code, bad);
  });
  it("create body sends code (upper case), type and priority; omits them when empty", () => {
    assert.deepEqual(toProjectCreateBody({ ...EMPTY_PROJECT_FORM, name: "N", code: "nexa-1", project_type: "api", priority: "critical" }),
      { name: "N", status: "planning", priority: "critical", code: "NEXA-1", project_type: "api" });
    assert.deepEqual(toProjectCreateBody({ ...EMPTY_PROJECT_FORM, name: "N" }), { name: "N", status: "planning", priority: "medium" });
  });
  it("update body sends only changed fields and null when code or type is cleared", () => {
    assert.deepEqual(toProjectUpdateBody(coded, formFromProject(coded)), {});
    assert.deepEqual(toProjectUpdateBody(coded, { ...formFromProject(coded), code: "nexa-vapt-001" }), {});   // same after normalising
    assert.deepEqual(toProjectUpdateBody(coded, { ...formFromProject(coded), code: "", project_type: "", priority: "low" }),
      { priority: "low", code: null, project_type: null });
  });
  it("search matches the project code", () => {
    assert.deepEqual(filterProjects([coded, p1], { query: "vapt-001", status: "", clientId: "" }).map((p) => p.id), ["pc"]);
  });
  it("explains a duplicate code separately from a duplicate name", () => {
    assert.match(projectErrorMessage(409, "A project with this code already exists", "create"), /project code/);
    assert.match(projectErrorMessage(409, "A project with this name already exists for this client", "create"), /name already exists/);
  });
});

describe("current project button", () => {
  it("sets the project when it is not current", () => {
    const a = currentProjectAction(false);
    assert.equal(a.kind, "select");
    assert.equal(a.label, "Set as current project");
  });
  it("navigates to the workspace instead of sitting disabled when it is current", () => {
    const a = currentProjectAction(true);
    assert.equal(a.kind, "open");
    assert.match(a.label, /Go to project/);
    assert.ok(a.hint.length > 20);
  });
});

describe("project drawer actions are self-explanatory", () => {
  it("labels the authorization and asset actions distinctly and explains both", async () => {
    const { readFileSync } = await import("node:fs");
    const page = readFileSync(new URL("../pages/Projects.tsx", import.meta.url), "utf8");
    assert.match(page, />Record authorization</);
    assert.match(page, />Register asset</);
    assert.ok(!/>Record<\/Button>/.test(page), "bare 'Record' label is gone");
    assert.match(page, /written permission to test/);
    assert.match(page, /registered once per project/);
    assert.match(page, /contextAction\.label/);           // the context button is never a dead, disabled label
    assert.ok(!/disabled=\{isCurrent\}/.test(page));
  });
});
