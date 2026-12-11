/**
 * What each role may CHANGE inside an organisation (2026-11-25).
 *
 * One place for the write rules the pages use to show or hide actions.
 * Mirrors the backend guards (backend/app/api/routes/*): the server enforces
 * every rule again, this only keeps the UI honest. Pure, so it runs under
 * `node --test` (permissions.test.ts covers every role × capability).
 *
 *   admin (Organisation Admin)  every capability below
 *   analyst (Security Analyst)  assessment work: scans, uploads, imports,
 *                               triage, comments, reports; NOT projects,
 *                               clients, assets, authorizations, members
 *   viewer                      none: read-only on the projects they belong to
 *   super_admin                 none: platform operator, no tenant data
 *
 * Reading is not a capability: every tenant role reads what the server returns
 * (membership-scoped); page access is decided by utils/roles.ts.
 */
export type Capability =
  /** Create, edit and delete clients (routes/clients.py). */
  | "manageClients"
  /** Create, edit and delete projects (routes/projects.py). */
  | "manageProjects"
  /** Register, edit and delete assets; archive specifications; delete uploaded APKs. */
  | "manageAssets"
  /** Record, edit, revoke and approve authorizations; add/remove scope entries. */
  | "manageAuthorizations"
  /** Queue, cancel and rerun scan jobs (POST /projects/{id}/scan-jobs …). */
  | "runScans"
  /** Upload APKs, validate and import OpenAPI specifications. */
  | "uploadArtifacts"
  /** Import scanner results (e.g. Greenbone reports). */
  | "importResults"
  /** Change a finding's status (incl. risk acceptance, false positive) and bulk triage. */
  | "triageFindings"
  /** Add comments to findings. */
  | "comment"
  /** Preview the scope of and generate PDF reports. */
  | "generateReports"
  /** Add, change and remove project members. */
  | "manageMembers"
  /** Phase 3: register, change and remove container registries of the organisation (routes: require_admin). */
  | "manageRegistries";

export const CAPABILITIES: readonly Capability[] = [
  "manageClients", "manageProjects", "manageAssets", "manageAuthorizations", "runScans", "uploadArtifacts",
  "importResults", "triageFindings", "comment", "generateReports", "manageMembers", "manageRegistries",
];

const ANALYST: ReadonlySet<Capability> = new Set<Capability>([
  "runScans", "uploadArtifacts", "importResults", "triageFindings", "comment", "generateReports",
]);

/** May this role perform this kind of change? Unknown or missing roles may do nothing. */
export function can(role: string | null | undefined, capability: Capability): boolean {
  if (role === "admin") return true;
  if (role === "analyst") return ANALYST.has(capability);
  return false; // viewer, super_admin (no tenant data), signed out, unknown
}

/** The caller's effective access on one project, as `GET /projects/{id}` reports it (`my_access`). */
export interface ProjectAccessInfo {
  my_access?: "read" | "write" | null;
}

/** Does the selected project grant write access? The backend computes it with the rule every write route enforces
 *  (an organisation admin: write; otherwise the lower of the global role and the project membership role).
 *  Missing or unknown: no — the button is hidden and the API would refuse the write anyway. */
export const projectWritable = (project: ProjectAccessInfo | null | undefined): boolean => project?.my_access === "write";

/** A project-scoped change: the global role must allow the capability AND the project must grant write access. */
export function canInProject(role: string | null | undefined, capability: Capability,
                             project: ProjectAccessInfo | null | undefined): boolean {
  return can(role, capability) && projectWritable(project);
}

/** A tenant role that can read project data but change nothing (today: the Viewer). */
export const isReadOnlyRole = (role: string | null | undefined): boolean =>
  role === "viewer";

export const READ_ONLY_TITLE = "Read-only access";
export const READ_ONLY_HINT =
  "Your Viewer role can read the projects you are a member of (assets, scans, findings and reports) but cannot change anything. Ask your Organisation Admin if you need more access.";

/** What to show instead of a generic error for a refused or missing read. */
export interface AccessErrorView {
  kind: "read-only" | "not-found";
  title: string;
  message: string;
}

/**
 * Map an HTTP status to an honest state for a read-only user. Returns null
 * when the generic error state applies (other statuses, or roles that can
 * write: their behaviour is unchanged).
 *
 * - 403: the viewer reached something only writers may use.
 * - 404: the record does not exist, or belongs to a project the viewer is not
 *   a member of (the server answers 404 so it never confirms either way).
 */
export function accessErrorView(status: number | null | undefined, role: string | null | undefined): AccessErrorView | null {
  if (!isReadOnlyRole(role)) return null;
  if (status === 403) {
    return { kind: "read-only", title: "You have read-only access",
             message: "This is not available to the Viewer role. You can still read the projects you are a member of." };
  }
  if (status === 404) {
    return { kind: "not-found", title: "Not found",
             message: "This item does not exist, or it belongs to a project you are not a member of." };
  }
  return null;
}
