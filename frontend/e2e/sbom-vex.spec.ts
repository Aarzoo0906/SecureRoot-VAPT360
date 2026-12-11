/**
 * VEX (Phase 2B) against a MOCKED API (e2e/fixtures.ts): the page `#/sbom-vex` (overview,
 * documents, statements, review), upload, document withdrawal, analyst decisions, and the VEX
 * cards on the vulnerability detail `#/sbom-vulnerabilities/<id>`.
 *
 * Responses are shaped exactly like backend/app/modules/sbom_vex/schemas.py. Every request is
 * recorded, so the tests assert what the UI actually sent (raw upload body, query parameters,
 * decision bodies and expected versions). Every test ends by asserting that no unplanned API
 * endpoint was called and that the browser sent nothing to any other origin.
 *
 * Mocked browser tests prove the UI's requests, URL state and rendering, NOT the live backend
 * (PostgreSQL behaviour is covered by backend/tests/test_sbom_vex_database.py).
 */
import { expect as baseExpect, test, type Page, type Route } from "@playwright/test";
import { API, fakeAccessToken, health, mockApi, type MockApi, expandSidebarGroups } from "./fixtures";

type Handlers = Parameters<typeof mockApi>[1];
const expect = baseExpect.configure({ timeout: 15_000 });

const APP_ORIGIN = "http://127.0.0.1:4173";
const ORG = "aaaaaaaa-0000-4000-8000-000000000001";
const STAMP = "2026-12-02T10:00:00Z";
const CLIENT_ID = "33333333-0000-4000-8000-000000000001";
const PROJECT = "44444444-0000-4000-8000-000000000001";
const DOC_ID = "66666666-0000-4000-8000-000000000001";
const NEW_DOC_ID = "66666666-0000-4000-8000-000000000002";
const FAILED_DOC_ID = "66666666-0000-4000-8000-000000000003";
const DECISION_ID = "77777777-0000-4000-8000-000000000001";
const STATEMENT_ID = "88888888-0000-4000-8000-000000000001";
const KEY = "ab".repeat(32);
const KEY2 = "cd".repeat(32);
const V = "/api/v1/sbom/vex";
const CVE = "CVE-2099-0001";

type Role = "admin" | "analyst" | "viewer";
const user = (role: Role) => ({
  id: `00000000-0000-4000-8000-0000000000${{ admin: "a1", analyst: "b1", viewer: "c1" }[role]}`, email: `${role}@acme.example.com`,
  full_name: `Acme ${role}`, role, is_active: true, organization_id: ORG, created_at: STAMP,
});
const client = {
  id: CLIENT_ID, name: "Acme Retail", industry: null, contact_name: null, contact_email: null, notes: null, website: null, phone: null,
  country: null, city: null, description: null, status: "active", created_by_id: null, created_at: STAMP, updated_at: STAMP,
};
const project = {
  id: PROJECT, client_id: CLIENT_ID, name: "Storefront VAPT", code: null, project_type: null, priority: "high", description: null,
  status: "active", start_date: null, end_date: null, created_by_id: null, created_at: STAMP, updated_at: STAMP,
};

// ---------------------------------------------------------------- dataset (schemas.py)

const XSS_AUTHOR = "<img src=x onerror=\"window.__xss=1\">Example Vendor";
function doc(overrides: Record<string, unknown> = {}) {
  return {
    id: DOC_ID, project_id: PROJECT, file_name: "vendor-vex.json", media_type: "application/json", file_size: 1234, document_sha256: "f".repeat(64),
    import_status: "completed", format: "openvex", spec_version: "0.2.0", source_document_id: "https://example.com/vex/1", source_version: 1,
    author: XSS_AUTHOR, author_role: null, publisher: null, issued_at: STAMP, source_updated_at: null, provenance: "unverified",
    lifecycle_status: "active", superseded_by_id: null, withdrawn_at: null, withdrawal_reason: null, statement_count: 3, correlated_at: STAMP,
    uploaded_by_id: null, created_at: STAMP, ...overrides,
  };
}
const detail = (d: Record<string, unknown>) => ({
  ...d, validation_errors: [], validation_warnings: [{ code: "no_analysis_state", message: "skipped one vulnerability", path: "vulnerabilities[2]" }],
  correlation: { resolved: 1, unresolved: 1, not_in_project: 1 },
});
const statement = (overrides: Record<string, unknown> = {}) => ({
  id: STATEMENT_ID, document_id: DOC_ID, ordinal: 0, vulnerability_id: CVE, vulnerability_aliases: [], canonical_id: CVE,
  vulnerability_resolution: "identifier", product_ref: "pkg:npm/lodash@4.17.20", product_purl: "pkg:npm/lodash@4.17.20", product_cpe: null,
  status: "not_affected", status_source: "not_affected", justification: "vulnerable_code_not_present", justification_source: "vulnerable_code_not_present",
  impact_statement: "<script>window.__xss=2</script>never called", action_statement: null, detail: null, responses: [], statement_timestamp: STAMP,
  correlation_status: "resolved", correlation_reason: null, document_format: "openvex", document_author: XSS_AUTHOR, document_lifecycle: "active",
  components: [{ identity_key: KEY, match_method: "purl", name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20" }], ...overrides,
});
const UNRESOLVED = statement({ id: "88888888-0000-4000-8000-000000000002", ordinal: 1, product_ref: "pkg:npm/lodash", product_purl: "pkg:npm/lodash",
                               correlation_status: "unresolved", correlation_reason: "product_version_unspecified", components: [] });
const decision = (overrides: Record<string, unknown> = {}) => ({
  id: DECISION_ID, canonical_id: "CVE-2099-1001", identity_key: KEY2, status: "affected", justification: null, state: "decided",
  comment: "Reachable from the checkout service", evidence_refs: ["TICKET-12"], remediation: "Upgrade to 2.0.1", statement_id: null,
  statement_verdict: null, decided_by_id: null, version: 2, created_at: STAMP, updated_at: STAMP, ...overrides,
});
const pairStatement = (id: string, status: string, publisher: string, justification: string | null = null, review = "unreviewed") => ({
  id, document_id: DOC_ID, status, justification, publisher, effective_at: STAMP, imported_at: STAMP, superseded_by_newer: false, review,
});
const CONFLICT_PAIR = {
  canonical_id: CVE, identity_key: KEY, component: { identity_key: KEY, name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20" },
  match_class: "confirmed", match_sources: ["osv"],
  statements: [pairStatement(STATEMENT_ID, "not_affected", "Example Vendor", "vulnerable_code_not_present"), pairStatement("88888888-0000-4000-8000-000000000009", "affected", "Third Party")],
  vex_status: null, conflict: true, effective_status: null, effective_source: "none", review_state: "conflicting", decision: null,
  review_required: true, review_reasons: ["conflicting_statements"],
  explanation: "Automated matching found a confirmed match. Publishers disagree (Example Vendor: not affected; Third Party: affected). Affected does not confirm exploitability.",
};
const DECIDED_PAIR = {
  canonical_id: "CVE-2099-1001", identity_key: KEY2, component: { identity_key: KEY2, name: "synthlib", version: "1.0.0", purl: "pkg:npm/synthlib@1.0.0" },
  match_class: "probable", match_sources: ["nvd"], statements: [], vex_status: null, conflict: false, effective_status: "affected",
  effective_source: "analyst", review_state: "decided", decision: decision(), review_required: false, review_reasons: [],
  explanation: "Automated matching found a probable match. No applicable VEX statement. The analyst decision is the effective status.",
};
/** An unreviewed, justified not_affected statement: advisory only (M1), never the effective status. */
const AWAITING_PAIR = {
  canonical_id: "CVE-2099-2002", identity_key: KEY, component: { identity_key: KEY, name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20" },
  match_class: "confirmed", match_sources: ["osv"], statements: [pairStatement("88888888-0000-4000-8000-000000000003", "not_affected", "Example Vendor",
  "component_not_present")], vex_status: "not_affected", conflict: false, effective_status: null, effective_source: "none",
  review_state: "awaiting_review", decision: null, review_required: true, review_reasons: ["statement_awaiting_review"],
  explanation: "Automated matching found a confirmed match. Stated VEX status: not affected (advisory until an analyst accepts it). No effective status.",
};
const OVERVIEW = {
  documents: { active: 1, superseded: 1, failed: 1 }, statements_by_status: { not_affected: 2, affected: 1 }, correlation: { resolved: 3, unresolved: 2, ambiguous: 1 },
  components_by_status: { affected: 1, not_affected: 2 }, conflicts: 1, review_required: 4, unreviewed_matches: 7, awaiting_review: 2,
  review_states: { awaiting_review: 2, conflicting: 1, decided: 1 }, recent_documents: [doc()],
  correlation_stale: true, analysis_completed_at: STAMP,
};
const INTEL = {
  canonical_id: CVE, identifiers: { cve: [CVE], ghsa: ["GHSA-35jh-r3h4-6jhm"], osv: [], other: [] },
  sources: [{ source: "osv", source_id: "GHSA-35jh-r3h4-6jhm", status: "active", modified_at: STAMP, max_cvss_score: 9.8 },
            { source: "nvd", source_id: CVE, status: "active", modified_at: STAMP, max_cvss_score: 5.3 }],
  latest_source_import_at: STAMP, catalogue_snapshot_at: STAMP,
  conflicts: [{ code: "severity_disagreement", detail: [5.3, 9.8] }],
};

// ---------------------------------------------------------------- mocked server

interface Server {
  api: MockApi;
  queries: Record<string, URLSearchParams[]>;
  uploads: Array<{ body: string; contentType: string | null; query: URLSearchParams }>;
  posts: Array<{ path: string; body: unknown; query: URLSearchParams }>;
  uploadAnswer: { status: number; json: unknown } | null;
  decisionAnswer: { status: number; json: unknown } | null;
  docs: Array<Record<string, unknown>>;
  external: string[];
  /** Phase 2 completion (asynchronous import): polls answered "processing" before the document completes, and whether it
   *  then fails in the background with validation errors. */
  pending: number;
  backgroundFailure: boolean;
}

const json = (body: unknown, status = 200) => ({ status, json: body });
const q = (route: Route) => new URL(route.request().url()).searchParams;

function handlers(role: Role, s: Server, modules: string[]): Handlers {
  const h: Handlers = {
    ...health,
    "POST /api/v1/auth/refresh": () => json({ detail: "No session" }, 401),
    "GET /api/v1/auth/registration": () => json({ enabled: false }),
    "POST /api/v1/auth/login": () => json({ access_token: fakeAccessToken(), token_type: "bearer", expires_in: 900 }),
    "GET /api/v1/auth/me": () => json(user(role)),
    "GET /api/v1/notifications/count": () => json({ unread: 0 }),
    "GET /api/v1/workers/status": () => json({ status: "healthy", workers: [] }),
    "GET /api/v1/clients": () => json([client]),
    [`GET /api/v1/clients/${CLIENT_ID}/projects`]: () => json([project]),
    [`GET /api/v1/projects/${PROJECT}`]: () => json({ ...project, my_access: role === "viewer" ? "read" : "write" }),
    "GET /api/v1/modules": () => json({ modules: modules.map((key) => ({ key, name: key, description: key, version: "0.1.0" })) }),
  };
  const record = (name: string) => (route: Route) => { (s.queries[name] ??= []).push(q(route)); };
  if (modules.includes("sbom-vulnerabilities")) {
    const analysis = { id: "99999999-0000-4000-8000-000000000001", project_id: PROJECT, status: "completed", requested_at: STAMP, started_at: STAMP,
                       completed_at: STAMP, failed_at: null, error_code: null, active_document_count: 1, latest_document_imported_at: STAMP,
                       catalogue_snapshot_at: STAMP, catalogue_record_count: 10, component_count: 3, identified_component_count: 3,
                       unidentified_component_count: 0, confirmed_match_count: 1, probable_match_count: 1, insufficient_match_count: 0, no_match_count: 1 };
    h[`GET /api/v1/sbom/vulnerabilities/${CVE}`] = () => json({ canonical_id: CVE, analysis, records: [], matches: [] });
    h[`GET /api/v1/sbom/vulnerabilities/${CVE}/findings`] = () => json({ canonical_id: CVE, cve_ids_searched: [CVE], items: [], limit: 50 });
  }
  if (!modules.includes("sbom-vex")) return h;
  h[`GET ${V}/overview`] = (route) => { record("overview")(route); return json(OVERVIEW); };
  h[`GET ${V}/documents`] = (route) => {
    record("documents")(route);
    const term = (q(route).get("q") ?? "").toLowerCase();
    const items = s.docs.filter((d) => !term || String(d.file_name).toLowerCase().includes(term));
    return json({ items, total: items.length, limit: Number(q(route).get("limit") ?? 50), offset: 0 });
  };
  for (const d of [DOC_ID, NEW_DOC_ID, FAILED_DOC_ID]) {
    h[`GET ${V}/documents/${d}`] = () => {
      if (d === NEW_DOC_ID && s.pending > 0) {
        s.pending -= 1;
        return json(detail({ ...(s.docs.find((x) => x.id === d) ?? doc({ id: d })), import_status: "processing", format: null }));
      }
      if (d === NEW_DOC_ID && s.backgroundFailure) {
        return json({ ...doc({ id: d, import_status: "failed", format: null, statement_count: 0 }), error_code: "document_version_exists",
                      validation_errors: [{ code: "document_version_exists", message: "another document has this source id and version", path: null }],
                      validation_warnings: [], correlation: {} });
      }
      const found = s.docs.find((x) => x.id === d) ?? doc({ id: d });
      return json(d === FAILED_DOC_ID ? { ...found, validation_errors: [{ code: "invalid_vulnerability_id", message: "not a vulnerability identifier", path: "statements[0].vulnerability.name" }],
                                          validation_warnings: [], correlation: {} } : detail(found));
    };
  }
  h[`POST ${V}/documents/${DOC_ID}/withdraw`] = (route, body) => {
    s.posts.push({ path: "withdraw", body, query: q(route) });
    s.docs = s.docs.map((x) => x.id === DOC_ID ? { ...x, lifecycle_status: "withdrawn", withdrawn_at: STAMP, withdrawal_reason: (body as { reason: string }).reason } : x);
    return json(detail(s.docs.find((x) => x.id === DOC_ID)!));
  };
  h[`POST ${V}/documents`] = (route) => {
    const req = route.request();
    s.uploads.push({ body: req.postData() ?? "", contentType: req.headers()["content-type"] ?? null, query: q(route) });
    if (s.uploadAnswer) return json(s.uploadAnswer.json, s.uploadAnswer.status);
    // Phase 2 completion: 202 with the QUEUED document; GET .../documents/{id} reports the progress (s.pending).
    const created = doc({ id: NEW_DOC_ID, file_name: q(route).get("file_name"), author: "Uploaded Vendor" });
    s.docs = [created, ...s.docs];
    return json({ ...detail({ ...created, import_status: "queued", format: null }), correlation: {} }, 202);
  };
  h[`GET ${V}/statements`] = (route) => {
    record("statements")(route);
    const p = q(route);
    const items = [statement(), UNRESOLVED].filter((x) => (!p.get("correlation") || x.correlation_status === p.get("correlation"))
                                                      && (!p.get("document_id") || x.document_id === p.get("document_id")));
    return json({ items, total: items.length, limit: Number(p.get("limit") ?? 50), offset: 0 });
  };
  h[`GET ${V}/reconciliation`] = (route) => {
    record("reconciliation")(route);
    const p = q(route);
    const items = [CONFLICT_PAIR, DECIDED_PAIR, AWAITING_PAIR].filter((x) => (p.get("review_required") !== "true" || x.review_required)
                                                                     && (!p.get("review_state") || x.review_state === p.get("review_state")));
    return json({ analysis_id: "99999999-0000-4000-8000-000000000001", analysis_completed_at: STAMP, items, total: items.length,
                  limit: Number(p.get("limit") ?? 50), offset: 0, counts: { pairs: 2, conflicts: 1, review_required: 1, with_statements: 1, decided: 1 } });
  };
  h[`POST ${V}/decisions`] = (route, body) => {
    s.posts.push({ path: "create", body, query: q(route) });
    return s.decisionAnswer ? json(s.decisionAnswer.json, s.decisionAnswer.status)
      : json(decision({ id: "77777777-0000-4000-8000-000000000002", canonical_id: CVE, identity_key: KEY, version: 1, ...(body as object) }), 201);
  };
  h[`PATCH ${V}/decisions/${DECISION_ID}`] = (route, body) => {
    s.posts.push({ path: "update", body, query: q(route) });
    return s.decisionAnswer ? json(s.decisionAnswer.json, s.decisionAnswer.status) : json(decision({ version: 3 }));
  };
  h[`POST ${V}/decisions/${DECISION_ID}/reopen`] = (route, body) => {
    s.posts.push({ path: "reopen", body, query: q(route) });
    return json(decision({ version: 3, state: "reopened" }));
  };
  h[`GET ${V}/decisions/${DECISION_ID}/history`] = () => json({ decision: decision(), events: [
    { version: 1, action: "created", status: "not_affected", justification: "component_not_present", state: "decided", comment: "first look",
      evidence_refs: [], remediation: null, statement_id: null, statement_verdict: null, actor_id: null, created_at: STAMP },
    { version: 2, action: "updated", status: "affected", justification: null, state: "decided", comment: "Reachable from the checkout service",
      evidence_refs: ["TICKET-12"], remediation: "Upgrade to 2.0.1", statement_id: null, statement_verdict: null, actor_id: null, created_at: STAMP },
  ] });
  h[`GET ${V}/vulnerabilities/${CVE}`] = () => json({ canonical_id: CVE, pairs: [CONFLICT_PAIR], statements: [statement()], intelligence: INTEL });
  return h;
}

async function open(p: Page, { role = "analyst", hash = "#/sbom-vex", modules = ["sbom", "sbom-vulnerabilities", "sbom-vex"] }: {
  role?: Role; hash?: string; modules?: string[];
} = {}): Promise<Server> {
  const s: Server = { api: undefined as unknown as MockApi, queries: {}, uploads: [], posts: [], uploadAnswer: null, decisionAnswer: null, pending: 0, backgroundFailure: false,
                      docs: [doc(), doc({ id: FAILED_DOC_ID, file_name: "broken.json", import_status: "failed", format: null, author: null })], external: [] };
  p.on("request", (r) => {
    const url = r.url();
    if (/^https?:/.test(url) && !url.startsWith(APP_ORIGIN) && !url.startsWith(API)) s.external.push(url);
  });
  await p.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* storage blocked */ } }, PROJECT);
  s.api = await mockApi(p, handlers(role, s, modules));
  await p.setViewportSize({ width: 1400, height: 900 });
  await p.goto(`/${hash}`);
  await p.getByLabel(/e-?mail/i).fill(user(role).email);
  await p.locator("#login-password").fill("not-a-real-password");
  await p.getByRole("button", { name: "Sign in" }).click();
  return s;
}

const clean = async (p: Page, s: Server) => {
  expect(s.api.unexpected).toEqual([]);
  expect(s.external).toEqual([]);
  expect(await p.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
};
const tab = (p: Page, name: string) => p.getByRole("tab", { name, exact: true });
const vexCalls = (s: Server) => s.api.calls.filter((c) => c.path.startsWith(V));

// ---------------------------------------------------------------- module gating

test("VEX is hidden and never called while the sbom-vex module is not enabled", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vex", modules: ["sbom", "sbom-vulnerabilities"] });
  await expect(p.getByText(/not enabled/i).first()).toBeVisible();
  await expect(p.getByRole("navigation").first().getByText("VEX", { exact: true })).toHaveCount(0);
  await expandSidebarGroups(p);
  await expect(p.getByRole("navigation").first().getByText("SBOM Vulnerabilities")).toBeVisible();
  expect(vexCalls(s)).toEqual([]);
  await clean(p, s);
});

// ---------------------------------------------------------------- overview

test("the navigation entry opens the overview with counts, the stale notice and the provenance note", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vex?tab=statements" });
  await expect(p.getByRole("table", { name: "VEX statements" })).toBeVisible();
  await expandSidebarGroups(p);
  await p.getByRole("navigation").first().getByText("VEX", { exact: true }).click();
  await expect(tab(p, "Overview")).toHaveAttribute("aria-selected", "true");
  await expect(p.getByRole("main").getByRole("heading", { name: "VEX", exact: true })).toBeVisible();     // the topbar h1 repeats it
  for (const [label, value] of [["Active documents", "1"], ["Awaiting analyst review", "2"], ["Needs review", "4"], ["Conflicts", "1"],
                                ["Undecided matches", "7"], ["Unresolved statements", "3"]]) {
    const card = p.locator("section", { has: p.locator("p").getByText(label, { exact: true }) }).filter({ hasNot: p.locator("section") });
    await expect(card).toContainText(value);
  }
  await expect(p.getByText(/SBOM documents were imported after some VEX documents were correlated/)).toBeVisible();
  await expect(p.getByTestId("vex-provenance").first()).toContainText("Provenance unverified");
  await expect(p.getByText(/not a statement of exploitability/).first()).toBeVisible();
  expect(Object.fromEntries(s.queries.overview![0])).toEqual({ project_id: PROJECT });
  // A summary card opens the review tab filtered to what needs review.
  await p.locator("section", { has: p.locator("p").getByText("Needs review", { exact: true }) }).click();
  await expect(tab(p, "Review")).toHaveAttribute("aria-selected", "true");
  await expect.poll(() => s.queries.reconciliation?.at(-1)?.get("review_required")).toBe("true");
  await expect(p).toHaveURL(/#\/sbom-vex\?project_id=.*tab=review.*review=required/);
  await clean(p, s);
});

// ---------------------------------------------------------------- upload

test("an analyst uploads a VEX file as-is and lands on its document", async ({ page: p }) => {
  const s = await open(p);
  await p.getByRole("button", { name: "Upload VEX" }).click();
  const dialog = p.getByRole("dialog", { name: "Upload a VEX document" });
  const content = JSON.stringify({ "@context": "https://openvex.dev/ns/v0.2.0", statements: [] });
  await dialog.getByLabel("VEX file").setInputFiles({ name: "new-vex.json", mimeType: "application/json", buffer: Buffer.from(content) });
  await dialog.getByRole("button", { name: "Upload and validate" }).click();
  await expect.poll(() => s.uploads.length).toBe(1);
  expect(s.uploads[0].body).toBe(content);                                     // the file itself: not multipart, not re-encoded
  expect(s.uploads[0].contentType).toBe("application/json");
  expect(Object.fromEntries(s.uploads[0].query)).toEqual({ project_id: PROJECT, file_name: "new-vex.json" });
  const docDialog = p.getByRole("dialog", { name: "new-vex.json" });
  await expect(docDialog).toBeVisible();
  await expect(docDialog).toContainText("Matched to a component");
  await expect(docDialog).toContainText("no_analysis_state");
  await expect(p).toHaveURL(new RegExp(`tab=documents.*document=${NEW_DOC_ID}`));
  await clean(p, s);
});

test("a rejected upload shows fixed messages and the recorded errors; nothing is applied", async ({ page: p }) => {
  const s = await open(p);
  s.uploadAnswer = { status: 422, json: { detail: { code: "unsupported_format", document_id: FAILED_DOC_ID, validation_status: "unsupported",
                                                     errors: [{ code: "unsupported_format", message: "XML is not supported", path: null }] } } };
  await p.getByRole("button", { name: "Upload VEX" }).click();
  const dialog = p.getByRole("dialog", { name: "Upload a VEX document" });
  await dialog.getByLabel("VEX file").setInputFiles({ name: "bom.xml", mimeType: "application/xml", buffer: Buffer.from("<bom/>") });
  await dialog.getByRole("button", { name: "Upload and validate" }).click();
  await expect(dialog.getByRole("alert")).toContainText("Only JSON CycloneDX VEX (1.4 to 1.6) and OpenVEX 0.2.0 documents are supported.");
  await expect(dialog.getByRole("alert")).toContainText("XML is not supported");
  await dialog.getByRole("button", { name: "Open the rejected document" }).click();
  await expect(p.getByRole("dialog", { name: "broken.json" })).toContainText("Rejected (nothing applied)");
  await expect(p.getByRole("dialog", { name: "broken.json" })).toContainText("invalid_vulnerability_id");
  await clean(p, s);
});

test("files over 5 MiB are refused in the browser without a request", async ({ page: p }) => {
  const s = await open(p);
  await p.getByRole("button", { name: "Upload VEX" }).click();
  const dialog = p.getByRole("dialog", { name: "Upload a VEX document" });
  await dialog.getByLabel("VEX file").setInputFiles({ name: "big.json", mimeType: "application/json", buffer: Buffer.alloc(5 * 1024 * 1024 + 1, 32) });
  await expect(dialog.getByText("The file is larger than 5 MiB.")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Upload and validate" })).toBeDisabled();
  expect(s.uploads).toEqual([]);
  await clean(p, s);
});

// ---------------------------------------------------------------- documents and statements

test("documents list, detail as plain text, and withdrawal behind a confirmation", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vex?tab=documents" });
  const table = p.getByRole("table", { name: "VEX documents" });
  await expect(table.getByRole("row")).toHaveCount(3);
  await expect(table).toContainText("Rejected");
  await table.getByRole("row").filter({ hasText: "vendor-vex.json" }).click();
  const d = p.getByRole("dialog", { name: "vendor-vex.json" });
  await expect(d).toContainText(XSS_AUTHOR);                                        // markup shown as text
  await expect(d).toContainText("Provenance unverified");
  await expect(d).toContainText("The product identifier has no version");          // why the unresolved statement was not applied
  await d.getByRole("button", { name: "Withdraw" }).click();
  const confirm = p.getByRole("alertdialog", { name: "Withdraw this VEX document?" });
  await confirm.getByLabel("Reason (optional)").fill("Vendor retracted it");
  expect(s.posts).toEqual([]);                                                      // nothing sent before confirming
  await confirm.getByRole("button", { name: "Withdraw" }).click();
  await expect.poll(() => s.posts.length).toBe(1);
  expect(s.posts[0]).toMatchObject({ path: "withdraw", body: { reason: "Vendor retracted it" } });
  await expect(d).toContainText("Withdrawn");
  await clean(p, s);
});

test("statements filter by how they were applied, with the reason", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vex?tab=statements" });
  const table = p.getByRole("table", { name: "VEX statements" });
  await expect(table.getByRole("row")).toHaveCount(3);
  await p.getByLabel("Applied").selectOption("unresolved");
  await expect.poll(() => s.queries.statements?.at(-1)?.get("correlation")).toBe("unresolved");
  await expect(table.getByRole("row")).toHaveCount(2);
  await expect(table).toContainText("The product identifier has no version");
  await expect(p).toHaveURL(/tab=statements.*correlation=unresolved/);
  await clean(p, s);
});

// ---------------------------------------------------------------- review and decisions

test("review explains a conflict; an analyst decision is validated, then sent with its fields", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vex?tab=review" });
  const table = p.getByRole("table", { name: "Vulnerability and component review" });
  await expect(table.getByRole("row")).toHaveCount(4);
  await expect(table.getByRole("row").filter({ hasText: CVE })).toContainText("Conflict");
  await expect(p.getByTestId("vex-review-counts")).toContainText("1 need review");
  await table.getByRole("row").filter({ hasText: CVE }).getByText("lodash 4.17.20").click();
  const panel = p.getByRole("dialog", { name: `${CVE} · lodash 4.17.20` });
  await expect(panel.getByTestId("vex-explanation")).toContainText("does not confirm exploitability");
  await expect(panel).toContainText("Publishers disagree about this component.");
  await panel.getByLabel("Status").selectOption("not_affected");
  await panel.getByRole("button", { name: "Record decision" }).click();
  await expect(panel.getByText("Not affected needs a justification or a comment explaining why.")).toBeVisible();
  expect(s.posts).toEqual([]);                                                      // refused in the browser
  // Accept only prefills the form with the statement's own status and justification; nothing is sent yet.
  await panel.getByRole("button", { name: "Accept statement from Example Vendor" }).click();
  expect(s.posts).toEqual([]);
  await expect(panel.getByLabel("Justification")).toHaveValue("vulnerable_code_not_present");
  await panel.getByLabel("Comment").fill("Merge is never called with user input");
  await panel.getByLabel("Evidence").fill("https://example.com/review/1\nTICKET-77");
  await panel.getByRole("button", { name: "Record decision" }).click();
  await expect.poll(() => s.posts.length).toBe(1);
  expect(s.posts[0].body).toEqual({
    canonical_id: CVE, identity_key: KEY, status: "not_affected", justification: "vulnerable_code_not_present",
    comment: "Merge is never called with user input", evidence_refs: ["https://example.com/review/1", "TICKET-77"], remediation: null,
    statement_id: STATEMENT_ID, statement_verdict: "accepted",
  });
  expect(Object.fromEntries(s.posts[0].query)).toEqual({ project_id: PROJECT });
  await clean(p, s);
});

test("changing a decision sends the expected version; a concurrent change is reported with a fixed message", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vex?tab=review" });
  await p.getByRole("table", { name: "Vulnerability and component review" }).getByText("synthlib 1.0.0").click();
  const panel = p.getByRole("dialog", { name: "CVE-2099-1001 · synthlib 1.0.0" });
  await expect(panel).toContainText("Analyst decision v2");
  await expect(panel.getByRole("region", { name: "Decision history" })).toContainText("first look");
  s.decisionAnswer = { status: 409, json: { detail: "decision_changed" } };
  await panel.getByLabel("Status").selectOption("fixed");
  await panel.getByRole("button", { name: "Save changes" }).click();
  await expect(panel.getByRole("alert")).toHaveText("Someone else changed this decision meanwhile. Reload it and try again.");
  expect(s.posts[0]).toMatchObject({ path: "update", body: { status: "fixed", expected_version: 2 } });
  // Reopen asks first and sends the version it saw.
  s.decisionAnswer = null;
  await panel.getByRole("button", { name: "Reopen" }).click();
  await p.getByRole("alertdialog", { name: "Reopen this decision?" }).getByRole("button", { name: "Reopen" }).click();
  await expect.poll(() => s.posts.length).toBe(2);
  expect(s.posts[1]).toMatchObject({ path: "reopen", body: { expected_version: 2, comment: null } });
  await clean(p, s);
});

test("viewers read everything but can never change anything", async ({ page: p }) => {
  const s = await open(p, { role: "viewer", hash: "#/sbom-vex?tab=review" });
  await expect(p.getByRole("table", { name: "Vulnerability and component review" }).getByRole("row")).toHaveCount(4);
  await expect(p.getByRole("button", { name: "Upload VEX" })).toHaveCount(0);
  await p.getByRole("table", { name: "Vulnerability and component review" }).getByRole("row").filter({ hasText: CVE }).getByText("lodash 4.17.20").click();
  const panel = p.getByRole("dialog", { name: `${CVE} · lodash 4.17.20` });
  await expect(panel).toContainText("Only admins and analysts record decisions.");
  await expect(panel.getByRole("button", { name: "Record decision" })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: /Accept statement|Reject statement/ })).toHaveCount(0);
  await p.keyboard.press("Escape");
  await tab(p, "Documents").click();
  await p.getByRole("table", { name: "VEX documents" }).getByRole("row").filter({ hasText: "vendor-vex.json" }).click();
  await expect(p.getByRole("dialog", { name: "vendor-vex.json" })).toContainText("Provenance unverified");
  await expect(p.getByRole("button", { name: "Withdraw" })).toHaveCount(0);
  await expect(p.getByRole("button", { name: "Re-correlate" })).toHaveCount(0);
  expect(s.api.calls.filter((c) => c.method !== "GET" && c.path.startsWith(V))).toEqual([]);
  await clean(p, s);
});

test("an unreviewed not_affected statement stays advisory; rejecting it needs the analyst's own status (M1)", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vex?tab=review&state=awaiting_review" });
  await expect.poll(() => s.queries.reconciliation?.at(-1)?.get("review_state")).toBe("awaiting_review");
  const table = p.getByRole("table", { name: "Vulnerability and component review" });
  const row = table.getByRole("row").filter({ hasText: "CVE-2099-2002" });
  await expect(row).toContainText("Awaiting analyst review");
  await expect(row).toContainText("Not decided");                         // the stated not_affected is not the effective status
  await row.getByText("lodash 4.17.20").click();
  const panel = p.getByRole("dialog", { name: "CVE-2099-2002 · lodash 4.17.20" });
  await expect(panel).toContainText("Imported / unverified");
  await expect(panel).toContainText("Imported VEX statements are advisory until an analyst accepts or rejects them.");
  await panel.getByRole("button", { name: "Reject statement from Example Vendor" }).click();
  await panel.getByRole("button", { name: "Record decision" }).click();
  await expect(panel.getByText("Choose a status.")).toBeVisible();
  expect(s.posts).toEqual([]);
  await panel.getByLabel("Status").selectOption("affected");
  await panel.getByRole("button", { name: "Record decision" }).click();
  await expect.poll(() => s.posts.length).toBe(1);
  expect(s.posts[0].body).toMatchObject({ canonical_id: "CVE-2099-2002", status: "affected", statement_verdict: "rejected",
                                          statement_id: "88888888-0000-4000-8000-000000000003" });
  await clean(p, s);
});

// ---------------------------------------------------------------- vulnerability detail integration

test("the vulnerability detail shows VEX status and catalogue intelligence, and links to the review", async ({ page: p }) => {
  const s = await open(p, { hash: `#/sbom-vulnerabilities/${CVE}` });
  const card = p.getByTestId("vex-vulnerability-card");
  await expect(card).toContainText("lodash 4.17.20");
  await expect(card).toContainText("Conflicting statements");
  await expect(card).toContainText("GHSA-35jh-r3h4-6jhm");
  await expect(card).toContainText("Sources give CVSS base scores that differ by 2.0 or more.");
  await expect(card).toContainText("Provenance unverified");
  await card.getByRole("button", { name: "Review in VEX" }).click();
  await expect(tab(p, "Review")).toHaveAttribute("aria-selected", "true");
  await expect.poll(() => s.queries.reconciliation?.at(-1)?.get("q")).toBe(CVE);
  await clean(p, s);
});

// ---------------------------------------------------------------- asynchronous import and re-import (Phase 2 completion)

test("an upload is processed in the background: progress is shown until the document completes", async ({ page: p }) => {
  const s = await open(p);
  s.pending = 2;
  await p.getByRole("button", { name: "Upload VEX" }).click();
  const dialog = p.getByRole("dialog", { name: "Upload a VEX document" });
  await dialog.getByLabel("VEX file").setInputFiles({ name: "async.json", mimeType: "application/json", buffer: Buffer.from("{}") });
  await dialog.getByRole("button", { name: "Upload and validate" }).click();
  await expect(dialog.getByRole("status")).toContainText("Validating, storing and correlating statements");
  await expect(p.getByRole("dialog", { name: "async.json" })).toBeVisible({ timeout: 20_000 });
  expect(s.pending).toBe(0);
  await clean(p, s);
});

test("a document rejected in the background shows the fixed reason and its recorded errors", async ({ page: p }) => {
  const s = await open(p);
  s.backgroundFailure = true;
  await p.getByRole("button", { name: "Upload VEX" }).click();
  const dialog = p.getByRole("dialog", { name: "Upload a VEX document" });
  await dialog.getByLabel("VEX file").setInputFiles({ name: "v2.json", mimeType: "application/json", buffer: Buffer.from("{}") });
  await dialog.getByRole("button", { name: "Upload and validate" }).click();
  await expect(dialog.getByRole("alert")).toContainText("same identifier and version");
  await expect(dialog.getByRole("alert")).toContainText("another document has this source id and version");
  await clean(p, s);
});

test("withdrawn bytes are re-imported only after an explicit choice", async ({ page: p }) => {
  const s = await open(p);
  s.uploadAnswer = { status: 409, json: { detail: { code: "withdrawn_document", existing_document_id: DOC_ID } } };
  await p.getByRole("button", { name: "Upload VEX" }).click();
  const dialog = p.getByRole("dialog", { name: "Upload a VEX document" });
  await dialog.getByLabel("VEX file").setInputFiles({ name: "again.json", mimeType: "application/json", buffer: Buffer.from("{}") });
  await dialog.getByRole("button", { name: "Upload and validate" }).click();
  await expect(dialog.getByRole("alert")).toContainText("withdrawn");
  expect(Object.fromEntries(s.uploads[0].query)).toEqual({ project_id: PROJECT, file_name: "again.json" });     // no reimport yet
  s.uploadAnswer = null;
  await dialog.getByRole("button", { name: "Re-import as a new document" }).click();
  await expect.poll(() => s.uploads.length).toBe(2);
  expect(Object.fromEntries(s.uploads[1].query)).toEqual({ project_id: PROJECT, file_name: "again.json", reimport: "true" });
  await expect(p.getByRole("dialog", { name: "again.json" })).toBeVisible({ timeout: 20_000 });
  await clean(p, s);
});
