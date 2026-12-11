/**
 * SBOM Vulnerabilities (Phase 2A, checkpoint 2A.4) against a MOCKED API (e2e/fixtures.ts):
 * the dashboard `#/sbom-vulnerabilities`, the detail page `#/sbom-vulnerabilities/<id>`
 * and the Vulnerabilities tab of the component detail `#/sbom-inventory/<key>/vulnerabilities`.
 *
 * The list handler reads the real query parameters and filters, sorts and pages a
 * synthetic dataset shaped exactly like backend/app/modules/sbom_vulnerabilities/schemas.py,
 * using the backend's half-open CVSS bands (repository.SEVERITY_BANDS: low = 0.0 to <4.0,
 * medium 4.0 to <7.0, high 7.0 to <9.0, critical >= 9.0, no score = unscored). Every query is
 * recorded, so the tests assert what the page actually sent. Every test ends by asserting
 * that no unplanned API endpoint was called and that the browser sent no request to any
 * origin other than the dev server and the mocked API.
 *
 * Mocked browser tests: they prove the UI's requests, URL state and rendering, NOT the live
 * backend (PostgreSQL behaviour is covered by tests/test_sbom_vuln_database.py).
 */
import { expect as baseExpect, test, type Page, type Route } from "@playwright/test";
import { API, fakeAccessToken, health, mockApi, type MockApi, expandSidebarGroups } from "./fixtures";

type Handlers = Parameters<typeof mockApi>[1];

// Lazy page chunks can take longer than 5 s to compile on first visit under a full-suite load (as sbom-inventory.spec.ts).
const expect = baseExpect.configure({ timeout: 15_000 });

const APP_ORIGIN = "http://127.0.0.1:4173";
const ORG = "aaaaaaaa-0000-4000-8000-000000000001";
const STAMP = "2026-12-01T10:00:00Z";
const CLIENT_ID = "33333333-0000-4000-8000-000000000001";
const PROJECT = "44444444-0000-4000-8000-000000000001";
const ANALYSIS_ID = "77777777-0000-4000-8000-000000000001";
const NEW_ANALYSIS_ID = "77777777-0000-4000-8000-000000000002";
const VULNS = "/api/v1/sbom/vulnerabilities";
const LATEST = "/api/v1/sbom/vulnerability-analyses/latest";
const START = "/api/v1/sbom/vulnerability-analyses";
const KEY = "ab".repeat(32);                                    // the component behind CVE-2099-0001

type Role = "admin" | "analyst" | "viewer";
const user = (role: Role) => ({
  id: `00000000-0000-4000-8000-0000000000${{ admin: "a1", analyst: "b1", viewer: "c1" }[role]}`, email: `${role}@acme.test`,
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

// ---------------------------------------------------------------- dataset (schemas.py: AnalysisOut, VulnerabilityListItem, ...)

type Band = "critical" | "high" | "medium" | "low" | "unscored";
const BANDS: Array<[Exclude<Band, "unscored">, number, number | null]> = [["critical", 9.0, null], ["high", 7.0, 9.0], ["medium", 4.0, 7.0], ["low", 0.0, 4.0]];
const bandOf = (score: number | null): Band =>
  score === null ? "unscored" : BANDS.find(([, lower, upper]) => score >= lower && (upper === null || score < upper))![0];

function analysis(overrides: Record<string, unknown> = {}) {
  return {
    id: ANALYSIS_ID, project_id: PROJECT, status: "completed", requested_at: STAMP, started_at: STAMP, completed_at: "2026-12-01T10:00:05Z",
    failed_at: null, error_code: null, active_document_count: 2, latest_document_imported_at: STAMP, catalogue_snapshot_at: STAMP,
    catalogue_record_count: 612, component_count: 150, identified_component_count: 140, unidentified_component_count: 10,
    confirmed_match_count: 21, probable_match_count: 30, insufficient_match_count: 12, no_match_count: 400, ...overrides,
  };
}
const FRESH = { stale: false, stale_reasons: [], newer_intelligence: false, current_document_count: 2, current_latest_document_imported_at: STAMP,
                current_catalogue_snapshot_at: STAMP, abandoned: false };

interface Item { canonical_id: string; best_match_class: "confirmed" | "probable" | "insufficient_information"; component_count: number;
                 confirmed: number; probable: number; insufficient: number; sources: string[]; max_cvss_score: number | null; summary: string | null }
const SPECIAL: Item[] = [
  { canonical_id: "CVE-2099-0001", best_match_class: "confirmed", component_count: 4, confirmed: 2, probable: 0, insufficient: 2, sources: ["osv"],
    max_cvss_score: 9.8, summary: "Prototype pollution in lodash merge" },
  { canonical_id: "CVE-2099-1001", best_match_class: "probable", component_count: 1, confirmed: 0, probable: 1, insufficient: 0, sources: ["nvd"],
    max_cvss_score: 7.5, summary: "Synthetic NVD issue in synthlib" },
  { canonical_id: "GHSA-2345-6789-cfgh", best_match_class: "confirmed", component_count: 1, confirmed: 1, probable: 0, insufficient: 0, sources: ["osv"],
    max_cvss_score: 5.3, summary: "Medium issue in express" },
  { canonical_id: "CVE-2099-0004", best_match_class: "confirmed", component_count: 1, confirmed: 1, probable: 0, insufficient: 0, sources: ["osv", "nvd"],
    max_cvss_score: 0.0, summary: "Informational issue scored 0.0 by its source" },
  { canonical_id: "CVE-2099-0005", best_match_class: "insufficient_information", component_count: 1, confirmed: 0, probable: 0, insufficient: 1,
    sources: ["osv"], max_cvss_score: 3.9, summary: "Low issue in lodash fp" },
  { canonical_id: "PYSEC-2099-1", best_match_class: "probable", component_count: 2, confirmed: 0, probable: 2, insufficient: 0, sources: ["osv"],
    max_cvss_score: null, summary: "<b>Unscored</b> advisory without a CVSS score" },
];
const FILLER: Item[] = Array.from({ length: 54 }, (_, i) => ({
  canonical_id: `CVE-2099-${String(2000 + i)}`, best_match_class: i % 3 === 0 ? "confirmed" : "probable", component_count: 1 + (i % 3),
  confirmed: i % 3 === 0 ? 1 : 0, probable: i % 3 === 0 ? 0 : 1, insufficient: 0, sources: ["osv"], max_cvss_score: Number((4 + (i % 30) / 10).toFixed(1)),
  summary: `Synthetic issue ${i} in pkg-${i}`,
}));
const DATASET = [...SPECIAL, ...FILLER];                        // 60 vulnerabilities: two pages of 50

const RANK = { confirmed: 0, probable: 1, insufficient_information: 2 } as const;
function listPage(q: URLSearchParams, items: Item[]) {
  const term = (q.get("q") ?? "").toLowerCase();
  let rows = items.filter((v) =>
    (!term || v.canonical_id.toLowerCase().includes(term) || (v.summary ?? "").toLowerCase().includes(term))
    && (!q.get("match_class") || v.best_match_class === q.get("match_class"))
    && (!q.get("source") || v.sources.includes(q.get("source")!))
    && (!q.get("severity") || bandOf(v.max_cvss_score) === q.get("severity")));
  const sort = q.get("sort") ?? "severity";
  rows = [...rows].sort((a, b) =>
    sort === "id" ? a.canonical_id.localeCompare(b.canonical_id)
      : sort === "match" ? RANK[a.best_match_class] - RANK[b.best_match_class] || a.canonical_id.localeCompare(b.canonical_id)
      : sort === "components" ? b.component_count - a.component_count || a.canonical_id.localeCompare(b.canonical_id)
      : (b.max_cvss_score ?? -1) - (a.max_cvss_score ?? -1) || a.canonical_id.localeCompare(b.canonical_id));
  const limit = Number(q.get("limit") ?? 50), offset = Number(q.get("offset") ?? 0);
  return {
    items: rows.slice(offset, offset + limit).map((v) => ({ ...v, severity: bandOf(v.max_cvss_score) })), total: rows.length, limit, offset,
  };
}
const summaryOf = (items: Item[]) => ({
  vulnerabilities: items.length, with_confirmed: items.filter((v) => v.confirmed > 0).length,
  probable_only: items.filter((v) => v.confirmed === 0 && v.probable > 0).length,
  insufficient_only: items.filter((v) => v.confirmed === 0 && v.probable === 0).length, affected_components: 87,
});

const MATCH = {
  identity_key: KEY, source_record_id: "88888888-0000-4000-8000-000000000001", source: "osv", source_id: "GHSA-35jh-r3h4-6jhm",
  canonical_id: "CVE-2099-0001", match_class: "confirmed", matched_identifier: "npm lodash", evaluated_version: "4.17.20", comparator: "semver",
  matched_range: { kind: "range" }, fixed_versions: ["4.17.21"], reasons: ["version_in_range"],
  evidence: { evaluated_version: "4.17.20", identifier: "npm lodash" }, package_name: "lodash", package_name_original: "lodash", ecosystem: "npm",
  purl: "pkg:npm/lodash@4.17.20", cpe: null, summary: "Prototype pollution in lodash merge",
};
const PROBABLE_MATCH = { ...MATCH, source_record_id: "88888888-0000-4000-8000-000000000002", source: "nvd", source_id: "CVE-2099-0001",
                         match_class: "probable", matched_identifier: "a:lodash:lodash", fixed_versions: [],
                         reasons: ["cpe_source_unverified", "version_within_nvd_bounds"] };
const DETAIL = {
  canonical_id: "CVE-2099-0001", analysis: analysis(),
  records: [{
    id: "88888888-0000-4000-8000-000000000001", source: "osv", source_id: "GHSA-35jh-r3h4-6jhm", canonical_id: "CVE-2099-0001", status: "active",
    vuln_status: null, source_identifier: null, schema_version: "1.6.0", published_at: STAMP, modified_at: STAMP, withdrawn_at: null,
    summary: "Prototype pollution in lodash merge", details: "<script>window.__xss = 1</script>Plain-text details.", aliases: ["CVE-2099-0001"],
    severities: [{ kind: "cvss", cvss_version: "3.1", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", base_score: 9.8, base_severity: "CRITICAL",
                   source_label: "nvd@nist.gov", metric_type: "Primary" }],
    references: [{ url: "https://example.org/advisory/1", ref_type: "ADVISORY", source_label: null, tags: [] },
                 { url: "javascript:alert(1)", ref_type: "WEB", source_label: null, tags: [] }],
    affected: [{ ecosystem: "npm", package_name: "lodash", purl: null, cpe_criteria: null,
                 ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }], versions: [], versions_truncated: false, configuration_ref: null }],
  }],
  matches: [MATCH, PROBABLE_MATCH],
};
const finding = (i: number) => ({
  id: `99999999-0000-4000-8000-${String(i).padStart(12, "0")}`, title: `Prototype pollution finding ${i}`, severity: "high", status: "open",
  asset_id: "55555555-0000-4000-8000-000000000001", scanner: "nuclei", cve_ids: ["CVE-2099-0001"], last_seen_at: STAMP,
});
const COMPONENT = {
  identity_key: KEY, name: "lodash", group_name: null, version: "4.17.20", component_type: "library", purl: "pkg:npm/lodash@4.17.20",
  document_count: 1, occurrence_count: 1, licenses: [{ kind: "id", value: "MIT" }], licenses_truncated: false, first_seen_at: STAMP, last_seen_at: STAMP,
  cpe: null, supplier: null, publisher: null, description: null, checksums: [], checksums_truncated: false, other_versions: [],
  other_versions_truncated: false, occurrences: { items: [], total: 0, limit: 50, offset: 0 },
};

// ---------------------------------------------------------------- Phase 2 completion dataset (risk, exploitation, promotion)

const ASSET_ID = "55555555-0000-4000-8000-000000000001";
const PKEY = "cd".repeat(32);
const PAIR_RISK = {
  canonical_id: "CVE-2099-0002", identity_key: PKEY, package_name: "left-pad", version: "1.3.0", ecosystem: "npm", match_class: "probable",
  level: "high", score: null, provisional: true, complete: false, severity_score: 9.8, severity_origin: "calculated", source_score: null,
  calculated_score: 9.8, exploit: "kev", kev: true, epss: null, criticality: "high", exposure: null, criticality_known_worst: null,
  exposure_known_worst: null, effective_vex_status: null, vex_review_state: "no_statement", unknowns: ["asset_exposure"],
  explanation: "CVSS 9.8 (calculated from the CVSS vector). Listed in the CISA Known Exploited Vulnerabilities catalogue (+25; level at least high). Asset exposure unknown (not lowered).",
};
const RISK_DETAIL = {
  canonical_id: "CVE-2099-0002", analysis: analysis(),
  records: [{ ...DETAIL.records[0], id: "88888888-0000-4000-8000-000000000009", source_id: "GHSA-cfgh-2345-jmpq", canonical_id: "CVE-2099-0002",
              details: "Plain details.", severities: [{ kind: "cvss", cvss_version: "3.1", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
              base_score: null, base_severity: null, source_label: null, metric_type: null, calculated_base_score: 9.8, calculation_code: "calculated" }],
              references: [{ url: "https://nvd.nist.gov/vuln/detail/CVE-2099-0002", ref_type: "WEB", source_label: null, tags: [], trusted: true },
                           { url: "https://evil.example/x", ref_type: "WEB", source_label: null, tags: [], trusted: false }] }],
  matches: [{ ...PROBABLE_MATCH, identity_key: PKEY, canonical_id: "CVE-2099-0002", package_name: "left-pad", package_name_original: "left-pad",
              evaluated_version: "1.3.0", purl: "pkg:npm/left-pad@1.3.0" }],
  risk: [PAIR_RISK],
  exploitation: { kev: [{ cve_id: "CVE-2099-0002", vendor_project: "x", product: "left-pad", vulnerability_name: "y", date_added: "2026-11-01",
                          due_date: null, known_ransomware: "unknown" }], epss: [], kev_data_available: true, epss_data_available: false },
};
const LINK = { id: "66666666-0000-4000-8000-000000000001", finding_id: "99999999-0000-4000-8000-000000000777", asset_id: ASSET_ID,
               canonical_id: "CVE-2099-0002", identity_key: PKEY, link_kind: "promoted", match_class: "probable", purl: "pkg:npm/left-pad@1.3.0",
               component_version: "1.3.0", reason: "Bundled and reachable", analysis_id: ANALYSIS_ID, sbom_document_id: null, created_by_id: null,
               created_at: STAMP, finding: null };

// ---------------------------------------------------------------- mocked server

interface Server {
  api: MockApi;
  listQueries: URLSearchParams[];
  posts: number;
  /** What GET .../latest answers next (a queue: each call takes the first entry while more than one remain). */
  latest: Array<Record<string, unknown>>;
  items: Item[];
  listStatus: number;
  startStatus: { status: number; detail: string } | null;
  findings: number;
  external: string[];
  /** Phase 2 completion: bodies of POST .../promote, and what the promote endpoint answers. */
  promotions: unknown[];
  promoteAnswer: { status: number; body: unknown };
}

const json = (body: unknown, status = 200) => ({ status, json: body });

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
  };
  if (modules.length) {
    h["GET /api/v1/modules"] = () => json({ modules: modules.map((key) => ({ key, name: key, description: key, version: "0.1.0" })) });
  }
  if (modules.includes("sbom")) {
    // The Component Inventory page (a starting point for navigation): an empty inventory is enough here.
    h["GET /api/v1/sbom/components"] = (route: Route) => {
      const q = new URL(route.request().url()).searchParams;
      return json({ items: [], total: 0, limit: Number(q.get("limit") ?? 50), offset: 0 });
    };
    h[`GET /api/v1/projects/${PROJECT}/assets`] = () => json([]);
    h["GET /api/v1/sbom/documents"] = (route: Route) =>
      json({ items: [], total: 0, limit: Number(new URL(route.request().url()).searchParams.get("limit") ?? 50), offset: 0 });
  }
  if (!modules.includes("sbom-vulnerabilities")) return h;
  h[`GET ${LATEST}`] = () => json(s.latest.length > 1 ? s.latest.shift() : s.latest[0]);
  // 2026-12-10: the collapsible "Vulnerability intelligence sources" panel reads the catalogue status (no import is offered).
  h["GET /api/v1/sbom/vulnerability-intelligence/status"] = () => json({
    osv: { active: 600, withdrawn: 2, rejected: 0, last_import_at: "2026-12-09T08:00:00Z" },
    nvd: { active: 12, withdrawn: 0, rejected: 0, last_import_at: "2026-12-09T08:30:00Z" },
    total_active: 612, sufficient_for_analysis: true, live_synchronisation: false,
    kev: { active: 0, removed: 0, latest_date_added: null, catalog_version: null, last_import_at: null },
    epss: { scores: 0, score_date: null, model_version: null, last_import_at: null },
    latest_runs: {},
  });
  h[`GET ${VULNS}`] = (route: Route) => {
    const q = new URL(route.request().url()).searchParams;
    s.listQueries.push(q);
    if (s.listStatus !== 200) return json({ detail: "Internal Server Error" }, s.listStatus);
    const current = s.latest[0] as { latest_completed: unknown };
    if (!current.latest_completed) return json({ analysis: null, items: [], total: 0, limit: Number(q.get("limit")), offset: 0, summary: null });
    return json({ analysis: current.latest_completed, ...listPage(q, s.items), summary: summaryOf(s.items) });
  };
  h[`POST ${START}`] = () => {
    s.posts += 1;
    if (s.startStatus) return json({ detail: s.startStatus.detail }, s.startStatus.status);
    return json({ analysis: analysis({ id: NEW_ANALYSIS_ID, status: "queued", started_at: null, completed_at: null }) }, 202);
  };
  h[`GET ${VULNS}/CVE-2099-0001`] = () => json(DETAIL);
  h[`GET ${VULNS}/CVE-2099-0001/findings`] = () =>
    json({ canonical_id: "CVE-2099-0001", cve_ids_searched: ["CVE-2099-0001"], items: Array.from({ length: s.findings }, (_, i) => finding(i + 1)), limit: 50 });
  h[`GET ${VULNS}/CVE-2099-9999`] = () => json({ detail: "Vulnerability not found in this project" }, 404);
  // Phase 2 completion: a vulnerability with contextual risk, exploitation data and a probable match to promote.
  h[`GET ${VULNS}/CVE-2099-0002`] = () => json(RISK_DETAIL);
  h[`GET ${VULNS}/CVE-2099-0002/findings`] = () => json({ canonical_id: "CVE-2099-0002", cve_ids_searched: ["CVE-2099-0002"], items: [], limit: 50 });
  h[`GET ${VULNS}/CVE-2099-0002/promotion`] = (route: Route) => {
    const q = new URL(route.request().url()).searchParams;
    return json({ canonical_id: "CVE-2099-0002", identity_key: q.get("identity_key"), match_class: "probable", promotable: false,
                  requires_confirmation: true, blocked_by_vex: false,
                  candidate_assets: [{ id: ASSET_ID, name: "storefront", target: "shop.example.com", criticality: "high", exposure: null }],
                  links: [], related_findings: [], vex: null, cve_ids: ["CVE-2099-0002"] });
  };
  h[`POST ${VULNS}/CVE-2099-0002/promote`] = (route: Route) => {
    s.promotions.push(route.request().postDataJSON());
    return json(s.promoteAnswer.body, s.promoteAnswer.status);
  };
  h[`GET /api/v1/sbom/components/${KEY}`] = () => json(COMPONENT);
  h[`GET /api/v1/sbom/components/${KEY}/vulnerabilities`] = () => json({
    identity_key: KEY, analysis: analysis(), freshness: FRESH,
    result: { identity_key: KEY, identification_status: "identified", identifier_kind: "purl", ecosystem: "npm", package_name: "lodash",
              package_name_original: "lodash", evaluated_version: "4.17.20", version_source: "purl", purl: "pkg:npm/lodash@4.17.20", cpe: null,
              reason_code: null, confirmed_count: 1, probable_count: 1, insufficient_count: 0, no_match_count: 3 },
    matches: [MATCH, PROBABLE_MATCH],
  });
  return h;
}

const completed = (extra: Record<string, unknown> = {}) =>
  ({ analysis: analysis(), latest_completed: analysis(), freshness: FRESH, catalogue_records: 612, can_analyse: true, ...extra });

async function open(p: Page, { role = "admin", hash = "#/sbom-vulnerabilities", modules = ["sbom", "sbom-vulnerabilities"],
                               latest = [completed()], items = DATASET, listStatus = 200, startStatus = null, findings = 50, listGate = null }: {
  role?: Role; hash?: string; modules?: string[]; latest?: Array<Record<string, unknown>>; items?: Item[]; listStatus?: number;
  startStatus?: { status: number; detail: string } | null; findings?: number;
  /** Hold every list request until this resolves (loading state); the mocked API then answers it. */
  listGate?: Promise<void> | null;
} = {}): Promise<Server> {
  const s: Server = { api: undefined as unknown as MockApi, listQueries: [], posts: 0, latest, items, listStatus, startStatus, findings, external: [],
                      promotions: [], promoteAnswer: { status: 201, body: { created: true, link: LINK } } };
  // Every request the browser sends must go to the dev server or the mocked API; record anything else.
  p.on("request", (r) => {
    const url = r.url();
    if (/^https?:/.test(url) && !url.startsWith(APP_ORIGIN) && !url.startsWith(API)) s.external.push(url);
  });
  await p.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* storage blocked */ } }, PROJECT);
  s.api = await mockApi(p, handlers(role, s, modules));
  if (listGate) {
    // Registered after mockApi, so it is matched first; fallback() hands the request on to mockApi.
    await p.route((url) => url.origin === API && url.pathname === VULNS, async (route) => { await listGate; await route.fallback(); });
  }
  await p.setViewportSize({ width: 1400, height: 900 });
  await p.goto(`/${hash}`);
  await p.getByLabel(/e-?mail/i).fill(user(role).email);
  await p.locator("#login-password").fill("not-a-real-password");
  await p.getByRole("button", { name: "Sign in" }).click();
  return s;
}

const table = (p: Page) => p.getByRole("table", { name: "Project vulnerabilities" });
const row = (p: Page, id: string) => table(p).getByRole("row").filter({ hasText: id });
const lastQuery = (s: Server) => Object.fromEntries(s.listQueries[s.listQueries.length - 1] ?? new URLSearchParams());
/** No unplanned API endpoint, no request to any other origin. */
const clean = (s: Server) => {
  expect(s.api.unexpected).toEqual([]);
  expect(s.external).toEqual([]);
};

// ---------------------------------------------------------------- dashboard, summary, list, severity

test("the navigation entry opens the dashboard with summary cards and the latest analysis", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-inventory" });
  const nav = p.getByRole("navigation").first();
  await expect(nav.getByText("SBOM Vulnerabilities")).toBeAttached();   // module navigation loaded
  await expandSidebarGroups(p);
  await nav.getByText("SBOM Vulnerabilities").click();
  await expect(p.getByRole("heading", { name: "SBOM Vulnerabilities" })).toBeVisible();
  await expect(p.getByText("Known vulnerabilities matched against this project's SBOM components")).toBeVisible();
  for (const [label, value] of [["Vulnerabilities", "60"], ["With a confirmed match", String(summaryOf(DATASET).with_confirmed)],
                                ["Probable only", String(summaryOf(DATASET).probable_only)], ["Affected components", "87"]]) {
    // The summary card is the innermost <section> (ui/Card) whose label PARAGRAPH matches: neither the navigation's
    // "Vulnerabilities" button nor the "Sort by" option "Affected components" is a <p>.
    const card = p.locator("section", { has: p.locator("p").getByText(label, { exact: true }) }).filter({ hasNot: p.locator("section") });
    await expect(card).toHaveCount(1);
    await expect(card).toContainText(value);
  }
  await expect(p.getByText("Insufficient information only", { exact: true })).toBeVisible();
  await expect(p.getByText(/150 components \(10 unidentified\) · catalogue of 612 records/)).toBeVisible();
  await expect(table(p).getByRole("row")).toHaveCount(51);                              // header + 50 rows
  await expect(p.getByText("Showing 1–50 of 60 vulnerabilities")).toBeVisible();
  expect(lastQuery(s)).toMatchObject({ project_id: PROJECT, sort: "severity", limit: "50", offset: "0" });
  clean(s);
});

test("each row shows the source-supplied severity, score, best match and sources; unscored stays unscored", async ({ page: p }) => {
  const s = await open(p, { items: SPECIAL });                                           // one page with every band
  await expect(table(p).getByRole("row")).toHaveCount(SPECIAL.length + 1);
  await expect(row(p, "CVE-2099-0001")).toContainText("Critical");
  await expect(row(p, "CVE-2099-0001")).toContainText("9.8");
  await expect(row(p, "CVE-2099-0001")).toContainText("Confirmed");
  await expect(row(p, "CVE-2099-1001")).toContainText("High");
  await expect(row(p, "CVE-2099-1001")).toContainText("Probable");
  await expect(row(p, "CVE-2099-1001")).toContainText("NVD");
  await expect(row(p, "GHSA-2345-6789-cfgh")).toContainText("Medium");
  await expect(row(p, "CVE-2099-0005")).toContainText("Low");
  await expect(row(p, "CVE-2099-0005")).toContainText("Insufficient info");
  await expect(row(p, "PYSEC-2099-1")).toContainText("Not scored");
  await expect(row(p, "PYSEC-2099-1")).toContainText("<b>Unscored</b> advisory");             // source text rendered as text
  // Severity distribution of the page: every band the backend reported is visible.
  for (const label of ["Critical", "High", "Medium", "Low"]) await expect(table(p).getByText(label, { exact: true }).first()).toBeVisible();
  clean(s);
});

test("CVSS 0.0 is shown as Low with its score and is returned by the Low filter", async ({ page: p }) => {
  const s = await open(p);
  await expect(table(p).getByRole("row")).toHaveCount(51);
  await p.getByLabel("Severity").selectOption("low");
  await expect.poll(() => lastQuery(s).severity).toBe("low");
  await expect(table(p).getByRole("row")).toHaveCount(3);                               // header + CVE-2099-0004 (0.0) + CVE-2099-0005 (3.9)
  await expect(row(p, "CVE-2099-0004")).toContainText("Low");
  await expect(row(p, "CVE-2099-0004")).toContainText("0.0");                           // a 0.0 score is shown, not hidden as "no score"
  await expect(row(p, "CVE-2099-0004")).not.toContainText("Not scored");
  await expect(row(p, "CVE-2099-0005")).toContainText("3.9");
  await p.getByLabel("Severity").selectOption("unscored");
  await expect.poll(() => lastQuery(s).severity).toBe("unscored");
  await expect(row(p, "CVE-2099-0004")).toHaveCount(0);                                // 0.0 is never "unscored"
  clean(s);
});

for (const [band, label, expected] of [
  ["critical", "Critical", ["CVE-2099-0001"]], ["high", "High", ["CVE-2099-1001"]],
  ["low", "Low", ["CVE-2099-0004", "CVE-2099-0005"]], ["unscored", "Not scored", ["PYSEC-2099-1"]],
] as const) {
  test(`the ${label} severity filter reaches the API and lists only that band`, async ({ page: p }) => {
    const s = await open(p);
    await expect(table(p).getByRole("row")).toHaveCount(51);
    await p.getByLabel("Severity").selectOption(band);
    await expect.poll(() => lastQuery(s)).toMatchObject({ severity: band, offset: "0" });
    await expect(table(p).getByRole("row")).toHaveCount(expected.length + 1);
    for (const id of expected) await expect(row(p, id)).toContainText(label);
    expect(new URL(p.url()).hash).toContain(`severity=${band}`);
    clean(s);
  });
}

test("the Medium severity filter lists only medium scores (4.0 to below 7.0)", async ({ page: p }) => {
  const s = await open(p);
  await p.getByLabel("Severity").selectOption("medium");
  await expect.poll(() => lastQuery(s).severity).toBe("medium");
  const expected = DATASET.filter((v) => bandOf(v.max_cvss_score) === "medium").length;
  await expect(p.getByText(`Showing 1–${Math.min(expected, 50)} of ${expected} vulnerabilities`)).toBeVisible();
  for (const label of ["Critical", "High", "Not scored"]) await expect(table(p).getByText(label, { exact: true })).toHaveCount(0);
  clean(s);
});

// ---------------------------------------------------------------- search, pagination, URL state

test("search is debounced, literal, kept in the URL and resets the page", async ({ page: p }) => {
  const s = await open(p);
  await p.getByRole("button", { name: "Next page" }).click();
  await expect(p.getByText("Showing 51–60 of 60 vulnerabilities")).toBeVisible();
  await p.getByRole("searchbox", { name: "Search" }).fill("lodash");
  await expect.poll(() => lastQuery(s)).toMatchObject({ q: "lodash", offset: "0" });
  await expect(table(p).getByRole("row")).toHaveCount(3);                               // CVE-2099-0001 + CVE-2099-0005
  await expect(row(p, "CVE-2099-0001")).toBeVisible();
  expect(new URL(p.url()).hash).toContain("q=lodash");
  expect(s.listQueries.filter((q) => (q.get("q") ?? "").length > 0 && q.get("q") !== "lodash")).toEqual([]);   // no per-keystroke requests
  await p.getByRole("button", { name: "Clear filters" }).click();
  await expect(table(p).getByRole("row")).toHaveCount(51);
  clean(s);
});

test("pagination is server-side: 50 per page, next and previous", async ({ page: p }) => {
  const s = await open(p);
  await expect(p.getByText("Showing 1–50 of 60 vulnerabilities")).toBeVisible();
  await p.getByRole("button", { name: "Next page" }).click();
  await expect.poll(() => lastQuery(s).offset).toBe("50");
  await expect(table(p).getByRole("row")).toHaveCount(11);                              // header + 10
  await expect(p.getByText("Showing 51–60 of 60 vulnerabilities")).toBeVisible();
  expect(new URL(p.url()).hash).toContain("offset=50");
  await p.getByRole("button", { name: "Previous page" }).click();
  await expect.poll(() => lastQuery(s).offset).toBe("0");
  clean(s);
});

// ---------------------------------------------------------------- detail page, related findings, component tab

test("a row opens the detail: records, aliases, plain-text source text, safe references, matches", async ({ page: p }) => {
  const s = await open(p);
  await row(p, "CVE-2099-0001").click();
  await expect(p.getByRole("heading", { name: "CVE-2099-0001" })).toBeVisible();
  expect(new URL(p.url()).hash).toMatch(/^#\/sbom-vulnerabilities\/CVE-2099-0001/);
  await expect(p.getByText("Also known as: GHSA-35jh-r3h4-6jhm")).toBeVisible();
  await expect(p.getByText("<script>window.__xss = 1</script>Plain-text details.")).toBeVisible();   // shown as text, never executed
  expect(await p.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  await expect(p.getByText("OSV record")).toBeVisible();
  await expect(p.getByText("9.8", { exact: true })).toBeVisible();
  const link = p.getByRole("link", { name: "https://example.org/advisory/1" });
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("rel", "noopener noreferrer");
  await expect(p.getByRole("link", { name: /javascript:/ })).toHaveCount(0);           // only http(s) references are links
  const matches = p.getByRole("list", { name: "Matched components" });
  await expect(matches.getByText("Confirmed match")).toBeVisible();
  await expect(matches.getByText("Probable match — needs review")).toBeVisible();
  await expect(matches.getByText("Fixed in (OSV):")).toHaveCount(1);                   // fixed versions only from OSV
  await expect(matches.getByText("4.17.21")).toBeVisible();
  await p.getByRole("button", { name: "Back to SBOM Vulnerabilities" }).click();
  await expect(table(p)).toBeVisible();
  clean(s);
});

test("related findings are listed read-only and the 50-finding cap is stated", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vulnerabilities/CVE-2099-0001", findings: 50 });   // the backend's cap (MAX_RELATED_FINDINGS)
  const related = p.getByRole("table", { name: "Related findings" });
  await expect(related.getByRole("row")).toHaveCount(51);                              // header + 50
  await expect(related.getByText("Prototype pollution finding 1", { exact: true })).toBeVisible();
  await expect(p.getByText("Showing the first 50 findings.")).toBeVisible();
  expect(s.api.calls.filter((c) => c.path.includes("/findings") && c.method !== "GET")).toEqual([]);
  clean(s);
});

test("no related findings shows the CVE that was searched", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vulnerabilities/CVE-2099-0001", findings: 0 });
  await expect(p.getByText("No related findings")).toBeVisible();
  await expect(p.getByText("No finding of this project names CVE-2099-0001.")).toBeVisible();
  clean(s);
});

test("a vulnerability that did not match in this project shows not found", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vulnerabilities/CVE-2099-9999" });
  await expect(p.getByText("Not found in this project")).toBeVisible();
  clean(s);
});

test("the component's Vulnerabilities tab shows its identification and matches", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vulnerabilities/CVE-2099-0001" });
  await p.getByRole("list", { name: "Matched components" }).getByRole("button", { name: "Open component" }).first().click();
  await expect(p.getByRole("tab", { name: "Vulnerabilities" })).toHaveAttribute("aria-selected", "true");
  expect(new URL(p.url()).hash).toBe(`#/sbom-inventory/${KEY}/vulnerabilities`);
  await expect(p.getByText("Latest completed analysis")).toBeVisible();
  await expect(p.getByText("Identified (PURL)")).toBeVisible();
  const list = p.getByRole("list", { name: "Vulnerability matches" });
  await expect(list.locator(":scope > li")).toHaveCount(2);                            // the matches, not their nested reason chips
  await expect(list.getByText("Confirmed match")).toBeVisible();
  await expect(list.getByText("CPE from the SBOM (unverified)")).toBeVisible();      // reason codes have readable labels
  await list.getByRole("button", { name: "Open vulnerability CVE-2099-0001" }).first().click();
  await expect(p.getByRole("heading", { name: "CVE-2099-0001" })).toBeVisible();
  clean(s);
});

// ---------------------------------------------------------------- analysis lifecycle

test("Run analysis: confirm, queued, running, then completed results", async ({ page: p }) => {
  test.setTimeout(60_000);                                                               // the page polls every 5 s
  const queued = analysis({ id: NEW_ANALYSIS_ID, status: "queued", started_at: null, completed_at: null });
  const running = analysis({ id: NEW_ANALYSIS_ID, status: "running", completed_at: null });
  const done = analysis({ id: NEW_ANALYSIS_ID, completed_at: "2026-12-01T11:00:00Z", component_count: 151 });
  const s = await open(p, { latest: [completed()] });
  await expect(table(p).getByRole("row")).toHaveCount(51);
  s.latest = [completed({ analysis: queued }), completed({ analysis: running }), { ...completed(), analysis: done, latest_completed: done }];
  await p.getByRole("button", { name: "Run analysis" }).click();
  const dialog = p.getByRole("alertdialog");
  await expect(dialog.getByText("Run vulnerability analysis?")).toBeVisible();
  await expect(dialog.getByText(/does not create or change findings/)).toBeVisible();
  await dialog.getByRole("button", { name: "Run analysis" }).click();
  await expect.poll(() => s.posts).toBe(1);
  await expect(p.getByText("An analysis is queued. This page updates when it finishes.")).toBeVisible();
  await expect(p.getByRole("button", { name: "Analysis running…" })).toBeDisabled();
  await expect(p.getByText("An analysis is running. This page updates when it finishes.")).toBeVisible({ timeout: 20_000 });
  await expect(p.getByText(/151 components/)).toBeVisible({ timeout: 20_000 });
  await expect(p.getByRole("button", { name: "Run analysis" })).toBeEnabled();
  expect(s.api.calls.filter((c) => c.method === "POST" && c.path === START).length).toBe(1);
  clean(s);
});

test("a failed analysis is reported with a fixed message while the last completed results stay visible", async ({ page: p }) => {
  const failed = analysis({ id: NEW_ANALYSIS_ID, status: "failed", completed_at: null, failed_at: STAMP, error_code: "analysis_failed" });
  const s = await open(p, { latest: [completed({ analysis: failed })] });
  await expect(p.getByText(/The latest analysis failed: The analysis failed\. Try again/)).toBeVisible();
  await expect(p.getByText(/Results below are from the last completed analysis/)).toBeVisible();
  await expect(table(p).getByRole("row")).toHaveCount(51);
  clean(s);
});

test("a refused start shows the fixed message for its code, never server text", async ({ page: p }) => {
  const s = await open(p, { startStatus: { status: 409, detail: "analysis_already_running" } });
  await p.getByRole("button", { name: "Run analysis" }).click();
  await p.getByRole("alertdialog").getByRole("button", { name: "Run analysis" }).click();
  await expect(p.getByRole("alert").filter({ hasText: "An analysis for this project is already queued or running." })).toBeVisible();
  await expect(p.getByText("analysis_already_running")).toHaveCount(0);
  clean(s);
});

test("stale documents and newer intelligence are warned about", async ({ page: p }) => {
  const s = await open(p, { latest: [completed({ freshness: { ...FRESH, stale: true, stale_reasons: ["new_document_imported"], newer_intelligence: true } })] });
  await expect(p.getByText("The SBOM documents changed after this analysis. Run a new analysis to include them.")).toBeVisible();
  await expect(p.getByText("Vulnerability intelligence was imported after this analysis. Run a new analysis to use it.")).toBeVisible();
  clean(s);
});

// ---------------------------------------------------------------- roles

test("a viewer reads the results but is never offered Run analysis", async ({ page: p }) => {
  const s = await open(p, { role: "viewer" });
  await expect(table(p).getByRole("row")).toHaveCount(51);
  await expect(p.getByRole("button", { name: "Refresh" })).toBeVisible();
  await expect(p.getByRole("button", { name: "Run analysis" })).toHaveCount(0);
  await expect(p.getByRole("button", { name: /Analysis running/ })).toHaveCount(0);
  expect(s.posts).toBe(0);
  clean(s);
});

test("an analyst is offered Run analysis", async ({ page: p }) => {
  const s = await open(p, { role: "analyst" });
  await expect(p.getByRole("button", { name: "Run analysis" })).toBeEnabled();
  clean(s);
});

// ---------------------------------------------------------------- loading, empty and error states

test("the list shows a loading state until the API answers", async ({ page: p }) => {
  let release: () => void = () => {};
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const s = await open(p, { listGate: gate });
  await expect(p.getByText("Loading vulnerabilities…")).toBeVisible();
  release();
  await expect(table(p).getByRole("row")).toHaveCount(51);
  clean(s);
});

test("no completed analysis: an empty state invites admins and analysts to run one", async ({ page: p }) => {
  const s = await open(p, { latest: [{ analysis: null, latest_completed: null, freshness: null, catalogue_records: 612, can_analyse: true }] });
  await expect(p.getByText("No completed analysis")).toBeVisible();
  await expect(p.getByText("Run an analysis to match this project's SBOM components against imported vulnerability data.")).toBeVisible();
  await expect(p.getByRole("button", { name: "Run analysis" })).toBeEnabled();
  clean(s);
});

test("a completed analysis without matches and an empty catalogue are explained", async ({ page: p }) => {
  const s = await open(p, { items: [], latest: [completed({ catalogue_records: 0, can_analyse: false })] });
  await expect(p.getByText("No vulnerabilities matched")).toBeVisible();
  await expect(p.getByText(/No vulnerability intelligence has been imported yet/)).toBeVisible();
  await expect(p.getByRole("button", { name: "Run analysis" })).toBeDisabled();
  clean(s);
});

test("an API error shows the error state and Retry recovers", async ({ page: p }) => {
  const s = await open(p, { listStatus: 500 });
  await expect(p.getByRole("alert").filter({ hasText: "Something went wrong" })).toBeVisible();
  s.listStatus = 200;
  await p.getByRole("button", { name: "Retry" }).click();
  await expect(table(p).getByRole("row")).toHaveCount(51);
  clean(s);
});

// ---------------------------------------------------------------- module disabled

test("with the vulnerability module disabled there is no navigation entry and the page says so", async ({ page: p }) => {
  const s = await open(p, { modules: ["sbom"], hash: "#/sbom-inventory" });
  const nav = p.getByRole("navigation").first();
  await expect(nav.getByText("Component Inventory")).toBeAttached();    // module navigation loaded
  await expandSidebarGroups(p);
  await expect(nav.getByText("Component Inventory")).toBeVisible();
  await expect(nav.getByText("SBOM Vulnerabilities")).toHaveCount(0);
  await p.evaluate(() => { window.location.hash = "#/sbom-vulnerabilities"; });
  await expect(p.getByText("This module is not enabled")).toBeVisible();               // components/modules/ModuleNotEnabled.tsx
  // The top bar always shows the route title (level 1); the page's own heading (level 2) must not render.
  await expect(p.getByRole("heading", { name: "SBOM Vulnerabilities", level: 2 })).toHaveCount(0);
  expect(s.api.calls.filter((c) => c.path.includes("vulnerab"))).toEqual([]);         // no vulnerability endpoint was called
  clean(s);
});

// ---------------------------------------------------------------- Phase 2 completion: risk, prioritisation, VEX filter, promotion

test("risk, exploitation and VEX filters and the risk sort reach the API and the URL", async ({ page: p }) => {
  const items = DATASET.map((v, i) => (i === 0 ? { ...v, risk: { level: "critical", score: null, provisional: true },
                                                    exploit: { kev: true, epss: null }, findings: { linked: 1, open: 1 } } : v));
  const s = await open(p, { items: items as Item[], modules: ["sbom", "sbom-vulnerabilities", "sbom-vex"] });
  await expect(row(p, "CVE-2099-0001")).toContainText("Critical (provisional)");
  await expect(row(p, "CVE-2099-0001")).toContainText("Known exploited (KEV)");
  await p.getByLabel("Contextual risk", { exact: true }).selectOption("critical");
  await p.getByLabel("Exploitation", { exact: true }).selectOption("kev");
  await p.getByLabel("VEX status", { exact: true }).selectOption("stale");
  await p.getByLabel("Sort by", { exact: true }).selectOption("risk");
  await expect.poll(() => lastQuery(s)).toMatchObject({ risk_level: "critical", exploited: "kev", vex_state: "stale", sort: "risk" });
  await expect(p).toHaveURL(/risk=critical/);
  await expect(p).toHaveURL(/exploited=kev/);
  await expect(p).toHaveURL(/vex=stale/);
  clean(s);
});

test("the VEX status filter is offered only while the VEX module is enabled", async ({ page: p }) => {
  const s = await open(p);
  await expect(table(p)).toBeVisible();
  await expect(p.getByLabel("VEX status", { exact: true })).toHaveCount(0);
  await expect(p.getByLabel("Contextual risk", { exact: true })).toBeVisible();
  expect(s.listQueries.every((q) => !q.has("vex_state"))).toBe(true);
  clean(s);
});

test("the detail explains the contextual risk, shows calculated scores separately and links only trusted references", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-vulnerabilities/CVE-2099-0002" });
  await expect(p.getByRole("heading", { name: "CVE-2099-0002" })).toBeVisible();
  const risk = p.getByRole("list", { name: "Contextual risk by component" });
  await expect(risk).toContainText("High (provisional)");
  await expect(risk).toContainText("9.8 (calculated from vector)");
  await expect(risk).toContainText("Listed in CISA KEV");
  await expect(risk).toContainText("asset exposure");
  await expect(p.getByText("calculated from the vector: 9.8")).toBeVisible();
  await expect(p.getByText(/in the CISA Known Exploited Vulnerabilities catalogue/).first()).toBeVisible();
  await expect(p.getByRole("link", { name: "https://nvd.nist.gov/vuln/detail/CVE-2099-0002" })).toBeVisible();
  await expect(p.getByRole("link", { name: "https://evil.example/x" })).toHaveCount(0);
  await expect(p.getByText("https://evil.example/x")).toBeVisible();
  clean(s);
});

test("an analyst promotes a probable match only with an explicit confirmation and a reason", async ({ page: p }) => {
  const s = await open(p, { role: "analyst", hash: "#/sbom-vulnerabilities/CVE-2099-0002" });
  await p.getByText("Finding Management · left-pad 1.3.0").click();
  const promote = p.getByRole("button", { name: "Promote to finding" });
  await expect(promote).toBeDisabled();
  await p.getByLabel(/I reviewed it and confirm/).check();
  await p.getByLabel("Reason (required)").fill("short");
  await expect(promote).toBeDisabled();
  await p.getByLabel("Reason (required)").fill("Bundled and reachable from the checkout");
  await promote.click();
  await expect(p.getByText("Finding created in Finding Management.")).toBeVisible();
  expect(s.promotions).toEqual([{ identity_key: PKEY, asset_id: ASSET_ID, reason: "Bundled and reachable from the checkout",
                                   confirm_uncertain: true, allow_related: false }]);
  clean(s);
});

test("a refused promotion shows fixed text, never server text", async ({ page: p }) => {
  const s = await open(p, { role: "analyst", hash: "#/sbom-vulnerabilities/CVE-2099-0002" });
  s.promoteAnswer = { status: 409, body: { detail: { code: "vex_decision_not_affected", decision_id: "x" } } };
  await p.getByText("Finding Management · left-pad 1.3.0").click();
  await p.getByLabel(/I reviewed it and confirm/).check();
  await p.getByLabel("Reason (required)").fill("Bundled and reachable from the checkout");
  await p.getByRole("button", { name: "Promote to finding" }).click();
  await expect(p.getByRole("alert").filter({ hasText: "An analyst decided this component is not affected" })).toBeVisible();
  clean(s);
});

test("a viewer sees the eligibility but no promotion action", async ({ page: p }) => {
  const s = await open(p, { role: "viewer", hash: "#/sbom-vulnerabilities/CVE-2099-0002" });
  await p.getByText("Finding Management · left-pad 1.3.0").click();
  await expect(p.getByText("Analysts and admins can promote this match to Finding Management.")).toBeVisible();
  await expect(p.getByRole("button", { name: "Promote to finding" })).toHaveCount(0);
  expect(s.promotions).toEqual([]);
  clean(s);
});

// ---------------------------------------------------------------- intelligence sources panel (2026-12-10)

test("the intelligence sources panel lists OSV, NVD, CISA KEV and FIRST EPSS read-only, with no import action", async ({ page: p }) => {
  const s = await open(p);
  const summary = p.locator("summary", { hasText: "Vulnerability intelligence sources" });
  await expect(p.getByText("· 612 advisories available for matching")).toBeVisible();
  await summary.click();
  const sources = p.getByRole("table", { name: "Vulnerability intelligence sources" });
  await expect(sources).toBeVisible();
  for (const label of ["OSV", "NVD", "KEV", "EPSS"]) await expect(sources.getByRole("rowheader", { name: new RegExp(label) })).toBeVisible();
  await expect(sources.getByText("Never").first()).toBeVisible();   // KEV and EPSS never imported
  await expect(p.getByRole("button", { name: /import/i })).toHaveCount(0);
  clean(s);
});
