/**
 * Component Inventory page (checkpoint 5C.3), component detail page (5C.4)
 * and its Dependencies / Dependents tabs (5C.5) against a MOCKED API
 * (e2e/fixtures.ts).
 *
 * The inventory, assets and SBOM-document handlers read the real query
 * parameters, filter and page a synthetic dataset shaped exactly like
 * backend/app/modules/sbom/schemas.py, and record every query, so the tests
 * assert what the page actually sent. Every test ends by asserting that no
 * unplanned endpoint was called (mockApi answers those with 404 and records
 * them).
 *
 * Mocked browser tests: they prove the UI's requests, URL state and
 * rendering, NOT the live backend (that is the separate real-integration
 * checkpoint).
 */
import { expect as baseExpect, test, type Page, type Route } from "@playwright/test";
import { API, fakeAccessToken, health, mockApi, type MockApi, expandSidebarGroups } from "./fixtures";

type Handlers = Parameters<typeof mockApi>[1];

// The inventory and detail screens are lazy chunks: under a full-suite load the Vite dev server can take more than
// the default 5 s to compile one on first visit ("Loading page…"). Allow 15 s; real failures still fail.
const expect = baseExpect.configure({ timeout: 15_000 });

const ORG = "aaaaaaaa-0000-4000-8000-000000000001";
const STAMP = "2026-11-27T10:00:00Z";
const CLIENT_ID = "33333333-0000-4000-8000-000000000001";
const P1 = "44444444-0000-4000-8000-000000000001";
const P2 = "44444444-0000-4000-8000-000000000002";
const P_EMPTY = "44444444-0000-4000-8000-000000000003";
const INVENTORY = "/api/v1/sbom/components";
const hex = (n: number) => n.toString(16).padStart(64, "0");
const CORS = {
  "access-control-allow-origin": "http://127.0.0.1:4173", "access-control-allow-credentials": "true",
  "access-control-allow-headers": "authorization, content-type, x-vapt360-request", "access-control-allow-methods": "GET, OPTIONS",
};
const uuid = (prefix: string, n: number) => `${prefix}-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;

const user = (role: "admin" | "viewer") => ({
  id: `00000000-0000-4000-8000-0000000000${role === "admin" ? "a1" : "c1"}`, email: `${role}@acme.test`, full_name: `Acme ${role}`, role,
  is_active: true, organization_id: ORG, created_at: STAMP,
});
const client = {
  id: CLIENT_ID, name: "Acme Retail", industry: null, contact_name: null, contact_email: null, notes: null, website: null, phone: null,
  country: null, city: null, description: null, status: "active", created_by_id: null, created_at: STAMP, updated_at: STAMP,
};
const projectRow = (id: string, name: string) => ({
  id, client_id: CLIENT_ID, name, code: null, project_type: null, priority: "high", description: null, status: "active",
  start_date: null, end_date: null, created_by_id: null, created_at: STAMP, updated_at: STAMP,
});
const PROJECTS = [projectRow(P1, "Storefront VAPT"), projectRow(P2, "Payments API"), projectRow(P_EMPTY, "Empty Project")];

// ---------------------------------------------------------------- dataset

interface Row { item: Record<string, unknown>; assets: string[]; documents: string[] }
const assetsOf = (project: string, count: number) => Array.from({ length: count }, (_, i) => ({
  id: uuid(project === P1 ? "55555555" : "66666666", i + 1), project_id: project, name: `asset-${String(i + 1).padStart(3, "0")}`,
  asset_type: "web_application", target: `https://a${i + 1}.example.test`, description: null, attributes: {}, is_in_scope: true,
  created_at: STAMP, updated_at: STAMP,
}));
const ASSETS: Record<string, ReturnType<typeof assetsOf>> = { [P1]: assetsOf(P1, 450), [P2]: assetsOf(P2, 3), [P_EMPTY]: [] };
const documentsOf = (project: string, count: number) => Array.from({ length: count }, (_, i) => ({
  id: uuid(project === P1 ? "dddddddd" : "eeeeeeee", i + 1), project_id: project, asset_id: null, file_name: `bom-${i + 1}.cdx.json`,
  media_type: "application/json", file_size: 100, document_sha256: "ab".repeat(32), original_format: "cyclonedx", serialization: "json",
  specification_version: "1.6", document_name: `bom-${i + 1}`, import_status: "completed", validation_status: "valid", component_count: 40,
  dependency_count: 10, imported_by_id: null, imported_at: STAMP, archived_at: null,
}));
const DOCUMENTS: Record<string, ReturnType<typeof documentsOf>> = { [P1]: documentsOf(P1, 3), [P2]: documentsOf(P2, 2), [P_EMPTY]: [] };
const TYPES = ["library", "framework", "application"];

function rowsFor(project: string): Row[] {
  if (project === P_EMPTY) return [];
  const count = project === P1 ? 120 : 7;
  return Array.from({ length: count }, (_, i) => {
    const special = project === P1 && i === 5;
    const name = project === P2 ? `payments-lib-${i}` : i < 4 ? `lodash-${["core", "fp", "es", "merge"][i]}` : special ? "100%_done" : `pkg-${String(i).padStart(3, "0")}`;
    return {
      item: {
        identity_key: hex(project === P1 ? i + 1 : 1000 + i), name, group_name: i % 10 === 0 ? "org.example" : null,
        version: i % 7 === 0 ? null : `1.${i}.0`, component_type: project === P1 && i === 6 ? "custom-thing" : TYPES[i % 3],
        purl: i % 5 === 0 ? null : `pkg:npm/${name}@1.${i}.0`,
        document_count: project === P1 && i === 1 ? 3 : (i % 3) + 1, occurrence_count: project === P1 && i === 1 ? 75 : (i % 4) + 1,
        licenses: i === 1 ? Array.from({ length: 10 }, (_, k) => ({ kind: "id", value: `LIC-${k}` })) : [{ kind: "id", value: "MIT" }],
        licenses_truncated: i === 1, first_seen_at: STAMP, last_seen_at: "2026-11-28T09:30:00Z",
      },
      assets: [ASSETS[project][i % 4]?.id ?? ""], documents: [DOCUMENTS[project][i % 3]?.id ?? ""],
    };
  });
}

const json = (body: unknown, status = 200) => ({ status, json: body });

interface Server {
  api: MockApi;
  inventoryQueries: URLSearchParams[];
  assetQueries: URLSearchParams[];
  failNext: number;
  /** 5C.4: every component detail request, and (5C.5) every relationship request. */
  detailQueries: URL[];
  relationshipQueries: URL[];
  detailFail: number;
  detailStatus: { status: number; detail: string } | null;
  detailDelayMs: Record<string, number>;
  /** 5C.5: relationship failures (count of 500s, or a fixed status) and per-project delays. */
  relationshipFail: number;
  relationshipStatus: { status: number; detail: string } | null;
  relationshipDelayMs: Record<string, number>;
}

// ---------------------------------------------------------------- component detail (5C.4), shaped like SbomInventoryComponentDetail

const RICH = hex(2);        // lodash-fp: every field, truncated licences and checksums, other versions, 75 occurrences
const SPARSE = hex(1);      // lodash-core: no version, no purl, no CPE/supplier/publisher/description, no checksums

function detailFor(project: string, key: string, limit: number, offset: number) {
  const row = rowsFor(project).find((r) => r.item.identity_key === key);
  if (!row) return null;
  const item = row.item;
  const rich = project === P1 && key === RICH;
  const total = item.occurrence_count as number;
  const docs = DOCUMENTS[project];
  const occurrences = Array.from({ length: total }, (_, k) => {
    const doc = docs[k % docs.length];
    const asset = k % 2 === 0 ? ASSETS[project][k % 4] : null;
    return {
      component_id: uuid("cccccccc", k + 1), sbom_document_id: doc.id, document_name: k % 3 === 2 ? null : doc.document_name, file_name: doc.file_name,
      original_format: "cyclonedx", serialization: k % 2 ? "xml" : "json", specification_version: "1.6", asset_id: asset?.id ?? null,
      asset_name: asset?.name ?? null, imported_at: STAMP, ordinal: k, source_reference: k % 4 === 3 ? null : `ref-${k}`, name: item.name,
      version: item.version, group_name: item.group_name, component_type: item.component_type, purl: item.purl, cpe: null,
      licenses: item.licenses, checksums: [],
    };
  });
  return {
    ...item,
    cpe: rich ? "cpe:2.3:a:lodash:lodash-fp:1.1.0:*:*:*:*:*:*:*" : null, supplier: rich ? "Lodash Foundation" : null,
    publisher: rich ? "OpenJS" : null, description: rich ? "Functional programming helpers.\nSecond line of the description." : null,
    checksums: rich ? [{ algorithm: "SHA-256", value: "ab".repeat(32) }, { algorithm: "SHA-1", value: "cd".repeat(20) }] : [],
    checksums_truncated: rich,
    other_versions: rich ? [{ identity_key: hex(3), version: "1.2.0", purl: "pkg:npm/lodash-es@1.2.0", document_count: 1, last_seen_at: STAMP }] : [],
    other_versions_truncated: false,
    occurrences: { items: occurrences.slice(offset, offset + limit), total, limit, offset },
  };
}

// ---------------------------------------------------------------- relationships (5C.5), shaped like SbomInventoryRelationshipPage

const UNRESOLVED_DEPENDENT = "SPDXRef-Package-legacy-app";
const resolvedTo = (project: string, key: string, type: string) => {
  const item = rowsFor(project).find((r) => r.item.identity_key === key)!.item;
  return { relationship_type: type, resolution: "resolved", related_identity_key: key, related_reference: `ref-${key.slice(-4)}`,
           related_name: item.name, related_version: item.version, related_group_name: item.group_name,
           related_component_type: item.component_type, related_purl: item.purl, document_count: 1 };
};
const unresolvedTo = (reference: string, type: string) => ({
  relationship_type: type, resolution: "unresolved", related_identity_key: null, related_reference: reference, related_name: null,
  related_version: null, related_group_name: null, related_component_type: null, related_purl: null, document_count: 2,
});

/**
 * RICH (lodash-fp) depends on 60 entries (every sixth unresolved) and has 2 dependents (lodash-core, and an unresolved
 * SPDX reference); SPARSE (lodash-core) depends on RICH only; P2's first component depends on its second; everything else
 * has no relationships. A key that is not in the project is a 404, as on the backend.
 */
function relationshipsFor(project: string, key: string, direction: string) {
  if (!rowsFor(project).some((r) => r.item.identity_key === key)) return null;
  if (project === P1 && key === RICH && direction === "dependencies") {
    return Array.from({ length: 60 }, (_, i) => (i % 6 === 5 ? unresolvedTo(`pkg:npm/ghost-${i}@0.0.${i}`, "depends_on")
                                                            : resolvedTo(P1, hex(10 + i), i < 40 ? "depends_on" : "contains")));
  }
  if (project === P1 && key === RICH) return [resolvedTo(P1, SPARSE, "depends_on"), unresolvedTo(UNRESOLVED_DEPENDENT, "depends_on")];
  if (project === P1 && key === SPARSE && direction === "dependencies") return [resolvedTo(P1, RICH, "depends_on")];
  if (project === P2 && key === hex(1000) && direction === "dependencies") return [resolvedTo(P2, hex(1001), "depends_on")];
  return [];
}

/** GET /api/v1/sbom/components/{key}[/relationships]: registered after mockApi, so it takes precedence for these paths. */
function componentRoute(state: Server) {
  return async (route: Route) => {
    const request = route.request();
    const answer = async (status: number, body?: unknown) => {
      try {
        await route.fulfill({ status, headers: { ...CORS, "content-type": "application/json" }, body: body === undefined ? "" : JSON.stringify(body) });
      } catch { /* the page aborted the request (a newer one replaced it) */ }
    };
    if (request.method() === "OPTIONS") return answer(204);
    const url = new URL(request.url());
    const [, , , , , key, sub] = url.pathname.split("/");
    if (sub === "relationships") {
      state.relationshipQueries.push(url);
      const project = url.searchParams.get("project_id") ?? "";
      const delay = state.relationshipDelayMs[project] ?? 0;
      if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
      if (state.relationshipFail > 0) {
        state.relationshipFail -= 1;
        return answer(500, { detail: "Traceback (most recent call last): INTERNAL-SECRET-DETAIL" });
      }
      if (state.relationshipStatus) return answer(state.relationshipStatus.status, { detail: state.relationshipStatus.detail });
      const direction = url.searchParams.get("direction") ?? "dependencies";
      const limit = Number(url.searchParams.get("limit") ?? 50), offset = Number(url.searchParams.get("offset") ?? 0);
      if (!["dependencies", "dependents"].includes(direction) || limit < 1 || limit > 200 || offset < 0) return answer(422, { detail: "Invalid" });
      const rows = relationshipsFor(project, decodeURIComponent(key), direction);
      if (!rows) return answer(404, { detail: "Component not found" });
      return answer(200, { direction, items: rows.slice(offset, offset + limit), total: rows.length, limit, offset });
    }
    state.detailQueries.push(url);
    const project = url.searchParams.get("project_id") ?? "";
    const delay = state.detailDelayMs[project] ?? 0;
    if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
    if (state.detailFail > 0) {
      state.detailFail -= 1;
      return answer(500, { detail: "Traceback (most recent call last): INTERNAL-SECRET-DETAIL" });
    }
    if (state.detailStatus) return answer(state.detailStatus.status, { detail: state.detailStatus.detail });
    const body = detailFor(project, decodeURIComponent(key), Number(url.searchParams.get("limit") ?? 50), Number(url.searchParams.get("offset") ?? 0));
    return body ? answer(200, body) : answer(404, { detail: "Component not found" });
  };
}

function inventoryHandler(state: Server) {
  return (route: Route) => {
    const q = new URL(route.request().url()).searchParams;
    state.inventoryQueries.push(q);
    if (state.failNext > 0) {
      state.failNext -= 1;
      return json({ detail: "Internal Server Error" }, 500);
    }
    const project = q.get("project_id") ?? "";
    if (!PROJECTS.some((p) => p.id === project)) return json({ detail: "Project not found" }, 404);
    const asset = q.get("asset_id");
    if (asset && !ASSETS[project].some((a) => a.id === asset)) return json({ detail: "Asset not found" }, 404);
    const documentId = q.get("document_id");
    if (documentId && !DOCUMENTS[project].some((d) => d.id === documentId)) return json({ detail: "SBOM document not found" }, 404);
    const needle = (q.get("q") ?? "").toLowerCase();
    let rows = rowsFor(project).filter((r) =>
      (!needle || [r.item.name, r.item.group_name, r.item.purl].some((v) => typeof v === "string" && v.toLowerCase().includes(needle)))
      && (!q.get("component_type") || r.item.component_type === q.get("component_type"))
      && (!asset || r.assets.includes(asset)) && (!documentId || r.documents.includes(documentId)));
    const sort = q.get("sort") ?? "name";
    const order = q.get("order") ?? (sort === "name" ? "asc" : "desc");
    const field = sort === "documents" ? "document_count" : sort === "occurrences" ? "occurrence_count" : "name";
    rows = [...rows].sort((a, b) => {
      const x = a.item[field] as string | number, y = b.item[field] as string | number;
      const cmp = x < y ? -1 : x > y ? 1 : String(a.item.identity_key).localeCompare(String(b.item.identity_key));
      return order === "asc" ? cmp : -cmp;
    });
    const limit = Number(q.get("limit") ?? 50), offset = Number(q.get("offset") ?? 0);
    return json({ items: rows.slice(offset, offset + limit).map((r) => r.item), total: rows.length, limit, offset });
  };
}

function shell(role: "admin" | "viewer", state: Server, sbomEnabled = true): Handlers {
  const handlers: Handlers = {
    ...health,
    "POST /api/v1/auth/refresh": () => json({ detail: "No session" }, 401),
    "GET /api/v1/auth/registration": () => json({ enabled: false }),
    "POST /api/v1/auth/login": () => json({ access_token: fakeAccessToken(), token_type: "bearer", expires_in: 900 }),
    "GET /api/v1/auth/me": () => json(user(role)),
    "GET /api/v1/notifications/count": () => json({ unread: 0 }),
    "GET /api/v1/workers/status": () => json({ status: "healthy", workers: [] }),
    "GET /api/v1/clients": () => json([client]),
    [`GET /api/v1/clients/${CLIENT_ID}/projects`]: () => json(PROJECTS),
    "GET /api/v1/sbom/documents": (route) => {
      const q = new URL(route.request().url()).searchParams;
      const docs = DOCUMENTS[q.get("project_id") ?? ""] ?? [];
      return json({ items: docs, total: docs.length, limit: Number(q.get("limit")), offset: 0 });
    },
  };
  // 5C.4: the SBOM document an occurrence links to (its detail page, Components tab).
  for (const doc of Object.values(DOCUMENTS).flat()) {
    handlers[`GET /api/v1/sbom/documents/${doc.id}`] = () => json({ ...doc, document_serial_number: null, document_namespace: null, document_version: null,
      source_created_at: null, provenance: {}, validation_errors: [], validation_warnings: [], created_at: STAMP, updated_at: STAMP });
    handlers[`GET /api/v1/sbom/documents/${doc.id}/components`] = (route) => {
      const q = new URL(route.request().url()).searchParams;
      return json({ items: [], total: 0, limit: Number(q.get("limit") ?? 50), offset: 0 });
    };
  }
  for (const p of PROJECTS) {
    handlers[`GET /api/v1/projects/${p.id}`] = () => json(p);
    handlers[`GET /api/v1/projects/${p.id}/assets`] = (route) => {
      const q = new URL(route.request().url()).searchParams;
      state.assetQueries.push(q);
      const limit = Number(q.get("limit") ?? 50), offset = Number(q.get("offset") ?? 0);
      if (limit > 200) return json({ detail: [{ loc: ["query", "limit"], msg: "Input should be less than or equal to 200" }] }, 422);
      return json(ASSETS[p.id].slice(offset, offset + limit));
    };
  }
  if (sbomEnabled) {
    handlers["GET /api/v1/modules"] = () => json({ modules: [{ key: "sbom", name: "SBOM Management", description: "SBOM", version: "0.1.0" }] });
    handlers[`GET ${INVENTORY}`] = inventoryHandler(state);
  }
  return handlers;
}

async function open(p: Page, { role = "admin", project = P1, hash = "#/sbom-inventory", sbomEnabled = true, failNext = 0, detailFail = 0,
                               detailStatus = null, relationshipFail = 0, relationshipStatus = null, viewport = { width: 1400, height: 900 } }: {
  role?: "admin" | "viewer"; project?: string | null; hash?: string; sbomEnabled?: boolean; failNext?: number; detailFail?: number;
  detailStatus?: { status: number; detail: string } | null; relationshipFail?: number;
  relationshipStatus?: { status: number; detail: string } | null; viewport?: { width: number; height: number };
} = {}): Promise<Server> {
  const state: Server = { api: undefined as unknown as MockApi, inventoryQueries: [], assetQueries: [], failNext, detailQueries: [],
                          relationshipQueries: [], detailFail, detailStatus, detailDelayMs: {}, relationshipFail, relationshipStatus,
                          relationshipDelayMs: {} };
  if (project) await p.addInitScript((id) => { try { window.localStorage.setItem("vapt360.project_id", id); } catch { /* storage blocked */ } }, project);
  state.api = await mockApi(p, shell(role, state, sbomEnabled));
  await p.route(`${API}${INVENTORY}/**`, componentRoute(state));
  await p.setViewportSize(viewport);
  await p.goto(`/${hash}`);
  await signIn(p, role);
  return state;
}

async function signIn(p: Page, role: "admin" | "viewer") {
  await p.getByLabel(/e-?mail/i).fill(user(role).email);
  await p.locator("#login-password").fill("not-a-real-password");
  await p.getByRole("button", { name: "Sign in" }).click();
}

const table = (p: Page) => p.getByRole("table", { name: "Project component inventory" });
/** The latest inventory query (empty until the first request, so expect.poll keeps waiting instead of throwing). */
const last = (state: Server) => state.inventoryQueries[state.inventoryQueries.length - 1] ?? new URLSearchParams();
const lastQuery = (state: Server) => Object.fromEntries(last(state));
const hashQuery = (p: Page) => new URL(p.url()).hash.split("?")[1] ?? "";
const noUnexpected = (state: Server) => expect(state.api.unexpected).toEqual([]);

// ---------------------------------------------------------------- navigation and rendering

test("navigation entry opens the inventory, which renders the backend's rows", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-documents" });
  await expandSidebarGroups(p);
  const nav = p.getByRole("navigation").first();
  await nav.getByText("Component Inventory").click();
  await expect(p).toHaveURL(/#\/sbom-inventory$/);
  await expect(p.getByRole("heading", { name: "Component Inventory" })).toBeVisible();
  await expect(p.getByText("Explore software components discovered across your project's SBOM documents.")).toBeVisible();
  for (const label of ["SBOM Overview", "SBOM Documents", "SBOM Components", "SBOM Dependencies"]) await expect(nav.getByText(label)).toBeVisible();
  const t = table(p);
  await expect(t.getByRole("row")).toHaveCount(51);                                        // header + 50 rows
  await expect(t).toContainText("pkg:npm/lodash-fp@1.1.0");
  await expect(t).toContainText("Custom thing");                                           // type outside the vocabulary still shown
  await expect(t.getByText("+ more")).toHaveCount(1);                                       // truncated licences
  await expect(p.getByText("Showing 1–50 of 120 components")).toBeVisible();
  expect(lastQuery(s)).toEqual({ project_id: P1, sort: "name", limit: "50", offset: "0" });
  await expect(t.getByRole("row").nth(1)).toHaveAttribute("tabindex", "0");                 // rows open the detail (5C.4)
  noUnexpected(s);
});

// ---------------------------------------------------------------- search and filters

test("search is debounced, settles once in the URL and keeps special characters", async ({ page: p }) => {
  const s = await open(p);
  await expect(table(p)).toBeVisible();
  const search = p.getByRole("searchbox", { name: "Search" });
  await search.pressSequentially("lodash", { delay: 40 });
  await expect.poll(() => last(s).get("q")).toBe("lodash");
  await expect(table(p).getByRole("row")).toHaveCount(5);
  const sent = s.inventoryQueries.map((q) => q.get("q")).filter((q) => q !== null);
  expect([...new Set(sent)]).toEqual(["lodash"]);                                           // no request for l, lo, lod…
  expect(hashQuery(p)).toBe("q=lodash");
  await search.fill("100%_done");
  await expect.poll(() => last(s).get("q")).toBe("100%_done");
  await expect(table(p)).toContainText("100%_done");
  expect(decodeURIComponent(hashQuery(p).replace(/\+/g, " "))).toBe("q=100%_done");
  await expect(search).toHaveAttribute("maxlength", "200");
  noUnexpected(s);
});

test("type, asset and document filters reach the API under their backend names and reset the page", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-inventory?offset=50" });
  await expect(p.getByText("Showing 51–100 of 120 components")).toBeVisible();
  await p.getByLabel("Component type").selectOption("framework");
  await expect.poll(() => lastQuery(s)).toEqual({ project_id: P1, component_type: "framework", sort: "name", limit: "50", offset: "0" });
  expect(hashQuery(p)).toBe("type=framework");
  const asset = ASSETS[P1][1].id;
  await p.getByLabel("Asset", { exact: true }).selectOption(asset);
  await expect.poll(() => last(s).get("asset_id")).toBe(asset);
  const documentId = DOCUMENTS[P1][2].id;
  await p.getByLabel("SBOM document").selectOption(documentId);
  await expect.poll(() => last(s).get("document_id")).toBe(documentId);
  expect(hashQuery(p)).toBe(`type=framework&asset=${asset}&document=${documentId}`);
  expect(last(s).get("component_type")).toBe("framework");
  expect([...last(s).keys()]).not.toContain("type");                                       // the URL name never reaches the API
  noUnexpected(s);
});

test("sorting by header and selector, pagination and page size are server-side", async ({ page: p }) => {
  const s = await open(p);
  await expect(table(p)).toBeVisible();
  await table(p).getByRole("button", { name: "Documents" }).click();
  await expect.poll(() => lastQuery(s)).toEqual({ project_id: P1, sort: "documents", order: "asc", limit: "50", offset: "0" });
  expect(hashQuery(p)).toBe("sort=documents&order=asc");
  await p.getByLabel("Sort by").selectOption("occurrences");
  await expect.poll(() => last(s).get("sort")).toBe("occurrences");
  expect(last(s).get("order")).toBeNull();                                                 // the backend default (desc) applies
  await expect(p.getByLabel("Order", { exact: true })).toHaveValue("desc");
  await p.getByRole("button", { name: "Next page" }).click();
  await expect.poll(() => last(s).get("offset")).toBe("50");
  await expect(p.getByText("Showing 51–100 of 120 components")).toBeVisible();
  await p.getByLabel("Rows per page").selectOption("100");
  await expect.poll(() => [last(s).get("limit"), last(s).get("offset")]).toEqual(["100", "0"]);
  expect(hashQuery(p)).toBe("sort=occurrences&limit=100");
  expect(s.inventoryQueries.every((q) => Number(q.get("limit")) <= 200)).toBe(true);
  noUnexpected(s);
});

test("deep links restore every filter after a reload; invalid URL values are dropped before the API", async ({ page: p }) => {
  const asset = ASSETS[P1][0].id;
  const s = await open(p, { hash: `#/sbom-inventory?q=lodash&type=library&asset=${asset}&sort=documents&order=asc&limit=100` });
  await expect.poll(() => lastQuery(s)).toEqual({ project_id: P1, q: "lodash", component_type: "library", asset_id: asset,
                                                   sort: "documents", order: "asc", limit: "100", offset: "0" });
  await expect(p.getByRole("searchbox", { name: "Search" })).toHaveValue("lodash");
  await expect(p.getByLabel("Component type")).toHaveValue("library");
  await expect(p.getByLabel("Rows per page")).toHaveValue("100");
  await p.reload();
  await signIn(p, "admin");                                                              // the mocked session does not survive a reload
  const before = s.inventoryQueries.length;
  await expect.poll(() => s.inventoryQueries.length).toBeGreaterThan(before);
  expect(lastQuery(s)).toEqual({ project_id: P1, q: "lodash", component_type: "library", asset_id: asset, sort: "documents", order: "asc",
                                 limit: "100", offset: "0" });
  await p.evaluate(() => { window.location.hash = "#/sbom-inventory?type=Library&limit=999&offset=7&asset=not-a-uuid&sort=version&order=up"; });
  await expect.poll(() => lastQuery(s)).toEqual({ project_id: P1, sort: "name", limit: "50", offset: "0" });
  noUnexpected(s);
});

test("clear filters removes search and filters and empties the search box", async ({ page: p }) => {
  const s = await open(p, { hash: `#/sbom-inventory?q=lodash&type=library&sort=documents` });
  await expect(p.getByRole("searchbox", { name: "Search" })).toHaveValue("lodash");
  await p.getByRole("button", { name: "Clear filters" }).click();
  await expect.poll(() => lastQuery(s)).toEqual({ project_id: P1, sort: "documents", limit: "50", offset: "0" });
  await expect(p.getByRole("searchbox", { name: "Search" })).toHaveValue("");
  expect(hashQuery(p)).toBe("sort=documents");
  await p.waitForTimeout(500);                                                            // the debounce must not bring the old search back
  expect(last(s).get("q")).toBeNull();
  noUnexpected(s);
});

// ---------------------------------------------------------------- project context

test("switching projects drops the previous project's asset and document filters and rows", async ({ page: p }) => {
  const asset = ASSETS[P1][1].id;
  const documentId = DOCUMENTS[P1][0].id;
  const s = await open(p, { hash: `#/sbom-inventory?q=lib&asset=${asset}&document=${documentId}` });
  await expect.poll(() => last(s).get("asset_id")).toBe(asset);
  await p.getByRole("button", { name: /Storefront VAPT/ }).click();
  const dialog = p.getByRole("dialog", { name: "Choose a project" });
  await dialog.getByLabel("Client").selectOption(CLIENT_ID);
  await dialog.getByRole("button", { name: /Payments API/ }).click();
  await expect.poll(() => last(s).get("project_id")).toBe(P2);
  const forP2 = s.inventoryQueries.filter((q) => q.get("project_id") === P2);
  expect(forP2.every((q) => !q.has("asset_id") && !q.has("document_id"))).toBe(true);    // never sent with P1's ids
  expect(lastQuery(s)).toEqual({ project_id: P2, q: "lib", sort: "name", limit: "50", offset: "0" });
  expect(hashQuery(p)).toBe("q=lib");
  await expect(table(p)).toContainText("payments-lib-0");
  await expect(table(p)).not.toContainText("lodash");
  noUnexpected(s);
});

test("no project selected asks for one and sends no inventory request", async ({ page: p }) => {
  const s = await open(p, { project: null });
  await expect(p.getByText("No project selected")).toBeVisible();
  expect(s.inventoryQueries).toHaveLength(0);
  noUnexpected(s);
});

// ---------------------------------------------------------------- states

test("an empty project offers SBOM Documents; no matches offer Clear filters", async ({ page: p }) => {
  const s = await open(p, { project: P_EMPTY });
  await expect(p.getByText("No components yet")).toBeVisible();
  await p.getByRole("button", { name: "Open SBOM Documents" }).click();
  await expect(p).toHaveURL(/#\/sbom-documents$/);
  noUnexpected(s);
});

test("no matching components, then Clear filters", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-inventory?q=zzz-nothing" });
  await expect(p.getByText("No matching components")).toBeVisible();
  await p.getByRole("main").getByRole("button", { name: "Clear filters" }).last().click();
  await expect(table(p)).toBeVisible();
  expect(last(s).get("q")).toBeNull();
  noUnexpected(s);
});

test("an API error shows Retry, which recovers", async ({ page: p }) => {
  // Fail every load until the error is shown, then let Retry succeed (no assumption about StrictMode double loads).
  const s = await open(p, { failNext: Number.POSITIVE_INFINITY });
  await expect(p.getByRole("button", { name: "Retry" })).toBeVisible();
  s.failNext = 0;
  await p.getByRole("button", { name: "Retry" }).click();
  await expect(table(p)).toBeVisible();
  noUnexpected(s);
});

test("a filter of another project (404) is dropped with a notice", async ({ page: p }) => {
  const foreign = ASSETS[P2][0].id;
  const s = await open(p, { hash: `#/sbom-inventory?asset=${foreign}` });
  await expect(p.getByText("The selected asset is not part of this project, so the asset filter was cleared.")).toBeVisible();
  await expect.poll(() => lastQuery(s)).toEqual({ project_id: P1, sort: "name", limit: "50", offset: "0" });
  expect(hashQuery(p)).toBe("");
  await expect(table(p)).toBeVisible();
  noUnexpected(s);
});

test("module disabled: no navigation entry, a direct link says not enabled, no inventory request", async ({ page: p }) => {
  const s = await open(p, { sbomEnabled: false });
  await expect(p.getByText("This module is not enabled")).toBeVisible();
  await expect(p.getByRole("navigation").first().getByText("Component Inventory")).toHaveCount(0);
  expect(s.api.calls.filter((c) => c.path.startsWith("/api/v1/sbom"))).toEqual([]);
  expect(s.inventoryQueries).toHaveLength(0);
  noUnexpected(s);
});

// ---------------------------------------------------------------- asset picker

test("asset picker pages 200 at a time, never more, and keeps the selected asset across pages", async ({ page: p }) => {
  const s = await open(p);
  const picker = p.getByTestId("sbom-asset-filter");
  await expect(picker.getByText("Assets 1–200")).toBeVisible();
  const chosen = ASSETS[P1][3];
  await p.getByLabel("Asset", { exact: true }).selectOption(chosen.id);
  await expect.poll(() => last(s).get("asset_id")).toBe(chosen.id);
  await picker.getByRole("button", { name: "Next assets" }).click();
  await expect(picker.getByText("Assets 201–400")).toBeVisible();
  await expect(p.getByLabel("Asset", { exact: true })).toHaveValue(chosen.id);           // still selected on another page
  await expect(p.getByLabel("Asset", { exact: true }).locator("option:checked")).toHaveText(`${chosen.name} (${chosen.target})`);
  await picker.getByRole("button", { name: "Next assets" }).click();
  await expect(picker.getByText("Assets 401–450")).toBeVisible();
  await expect(picker.getByRole("button", { name: "Next assets" })).toBeDisabled();       // a short page is the end
  await picker.getByLabel("Find on this asset page").fill("asset-449");
  await expect(p.getByLabel("Asset", { exact: true }).locator("option")).toHaveCount(3);  // All assets, the selected one, the match
  await picker.getByRole("button", { name: "Previous assets" }).click();
  await expect(picker.getByText("Assets 201–400")).toBeVisible();
  expect(s.assetQueries.map((q) => [q.get("limit"), q.get("offset")])).toEqual(expect.arrayContaining([["200", "0"], ["200", "200"], ["200", "400"]]));
  expect(s.assetQueries.every((q) => Number(q.get("limit")) <= 200)).toBe(true);
  expect(last(s).get("asset_id")).toBe(chosen.id);
  noUnexpected(s);
});

// ---------------------------------------------------------------- roles and layout

test("viewer: the inventory is read-only and sends only GET requests", async ({ page: p }) => {
  const s = await open(p, { role: "viewer" });
  await expect(table(p)).toBeVisible();
  await expect(p.getByRole("button", { name: /Upload/ })).toHaveCount(0);
  expect(s.api.calls.filter((c) => c.method !== "GET" && !c.path.startsWith("/api/v1/auth/"))).toEqual([]);
  noUnexpected(s);
});

test("phones: filters fold behind a toggle and secondary columns hide", async ({ page: p }) => {
  const s = await open(p, { viewport: { width: 390, height: 844 } });
  await expect(table(p)).toBeVisible();
  await expect(p.getByLabel("Component type")).toBeHidden();
  await p.getByRole("button", { name: /^Filters/ }).click();
  await expect(p.getByLabel("Component type")).toBeVisible();
  await expect(table(p).getByRole("columnheader", { name: "Occurrences" })).toBeHidden();
  await expect(table(p).getByRole("columnheader", { name: /Component/ })).toBeVisible();
  await expect(table(p).getByRole("columnheader", { name: /Documents/ })).toBeVisible();
  const overflow = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
  noUnexpected(s);
});

// ================================================================ component detail (checkpoint 5C.4)

const detailHash = (key: string, rest = "") => `#/sbom-inventory/${key}${rest}`;
const lastDetail = (s: Server) => s.detailQueries[s.detailQueries.length - 1] ?? new URL("http://none/");
const heading = (p: Page, name: string) => p.getByRole("heading", { level: 2, name });
const noRelationshipRequests = (s: Server) => expect(s.relationshipQueries.map((u) => u.pathname)).toEqual([]);
const occurrenceTable = (p: Page) => p.getByRole("table", { name: "Component occurrences" });

test("detail: a row opens the component at its identity key, with the project and the list's filters", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-inventory?q=lodash&sort=documents" });
  await expect(table(p).getByRole("row")).toHaveCount(5);
  await table(p).getByRole("row", { name: /lodash-fp/ }).click();
  await expect(heading(p, "lodash-fp")).toBeVisible();
  expect(new URL(p.url()).hash).toBe(`#/sbom-inventory/${RICH}?q=lodash&sort=documents`);
  expect(lastDetail(s).pathname).toBe(`${INVENTORY}/${RICH}`);
  expect(Object.fromEntries(lastDetail(s).searchParams)).toEqual({ project_id: P1, limit: "50", offset: "0" });
  // keyboard: rows are focusable and open with Enter
  await p.goBack();
  await expect(table(p)).toBeVisible();
  await table(p).getByRole("row", { name: /lodash-core/ }).focus();
  await p.keyboard.press("Enter");
  await expect(heading(p, "lodash-core")).toBeVisible();
  noUnexpected(s);
  noRelationshipRequests(s);
});

test("detail: overview shows every returned field, licences and checksums with truncation notes, and other versions", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(RICH) });
  await expect(heading(p, "lodash-fp")).toBeVisible();
  await expect(p.getByTestId("component-purl")).toHaveText("pkg:npm/lodash-fp@1.1.0");
  await expect(p.getByText("1.1.0 · Framework · 3 documents · 75 occurrences")).toBeVisible();
  for (const text of ["cpe:2.3:a:lodash:lodash-fp:1.1.0:*:*:*:*:*:*:*", "Lodash Foundation", "OpenJS", "Second line of the description."]) {
    await expect(p.getByText(text, { exact: false })).toBeVisible();
  }
  await expect(p.getByRole("list", { name: "Licences" }).getByRole("listitem")).toHaveCount(10);
  await expect(p.getByText("Showing the first 10 licences; more exist in this project.")).toBeVisible();
  await expect(p.getByRole("list", { name: "Checksums" }).getByRole("listitem")).toHaveCount(2);
  await expect(p.getByText("Showing the first 2 checksums; more exist in this project.")).toBeVisible();
  const versions = p.getByRole("table", { name: "Other versions" });
  await expect(versions).toContainText("1.2.0");
  await versions.getByRole("row", { name: /1\.2\.0/ }).click();
  await expect(heading(p, "lodash-es")).toBeVisible();
  expect(new URL(p.url()).hash).toBe(detailHash(hex(3)));
  expect(lastDetail(s).pathname).toBe(`${INVENTORY}/${hex(3)}`);
  noUnexpected(s);
  noRelationshipRequests(s);
});

test("detail: missing metadata reads 'Not stated' and empty lists say so; nothing is invented", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(SPARSE) });
  await expect(heading(p, "lodash-core")).toBeVisible();
  await expect(p.getByText("org.example").first()).toBeVisible();
  await expect(p.getByTestId("component-purl")).toHaveCount(0);
  await expect(p.getByText("No version · Library · 1 document · 1 occurrence")).toBeVisible();
  await expect(p.getByText("Not stated")).toHaveCount(6);                                  // version, purl, CPE, supplier, publisher, description
  await expect(p.getByText("No checksum stated in the SBOM documents.")).toBeVisible();
  await expect(p.getByText("No other versions")).toBeVisible();
  await expect(p.getByText(/Showing the first/)).toHaveCount(0);
  noUnexpected(s);
  noRelationshipRequests(s);
});

test("detail: occurrences are paged by the server and link to their SBOM document", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(RICH, "/occurrences") });
  const t = occurrenceTable(p);
  await expect(t.getByRole("row")).toHaveCount(51);
  await expect(p.getByText("Showing 1–50 of 75 occurrences")).toBeVisible();
  await expect(t).toContainText("bom-1");
  await expect(t).toContainText("CycloneDX XML 1.6");
  await expect(t).toContainText("asset-001");
  await expect(t).toContainText("ref-0");
  await p.getByRole("button", { name: "Next page" }).click();
  await expect(p.getByText("Showing 51–75 of 75 occurrences")).toBeVisible();
  expect(Object.fromEntries(lastDetail(s).searchParams)).toEqual({ project_id: P1, limit: "50", offset: "50" });
  expect(s.detailQueries.every((u) => Number(u.searchParams.get("limit")) <= 200)).toBe(true);
  await t.getByRole("button", { name: /Open SBOM document bom-/ }).first().click();
  await expect(p).toHaveURL(new RegExp(`#/sbom-documents/${DOCUMENTS[P1][2].id}/components$`));
  await expect(p.getByRole("heading", { name: "bom-3" })).toBeVisible();
  noUnexpected(s);
  noRelationshipRequests(s);
});

test("detail: direct links and reloads open the same component and tab", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(RICH, "/occurrences?q=lodash") });
  await expect(occurrenceTable(p)).toBeVisible();
  await expect(p.getByRole("tab", { name: /Occurrences/ })).toHaveAttribute("aria-selected", "true");
  await p.reload();
  await signIn(p, "admin");
  await expect(occurrenceTable(p)).toBeVisible();
  expect(new URL(p.url()).hash).toBe(detailHash(RICH, "/occurrences?q=lodash"));
  expect(s.detailQueries.length).toBeGreaterThanOrEqual(2);
  noUnexpected(s);
  noRelationshipRequests(s);
});

test("detail: an invalid identity key sends no request", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash("not-a-key") });
  await expect(p.getByText("Invalid component link")).toBeVisible();
  const lettered = "0123456789abcdef".repeat(4);                                       // valid lowercase; its upper case is not
  for (const bad of [lettered.toUpperCase(), lettered.slice(1), `${lettered}0`, `${lettered.slice(0, 63)}g`]) {
    await p.evaluate((h) => { window.location.hash = h; }, detailHash(bad));
    await expect(p.getByText("Invalid component link")).toBeVisible();
  }
  expect(s.detailQueries).toEqual([]);
  await p.getByRole("button", { name: "Back to Component Inventory" }).click();
  await expect(table(p)).toBeVisible();
  noUnexpected(s);
});

test("detail: no project selected asks for one and sends no request", async ({ page: p }) => {
  const s = await open(p, { project: null, hash: detailHash(RICH) });
  await expect(p.getByText("No project selected")).toBeVisible();
  expect(s.detailQueries).toEqual([]);
  noUnexpected(s);
});

test("detail: loading state, then Refresh keeps the component visible while it reloads", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-inventory" });
  await expect(table(p)).toBeVisible();
  s.detailDelayMs[P1] = 800;
  await table(p).getByRole("row", { name: /lodash-fp/ }).click();
  await expect(p.getByText("Loading component…")).toBeVisible();
  await expect(heading(p, "lodash-fp")).toBeVisible();
  const before = s.detailQueries.length;
  await p.getByRole("button", { name: "Refresh" }).click();
  await expect(p.locator("[aria-busy=true]")).toHaveCount(1);
  await expect(heading(p, "lodash-fp")).toBeVisible();                                     // still shown during the reload
  await expect.poll(() => s.detailQueries.length).toBeGreaterThan(before);
  await expect(p.locator("[aria-busy=true]")).toHaveCount(0);
  noUnexpected(s);
  noRelationshipRequests(s);
});

test("detail: a server error shows a curated message and Retry recovers", async ({ page: p }) => {
  // Fail every load until the error is shown, then let Retry succeed (no assumption about StrictMode double loads).
  const s = await open(p, { hash: detailHash(RICH), detailFail: Number.POSITIVE_INFINITY });
  await expect(p.getByText("Component unavailable")).toBeVisible();
  await expect(p.getByText("The component could not be loaded. Try again in a moment.")).toBeVisible();
  await expect(p.getByText(/INTERNAL-SECRET|Traceback/)).toHaveCount(0);
  s.detailFail = 0;
  await p.getByRole("button", { name: "Retry" }).click();
  await expect(heading(p, "lodash-fp")).toBeVisible();
  noUnexpected(s);
});

test("detail: 404 and 403 are explained without the server's text; viewers keep the app-wide access state", async ({ browser }) => {
  const notFound = await browser.newPage();
  const s1 = await open(notFound, { hash: detailHash(hex(999)) });                       // valid key, not in this project
  await expect(notFound.getByText("Component not found")).toBeVisible();
  await expect(notFound.getByText("This component version is not part of the selected project, or the project is not available to you.")).toBeVisible();
  noUnexpected(s1);
  await notFound.close();
  const forbidden = await browser.newPage();
  const s2 = await open(forbidden, { hash: detailHash(RICH), detailStatus: { status: 403, detail: "INTERNAL-SECRET-DETAIL" } });
  await expect(forbidden.getByText("No access")).toBeVisible();
  await expect(forbidden.getByText("INTERNAL-SECRET-DETAIL")).toHaveCount(0);
  noUnexpected(s2);
  await forbidden.close();
  const viewer = await browser.newPage();
  const s3 = await open(viewer, { role: "viewer", hash: detailHash(hex(999)) });
  await expect(viewer.locator("[data-access-state=not-found]")).toBeVisible();
  noUnexpected(s3);
  await viewer.close();
});

test("detail: switching projects never shows the previous project's component (late answers ignored)", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(RICH) });
  await expect(heading(p, "lodash-fp")).toBeVisible();
  s.detailDelayMs[P1] = 2500;                                                              // P1's next answer arrives late
  await p.getByRole("button", { name: "Refresh" }).click();
  await p.getByRole("button", { name: /Storefront VAPT/ }).click();
  const dialog = p.getByRole("dialog", { name: "Choose a project" });
  await dialog.getByLabel("Client").selectOption(CLIENT_ID);
  await dialog.getByRole("button", { name: /Payments API/ }).click();
  await expect(p.getByText("Component not found")).toBeVisible();                          // the key is not in P2
  expect(lastDetail(s).searchParams.get("project_id")).toBe(P2);
  await p.waitForTimeout(3000);                                                            // the late P1 answer has arrived by now
  await expect(heading(p, "lodash-fp")).toHaveCount(0);
  await expect(p.getByText("Component not found")).toBeVisible();
  noUnexpected(s);
  noRelationshipRequests(s);
});

test("detail: Back and the browser's back button return to the same filtered list page", async ({ page: p }) => {
  const s = await open(p, { hash: "#/sbom-inventory?q=pkg&sort=documents&offset=50" });
  await expect(p.getByText(/Showing 51–/)).toBeVisible();
  await table(p).getByRole("row").nth(1).click();
  await expect(p.getByRole("tablist", { name: "Component sections" })).toBeVisible();
  await p.getByRole("button", { name: "Back to Component Inventory" }).click();
  await expect(p.getByText(/Showing 51–/)).toBeVisible();
  expect(hashQuery(p)).toBe("q=pkg&sort=documents&offset=50");
  expect(lastQuery(s)).toEqual({ project_id: P1, q: "pkg", sort: "documents", limit: "50", offset: "50" });
  await table(p).getByRole("row").nth(2).click();
  await expect(p.getByRole("tablist", { name: "Component sections" })).toBeVisible();
  await p.goBack();
  await expect(p.getByText(/Showing 51–/)).toBeVisible();
  expect(hashQuery(p)).toBe("q=pkg&sort=documents&offset=50");
  noUnexpected(s);
});

test("detail: viewers read it and send only GET requests", async ({ page: p }) => {
  const s = await open(p, { role: "viewer", hash: detailHash(RICH, "/occurrences") });
  await expect(occurrenceTable(p)).toBeVisible();
  await expect(p.getByRole("button", { name: /Upload|Delete|Edit/ })).toHaveCount(0);
  expect(s.api.calls.filter((c) => c.method !== "GET" && !c.path.startsWith("/api/v1/auth/"))).toEqual([]);
  noUnexpected(s);
  noRelationshipRequests(s);
});

test("detail: phones keep the essentials without horizontal scrolling; tabs and focus are accessible", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(RICH, "/occurrences"), viewport: { width: 390, height: 844 } });
  const t = occurrenceTable(p);
  await expect(t).toBeVisible();
  await expect(t.getByRole("columnheader", { name: "SBOM document" })).toBeVisible();
  for (const hidden of ["Format", "Asset", "Imported", "Position", "Source reference"]) {
    await expect(t.getByRole("columnheader", { name: hidden })).toBeHidden();
  }
  const overflow = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
  const tabs = p.getByRole("tablist", { name: "Component sections" }).getByRole("tab");
  await expect(tabs).toHaveCount(4);
  await expect(p.getByRole("tab", { name: /Occurrences/ })).toHaveAttribute("aria-selected", "true");
  await expect(p.getByRole("tabpanel")).toBeVisible();
  expect(await p.evaluate(() => document.activeElement?.tagName)).toBe("H2");              // focus moves to the component heading
  noUnexpected(s);
  noRelationshipRequests(s);
});

// ================================================================ dependencies and dependents (checkpoint 5C.5)

const relationshipTable = (p: Page, noun: "dependencies" | "dependents") => p.getByRole("table", { name: `Component ${noun}` });
const lastRelationship = (s: Server) => s.relationshipQueries[s.relationshipQueries.length - 1] ?? new URL("http://none/");
const relationshipParams = (s: Server) => Object.fromEntries(lastRelationship(s).searchParams);

test("relationships: dependencies are server-paged; resolved rows open their component, unresolved rows keep the raw reference", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(RICH, "/dependencies?q=lodash") });
  const t = relationshipTable(p, "dependencies");
  await expect(t.getByRole("row")).toHaveCount(51);
  await expect(p.getByText("Showing 1–50 of 60 dependencies")).toBeVisible();
  expect(lastRelationship(s).pathname).toBe(`${INVENTORY}/${RICH}/relationships`);
  expect(relationshipParams(s)).toEqual({ project_id: P1, direction: "dependencies", limit: "50", offset: "0" });
  for (const header of ["Related component", "Version", "Type", "Package URL", "Relationship", "Resolution", "Documents"]) {
    await expect(t.getByRole("columnheader", { name: header })).toBeVisible();
  }
  // a resolved row: name, version, purl, relationship, resolution, and a link
  const resolved = t.getByRole("row", { name: /pkg-011/ });
  await expect(resolved).toContainText("1.11.0");
  await expect(resolved).toContainText("pkg:npm/pkg-011@1.11.0");
  await expect(resolved).toContainText("depends on");
  await expect(resolved).toContainText("Resolved");
  await expect(resolved.getByRole("button", { name: "Open component pkg-011 1.11.0" })).toBeVisible();
  // an unresolved row: the raw reference only, flagged, with no invented name and no link
  const unresolved = t.getByRole("row", { name: /pkg:npm\/ghost-5@0\.0\.5/ });
  await expect(unresolved.getByTestId("unresolved-reference")).toHaveText("pkg:npm/ghost-5@0.0.5");
  await expect(unresolved).toContainText("Unresolved reference");
  await expect(unresolved).toContainText("Not a component of its SBOM document");
  await expect(unresolved.getByRole("button")).toHaveCount(0);
  await expect(t.getByTestId("unresolved-reference")).toHaveCount(8);                       // every sixth of the first 50
  await p.getByRole("button", { name: "Next page" }).click();
  await expect(p.getByText("Showing 51–60 of 60 dependencies")).toBeVisible();
  await expect(t).toContainText("contains");
  expect(relationshipParams(s)).toEqual({ project_id: P1, direction: "dependencies", limit: "50", offset: "50" });
  expect(s.relationshipQueries.every((u) => Number(u.searchParams.get("limit")) <= 200)).toBe(true);
  // a resolved related component opens its own detail; the inventory query is kept, and browser back returns
  await t.getByRole("button", { name: "Open component pkg-059 1.59.0" }).click();
  await expect(heading(p, "pkg-059")).toBeVisible();
  expect(new URL(p.url()).hash).toBe(`${detailHash(hex(60))}?q=lodash`);
  await p.goBack();
  await expect(heading(p, "lodash-fp")).toBeVisible();
  await expect(p.getByRole("tab", { name: "Dependencies" })).toHaveAttribute("aria-selected", "true");
  await expect(t.getByRole("row")).toHaveCount(51);
  noUnexpected(s);
});

test("relationships: dependents show resolved and unresolved ends; switching direction resets the page", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(RICH, "/dependencies") });
  await expect(p.getByText("Showing 1–50 of 60 dependencies")).toBeVisible();
  await p.getByRole("button", { name: "Next page" }).click();
  await expect(p.getByText("Showing 51–60 of 60 dependencies")).toBeVisible();
  await p.getByRole("tab", { name: "Dependents" }).click();
  expect(new URL(p.url()).hash).toBe(detailHash(RICH, "/dependents"));
  const t = relationshipTable(p, "dependents");
  await expect(t.getByRole("row")).toHaveCount(3);
  expect(relationshipParams(s)).toEqual({ project_id: P1, direction: "dependents", limit: "50", offset: "0" });
  await expect(p.getByText("Showing 1–2 of 2 dependents")).toBeVisible();
  await expect(t.getByTestId("unresolved-reference")).toHaveText(UNRESOLVED_DEPENDENT);
  await t.getByRole("button", { name: "Open component lodash-core" }).click();
  await expect(heading(p, "lodash-core")).toBeVisible();
  await expect(p.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
  // lodash-core depends on lodash-fp: the link leads back
  await p.getByRole("tab", { name: "Dependencies" }).click();
  await relationshipTable(p, "dependencies").getByRole("button", { name: "Open component lodash-fp 1.1.0" }).click();
  await expect(heading(p, "lodash-fp")).toBeVisible();
  noUnexpected(s);
});

test("relationships: empty lists say so", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(SPARSE, "/dependents") });
  await expect(p.getByText("No dependents", { exact: true })).toBeVisible();
  await expect(p.getByText("No active SBOM document of this project states a relationship to this component version.")).toBeVisible();
  await p.evaluate((h) => { window.location.hash = h; }, detailHash(hex(5), "/dependencies"));
  await expect(p.getByText("No dependencies", { exact: true })).toBeVisible();
  await expect(p.getByRole("navigation", { name: "Pagination" })).toHaveCount(0);
  noUnexpected(s);
});

test("relationships: requested only on their tab, never for an invalid key, an unknown component, without a project or module", async ({ browser }) => {
  const page1 = await browser.newPage();
  const s1 = await open(page1, { hash: detailHash(RICH) });
  await expect(heading(page1, "lodash-fp")).toBeVisible();
  await page1.getByRole("tab", { name: /Occurrences/ }).click();
  await expect(occurrenceTable(page1)).toBeVisible();
  expect(s1.relationshipQueries).toEqual([]);
  await page1.evaluate((h) => { window.location.hash = h; }, detailHash("0123456789ABCDEF".repeat(4), "/dependencies"));
  await expect(page1.getByText("Invalid component link")).toBeVisible();
  await page1.evaluate((h) => { window.location.hash = h; }, detailHash(hex(999), "/dependents"));
  await expect(page1.getByText("Component not found")).toBeVisible();
  await page1.waitForTimeout(300);
  expect(s1.relationshipQueries).toEqual([]);
  noUnexpected(s1);
  await page1.close();
  const page2 = await browser.newPage();
  const s2 = await open(page2, { project: null, hash: detailHash(RICH, "/dependencies") });
  await expect(page2.getByText("No project selected")).toBeVisible();
  expect(s2.relationshipQueries).toEqual([]);
  noUnexpected(s2);
  await page2.close();
  const page3 = await browser.newPage();
  const s3 = await open(page3, { sbomEnabled: false, hash: detailHash(RICH, "/dependencies") });
  await expect(page3.getByText("This module is not enabled")).toBeVisible();
  await page3.waitForTimeout(300);
  expect(s3.relationshipQueries).toEqual([]);
  expect(s3.detailQueries).toEqual([]);
  noUnexpected(s3);
  await page3.close();
});

test("relationships: a server error shows a curated message and Retry recovers; 403 and 404 are explained", async ({ browser }) => {
  const failing = await browser.newPage();
  const s1 = await open(failing, { hash: detailHash(RICH, "/dependencies"), relationshipFail: Number.POSITIVE_INFINITY });
  await expect(failing.getByText("Dependencies unavailable")).toBeVisible();
  await expect(failing.getByText("The dependencies of this component could not be loaded. Try again in a moment.")).toBeVisible();
  await expect(failing.getByText(/INTERNAL-SECRET|Traceback/)).toHaveCount(0);
  await expect(heading(failing, "lodash-fp")).toBeVisible();                                // the component itself stays
  s1.relationshipFail = 0;
  await failing.getByRole("button", { name: "Retry" }).click();
  await expect(relationshipTable(failing, "dependencies").getByRole("row")).toHaveCount(51);
  noUnexpected(s1);
  await failing.close();
  const forbidden = await browser.newPage();
  const s2 = await open(forbidden, { hash: detailHash(RICH, "/dependents"), relationshipStatus: { status: 403, detail: "INTERNAL-SECRET-DETAIL" } });
  await expect(forbidden.getByText("No access")).toBeVisible();
  await expect(forbidden.getByText("INTERNAL-SECRET-DETAIL")).toHaveCount(0);
  noUnexpected(s2);
  await forbidden.close();
  const gone = await browser.newPage();
  const s3 = await open(gone, { hash: detailHash(RICH, "/dependents"), relationshipStatus: { status: 404, detail: "Component not found" } });
  await expect(gone.getByText("Component not found")).toBeVisible();
  noUnexpected(s3);
  await gone.close();
});

test("relationships: viewers read them with GET only, and keep the app-wide access state", async ({ browser }) => {
  const reader = await browser.newPage();
  const s1 = await open(reader, { role: "viewer", hash: detailHash(RICH, "/dependencies") });
  await expect(relationshipTable(reader, "dependencies").getByRole("row")).toHaveCount(51);
  expect(s1.api.calls.filter((c) => c.method !== "GET" && !c.path.startsWith("/api/v1/auth/"))).toEqual([]);
  noUnexpected(s1);
  await reader.close();
  const denied = await browser.newPage();
  const s2 = await open(denied, { role: "viewer", hash: detailHash(RICH, "/dependents"), relationshipStatus: { status: 404, detail: "Not found" } });
  await expect(denied.locator("[data-access-state=not-found]")).toBeVisible();
  noUnexpected(s2);
  await denied.close();
});

test("relationships: Refresh re-reads the open page and keeps it visible", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(RICH, "/dependents") });
  const t = relationshipTable(p, "dependents");
  await expect(t.getByRole("row")).toHaveCount(3);
  const before = s.relationshipQueries.length;
  s.relationshipDelayMs[P1] = 800;
  await p.getByRole("button", { name: "Refresh" }).click();
  await expect(p.locator("[aria-busy=true]").first()).toBeAttached();
  await expect(t.getByRole("row")).toHaveCount(3);                                         // still shown during the reload
  await expect.poll(() => s.relationshipQueries.length).toBeGreaterThan(before);
  await expect(p.locator("[aria-busy=true]")).toHaveCount(0);
  expect(relationshipParams(s)).toEqual({ project_id: P1, direction: "dependents", limit: "50", offset: "0" });
  noUnexpected(s);
});

test("relationships: switching projects ignores the previous project's late answer and resets the page", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(RICH, "/dependencies") });
  await expect(p.getByText("Showing 1–50 of 60 dependencies")).toBeVisible();
  await p.getByRole("button", { name: "Next page" }).click();
  await expect(p.getByText("Showing 51–60 of 60 dependencies")).toBeVisible();
  s.relationshipDelayMs[P1] = 2500;                                                        // P1's next answer arrives late
  await p.getByRole("button", { name: "Refresh" }).click();
  await p.getByRole("button", { name: /Storefront VAPT/ }).click();
  const dialog = p.getByRole("dialog", { name: "Choose a project" });
  await dialog.getByLabel("Client").selectOption(CLIENT_ID);
  await dialog.getByRole("button", { name: /Payments API/ }).click();
  await expect(p.getByText("Component not found")).toBeVisible();                          // RICH is not in P2: no P2 relationship request
  await p.waitForTimeout(3000);                                                            // the late P1 answer has arrived by now
  await expect(relationshipTable(p, "dependencies")).toHaveCount(0);
  expect(s.relationshipQueries.filter((u) => u.searchParams.get("project_id") === P2)).toEqual([]);
  // a P2 component starts on the first page of its own relationships
  await p.evaluate((h) => { window.location.hash = h; }, detailHash(hex(1000), "/dependencies"));
  await expect(relationshipTable(p, "dependencies").getByRole("row")).toHaveCount(2);
  expect(relationshipParams(s)).toEqual({ project_id: P2, direction: "dependencies", limit: "50", offset: "0" });
  await expect(relationshipTable(p, "dependencies")).toContainText("payments-lib-1");
  noUnexpected(s);
});

test("relationships: phones keep the essentials without horizontal scrolling", async ({ page: p }) => {
  const s = await open(p, { hash: detailHash(RICH, "/dependencies"), viewport: { width: 390, height: 844 } });
  const t = relationshipTable(p, "dependencies");
  await expect(t).toBeVisible();
  for (const shown of ["Related component", "Relationship", "Resolution"]) await expect(t.getByRole("columnheader", { name: shown })).toBeVisible();
  for (const hidden of ["Version", "Type", "Package URL", "Documents"]) await expect(t.getByRole("columnheader", { name: hidden })).toBeHidden();
  const overflow = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
  await expect(t.getByRole("button", { name: /^Open component / }).first()).toBeVisible();
  noUnexpected(s);
});
