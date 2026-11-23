# Day 23 — Reconnaissance: OpenAPI import and API baseline assessment (read-only)

Date: 12 November 2026. Read-only: no code, test, configuration or database
change; no migration, worker, scanner, live assessment, account or record.
Only `git` read commands and file reads/greps were executed.

## 0. Git baseline

`main` at `5c5dc7c`; 21 uncommitted paths — the Day 21 and Day 22 work plus
the two Day 22 reports — all present and untouched (`git status` compared
with the Day 22 implementation report's file list). Nothing staged.

## 1. Existing API asset architecture

| Aspect | Actual implementation (file) |
|---|---|
| Model | `backend/app/models/asset.py` — `assets(id, project_id FK, name ≤200, asset_type enum, target ≤500, description text, attributes JSONB, is_in_scope bool, timestamps)`; relationships to `project`, `scan_jobs`, `findings`. **No column, table or relationship for a specification document.** |
| `api` asset representation | `asset_type="api"`, `target` = absolute http(s) URL (`_http_url`, `backend/app/schemas/asset.py:197–200`), optional `attributes.spec_url` = http(s) URL, validated for URL *shape only*. |
| `spec_url` semantics | stored as a scalar attribute; **never fetched, parsed, validated as OpenAPI, or used by any scanner**. The Nuclei config key `spec_source` ("asset_attribute" / "none") is explicitly *informational* (`nuclei.py:122–123`). |
| Attribute limits | ≤20 keys, snake_case keys, scalar values ≤500 chars, ≤4 096 bytes total, keys containing `secret/password/passwd/token/credential/private/apikey/api_key` refused (`schemas/asset.py:43–46, 148–162`). An OpenAPI document therefore **cannot** be stored in `attributes`. |
| Endpoints | `POST /projects/{id}/assets` (admin), `GET /projects/{id}/assets` and `GET /assets/{id}` (analyst/admin), `PATCH /assets/{id}` (admin; `asset_type` immutable, `attributes` replaced whole), `DELETE /assets/{id}` (admin). **No upload or import endpoint exists.** |
| Authorization / scope | asset-level: `ScopeEntry` per asset, `ScopeApproval` snapshot, `scope_service.validate_asset_for_scan(asset, module)`; no URL/path semantics. |
| Frontend | `frontend/src/utils/assets.ts` offers one optional field for `api` assets: "OpenAPI spec URL" (`attributeFields.api`), validated as an http(s) URL; the asset drawer shows attributes and the per-module decision. No import UI. |

## 2. Existing OpenAPI support — **none implemented**

Exhaustive search of `backend/app`, `backend/alembic`, `frontend/src` for
`openapi|swagger|yaml|$ref|upload|UploadFile|multipart|spec`:

* The only OpenAPI reference in backend code is a **planned, unimplemented** registry entry: `_planned("openapi-checks", "OpenAPI specification checks", ScanModule.API, {AssetType.API}, ExecutionMode.IMPORT, "Static conformance checks of a provided OpenAPI document.")` (`registry.py:94–97`) with a severity map stub (`severity.py:39–40`). `ExecutionMode.IMPORT` = "results file uploaded/imported, nothing runs". No adapter class, no profile seed for it, no route.
* No JSON/YAML specification parsing, schema validation, endpoint or method extraction, server-URL handling, `$ref` resolution, file upload handling, specification storage or endpoint inventory exists anywhere in the backend or frontend.
* `PyYAML 6.0.3` is already a backend dependency (`requirements.txt`), unused for specs today. `python-multipart` (needed by FastAPI `UploadFile`/form uploads) is **not** installed. There is no request-body size limit middleware in `app/main.py` (CORS only).
* Frontend copy already says "OpenAPI import and endpoint inventory are the next step" (landing/demo data).

## 3. Nuclei integration behaviour (unchanged Day 13 adapter, `backend/app/scanners/api/nuclei.py`)

| Question | Answer |
|---|---|
| Base URL or individual endpoints? | **One base URL only**: `-u <asset.target>` from the backend's `ScanTarget` (`approved_target_url`). No endpoint list; `-list`/`-l` are in `FORBIDDEN_FLAGS`. |
| Consumes OpenAPI documents? | **No.** Nothing reads `spec_url`; `spec_source` is informational. |
| Discovers endpoints itself? | **No.** The three templates send one request each (GET, GET, OPTIONS) to the given URL; no crawling, no fuzzing, no DAST (`-dast`, `-fuzz` forbidden). |
| Operate on the asset origin? | Yes: the request goes to the asset's base URL; the parser keeps only matches whose `matched-at` shares the exact origin (`nuclei_results.normalise_location`). |
| Scope / origin enforcement | `approved_target_url`: asset type must be `api`, URL shape, port range, private-host rejection (unless `SCANNER_ALLOW_PRIVATE_TARGETS`); argv built server-side; proxy mandatory (fail-closed); Squid destination policy for every request and redirect; off-origin results dropped at parse time. |
| Authorization | creation under project lock → `validate_asset_for_scan`; worker revalidation with authorization/approval id match (Day 10/19 path). |
| API unavailable / no response | Nuclei exits 0 with no output; the adapter records `records_valid = 0`, `target_response_observed = false` and the job **completes** with zero findings — documented as "nothing observed", not "clean" (`nuclei.py:364–367`); surfaced verbatim by the Day 22 UI. Proxy refusals appear only in the proxy log. |

Consequence for Day 23: an imported specification **cannot** change what
Nuclei scans without changing the adapter's argv policy (multiple `-u`,
path targets) — which the standing restrictions forbid. The specification
can only feed (a) a static, offline conformance/inventory check and (b)
scope comparison and analyst review in the UI.

## 4. Frontend integration points (Day 22, uncommitted)

* `pages/ScannerAssessment.tsx` + `utils/assessment.ts` (`NUCLEI_DESCRIPTOR`) — asset step lists `api` assets; `describeNucleiConfig` shows "Spec source: asset_attribute — informational only; no specification is read or imported by this adapter". This wording must stay true unless the backend changes.
* `pages/Assets.tsx` / `components/assets/AssetFormDrawer.tsx` — natural home for "Specification" (upload, versions, validation result) on an `api` asset's drawer, without touching the Day 22 flow.
* Shared pieces reusable for a new "API specification" section: `useResource`, `Drawer`, `ConfirmDialog` (+`confirmDisabled`), `Table`, `FormField/Textarea`, `StatusBadge`, `runExclusive`, `ApiError.fieldErrors`.
* Nothing in Day 22 needs to break: the import is additive (new endpoints, new section); the Nuclei descriptor would gain one informational line ("specification v3 imported, 42 operations; Nuclei still assesses the base URL only").

## 5. Security threat analysis and mitigations (to implement later)

| Threat | Mitigation |
|---|---|
| Malicious / malformed YAML or JSON | `yaml.safe_load` only (never `load`/`FullLoader`); `json.loads` with a depth guard; reject on first error with a bounded message; parse in the API process with hard limits (below), never in a worker with network access. |
| Oversized documents | explicit byte cap enforced *before* parsing (recommend 2 MiB; the API currently has no body limit, so check `Content-Length` and the decoded length, and read the body as text with a cap); reject with 413. |
| Deeply nested structures | iterative depth check (recommend ≤ 64) and node count cap (≤ 200 000) before walking; PyYAML's recursion is bounded but Python recursion in `$ref` walking must be explicit. |
| Excessive endpoint counts | cap paths (≤ 2 000) and operations (≤ 10 000); store the inventory truncated with a `truncated` flag rather than failing silently. |
| Recursive / circular `$ref` | resolve **local** refs (`#/components/...`) only, with a visited set and depth cap; cycles recorded as validation warnings, never followed. |
| External `$ref` / SSRF | **never fetch**: any `$ref` not starting with `#` is recorded as "external reference not resolved" and the document is still importable but marked incomplete. The API process must make no outbound request at all during import. Likewise `spec_url` is never dereferenced by the server in Day 23 (upload-only); a future "fetch from spec_url" would have to go through the egress proxy policy and is out of scope. |
| Server URL manipulation | extract `servers[].url` (with variables substituted by defaults or left symbolic); compare each absolute origin with the asset's target origin; mismatches are **displayed and recorded**, never auto-approved; relative `servers` resolve only against the asset target; the import never changes the asset's `target`, scope entries or `is_in_scope`. |
| Untrusted file uploads | no filesystem writes: accept the document as a JSON body field (`content: string`, `format: json|yaml`) — avoids `python-multipart`, path handling and temp files entirely; store the normalised text in the database (bytea/text) with a SHA-256; serve it back only as `application/json` text with `Content-Disposition: attachment` if download is offered. |
| Secrets in specifications | scan the parsed document: `securitySchemes` with embedded values, `x-*` keys and `example`/`default` values matching the existing `SECRET_KEY_MARKERS` and token-like patterns (`eyJ…`, `AKIA…`, `sk-…`) → reject (422) or require explicit acknowledgement with redaction of the stored examples; run `redact_text` from `app/workers/redaction.py` on anything echoed to the UI. |
| Path traversal / filenames | no filenames accepted; the client's name is ignored or stored as a sanitised label ≤100 chars. |
| Cross-project access | spec rows carry `asset_id` and `project_id`; every read/write re-checks the asset's project under the same guards as assets; list routes are per asset. |
| Replacement / version history | append-only `api_specifications` rows (`version` increments, `is_current` partial unique index, same pattern as `scope_approvals`); replacement requires admin (or analyst with audit), records `imported_by`, `sha256`, `source=upload`; audit events `api_spec.imported` / `api_spec.replaced` / `api_spec.deleted`. |
| Unauthorized endpoint discovery | the inventory is derived only from the uploaded document (no probing); viewing requires analyst/admin like assets; no request is ever sent to listed paths. |
| Scope mismatch document ↔ approved asset | mandatory comparison step: every absolute server origin must equal the asset origin to be marked "in scope"; others "out of scope — not assessed"; analyst confirmation checkbox before save; the import result **never** feeds scanner targets in Day 23. |

## 6. Recommended workflow — existing vs proposed

| Step | Status |
|---|---|
| 1 Select project | existing (`ProjectProvider`) |
| 2 Select or register an API asset | existing (Assets page, admin create; `spec_url` optional attribute) |
| 3 Upload an OpenAPI JSON/YAML document | **proposed** — paste/upload as text in the asset drawer; `spec_url` remains a label only (no fetch in Day 23) |
| 4 Validate the document | **proposed** — structural validation (OpenAPI 3.0.x / 3.1.x and Swagger 2.0 recognised by `openapi`/`swagger` key; required `info`, `paths` object; operation shapes; local `$ref` resolution), with the limits of §5 |
| 5 Display validation errors | **proposed** — 422 with `fieldErrors`-style list; warnings (external refs, unresolved variables, truncation) returned with the import |
| 6 Extract servers and endpoint inventory | **proposed** — `servers[]` origins, `paths` × methods (`get/put/post/delete/patch/head/options/trace`), `operationId`, `summary`, `tags`, security requirement names, parameter counts; no bodies/examples stored beyond redacted metadata |
| 7 Review endpoints and methods | **proposed** — read-only table in the UI |
| 8 Compare server origins with the approved asset / scope | **proposed** — computed server-side, shown per origin; informational, never a grant |
| 9 Explicit analyst confirmation | **proposed** — acknowledgement in a `ConfirmDialog` before `POST …/specifications` |
| 10 Save specification + version | **proposed** — new table + endpoints (§7) |
| 11 API baseline assessment | **existing Nuclei run unchanged** (base URL only) **plus proposed `openapi-checks`** static conformance adapter (IMPORT mode, no network): e.g. missing `security` on operations, HTTP (non-TLS) servers, missing `responses`, undefined security schemes, examples containing secrets, deprecated operations — producing `NormalizedFinding`s through the existing ingestion (`scanner="openapi-checks"`, severity map already stubbed). |

## 7. Proposed architecture

### Storage
New table `api_specifications` (one row per imported version):
`id, asset_id FK, project_id FK (denormalised for guards), version int, is_current bool (partial unique on asset_id where is_current), format (json|yaml), spec_version (e.g. "3.0.3"), title, sha256, size_bytes, content text (normalised JSON serialisation of the parsed document, ≤2 MiB), servers jsonb, inventory jsonb (bounded, truncated flag), warnings jsonb, imported_by_id FK, imported_at, source ("upload")`.
Rationale: no filesystem/object storage, no new service, transactional with audit, project-scoped by FK, fits the existing JSONB style. Raw bytes are not kept; the normalised document is, so re-validation and diffing are possible.

### Parsing / validation
Standard library `json` + `yaml.safe_load` (already present); a small in-house validator (`app/services/openapi_service.py`): size/depth/count guards → format detection → structural checks → local `$ref` resolution with cycle detection → inventory extraction → server-origin comparison → secret scan. **No new dependency required.** A full JSON-Schema validation library (`openapi-spec-validator` + `jsonschema`) would be a justified later addition if strict conformance is needed; not required for Day 23 and it adds transitive dependencies — recommend deferring.

### Endpoints (all project-scoped, bearer auth)
| Method / path | Role | Purpose |
|---|---|---|
| `POST /api/v1/assets/{asset_id}/specifications/validate` | analyst, admin | body `{content, format?, label?}` → validation result (errors, warnings, servers, inventory summary, scope comparison); **no write** |
| `POST /api/v1/assets/{asset_id}/specifications` | analyst, admin (recommend admin for replacement, analyst for first import — to decide) | same body + `acknowledged: true` → 201 new current version; audit `api_spec.imported` |
| `GET /api/v1/assets/{asset_id}/specifications` | analyst, admin | version list (metadata only) |
| `GET /api/v1/specifications/{id}` | analyst, admin | metadata + inventory + warnings |
| `GET /api/v1/specifications/{id}/document` | analyst, admin | normalised document (JSON) |
| `DELETE /api/v1/specifications/{id}` | admin | optional; audit `api_spec.deleted` |
Errors: 401/403/404/409 (asset not `api`, concurrent version)/413 (size)/422 (validation).

### Static checks adapter (optional in Day 23, recommended as Phase 3)
Implement the already-registered `openapi-checks` as an `IMPORT`-mode adapter that reads the asset's **current stored specification** (never a URL), emits findings, and runs through the normal worker path (so authorization revalidation and audit apply) — but with `execution_mode=import` it performs no network action. Requires a seeded profile (`api-openapi-conformance`, module `api`, asset type `api`) via migration.

### Frontend
* Assets page → `api` asset drawer: "OpenAPI specification" section (current version, validate/upload drawer with textarea or file read in the browser, validation errors, servers with scope comparison, inventory table with pagination, version history).
* Day 22 API page: one informational line per asset ("specification vN · M operations · servers in scope: k/n") and, if the static adapter ships, the second profile appears automatically through `compatibleProfiles` (scanner adapter `openapi-checks` would need its own descriptor or a generic "import" descriptor).
* Services: `services/specifications.ts`; utils: `utils/openapi.ts` (client-side pre-checks: size, JSON/YAML detection only — no parsing of YAML in the browser without a dependency; the server is the validator).

### Tests
Backend: validator unit tests (limits, depth, cycles, external refs, secrets, servers/origins, inventory counts, Swagger 2 vs OAS 3.x), route tests (roles, project isolation, 413/422/409, versioning, audit), adapter tests with fixtures (if Phase 3). Frontend: node:test for `utils/openapi.ts` and the service; browser journey on the isolated test DB (requires the usual explicit approval for temporary accounts) or the Day 22 mocked harness.

## 8. Required changes

| Layer | Change | Unavoidable? |
|---|---|---|
| DB | new table `api_specifications` (+ indexes) via Alembic migration | **yes** for persistence/versioning (attributes cannot hold documents) |
| DB (Phase 3) | seed profile for `openapi-checks` | yes if the static adapter ships |
| Backend | `models/api_specification.py`, `schemas/api_specification.py`, `services/openapi_service.py`, `api/routes/specifications.py`, audit event types, tests | yes |
| Backend (Phase 3) | `scanners/api/openapi_checks.py` adapter replacing the `_planned` entry; registry wiring | optional |
| Backend | **no change** to `nuclei.py`, templates, manifest, proxy, allowlists, scope evaluation | — |
| Frontend | specification section/drawer, service, utils, Day 22 informational line, tests | yes |

## 9. Dependencies and operations

| Requirement | Needed? |
|---|---|
| New Python packages | **no** for the recommended design (`json`, `yaml.safe_load`, stdlib). `python-multipart` only if real multipart uploads are chosen (not recommended); `openapi-spec-validator`/`jsonschema` only for strict conformance (deferred). |
| New frontend packages | no (browser reads the file with `FileReader`; server parses) |
| Local storage / Docker services / API keys / paid services | none |
| Database migration | **yes** (new table; seed if Phase 3) — requires explicit approval and the test-DB-only verification path |
| Worker functionality | none for import; Phase 3 adapter runs through the existing worker with `execution_mode=import` (no network, no new container capability) |

## 10. Risks, limitations and phases

Risks: parser DoS (mitigated by pre-parse caps), SSRF (mitigated by never fetching), secret leakage via examples (scan + redact), scope confusion (comparison is informational; scanners unchanged), migration in a 30-day solo project (keep the table additive and reversible).
Limitations: Day 23 will not make Nuclei endpoint-aware; `spec_url` stays a label; no remote fetch; no JSON-Schema-level conformance; YAML anchors/aliases are expanded by `safe_load` (a "billion laughs" style alias bomb is mitigated by the byte and node caps, which must be enforced on the *expanded* structure as well).

Phases:
1. **Backend import + validation + versioning** (migration, service, routes, audit, tests) — no scanner impact.
2. **Frontend specification management** on the Assets page + Day 22 informational line; mocked-API browser verification; isolated-DB verification with approval.
3. **Static `openapi-checks` adapter** (IMPORT mode) + seeded profile + descriptor on the API page — findings through the existing ingestion; still no network.
4. (Future, separate approval) endpoint-aware Nuclei targets — would require changing the adapter's argv policy and the Day 13 security model; **not recommended for Day 23**.

## Recommendation

Day 23 **can be implemented safely without changing any existing Nuclei
security restriction**: OpenAPI import, validation, endpoint inventory,
server-origin comparison, versioning and (optionally) offline static checks
are additive backend/frontend work that never fetches external resources,
never writes files, never alters scope or targets, and never touches the
Nuclei adapter, its templates, manifest, proxy or allowlists. The one
unavoidable prerequisite is an Alembic migration for `api_specifications`
(plus a profile seed if the static adapter is included), which needs
explicit approval and must be verified against `vapt360_test` only. The
Day 22 UI wording ("no specification is read or imported by this adapter")
remains true and should stay until a future, separately approved phase
makes Nuclei endpoint-aware.
