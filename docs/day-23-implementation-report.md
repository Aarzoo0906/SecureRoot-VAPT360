# Day 23 — OpenAPI specification import, validation, inventory and offline API baseline checks

Date: 12 November 2026. Git `main` at `5c5dc7c` (unchanged); nothing staged,
committed or pushed; Day 21/22 work and all reconnaissance reports preserved.
**Completed in two sessions:** implementation up to the migration approval
gate, then — after explicit approval limited to `vapt360_test` — migration,
database-backed tests, full regression, security regression review and
real-API browser verification (§§20–25). No worker or scanner was started, no
live assessment ran, the development database was never touched. Nuclei
adapter, arguments, templates, manifest, proxy, egress, allowlists, TLS
restriction and timeout: 0 lines changed (`git diff` on those paths is empty;
template manifest re-verified by SHA-256).

## 1. Implementation summary

| Area | State |
|---|---|
| Data model `api_specifications` + Alembic migration | implemented; **applied to `vapt360_test` only** (§20) |
| Seed profile `api-openapi-checks` (separate migration) | implemented; **applied to `vapt360_test` only** (§20) |
| Safe parser / validator / references / inventory / servers / redaction (`openapi_parser.py`) | implemented, **54 unit tests executed** |
| Service with versioning + audit (`openapi_service.py`) | implemented; **17 DB-backed tests executed** |
| 7 REST endpoints (`routes/specifications.py`) | implemented, mounted, **DB-tested and browser-verified against the real API** |
| Offline `openapi-checks` adapter (IMPORT mode) replacing the planned stub | implemented, **11 unit tests executed** (no network, injected loader) |
| Frontend: specification section on `api` assets, import drawer, inventory, history, archive; Day 22 descriptor + Nuclei note | implemented, **183 node tests**, tsc/eslint/build clean, 22/22 mocked-API checks and **32/32 real-API browser checks** |

## 2. Architecture and data model

`backend/app/models/api_specification.py` → table `api_specifications`
(one row per imported version): `id, asset_id FK assets CASCADE, project_id FK
projects CASCADE (denormalised for guards, like scope_entries), version int,
source_format(10), spec_version(20), title(300), label(100), content text,
content_sha256(64), submitted_sha256(64), size_bytes, validation_status(20),
validation_summary jsonb, servers jsonb, inventory jsonb, path_count,
operation_count, redaction_count, created_by_id FK users SET NULL, created_at,
superseded_at, archived_at, archived_by_id FK users SET NULL, archive_reason(200)`.
Constraints: `uq(asset_id, version)`; partial unique index
`ix_api_specifications_current (asset_id) WHERE superseded_at IS NULL AND archived_at IS NULL`
(same pattern as `scope_approvals`); indexes on `asset_id`, `project_id`.

Why PostgreSQL text: documents are ≤2 MiB, must be transactional with their
audit event and project-scoped by FK; the project already stores approval
snapshots and finding evidence in the database and has no object storage.
No filenames are accepted or stored; nothing touches the filesystem.
Documents are **never** stored in `assets.attributes`.

Versioning: append-only. A replacement import inserts `version = max+1` and
sets `superseded_at` on the previous current row; identical canonical
content → 409. Deletion is **logical only** (`archived_at`, actor, reason;
admin); rows are never updated otherwise and never physically deleted by the
application. Archiving the current version leaves the asset without a
current specification (earlier versions are not resurrected).

## 3. Parser and validation behaviour (`backend/app/services/openapi_parser.py`)

* YAML: `yaml.SafeLoader` subclass `_StrictLoader` — no Python object tags
  (`!!python/...` → "invalid YAML"), duplicate mapping keys rejected,
  unhashable keys rejected, alias *uses* counted during composition and
  capped (alias bombs never expand).
* JSON: `json.loads` with `object_pairs_hook` (duplicate keys rejected),
  textual bracket-depth pre-check before the recursive parser.
* Both: byte cap before parsing, empty/NUL rejection, `RecursionError`
  caught and reported as "too deep", then an **iterative** walk enforcing
  depth and node caps on the expanded structure and refusing non-string keys
  and non-JSON value types.
* Supported: OpenAPI **3.0.x and 3.1.x** only. `swagger: "2.0"` and other
  versions are refused with an explicit error; never silently accepted.
* Structural validation with JSON-pointer locations: root object, `openapi`
  version, `info.title`/`info.version`, `paths` (3.1: may be absent with
  webhooks/components → warning), path keys (`/` prefix, no whitespace,
  ≤500 chars, template-shape ambiguity), path-item fields (only `$ref,
  summary, description, servers, parameters` and the 8 HTTP methods;
  `x-` extensions allowed), operations (`operationId` shape and uniqueness,
  `responses` required in 3.0 / warning in 3.1, response keys, `parameters`
  shape incl. `in`, `tags`, `security`, `requestBody`, `deprecated`),
  `servers` (array, ≤20, string `url`), `components` groups, root `security`.
  Collection stops after 200 errors.

## 4. Resource limits (constants in `openapi_parser.py`)

| Limit | Value | Reason |
|---|---|---|
| `MAX_DOCUMENT_BYTES` | 2 MiB | large public specs are ~1 MiB; the API has no body limit middleware, so the parser and the Pydantic `max_length` enforce it |
| `MAX_DEPTH` | 64 | real documents are < 20 levels |
| `MAX_NODES` | 200 000 | bounds memory after alias expansion |
| `MAX_PATHS` / `MAX_OPERATIONS` | 2 000 / 10 000 | inventory stays displayable and storable |
| `MAX_REF_DEPTH` | 32 | `$ref → $ref` chains |
| `MAX_YAML_ALIASES` | 200 | alias uses; a billion-laughs document needs thousands |
| per operation | 50 parameters, 10 tags, 30 responses | bounded inventory rows |
| `MAX_ERRORS` | 200 | bounded 422 bodies |

All are enforced before expensive work; tests exercise each (monkeypatched
smaller where needed).

## 5. Local reference handling

Every `$ref` is collected iteratively. Values must be strings starting with
`#`; `#/…` pointers are resolved with RFC 6901 unescaping against the
in-memory document only. **Any other form — `http(s)://`, `file:`, relative
documents, `urn:`, `//host`, `#components/...` without the slash, empty — is
a validation error** ("external or non-local $ref is not permitted") and the
document cannot be imported. Missing targets are errors; direct `$ref` chains
are depth-limited (error beyond 32) and cycles are reported as warnings and
left unresolved (recursive schemas are legitimate). Nothing is ever fetched
or opened: parser and adapter tests monkeypatch `socket` to fail on any use.

## 6. Secret handling and redaction

`redact_document()` walks the parsed document and replaces with
`[REDACTED]`: (a) scalar values under secret-like keys (`is_secret_key` from
`app/workers/redaction.py` plus `authorization`, `x-api-key`, `cookie`,
`set-cookie`); (b) strings ≥8 chars under `example/examples/default/value`
holders that look like tokens (JWT, AWS key id, `sk-`, GitHub/Slack shapes)
or match the platform's redaction patterns; (c) any free text (descriptions,
summaries, titles, other strings) through `redact_text`. Structural fields
(`name`, `in`, `type`, `scheme`, …) are kept so `securitySchemes` remain
meaningful. **The canonical stored document is the redacted one; the text as
submitted is never retained** — only its SHA-256 (`submitted_sha256`) and the
canonical SHA-256. Validation responses, documents, inventory and audit
metadata are all derived from the redacted copy. Detection is pattern-based
and best effort; the UI and this report say so explicitly (a plain
high-entropy string in a free field is not recognised — tested).

## 7. Endpoint inventory

Per path × method: `path, method, operation_id, summary (redacted, ≤200),
tags (≤10), parameters (path-level + operation-level, ≤50: name/in/required
or `$ref`), parameter_count, request_body (bool), responses (sorted codes,
≤30), security ∈ {declared, none, inherited, undeclared}, deprecated`. No
examples, schemas, bodies or descriptions are copied (tested). Stored as
JSONB on the version row; served paginated. The UI labels it "documentation
only: a listed endpoint is not an approved target and is not passed to any
scanner".

## 8. Server-origin comparison (informational)

`extract_servers` classifies each declared server: `absolute` (origin
computed with default-port normalisation), `relative`, `template` (variables
substituted by their defaults when all have one; otherwise unresolved),
`invalid`. `compare_servers` labels each against the asset target's origin:
`match / mismatch / relative / unresolved / invalid`; missing servers →
warning "treated as the relative server '/'". The comparison never changes
`assets.target`, attributes, `is_in_scope`, scope entries, approvals or any
scanner target (DB test `test_import_does_not_change_asset_target_scope_or_attributes`).
No declared server is contacted.

## 9. API endpoints (all bearer-authenticated; `backend/app/api/routes/specifications.py`)

| Method / path | Roles | Request | Response | Errors |
|---|---|---|---|---|
| `POST /api/v1/assets/{asset_id}/specifications/validate` | analyst, admin | `{content, format?: json\|yaml, label?}` (closed schema, content ≤ 2 MiB+1) | 200 `ValidationResult` (`valid, status, spec_version, title, source_format, errors[{path,message}], warnings[], summary{}, servers[], asset_target, inventory_preview (≤50), operation_count, path_count, redaction_count, content_sha256, submitted_sha256, size_bytes`) — 200 even when invalid | 401/403; 404 asset; 422 non-`api` asset or unparseable input `{detail, errors[]}` |
| `POST /api/v1/assets/{asset_id}/specifications` | analyst, admin | same + `acknowledged: true` | 201 `Specification` (metadata only) | 404; 409 identical to current / concurrent version; 422 not acknowledged, invalid `{detail, errors[]}`, non-api asset |
| `GET /api/v1/assets/{asset_id}/specifications?include_archived=` | analyst, admin | — | `Specification[]` newest first | 404, 422 non-api |
| `GET /api/v1/specifications/{id}` | analyst, admin | — | `Specification` | 404 (also when the row's project no longer matches its asset) |
| `GET /api/v1/specifications/{id}/document` | analyst, admin | — | `{id, version, content_sha256, redaction_count, document}` (canonical, redacted) | 404 |
| `GET /api/v1/specifications/{id}/inventory?limit≤500&offset` | analyst, admin | — | `{items, total, limit, offset}` | 404 |
| `POST /api/v1/specifications/{id}/archive` | **admin** | `{reason 3–200}` | `Specification` | 404, 409 already archived |

Permission rationale (documented in the router): importing is assessment
work on an existing asset (like queueing a job) → analyst/admin; archival
alters the team's view of history → admin, like asset deletion; viewers 403.
Errors never echo document content.

## 10. Authorization and project isolation

Every service function loads the asset and refuses non-`api` types (422);
`project_id` is copied from the asset at import and re-checked on every
read (`get_specification` returns 404 if the row's project no longer matches
its asset's project); lists are per asset. Imports and archives take the
project row lock (`lock_project`) so versions serialise and the write is
consistent with the rest of the platform's mutation path. Client-supplied
project ids are never trusted: routes are addressed by asset/specification
id only. Nothing grants scan eligibility: the Day 10/19 scope evaluation is
untouched and the worker revalidation is unchanged.

## 11. Audit events

Written in the same transaction as the row (flush → record → commit):
`api_spec.imported` (first version), `api_spec.replaced` (subsequent),
`api_spec.archived`. Actor, project and asset are set. Metadata contains
only identifiers, version numbers, hashes, format/spec version, validation
status and counts (`path_count, operation_count, servers_matching,
servers_mismatching, warning_count, redaction_count, size_bytes`) — no
content, no paths, no inventory (DB test asserts `AKIA`, `paths` and
`/invoices` are absent). Validation is not audited (read-only, would flood
the log while editing).

## 12. Offline adapter (`backend/app/scanners/api/openapi_checks.py`)

`OpenApiChecksAdapter` implements the registered `openapi-checks` id
(`ExecutionMode.IMPORT`, module `api`, asset type `api`, `implemented=True`),
replacing the `_planned` stub in `registry.py`. It reads the asset's
**current** stored specification through an injectable `DocumentLoader`
(default: a short read-only `SessionLocal()` query via
`openapi_service.current_specification`; tests inject a dict). No socket is
opened; no HTTP, DNS, TLS, Nuclei, ZAP or external `$ref` (external refs
were already refused at import). Closed config `OpenApiChecksConfig
{max_duration_minutes 5–60 (5), checks: "baseline"}`; `build_arguments`
returns `[]` (nothing executes). Without a current specification →
`adapter_unavailable` ("import one first"); corrupt stored JSON →
`output_parsing_failure`; non-OpenAPI → `invalid_scanner_output`.

Rules (title · severity · CWE): `OAS-SERVER-HTTP` medium CWE-319 ·
`OAS-SERVER-ORIGIN-MISMATCH` informational · `OAS-NO-SECURITY-SCHEMES`
medium CWE-306 (tentative) · `OAS-OP-SECURITY-UNDECLARED` low CWE-306
(tentative) · `OAS-OP-SECURITY-DISABLED` low CWE-306 (state-changing
methods with `security: []`) · `OAS-SCHEME-BASIC` low CWE-522 ·
`OAS-SCHEME-APIKEY-QUERY` low CWE-598 · `OAS-SCHEME-OAUTH-IMPLICIT` low
CWE-1390 · `OAS-OP-DEPRECATED` / `OAS-OP-NO-OPERATIONID` /
`OAS-OP-NO-RESPONSES` informational · `OAS-DOC-REDACTED-VALUES` medium
CWE-798. Wording states documentation facts ("has no security requirement
… may still be protected by means the document does not describe"); tests
assert the words "exploit"/"vulnerable" never appear. Findings are
`NormalizedFinding`s (`scanner="openapi-checks"`, `scanner_finding_id` = rule,
`location` = `path#METHOD` / `servers[i]` / `components/securitySchemes/x` /
`document`, redacted bounded evidence excerpt) — fingerprint-stable across
runs (tested) and flow through the unchanged ingestion, lifecycle and
occurrence rules. Metadata is flat scalars (`offline: true, network_access:
false, specification_version, specification_sha256, rule_NN_count,
rules_fired`); the metadata secret-guard rejected a key containing "apikey"
during development, which is why rule counters are indexed.

**Not database/worker-verified**: an end-to-end job (queue → worker →
ingestion) needs the migration, the seed and a worker process; none was run.

## 13. Migration and profile seed — APPROVAL GATE (nothing applied)

| Item | Value |
|---|---|
| Table migration | `backend/alembic/versions/2026_11_12_1800-d7e2a9c4b1f3_api_specifications.py`, revision `d7e2a9c4b1f3`, **parent `c41f7b92d5e8`** (current head of both databases) |
| Creates | table `api_specifications` (columns in §2), FKs `assets CASCADE`, `projects CASCADE`, `users SET NULL` ×2, PK, `uq_api_specifications_asset_id_version`, indexes `ix_api_specifications_asset_id`, `ix_api_specifications_project_id`, partial unique `ix_api_specifications_current` |
| Downgrade | drops the three indexes and the table → **every imported specification is lost** (documentation data only; no finding, scope or job row references it) |
| Seed migration | `backend/alembic/versions/2026_11_12_1810-e8f3b0d5c2a4_seed_openapi_checks_profile.py`, revision `e8f3b0d5c2a4`, parent `d7e2a9c4b1f3` — inserts one `scan_profiles` row: id `7b1d4a0e-0007-4f2a-9c1e-000000000007`, key `api-openapi-checks`, name "API - OpenAPI specification checks (offline)", module `api`, adapter `openapi-checks`, config `{max_duration_minutes: 5, checks: "baseline"}`, enabled. Downgrade deletes the row (fails if jobs reference it — `scan_jobs.profile_id` is RESTRICT) |
| Required for | table: all import endpoints and the frontend section; seed: queueing the offline checks from the API page (the descriptor exists in the UI already and shows "no enabled profile" until seeded) |
| Test target | `vapt360_test` only (`TEST_DATABASE_URL` → `127.0.0.1:5433/vapt360_test`; the pytest `test_engine` fixture runs `alembic upgrade head` against it, guarded by `assert_safe_test_database`, and the actual bound `current_database()` was verified as `vapt360_test`) |
| Development DB | `vapt360` will not be touched; verified now at rev `c41f7b92d5e8`, 1 user, 6 profiles, no `api_specifications` table |

Blocked pending approval: `pytest tests/test_specifications_api.py` (17
collected tests) and any full-suite run (878 tests collected; the fixture
would apply both migrations to `vapt360_test`).

## 14. Frontend implementation

| File | Purpose |
|---|---|
| `frontend/src/services/specifications.ts` | typed client for the 7 endpoints; JSON text bodies; 30 s timeout for document posts |
| `frontend/src/services/api.ts` (modified) | `parseErrorDetail` understands structured `{detail, errors[{path,message}]}` 422 bodies → `fieldErrors` keyed by JSON pointer |
| `frontend/src/utils/specifications.ts` | format detection, client pre-checks (2 MiB, NUL), comparison/security labels, observations, issue grouping, pretty pointers, error mapping, the fixed Nuclei note |
| `frontend/src/components/specifications/SpecificationImportDrawer.tsx` | paste / **load file in the browser** (`FileReader`; name shown but never sent) → Validate → review (errors with locations, warnings, servers vs. asset, observations, inventory preview) → acknowledgement → Import (`runExclusive`); stale-review guard when the text changes |
| `frontend/src/components/specifications/InventoryTable.tsx` | inventory rows with method/security tones |
| `frontend/src/components/specifications/SpecificationSection.tsx` | section on `api` asset drawers: current version (hash, counts, servers), paginated inventory, version history with show-archived, archive dialog (admin, reason required) |
| `frontend/src/components/specifications/SpecificationStatusNote.tsx` | Day 22 API page note: spec status + the four fixed statements (Nuclei base-URL only, endpoints not passed to Nuclei, no scope expansion) |
| `frontend/src/pages/Assets.tsx` (modified) | mounts the section for `asset_type === "api"` |
| `frontend/src/utils/assessment.ts` (modified) | third descriptor `OPENAPI_DESCRIPTOR` (offline checks, `api-openapi-checks`), scanner-exact job attribution so Nuclei and OpenAPI-checks histories do not mix |
| `frontend/src/pages/ScannerAssessment.tsx` (modified) | mounts the note for module `api` |

Roles mirrored from the backend: import for analyst/admin, archive for
admin, viewer sees nothing (project read refused).

## 15. Tests — exact results

| Suite | Executed | Result |
|---|---|---|
| `backend/tests/test_openapi_parser.py` | yes (no DB fixtures requested) | **54 passed** — valid JSON/YAML, format detection, 8 unparseable cases (incl. python tag, duplicate keys, NUL), size, nesting (JSON+YAML), node count, alias bomb, anchors, 12 structural error locations, Swagger 2, 3.1 rules, path/operation caps, local refs, missing refs, pointer escaping, cycles, chain depth, 10 external/malformed ref forms with socket guard, server classification/comparison, missing servers, redacted descriptions, inventory states, no examples/bodies, redaction, best-effort limit, deterministic canonical text |
| `backend/tests/test_openapi_checks.py` | yes | **11 passed** — registration/import mode, clean doc, every rule + severity/CWE + severity map, no-schemes rule, no exploit wording, redacted bounded evidence, fingerprint stability/dedup, no spec → adapter_unavailable, wrong type / bad config / smuggled key, corrupt stored doc, external refs never followed (socket guard) |
| `backend/tests/test_specifications_api.py` | **no — blocked by the approval gate** | 17 tests collected: validate (no write, structured errors, external refs, non-api/unknown asset, oversize not echoed), import v1→v2 with v1 still readable, acknowledgement + validity required, asset/scope/attributes unchanged, redacted storage + paginated inventory, viewer denied everywhere + 401, archive admin-only/logical/audited/409, cross-project 404, audit without content/secrets, `spec_url` never fetched, closed request schema |
| Existing backend suite | not re-run (fixture would migrate `vapt360_test`) | last executed result 796 passed (12 Nov); 878 now collected |
| `npm test` | yes | **183 passed, 0 failed** (167 + 16: service 5, utils 11 incl. descriptor/attribution/profile matching/Nuclei note) |
| `tsc -b`, `eslint .`, `npm run build` | yes | clean / 0 problems / OK (default `dist`, 0 refs to the mock origin) |

No existing test was weakened; one Day 22 assertion (`SCANNERS.length`) was updated from 2 to 3 for the new descriptor.

## 16. Browser verification (mocked API, no backend, no database, no accounts)

Same harness as Day 22 (`journeys_spec_mock.mjs`): headless Edge with
DevTools `Fetch` interception answering every request to an origin nothing
listens on; synthetic users exist only in the mock router. **22 passed, 0
failed; no runtime exceptions, no unmocked routes.** Covered: section on API
assets only; empty state and `spec_url` "not fetched" label; import drawer
controls (format select, Load file…, textarea, disabled buttons); invalid
document → "Invalid" with external-`$ref` error and pretty path, no
acknowledgement, import disabled; unparseable YAML → structured 422 without
echoing the text; valid review (version/title, warning, match + "not covered
by this asset" mismatch, observations, inventory security states,
documentation-only note); acknowledgement gating; **double click → one
POST**; version 1 shown with hash/counts/servers/inventory/history;
identical document → 409 in the drawer; editing clears the review; changed
document → version 2 current, v1 superseded; archive dialog requires a
reason; archived → no current version, visible under "Show archived"; API
page with three scanner cards, Nuclei preselected, the specification note
with the fixed statements and unchanged Nuclei config (5 / s, 15 min);
OpenAPI-checks scanner shows "no enabled profile" (seed pending); analyst can
import but has no Archive; viewer sees no asset drawer; responsive
360/768/1366 with the import review open. Screenshots in the scratchpad.

Not browser-verified against the real API (needs the migration): the real
validation results and the stored document; contracts are identical to the
service/route code and the DB tests.

## 17. Security review

| Concern | Control |
|---|---|
| Malicious YAML/JSON, bombs, nesting, size | §3–4; tested |
| SSRF / external refs / `spec_url` | never fetched; refused at validation; socket-guarded tests on parser, adapter and (written) route test |
| Secrets in documents | redacted canonical copy; submitted text not retained; audit metadata content-free; UI never echoes document text in errors |
| Filenames / filesystem | none accepted; JSON text bodies only |
| Cross-project | FK + re-check; 404 on mismatch; tests |
| Scope / targets | comparison informational; no asset/scope/target mutation (tested); inventory never reaches any scanner; Nuclei untouched (0 diff) |
| Roles | analyst/admin import, admin archive, viewer 403; closed request schemas |
| Audit | same transaction; identifiers/hashes/counts only |
| Offline adapter | no network by construction; flat metadata; adapter_unavailable without a spec |
| Duplicate submission | `runExclusive`, browser-verified |

## 18. Known limitations

* Validation is structural, not full JSON-Schema conformance (a
  `jsonschema`/`openapi-spec-validator` dependency was deliberately avoided).
* YAML anchors/aliases are expanded by `safe_load`; the byte, alias and node
  caps bound this but very alias-heavy legitimate documents may be refused.
* Redaction is pattern-based and best effort.
* Server-variable templates without defaults cannot be compared.
* Inventory is capped (2 000 paths / 10 000 operations); larger documents are refused rather than truncated.
* The Nuclei adapter remains base-URL-only; the specification does not and must not influence it.
* Adapter end-to-end (queue → worker → ingestion) and the DB-backed tests await the migration approval; no worker will be started in any case.

## 19. Features not implemented / outstanding

* Not implemented: fetching `spec_url`; multipart upload; JSON-Schema-level validation; diffing between versions in the UI; endpoint-aware Nuclei targeting (out of scope by policy).
* **Outstanding approval requirements:** (1) apply `d7e2a9c4b1f3` to `vapt360_test` and run `tests/test_specifications_api.py` + the full suite; (2) apply `e8f3b0d5c2a4` (profile seed) to `vapt360_test` for the queue-path tests; (3) a later, separate decision for the development database. Nothing in this report implies approval.


---

# Completion session (after explicit migration approval)

## 20. Migration execution and database identity

Approval received for `d7e2a9c4b1f3` and `e8f3b0d5c2a4`, **limited to
`vapt360_test`**. Pre-flight through the actual SQLAlchemy engine (not env
vars): `assert_safe_test_database` → `127.0.0.1:5433/vapt360_test`;
`current_database() = vapt360_test` on server `172.20.0.2:5432`
(`vapt360-postgres`); revision `c41f7b92d5e8`; URL ≠ development URL. The
URL was passed explicitly to `alembic upgrade`, run twice (`d7e2a9c4b1f3`,
then `e8f3b0d5c2a4`) with `current_database()` re-checked after each step.

Result: `vapt360_test` at **`e8f3b0d5c2a4`**, 15 tables (was 14);
`api_specifications` with 25 columns exactly as specified (nullability and
defaults verified from `information_schema`); indexes `pk_api_specifications`,
`uq_api_specifications_asset_id_version`, `ix_api_specifications_asset_id`,
`ix_api_specifications_project_id`, `ix_api_specifications_current`
(`UNIQUE … WHERE superseded_at IS NULL AND archived_at IS NULL`); 4 FKs with
the intended cascade rules; 7 profiles (the 6 original rows unchanged +
`api-openapi-checks`, config `{"checks": "baseline", "max_duration_minutes": 5}`,
enabled); other tables' row counts unchanged (0). **Development DB `vapt360`:
unchanged throughout — rev `c41f7b92d5e8`, 14 tables, 6 profiles, 1 user, no
`api_specifications`.** The Alembic script directory has a single head.

## 21. Defects found by the database-backed and regression tests (fixed, Day 23 code only)

1. **Error-body leak (security):** Pydantic's `max_length` on `content`
   echoed the oversized document inside the 422 body. Fixed by removing the
   schema-level cap; the parser's byte cap now yields the structured,
   content-free 422 (`test_oversized_content_is_refused_without_echoing_it`).
2. **Model/migration drift:** the model lacked the `server_default`s the
   migration declares on six columns (`compare_metadata` reported 6
   differences). Fixed in the model; `compare_metadata == []` now holds.
3. **Seed downgrade:** `DELETE … WHERE id = :id` compared `uuid = varchar`
   and failed in the round-trip test. Fixed with `CAST(:id AS uuid)`; the
   downgrade→upgrade round trip (`a3c368f65aad` ⇄ head) passes.
4. Test bug: `client.get(json=…)` in the viewer test.
5. Expectation updates for the new inventory (not weakenings): 7 seeded
   profiles instead of 6; `openapi-checks` among implemented adapters;
   `api-openapi-checks: True` in the profile matrix; `THIS_REVISION` =
   `e8f3b0d5c2a4` in `test_finding_models.py`.

Files touched in this session: `backend/app/schemas/api_specification.py`,
`backend/app/models/api_specification.py`, the seed migration,
`backend/tests/test_specifications_api.py`, `backend/tests/test_scanner_adapters.py`,
`backend/tests/test_scan_jobs.py`, `backend/tests/test_finding_models.py`, this report.

## 22. Test results (all executed in this session)

| Suite | Executed | Passed | Failed | Skipped |
|---|---|---|---|---|
| `tests/test_specifications_api.py` (DB-backed, `vapt360_test`) | 17 | **17** | 0 | 0 |
| Full backend suite (`pytest`, `vapt360_test`) | **878** | **878** | 0 | 0 (`-rs`: none) |
| Frontend `npm test` | **183** | **183** | 0 | 0 |
| `tsc -b --noEmit` / `eslint .` / `npm run build` | — | clean / 0 problems / OK (default `dist`, 0 refs to the test origin) | | |
| `python -m compileall app alembic/versions tests` | — | OK | | |
| `pip check` | — | no broken requirements | | |
| `npm ls --depth=0` | — | no missing / invalid / extraneous packages | | |
| Alembic | — | single head `e8f3b0d5c2a4`; test DB at head; model ⇄ schema `compare_metadata == []` | | |

## 23. Security regression review (executed)

| Check | Result |
|---|---|
| Nuclei adapter, results parser, argv policy | `git diff` empty (0 lines) |
| Nuclei templates and manifest | 7 files; every SHA-256 in `MANIFEST.sha256` re-verified |
| Proxy / egress (`infra/`, `docker-compose.yml`, `Dockerfile.worker`) | `git diff` empty |
| Scope service, finding ingestion / identity, worker | `git diff` empty; `test_finding_ingestion`, `test_finding_identity`, `test_nuclei_adapter` and the new suites pass together (314 tests) |
| External `$ref` / `spec_url` never fetched | Day 23 backend code imports only `urllib.parse`; `spec_url` appears only in a docstring; socket-guarded tests in parser, adapter and route suites |
| Imported endpoints do not expand scope | `test_import_does_not_change_asset_target_scope_or_attributes`; browser: mismatching server shown as "not covered by this asset", asset/scope untouched |
| Offline checks make no network requests | socket-guarded adapter tests; `build_arguments() == []`; metadata `network_access: false` |
| Evidence / audit free of secrets | DB test on audit metadata; browser check that neither the validate response, the stored document nor the review UI contains the planted `AKIA…` example |
| Cross-project access | `test_cross_project_reads_are_not_possible_through_another_asset` (list isolation + tampered row → 404) |
| Error bodies | oversize/invalid 422s carry no document text (§21.1, tested) |

## 24. Browser verification against the real API (`vapt360_test`)

Isolated setup as on Days 19–22: temporary admin/analyst/viewer accounts in
`vapt360_test` only (existing helper; deleted afterwards), test API on 8001
bound to `vapt360_test` (asserted), `vite preview` on 4173 with a test-origin
bundle (hash matched `dist`), headless Edge via DevTools. Fixtures through the
API: client, project, `api` asset with a `spec_url` attribute, `ip_address`
asset, approved authorization.

**32 passed, 0 failed; no runtime exceptions; only the 5 expected HTTP
errors (401/403/409/422).** Verified: specification section only on the
`api` asset (empty state, `spec_url` "not fetched" label); real validator
responses — external `$ref` → Invalid with located error, duplicate YAML key
→ 422 without echoing the text, Swagger 2.0 refused; valid review with
servers match/mismatch, observations (1 `security: []`, 1 http server, 1
redacted value), inventory security states, planted `AKIA…` example absent
from the review section, the validate response and the stored document;
double click → one version; audit `api_spec.imported` with actor, hash and
counts and no content; identical re-import → real 409; changed document → v2
current / v1 superseded and still readable; API page: Nuclei offers only
`api-passive`, shows "Version 2 imported" and the fixed statements, config
unchanged (5 / s, 15 min); the OpenAPI-checks scanner offers the seeded
`api-openapi-checks` profile ("Network: None"), eligible per backend; a job
was queued through the real API (201 `queued`, scanner `openapi-checks`, no
worker, never started — no worker exists) and cancelled; override smuggling
→ 422; archive via UI (reason required) → no current version, archived
visible, reason stored; analyst can import but not archive (UI + 403);
viewer 403 on all five read/write routes; Day 21 Network page (ip asset
only), Day 22 web page, Scan Center, Scan History drawer, Vulnerabilities,
Authorizations, Dashboard render; responsive 360/768/1366 with the import
review open.

Teardown: journey rows deleted, 3 temporary users removed, credentials file
deleted, API/preview/headless Edge stopped (the user's own dev API on 8000
and Edge windows untouched), `dist` rebuilt with the default origin. Final
state: `vapt360_test` at `e8f3b0d5c2a4`, 7 profiles, **0 rows in every other
table**; `vapt360` unchanged.

**Not verified (by design):** worker execution of the offline-checks job (no
worker was started) — the adapter is covered by unit tests only.

## 25. Remaining limitations

Unchanged from §18, plus: the development database has not received the
Day 23 migrations (a separate decision); the offline-checks job path is
verified up to the queued state only.
