# Phase 2A + Phase 2B — consolidated technical review and acceptance audit

Date: 2026-12-02. Read-only audit of the uncommitted Phase 2A (SBOM
vulnerability intelligence) and Phase 2B (VEX) work on `main` at
`1769a4ed2c7104d9145b1fb609b9e5acd52a4c80`. No application, test, migration,
configuration or environment file was changed; no database was created,
connected to or modified; nothing was staged. This report is the only file
created.

**Follow-up (2026-12-02):** findings M1–M4 and L1, L5 were addressed by the corrective task; see
[phase2a-phase2b-corrective-verification-report.md](phase2a-phase2b-corrective-verification-report.md). This audit text is
kept as it was written.

Evidence labels: **[run]** executed during this audit; **[hist]** historical
result, supporting artefact inspected but not re-executed; **[src]** source
inspection; **[nv]** not verified.

## 1. Executive summary

Phase 1 SBOM Management, the Phase 2A matching engine, catalogue and project
analysis, and the Phase 2B VEX module form a coherent, layered addition behind
three default-off feature flags. The migration chain is linear with a single
head (`a4c6e8f0b2d1`); every new tenant table has row-level security, PUBLIC
and the scanner worker have no access, and history tables are insert-only for
the application. Source review found **no Critical or High defect**. It found
four Medium items (one design risk, one scalability bound, two verification
gaps) and several Low/Informational items, all documented below with
remediation.

All database-free backend tests (1,002), frontend unit tests (822), type
checks and lint were **re-run and passed** during this audit; the mocked
browser suite (105) was also **re-run and passed**. PostgreSQL and real-browser evidence is
historical (disposable databases, already dropped) and could not be
re-executed in a read-only audit.

**Conclusion: technically acceptable for staging preparation**, with the
Medium items tracked; **not production-ready** (migrations not applied to any
real environment, production-scale behaviour unmeasured, see section 20).

## 2. Audit scope

Repository state, Git safety, architecture and integration, the Alembic chain
and model/migration consistency, source-level security (authn/z, RLS, parsing,
intelligence, VEX, frontend, external communication), tests and evidence,
performance evidence, documentation, feature flags. Out of scope: running
PostgreSQL-backed tests, starting the API, applying migrations, load tests,
DPDPA.

Files inspected in depth: `backend/app/modules/sbom_vex/*.py`,
`backend/app/models/sbom_vex.py`, the four Phase 1–2B migrations
(`a7c9e2f4b6d8`, `c8e1a3f5b7d9`, `e3b5d7f9a1c4`, `a4c6e8f0b2d1`),
`backend/app/modules/sbom/parsers/safe_xml.py`, `backend/app/core/rate_limit.py`,
`backend/app/core/config.py`, `backend/app/modules/__init__.py`,
`frontend/src/services/api.ts` (diff), `frontend/src/services/sbomVex.ts`,
`frontend/src/utils/sbomVex.ts`, `frontend/src/pages/SbomVex.tsx`,
`frontend/src/components/sbom/SbomVex*.tsx`,
`frontend/src/components/sbom/SbomVulnerabilityDetail.tsx`, `frontend/src/App.tsx`,
the test files listed in section 12, and the documents in section 14.
Phase 2A modules (`sbom`, `sbom_vulnerabilities`, catalogue) were reviewed by
targeted search (XML, outbound HTTP, dynamic SQL, deserialisation, HTML
sinks), not line by line.

## 3. Repository and Git state [run]

| Item | Value |
| --- | --- |
| Branch / HEAD | `main` / `1769a4e` (last commit "complete VAPT360 user administration and master sprint") |
| Staged / deleted / renamed | 0 / 0 / 0 |
| `git status --porcelain` | 108 entries: 20 modified tracked files (+359 / −18 lines), 88 untracked entries (197 untracked files with `--untracked-files=all`) |
| `.env` / `backend/.env` (SHA-256, 16) | `d2271dc09b850c00` / `1c97a340962ca13e` (unchanged; both git-ignored) |
| Dependency manifests | none changed (`package.json`, lock files, requirements untouched) |
| Secrets scan (quoted keys/tokens ≥ 12 chars, AWS/GitHub/OpenAI patterns, private keys, credentialed connection strings) over all changed and untracked files | no match |
| Large or binary files | largest untracked file 62 KB (a test); one binary: `infra/lab/synthetic-apk/src/build/resources.zip` (370 bytes, 2026-11-20, pre-dates Phase 2A, unrelated lab artefact) |
| Ignored | `.env`, `backend/.env`, `backend/venv`, `frontend/dist` |

Changed files by category:

| Category | Files |
| --- | --- |
| Backend wiring (modified) | `app/api/__init__.py`, `app/cli.py`, `app/core/config.py`, `app/core/rate_limit.py`, `app/models/__init__.py` |
| Backend new | `app/modules/` (74 files: `sbom`, `sbom_vulnerabilities`, `sbom_vex`, registry), `app/models/sbom.py`, `vulnerability.py`, `sbom_vulnerability.py`, `sbom_vex.py` |
| Migrations new | `a7c9e2f4b6d8` (SBOM), `c8e1a3f5b7d9` (catalogue), `e3b5d7f9a1c4` (analysis), `a4c6e8f0b2d1` (VEX) |
| Backend tests | 1 modified (`test_finding_models.py`), about 40 new `test_sbom_*`, `test_vuln_*`, `test_feature_modules.py`, support files, `tests/fixtures/` (8) |
| Frontend modified | `App.tsx`, `Sidebar.tsx`, `navigation.ts`, `services/api.ts`, `types/index.ts`, `utils/routes.ts`, `utils/roles.test.ts`, `e2e/fixtures.ts` |
| Frontend new | 6 pages, 19 components, 9 services, 10 utils, 4 hooks, 4 mocked specs, 10 real-browser files |
| Docs | 6 modified, 5 new (`sbom-management.md`, `vulnerability-intelligence.md`, `vex.md`, `phase2b-vex-report.md`, `phase2b-final-browser-verification.md`) plus this report |
| Unrelated pre-existing | `infra/lab/synthetic-apk/` (4 files) |

No unrelated change, no deleted user file, no dependency change found.

## 4. Architecture review

* **Layering [src].** Pure, database-free cores (SBOM parsers, the 2A
  matching engine under `sbom/vulnerabilities`, VEX `parsing`, `correlation`,
  `reconciliation`) under thin repository/service/route layers. All 73 module
  files import cleanly with no circular import [run]; no unused import [run].
* **Reuse [src].** VEX reuses the Phase 1 bounded parser executor and safe
  JSON loader, the SBOM `ProjectAccess`, upload reader and file-name cleaner,
  the 2A PURL/CPE parsers and canonical-identifier rule, the 2A latest
  completed analysis and match rows, and the 2A catalogue (no second
  catalogue).
* **Separation of results [src].** VEX never writes `sbom_*` or `vuln_*`
  rows; reconciliation combines 2A matches, statements and decisions at read
  time, so the automated match is never overwritten.
* **Traceability [src].** Every statement keeps `document_id`, ordinal, the
  original status/justification and a bounded copy of the source statement;
  documents keep hash, format, version, author/publisher and lifecycle.
* **Scoping [src].** Decisions are unique per (project, canonical id,
  component identity key); composite FKs `(id, project_id)` keep children in
  their parent's project.
* **Registration [src, run].** `build_default_registry` registers `sbom`,
  `sbom-vulnerabilities`, `sbom-vex` (listed in key order); the flag matrix
  test proves routes mount only with the required flags; the frontend shows
  each page only when discovery reports its module and renders the module gate
  before any page branch (`modules.test.ts`).
* **Transactions [src].** One commit per import / decision / withdrawal;
  refusals roll back; the 2B performance run proved a failed import leaves no
  rows [hist].
* **Query patterns [src].** Bulk inserts, grouped updates, set-based
  correlation, paginated lists (≤ 200, offset ≤ 100,000). Whole-project
  reconciliation is unbounded (finding M2).

## 5. Phase 2A assessment

| Area | Assessment |
| --- | --- |
| Phase 1 SBOM | CycloneDX JSON/XML 1.4–1.6, SPDX JSON/Tag-Value 2.2–2.3; hardened expat XML (DOCTYPE, entity, notation, external entity refused; element and depth limits) [src]; 1002-test DB-free set includes 197 parser/ingestion/security tests [run] |
| 2A.2 matching | PURL/CPE parsing, version schemes, OSV ranges, NVD CPE bounds; confirmed only from OSV ranges (DB constraint, [hist]); 228 DB-free tests [run] |
| 2A.3 catalogue | Offline OSV/NVD importers via CLI with system-id gate; global tables without RLS, application SELECT only; 119 DB-free tests [run] |
| 2A.4 analysis | Queued/running lifecycle, partial unique index (one active analysis per project), in-process bounded executor, rate limit, audit; 108 DB-free tests [run]; DB tests 31 [hist] |
| 2A browser | Mocked suite [run, section 12]; real-browser 31 passed in the 2A run 2 (artefacts in the session scratchpad: enabled 14, inventory 15, disabled 1, vulnerabilities-disabled 1) [hist]; not re-run after Phase 2B edited shared 2A screens (finding M4) |

## 6. Phase 2B assessment

| Area | Assessment |
| --- | --- |
| Documents | Size, depth, node and statement limits; XML refused unparsed; SHA-256 duplicates; version conflicts; supersession; withdrawal; failed imports recorded without content [src, run: 41 parsing + 40 API tests] |
| Correlation | Exact PURL (qualifier subset) then concrete CPE; ambiguous never applied; project-scoped inventory [src, run: 34 tests] |
| Reconciliation | Newest per publisher, conflicts unresolved automatically, stale decisions, explanations always caveat "affected" [src, run] |
| Decisions | Optimistic concurrency, reopen, insert-only history, statement applicability check [src, hist: DB 18 tests, real browser] |
| Intelligence | Aliases grouped, source status/dates/scores, catalogue snapshot, conflicting data codes [src, hist] |
| Frontend | Plain-text rendering, fixed messages, URL state validated, role-gated controls, module-gated lazy chunks [src, run: 12 util tests; mocked specs] |

## 7. Database and migration review [src, run]

* Chain: 31 revisions, base `3f176cf8df50`, single head `a4c6e8f0b2d1`, no
  branch or merge points. Tail: `f1b3d5e7a9c2 → a7c9e2f4b6d8 → c8e1a3f5b7d9 →
  e3b5d7f9a1c4 → a4c6e8f0b2d1`.
* Upgrade functions contain only CREATE TABLE/INDEX, ENABLE RLS, CREATE
  POLICY, REVOKE and conditional GRANT; DROP statements appear only in
  `downgrade()`. The offline migration tests assert this, the RLS policy text,
  exact grants, worker exclusion, `models == migration` for columns, types,
  defaults, PK/FK/unique/check constraints and indexes, and the 63-character
  identifier limit (58 migration tests across the four files) [run].
* Grants: SBOM and VEX tables per [vex.md](vex.md) §9 and
  [sbom-management.md](sbom-management.md); analysis results and matches are
  SELECT/INSERT only; catalogue SELECT only; no DELETE on any history table.
* Downgrades drop only their own objects in reverse order; the 2B round trip
  reproduced the schema digests exactly (`fa6fcf10c4ff4d8b` ↔
  `a668c3b50dcd4843`) on a disposable database [hist].
* Not verified in this audit: execution on PostgreSQL (no database operation
  permitted) [nv]. No migration was executed.

## 8. Security review [src unless stated]

* **Authentication/authorisation.** Every VEX/2A route uses
  `require_tenant_member` (read) or `require_analyst_or_admin` (write) and
  `ProjectAccess` with `Need.READ` / `Need.WRITE` before any read; super
  admins get 404 (tenant data); outsiders and other organisations get 404.
  Viewer write attempts: 403 (API test, real-browser test [hist]).
* **PostgreSQL.** `tenant_isolation` (tenant scope, own organisation, project
  in own organisation; USING and WITH CHECK) on every tenant table; PUBLIC
  revoked; worker none. RLS was exercised under `vapt360_app` in the final
  clean verification: Org B, platform and worker scopes saw 0 VEX rows; history
  DELETE/UPDATE denied [hist].
* **Parsing.** JSON depth/node/size limits; XML hardened; VEX XML refused
  without parsing; parser exceptions mapped to fixed codes; issue lists capped
  at 50; bounded executor (503 when busy). The memory defect found in Phase 2B
  (document content loaded per statement row) is fixed by deferred columns
  [src] and was re-verified by the clean browser run and the performance run
  [hist].
* **Intelligence.** Confirmed matches only from OSV ranges; NVD/CPE results
  are probable at most; withdrawn records excluded from matching; CVSS shown
  only as supplied by a source; conflicting source data reported, not merged.
* **VEX.** Provenance always `unverified` (DB CHECK); no signature claims;
  ambiguous identities and version-less products never applied; correlation
  never reads another project. See M1 for the suppression risk.
* **Frontend.** No `dangerouslySetInnerHTML`, `innerHTML`, `eval` or
  `new Function` in `frontend/src` [run: search]; the only data-driven `href`
  (catalogue references) is filtered to `http(s)` and opens with
  `rel="noopener noreferrer"`; VEX evidence references are rendered as text,
  never as links. Token handling unchanged (the `api.ts` diff only adds the
  raw error detail).
* **External communication.** No HTTP client, socket or URL opener in the
  SBOM, 2A or VEX modules [run: search]; outbound clients exist only in the
  pre-existing scanner adapters. Document URLs are never fetched. Server-side
  egress was not monitored at network level [nv].
* **Logs.** The final verification API log contained only its banner; no
  credentials, tokens or connection strings [hist].

## 9. Tenant isolation review

Isolation is enforced twice: application (`ProjectAccess` before every read;
every repository query names `project_id`) and database (RLS). Identity keys
are content-derived and identical across projects, so isolation relies on
`project_id` in every query and constraint; tests use components unique to
one project to prove it (DB test, real-browser test [hist]). Cross-project
VEX application: none (DB and real-browser tests [hist]). Global catalogue
tables are intentionally shared and read-only for the application.

## 10. API review

Phase 2A: 7 routes under `/api/v1/sbom` (vulnerabilities, detail, findings,
component vulnerabilities, analyses, latest, intelligence status). Phase 2B:
15 paths under `/api/v1/sbom/vex` ([vex.md](vex.md) §8). Consistent guards,
pagination caps, path parameter patterns (identity key 64 hex, vulnerability
id pattern), fixed error codes, raw-body uploads (multipart refused, 413 by
declared and streamed length), rate limits (VEX upload 10/10 min, decisions
60/10 min per user). OpenAPI is unchanged when a flag is off (test [run]).

## 11. Frontend review

Module- and role-gated navigation and pages; lazy chunks per module; URL
state parsed with allow-lists and length limits; inputs validated before any
request (`VexInputError`); fixed refusal messages; confirmation dialogs for
withdraw, re-correlate, reopen and analysis start; read-only presentation for
viewers (server enforces regardless). Type-check and lint clean [run].

## 12. Test evidence matrix

| Suite | Command | Collected | Passed | Failed | Skipped | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Backend DB-free (Phase 1 + 2A + 2B; 27 files + registry test) | `venv/Scripts/python -m pytest --noconftest -p no:cacheprovider <files>` | 1002 | 1002 | 0 | 0 | **[run]** 50 s |
| — of which Phase 1 SBOM / 2A / 2B | per-file counts in the JUnit output | 417 / 455 / 129 (+1 registry test) | all | 0 | 0 | [run] |
| Python compile + import of `app.main` | `python -m compileall -q app`; `import app.main` | — | ok | — | — | [run] |
| Frontend unit | `npm test` | 822 | 822 | 0 | 0 | **[run]** |
| Type check / lint | `npx tsc -b`, `npx tsc --noEmit -p tsconfig.node.json`, `npx eslint .` | — | exit 0 | — | — | **[run]** |
| Mocked browser (all specs) | `npx playwright test` | 105 | 105 | 0 | 0 | **[run]** 7.0 min |
| Frontend build | `vite build` | — | — | — | — | not re-run (writes `dist/`); passed in Phase 2B [hist] |
| PostgreSQL DB-backed SBOM/2A/2B/RLS (9 files) | guarded runner, disposable `vapt360_test_phase2b_clean_browser` | 216 | 215 | 0 | 1 | [hist] after all 2B fixes |
| PostgreSQL full backend | guarded runner, disposable `vapt360_test_phase2b_val` | 3075 | 3074 | 0 | 1 | [hist] **before** the last two 2B fixes (M3) |
| Real browser, VEX on | `vex.real.spec.ts`, one run | 4 | 4 | 0 | 0 | [hist] clean run |
| Real browser, VEX off | `disabled-vex.real.spec.ts` | 1 | 1 | 0 | 0 | [hist] |
| Real browser, Phase 2A (4 suites) | `enabled`, `inventory`, `vulnerabilities`, `disabled*` with the 2A seed | 31 | 31 | 0 | 0 | [hist] 2A run 2; **not re-run after Phase 2B** (M4) |
| Destructive migration round trip | `test_finding_models.py::test_migration_upgrade_and_downgrade_preserve_rows` | 1 | — | — | 1 | opt-in, never run here; VEX round trip done by the guarded helper [hist] |

Requirements: PostgreSQL suites need a freshly created disposable database
via the guarded runner (conftest migrates its target); real-browser suites
need the guarded API/Vite processes and their phase-specific seed (2A seed for
2A specs, 2B seed for VEX specs). None could run in this read-only audit.

## 13. Performance review

Measured [hist] (8 GB machine, Docker PostgreSQL, one API process): 5,000
components and 5,000 statements — upload/parse/store/correlate 17.2 s,
reconciliation of 4,500 pairs 1.5 s, statements page 0.24 s, overview 1.25 s,
re-correlation 9.5 s, API working set about 122 → 149 MB.

Architectural estimates (not measured): import time grows roughly linearly
with statements; the 10,000-statement limit implies about 35 s in one
synchronous request and transaction, which may exceed proxy timeouts.
Reconciliation, overview and every import (conflict check) recompute the
whole project's pairs per request (M2). Rate limits, the bounded parser and
the 2A analysis executor are per process; several API processes multiply
capacity and limits (L4). Inventory correlation is refused above 200,000
identities.

## 14. Documentation review

Present and accurate: [sbom-management.md](sbom-management.md),
[vulnerability-intelligence.md](vulnerability-intelligence.md),
[vex.md](vex.md) (formats, mappings, rules, API, schema, RLS, user guide,
limitations, performance, tests, troubleshooting, future work),
[phase2b-vex-report.md](phase2b-vex-report.md),
[phase2b-final-browser-verification.md](phase2b-final-browser-verification.md),
updates to `docs/README.md`, `api-overview.md`, `security.md`,
`known-limitations.md`, `testing.md`.

Gaps: (a) `known-limitations.md` F12, `security.md` and
`vulnerability-intelligence.md` (lines 201, 325) still say the Phase 2A browser
UI is unverified, although real-browser runs passed later; the 2A browser
evidence exists only in the session scratchpad, not in the repository (L5).
(b) The root `README.md` does not mention the optional SBOM, vulnerability and
VEX modules (I3). (c) No single document lists the deployment migration
sequence and flag order; section 18–19 of this report provide it.

## 15. Feature-flag review [src, run]

`feature_sbom_enabled`, `feature_sbom_vulnerabilities_enabled` and
`feature_sbom_vex_enabled` default to `False` in `Settings`; the effective
values in this checkout are all `False` (no `FEATURE_*` line in either `.env`,
checked in the final verification). `sbom-vulnerabilities` requires `sbom`;
`sbom-vex` requires both (module predicates; flag-matrix tests [run]).
Disabled behaviour: no routes, OpenAPI unchanged, module discovery omits the
key, UI hides navigation and cards and shows "not enabled" (tests [run],
real-browser disabled runs [hist]).

## 16. Known limitations

From [vex.md](vex.md) §11 and [vulnerability-intelligence.md](vulnerability-intelligence.md):
no VEX signature verification; JSON-only VEX; no version ranges or BOM-Links;
manual re-correlation; no live OSV/NVD synchronisation; in-process executors
and rate limits; migrations not applied to `vapt360` / `vapt360_test`;
production-scale performance unmeasured.

## 17. Findings classified by severity

No Critical or High findings.

| ID | Severity | Location | Finding | Evidence | Impact | Remediation |
| --- | --- | --- | --- | --- | --- | --- |
| M1 | Medium (design risk) | `sbom_vex/reconciliation.py` (effective status), `routes.py` upload | An unverified VEX document uploaded by any analyst sets the effective status (e.g. `not_affected`) for every matched pair without analyst review when there is no conflict and a justification is present. | Source; reconciliation unit test `test_a_single_statement_supplements_the_match_without_changing_it` (effective source `vex`) | False-positive suppression risk: a wrong or malicious vendor statement can make real matches look resolved in the UI (the 2A match stays visible and audited; findings are not changed). | Separate task: require analyst acceptance before a VEX status becomes effective, or a trusted-publisher allow-list; at least flag `effective_source=vex` + `not_affected` as "unreviewed". |
| M2 | Medium (scalability) | `sbom_vex/repository.py:170` `reconciliation_inputs`; callers `/reconciliation`, `/overview`, `/vulnerabilities/*`, service `_conflicts` | Whole-project matches, applicable statements and decisions are read without a row bound and reconciled per request and per import. | Source; measured 1.5 s for 4,500 pairs [hist] | Response time and memory grow with project size; every import pays a full reconciliation. | Separate task: cap with a refusal like `INVENTORY_LIMIT`, or materialise reconciliation results incrementally. |
| M3 | Medium (verification gap) | Test evidence | The full 3,075-test PostgreSQL suite last ran before the final Phase 2B fixes (explanation text, deferred columns). The 216 DB-backed SBOM/2A/2B/RLS tests and the browser suites ran after them. | Section 12 | Low likelihood of an unrelated regression, not proven. | Re-run the full suite on a fresh disposable database before staging. |
| M4 | Medium (verification gap) | `SbomVulnerabilityDetail.tsx`, `SbomComponentDetail.tsx`, `App.tsx` | Phase 2B added a VEX slot to shared Phase 2A screens after the Phase 2A real-browser runs; the 2A real-browser suites were not re-run. | Section 12 | 2A screens are covered by mocked specs and partially by the VEX-disabled real test only. | Re-run the four 2A real-browser suites with the 2A seed. |
| L1 | Low | `sbom_vex/routes.py:280` `_stale` | Staleness is evaluated over at most the 200 most recent active documents. | Source (`limit=MAX_PAGE`) | Older documents may be stale without the notice. | Use an aggregate query (`min(correlated_at)`) instead of a page. |
| L2 | Low | `sbom_vex/repository.py:76` and `uq_vex_documents_project_sha256_completed` | A withdrawn document's exact bytes can never be re-imported (duplicate 409); withdrawal is irreversible and superseded predecessors are not re-activated. | Source | Operator surprise; workaround: publisher issues a new version. | Document explicitly, or add an audited "restore" action. |
| L3 | Low | `sbom_vex/reconciliation.py` (`new_intelligence_after_decision`) | Any later completed analysis marks every decision stale, even when nothing relevant changed. | Source; unit test `test_new_intelligence_after_a_decision_makes_it_stale` | Review fatigue. | Compare the pair's own match/statement data instead of the analysis time. |
| L4 | Low | `core/rate_limit.py`, `sbom/execution.py`, 2A executor | Rate limits and bounded executors are per process. | Source (documented in the module docstring) | Multi-instance deployments multiply limits and capacity. | Shared store (Redis) before multi-instance deployment. |
| L5 | Low (documentation) | `known-limitations.md` F12, `security.md`, `vulnerability-intelligence.md` | Phase 2A docs still state the browser UI is unverified; 2A browser evidence is not in the repository. | Search | Misleading acceptance record. | Update the 2A docs with the 2A browser run results. |
| L6 | Low (performance) | VEX upload route | Imports run synchronously in the request (17.2 s at 5,000 statements). | Measured [hist] | Proxy timeouts for large documents. | Background import with status polling, as for 2A analyses. |
| I1 | Informational | `sbom_vulnerabilities/repository.py:170` | `text(f"interval '{ABANDON_AFTER_MINUTES} minutes'")` builds SQL from a module constant. | Source | Not injectable today. | Use a bound interval to keep the pattern out of the codebase. |
| I2 | Informational | 2A vulnerability detail references | External advisory links (http(s) only, `noopener noreferrer`) come from imported catalogue data. | Source | Phishing risk only if the catalogue source is poisoned. | Optional allow-list of reference domains. |
| I3 | Informational | Root `README.md` | Optional modules not mentioned. | Search | Discoverability. | Add a short section. |
| I4 | Informational | Repository | `infra/lab/synthetic-apk/` untracked lab files (incl. a 370-byte zip) pre-date Phase 2A. | Git status | None for 2A/2B. | Decide separately whether to track or ignore. |

## 18. Complete future migration sequence

For an environment currently at `f1b3d5e7a9c2` (database least privilege;
current `vapt360` / `vapt360_test` state per the Phase 2A/2B records), apply
in order, after a verified backup and approval:

1. `a7c9e2f4b6d8` — SBOM management (documents, components, dependencies; RLS).
2. `c8e1a3f5b7d9` — vulnerability catalogue (global, application SELECT only).
3. `e3b5d7f9a1c4` — project vulnerability analysis (RLS).
4. `a4c6e8f0b2d1` — VEX (RLS).

`alembic upgrade a4c6e8f0b2d1` performs all four. Rollback order is the
reverse (`downgrade e3b5d7f9a1c4`, `c8e1a3f5b7d9`, `a7c9e2f4b6d8`,
`f1b3d5e7a9c2`) and drops the data of the removed tables. Verify the current
revision of each target first (`alembic current`), as this audit did not
connect to any database.

## 19. Staging deployment prerequisites

1. Commit the reviewed work on a branch; CI runs the DB-free, frontend and mocked suites.
2. Fresh disposable database: full backend suite (M3) and the 2A real-browser suites (M4).
3. Verified backup of the staging database; record system identifier and current revision.
4. Apply the four migrations; verify single head, RLS, grants and schema digest `a668c3b50dcd4843`.
5. Import the OSV/NVD catalogue through the CLI (system-id gate); confirm licensing/attribution notes in `vulnerability-intelligence.md`.
6. Enable flags in order: `FEATURE_SBOM_ENABLED`, then `FEATURE_SBOM_VULNERABILITIES_ENABLED`, then `FEATURE_SBOM_VEX_ENABLED`; verify `/api/v1/modules` after each.
7. Single API process (L4) or shared rate-limit store; reverse-proxy timeout ≥ 60 s for VEX imports (L6).
8. Decide on M1 (VEX effective-status policy) before analysts rely on VEX in reports.
9. Measure with production-like data (components, statements, pairs) and set operational limits.

## 20. Production readiness assessment

Not production-ready: migrations not applied anywhere outside disposable
databases; production-scale performance unmeasured; M1 policy decision open;
multi-instance limits (L4); verification gaps M3/M4. Local and disposable-
database test success is not evidence of production readiness.

## 21. Consolidated acceptance matrix

| Area | Status | Basis |
| --- | --- | --- |
| Phase 1 SBOM Management | PASS WITH LIMITATIONS | DB-free [run]; DB and real browser [hist]; limitations in sbom-management.md §9 |
| Phase 2A.2 Matching Engine | PASS | 228 DB-free tests [run]; conservative classification [src] |
| Phase 2A.3 Catalogue | PASS WITH LIMITATIONS | DB-free [run], DB [hist]; offline only, no live sync |
| Phase 2A.4 Analysis | PASS WITH LIMITATIONS | DB-free [run], DB and real browser [hist]; 2A browser not re-run after 2B (M4); in-process executor (L4) |
| Phase 2B VEX Management | PASS WITH LIMITATIONS | [run] + [hist]; L2, L6 |
| Phase 2B Correlation | PASS | [run] + [hist] |
| Phase 2B Reconciliation | PASS WITH LIMITATIONS | [run] + [hist]; M1, M2, L3 |
| Phase 2B Analyst Decisions | PASS | DB, API and browser evidence |
| Phase 2B Frontend | PASS | unit, type, lint [run]; mocked [run]; real browser [hist] |
| Phase 2B Security | PASS WITH LIMITATIONS | no Critical/High; M1 design risk; egress not monitored [nv] |
| Phase 2B Database | PASS WITH LIMITATIONS | offline migration tests [run]; PostgreSQL [hist] only; not applied to real environments |
| Phase 2B Testing | PASS WITH LIMITATIONS | M3, M4 open |
| Documentation | PASS WITH LIMITATIONS | L5, I3 |
| Migration to `vapt360` / `vapt360_test` | PENDING APPROVAL | section 18 |
| Production readiness | NOT VERIFIED | section 20 |

## 22. Senior review checklist

- [ ] Review M1 and decide the VEX effective-status policy.
- [ ] Accept or schedule M2, L1–L6 as corrective tasks.
- [ ] Re-run the full PostgreSQL suite on a fresh disposable database (M3).
- [ ] Re-run the Phase 2A real-browser suites with the 2A seed (M4).
- [ ] Update the Phase 2A documentation status (L5) and the root README (I3).
- [ ] Commit the work on a review branch; confirm CI.
- [ ] Approve the migration sequence and backup plan for staging.
- [ ] Production-like performance measurement.

## 23. Final recommendation

**Technically acceptable for staging preparation**, not production. The
implementation is coherent, isolated by default-off flags, protected by RLS
and least-privilege grants, and well tested; no Critical or High defect was
found. Before staging, close the verification gaps M3 and M4 and decide M1;
schedule M2 and the Low items as separate corrective tasks. This audit
changed nothing in the repository except adding this report.
