# Phase 2 completion: implementation and verification report

Date: 2026-12-03. Branch `feature/sbom-vuln-vex-phase2`, HEAD `a883f99` (`main` at `1769a4e`). All Phase 2 completion work
is **uncommitted**; nothing was staged, committed or pushed. Reference documentation:
[phase2-completion.md](phase2-completion.md).

Evidence labels: **run** = executed in this task and the result is quoted from its output; **source** = read from
the code; **not run** = not executed (with the reason).

## 1. Executive summary

The remaining Phase 2 work identified by the read-only audit of 2026-12-03 is implemented:
- contextual risk assessment;
- prioritisation, including calculated CVSS and imported KEV/EPSS;
- Finding Management integration without a second finding system;
- analyst VEX status in the vulnerability list;
- pair-specific stale decisions;
- asynchronous VEX import;
- Cargo/RubyGems/NuGet/Composer comparators;
- explicit re-import of withdrawn VEX documents;
- the hardening items.

One additive migration (`b6d8f0a2c4e6`) carries the schema changes. It was verified on disposable databases only and
is **not** applied to `vapt360` or `vapt360_test`. All three feature flags still default to off.

Final results (run):
- **Backend, full PostgreSQL suite on the final code:** 3340 collected, 3338 passed, 0 failed, 2 opt-in skips.
- **Backend, database-free:** 1239/1239.
- **Opt-in real race:** 1/1 (two committed connections).
- **Frontend unit:** 832/832; type check, lint and build exit 0.
- **Mocked browser:** 115/115.
- **Real browser (Edge, real API as `vapt360_app`, disposable databases):** Phase 2A 31/31; VEX 4/4; Phase 2 completion 4/4; VEX off 1/1.
- **Performance:** a defect found by measuring (the prioritised list did not finish) was fixed; the list now takes
  0.7-1.0 s on 5,000 pairs.

Protected databases were not touched.

Phase 2 is reported as **implementation-complete and verified on disposable databases**, with the limitations in
section 24. That is not a production release approval (section 25).

## 2. Initial repository baseline (Stage 0)

| Item | Value |
| --- | --- |
| Branch / HEAD | `feature/sbom-vuln-vex-phase2` / `a883f99` (`main` `1769a4e`) |
| Staged | 9 documentation files of the paused release commit 2 (`docs/README.md`, `api-overview.md`, `architecture.md`, `known-limitations.md`, `security.md`, `testing.md`, `sbom-management.md`, `vex.md`, `vulnerability-intelligence.md`) |
| Untracked | 4 Phase 2A/2B reports, `infra/lab/synthetic-apk/src/build/` |
| Migration head | `a4c6e8f0b2d1` |
| Feature flags | `FEATURE_SBOM_ENABLED`, `FEATURE_SBOM_VULNERABILITIES_ENABLED`, `FEATURE_SBOM_VEX_ENABLED`, all default `False` |
| Baseline tests (run) | backend database-free 1019/1019; frontend unit 823/823; last recorded full PostgreSQL run 3097 collected / 3096 passed / 1 opt-in skip (2026-12-02, same code) |

Classification of the outstanding items at baseline (source):

| # | Item | Baseline state |
| --- | --- | --- |
| 1 | Contextual risk | Not implemented (assets had no criticality/exposure) |
| 2 | Prioritisation | Implemented but incomplete (highest source CVSS only; OSV vectors unscored; no KEV/EPSS) |
| 3 | Finding Management integration | Implemented but incomplete (read-only CVE lookup) |
| 4 | VEX status in the list | Not implemented (detail panels only) |
| 5 | Stale decisions | Implemented but incomplete (any later analysis staled every decision) |
| 6 | Asynchronous VEX import | Not implemented (parse and store inside the request) |
| 7 | Cargo/RubyGems/NuGet/Composer | Not implemented (explicit lists only) |
| 8 | Withdrawn re-import | Not implemented (unique index refused it) |
| 9 | Hardening | SQL interval built as text (I1); reference links unfiltered beyond http(s) (I2); per-process limits (L4, documented) |
| — | Distribution packages (deb/rpm/apk) | Out of scope: Phase 3 prerequisite |

## 3. Existing implementation preserved

* Phase 1 SBOM ingestion and inventory, the Phase 2A matcher and analysis executor, and the Phase 2B VEX parser,
  correlation and reconciliation are unchanged except where listed below.
* The M1 trust policy is unchanged: only an analyst decision is ever effective.
* M2 bounded reconciliation is extended, not replaced (the same SQL summary gains evidence digests).
* Finding identity, ingestion, lifecycle, history and permissions are untouched; promotion calls them.
* `max_cvss_score` keeps its meaning (source score only).
* The default list sort is unchanged (`severity`).
* `import_document` remains as the synchronous import path (internal and tests).

## 4. Features implemented

| Workstream | What |
| --- | --- |
| A Contextual risk | `risk.py` model, SQL mirror, explanations, asset criticality/exposure fields, risk on list/detail/component |
| B Prioritisation | `cvss.py` (v2/3.0/3.1), calculated scores at import + `rescore-cvss`, KEV/EPSS importers and tables, sorts and filters |
| C Finding Management | `finding_link.py`: eligibility, promotion, link, unlink, finding evidence and VEX suggestions; `sbom_finding_links` |
| D VEX in the list | analyst-only effective status, stale/conflict/awaiting/reopened counts, `vex_state` filter |
| E Stale accuracy | `evidence_digest` on decisions; pair-specific rule in Python and SQL |
| F Async VEX | `sbom_vex/executor.py`, `request_import` / `run_import`, 202 + polling, stalled/abandoned handling |
| G Ecosystems | `versions/rubygems.py`, `nuget.py`, `composer.py`, `CARGO` scheme; purl types made comparable |
| H Re-import | `reimport=true`, `reimport_of_id`, live-bytes unique index |
| Hardening | bound interval (I1), reference allow-list (I2), deployment constraint for per-process limits (L4) |

## 5. Features improved

* The severity band uses a calculated score when no source supplied one, and the origin is labelled.
* The VEX upload is asynchronous with progress. Non-JSON input is still refused at once.
* The VEX conflict check and supersession run on the processing document inside its transaction.
* `repository.document()` always re-reads the row (an asynchronous import changes it from another session).

## 6. Files created

Backend: `alembic/versions/2026_12_03_1000-b6d8f0a2c4e6_phase2_completion.py`, `app/models/sbom_finding_link.py`,
`app/modules/sbom/catalogue/exploit.py`, `app/modules/sbom/vulnerabilities/cvss.py`,
`app/modules/sbom/vulnerabilities/versions/{composer,nuget,rubygems}.py`, `app/modules/sbom_vex/executor.py`,
`app/modules/sbom_vulnerabilities/{finding_link,prioritisation,references,risk}.py`.
Tests: `tests/phase2_completion_changes.py`, `tests/test_phase2_completion_database.py`,
`tests/test_phase2_completion_migration.py`, `tests/test_sbom_vex_stale_evidence.py`, `tests/test_sbom_vuln_cvss.py`,
`tests/test_sbom_vuln_references.py`, `tests/test_sbom_vuln_risk.py`, `tests/test_sbom_vuln_versions_ecosystems.py`,
`tests/test_vuln_exploit_import.py`.
Frontend: `src/components/sbom/SbomRiskCommon.tsx`, `src/components/sbom/SbomPromotionPanel.tsx`,
`src/components/findings/SbomFindingEvidence.tsx`, `e2e-real/phase2-completion.real.spec.ts`.
Docs: `docs/phase2-completion.md`, this report.

## 7. Files modified

* **Backend:**
  - `app/core/rate_limit.py`, `app/models/{__init__,asset,enums,sbom_vex,vulnerability}.py`;
  - `app/modules/sbom/catalogue/{commands,sql_store}.py`;
  - `app/modules/sbom/vulnerabilities/{purl.py,versions/__init__.py,versions/semver.py}`;
  - `app/modules/sbom_vex/{parsing,reconciliation,repository,routes,schemas,service}.py`;
  - `app/modules/sbom_vulnerabilities/{repository,routes,schemas}.py`, `app/schemas/asset.py`, `app/services/asset_service.py`.
* **Backend tests (adapted to the approved behaviour, never weakened):**
  - `test_finding_models.py` (head revision);
  - `test_sbom_models.py` (the one new `sbom_` table listed explicitly);
  - `test_sbom_vex_api.py` (asynchronous contract);
  - `test_sbom_vex_database.py` (inline executor; failures now found by the background import);
  - `test_sbom_vex_migration.py` and `test_vuln_catalogue_migration.py` (compared "as of" their revision minus exactly
    the documented later changes);
  - `test_sbom_vuln_analysis_api.py` (prioritised list fakes);
  - `test_sbom_vuln_analysis_service.py` (bound interval);
  - `test_sbom_vuln_{matching,purl,ranges,versions}.py` (list-only assertions retargeted to Hex/Pub, which are still list-only).
* **Frontend:**
  - pages `SbomVulnerabilities`, `SbomVex`, `Findings`, `Assets`;
  - components `SbomVulnerabilityDetail`, `SbomComponentVulnerabilities`, `SbomVexDocumentDetail`, `AssetFormDrawer`;
  - services `sbomVulnerabilities`, `sbomVex`, `assets`;
  - utils `sbomVulnerabilities`, `sbomVex`, `assets`, `scans`, and their unit tests;
  - mocked specs `e2e/sbom-vulnerabilities.spec.ts` and `e2e/sbom-vex.spec.ts`.
* **Docs:** `README.md`, `docs/README.md`, `api-overview.md`, `known-limitations.md` (F14), `security.md`, `testing.md`,
  `vex.md`, `vulnerability-intelligence.md`.

**Release note:** eight of these documentation files were staged for the paused release commit 2. Their staged
content is unchanged; the new edits are unstaged on top (`git status`: `MM` / `AM`). The release plan must be
revisited before committing.

## 8. Database changes

See [phase2-completion.md](phase2-completion.md), section 10. Summary:

* one new tenant table (`sbom_finding_links`, RLS) and two new global tables (`vuln_kev_entries`, `vuln_epss_scores`);
* eleven nullable columns: `assets` 2, `vuln_severities` 2, `vex_documents` 4, `vex_decisions` 1,
  `vex_decision_events` 1, plus the replaced `vex_documents` unique index;
* widened CHECKs (`scan_jobs`/`scan_profiles` module, `vuln_sync_runs` source, `vex_documents` status/content).

## 9. Migrations created

`b6d8f0a2c4e6` (revises `a4c6e8f0b2d1`, single head). Disposable database `vapt360_test_p2c_dev` (run):

| Step | Schema digest |
| --- | --- |
| upgrade empty -> `a4c6e8f0b2d1` | `a668c3b50dcd4843` (= the recorded Phase 2B digest) |
| upgrade -> `b6d8f0a2c4e6` (1.35 s) | `5713cb4f89dee148` (46 tables, 655 columns, 373 constraints, 203 indexes, 39 policies) |
| downgrade -> `a4c6e8f0b2d1` (1.22 s) | `a668c3b50dcd4843` (exact) |
| upgrade again (1.18 s) | `5713cb4f89dee148` (exact) |

Offline rendering tests (8, run) check: the objects touched; no data change; RLS and grants; the documented changes
to earlier tables; and the downgrade guards (refuse before changing anything).

## 10. API changes

[phase2-completion.md](phase2-completion.md), sections 4, 5 and 8; [api-overview.md](api-overview.md). Changes:
* **Additive fields:** list items, the summary, detail `risk` / `exploitation`, severities' calculated scores,
  references' `trusted`, and documents' processing fields.
* **New endpoints:** promotion, link and unlink, and finding SBOM links.
* **Behaviour change in the VEX upload:** 202 queued instead of 201 imported. Validation errors now arrive on the
  document. A withdrawn duplicate returns 409 `withdrawn_document` unless `reimport=true`. The VEX module had never
  been enabled in any environment.

## 11. Frontend changes

* **Vulnerability list:**
  - columns for contextual risk (score only when complete), exploitation, analyst VEX status (only with the VEX module) and linked findings;
  - filters for risk, exploitation and VEX status; the sorts by risk, exploitation and criticality;
  - risk summary cards.
* **Detail:**
  - per-component risk with explanation;
  - exploitation card;
  - calculated scores shown next to source scores;
  - references as links only when trusted;
  - Finding Management panel per component (eligibility, promote with confirmation and reason, link, unlink, refusal messages).
* **Component tab:** risk per vulnerability.
* **Finding detail:** SBOM evidence with suggested status changes, applied only by an explicit click through the existing status API.
* **Assets:** criticality and exposure in the form and the detail view.
* **VEX:** upload progress polling, background failures, explicit re-import, and queued/processing/stalled states in lists.

## 12. Finding Management integration details

[phase2-completion.md](phase2-completion.md), section 5. Verified on PostgreSQL (run, `test_phase2_completion_database.py`):

| Property | Result |
| --- | --- |
| Confirmed promotion | One ordinary finding: scanner `sbom-analysis`, `COMPLETED` `sbom` job with profile NULL, status OPEN with its history row, CVSS 9.8 from the calculated score |
| Repeat | Same link and finding, 200 `created: false`; still one finding and one job |
| Under an alias | Returns the alias link |
| Probable match | Refused without confirmation and a reason; with both, created with class `probable`, severity medium/`default`, confidence tentative |
| Asset | `asset_required` when there is no asset; another project's asset gives 404; a chosen asset works |
| Related scanner finding | 409 with the id. Linking leaves the finding untouched, the repeat returns the link, unlinking is audited, a forced separate finding works, and its promotion link cannot be removed |
| Imported VEX `not_affected` | Does not block; the finding stays OPEN |
| Accepted analyst `not_affected` | The finding stays OPEN; a `false_positive` suggestion naming the decision; eligibility `blocked_by_vex` |
| Roles and tenants | Viewer 403; admin of another organisation 404 on promote, eligibility and finding links; RLS hides rows from other organisations; WITH CHECK refuses foreign rows; worker denied |
| Database unique constraint | Second link for the same pair and asset refused (IntegrityError) |
| Real concurrency (opt-in, committed data, two connections, released together) | One `created: true`, one `false`; exactly 1 finding, 1 link, 1 job |

## 13. Contextual risk model and scoring

[phase2-completion.md](phase2-completion.md), section 3. PostgreSQL parity (run): for every seeded pair, the SQL
level, ranking value, completeness and score equal `risk.assess()`. Unit tests (32, run) cover:
- the level boundaries and exact half-up rounding;
- missing severity giving `undetermined`, never 0;
- the KEV floor and the EPSS thresholds;
- unknown context never lowering the risk, including partial context;
- source scores taking precedence over calculated ones;
- only analyst `not_affected`/`fixed` suppressing;
- match confidence acting only as the tie-break;
- deterministic total ranking and invalid inputs.

## 14. Prioritisation algorithm

Per vulnerability, the riskiest pair (level order, then ranking value, then match class, then canonical id).
Sorts: `severity` (default), `risk`, `exploited`, `match`, `components`, `criticality`, `id`; every order ends with
the canonical id. Calculated CVSS v2/3.0/3.1 is verified against the published scores (45 tests, run); v4.0 is
recognised but not calculated.

## 15. VEX trust-policy verification

* `effective_source` is still only `analyst` or `none`.
* An imported statement never becomes an effective status, a list VEX status, a risk change or a finding change
  (PostgreSQL and mocked-browser tests, run).
* The stale rule is now pair-specific, and the SQL equals Python on PostgreSQL (run): an unchanged pair stays
  `decided` after a new analysis, a changed pair becomes `stale` with `match_evidence_changed`, and decision history
  rows are never rewritten.
* A re-imported withdrawn document does not reactivate the stale decision that accepted the withdrawn statement (run).

## 16. Background processing architecture

* **Same bounded in-process executor pattern as the Phase 2A analyses, as a separate instance** (1 running, 4 waiting per
  API process). The document row is the job record.
* **One transaction per import.** A document is never reported completed before the commit; a failure keeps no bytes.
* **Stalled imports.** Reported after 30 minutes and failed as `abandoned` at the next upload in that project.
* **Verified on PostgreSQL (run):** the states and audit trail; a background validation failure; retry by upload;
  duplicate refusal while queued; 503 at capacity with nothing stored; abandonment of stalled imports; withdrawn
  re-import. The real background thread under `vapt360_app` is exercised in the real-browser run (section 20).

## 17. Ecosystem support matrix

[phase2-completion.md](phase2-completion.md), section 11. Tests (67, run) cover:
- ordering, equality, pre-releases, build metadata and invalid input for each new scheme;
- inclusive/exclusive boundaries and `last_affected`;
- pre-releases of a fix version;
- the "1.10 vs 1.9" false-positive regression;
- branch versions never confirmed;
- NuGet name case not folded (no false positive).

The five retargeted Phase 2A tests now assert the list-only rules on Hex and Pub, which are still list-only.

## 18. Security improvements

* **I1:** the abandonment interval is a bound parameter (test asserts the parameter value and that no `interval '`
  text remains).
* **I2:** a reference is a link only for https on an allow-listed advisory host without credentials, port or IP
  literal (25 tests). The server never fetches references.
* **Least privilege for new data:**
  - KEV/EPSS: SELECT only for the app role; written only by the operator CLI with the catalogue target checks
    (protected names refused even in a dry run, system id required).
  - Link table: tenant RLS, worker denied.
* **Promotion and linking:** analyst/admin with project write access, a 60-per-10-minutes rate limit, and the
  project row lock.
* **No automatic finding change:** suggestions only.
* **Fixed error codes, never exception text.**
* **L4 (per-process limits): not changed. Documented as a deployment constraint:** run one API process, or add a
  shared limiter before scaling out.

## 19. Test execution summary

| Suite | Command | Collected | Passed | Failed | Skipped |
| --- | --- | --- | --- | --- | --- |
| Backend database-free (final code) | `venv/Scripts/python -m pytest --noconftest -p no:cacheprovider` on all SBOM/vulnerability/VEX/catalogue database-free files + `test_phase2_completion_migration.py` + `test_feature_modules.py::test_default_registry_contains_exactly_the_sbom_module` | 1239 | 1239 | 0 | 0 |
| New database-free files (part of the row above) | cvss 45, ecosystems 67, risk 32, references 25, KEV/EPSS 22, stale evidence 11, migration 8 | 210 | 210 | 0 | 0 |
| Phase 2 completion PostgreSQL | `p2c_db.py pytest tests/test_phase2_completion_database.py` (`vapt360_test_p2c_dev`) | 22 | 21 | 0 | 1 (opt-in race) |
| Opt-in real race | `VAPT360_RUN_COMMITTED_RACE=1 p2c_db.py pytest ...::test_two_concurrent_promotions_of_the_same_pair_create_one_finding` | 1 | 1 | 0 | 0 |
| VEX + finding-model PostgreSQL (after the asynchronous changes) | `p2c_db.py pytest tests/test_sbom_vex_database.py tests/test_finding_models.py` | 71 | 70 | 0 | 1 (opt-in roundtrip) |
| **Full backend on PostgreSQL** | `p2cfull_db.py pytest -p no:cacheprovider -q tests` (fresh `vapt360_test_p2c_full`) | 3340 | 3338 | 0 | 2 (opt-in: migration round trip, committed race) |
| Frontend unit | `npm test` | 832 | 832 | 0 | 0 |
| Type check / lint / build | `npx tsc -b`, `npx eslint .`, `npx vite build` (output to the scratchpad) | — | exit 0 | — | — |
| Mocked browser, SBOM/vulnerability/inventory/VEX specs (before the new tests) | `npx playwright test e2e/sbom-vulnerabilities.spec.ts e2e/sbom-vex.spec.ts e2e/sbom-inventory.spec.ts e2e/sbom.spec.ts` | 87 | 87 | 0 | 0 |
| Mocked browser, new vulnerability tests | `npx playwright test e2e/sbom-vulnerabilities.spec.ts -g "…"` | 6 | 6 | 0 | 0 |
| Mocked browser, VEX spec (incl. 3 new) | `npx playwright test e2e/sbom-vex.spec.ts` | 15 | 15 | 0 | 0 |
| Mocked browser, all specs | `npx playwright test` | 115 | 115 | 0 | 0 |

Defects found by these tests and fixed in this task:
1. `vex_enabled()` imported a non-existent settings object.
2. The background import marked the row completed before the format was set (CHECK violation).
3. The shared test session served a stale document (`populate_existing` added).
4. A repeated promotion after an analyst decision returned 409 instead of the existing link.
5. The promotion success message was lost on reload.
6. Test-side mistakes: column count, statement splitting, a `postgres` database-name assumption, and the rescore code expectation.

## 20. Browser test results (real backend)

Edge through Playwright and the guarded temporary API as `vapt360_app` under RLS, with the module flags set only in
that process's environment. Disposable databases `vapt360_test_p2c_p2a_browser` (Phase 2A seed) and
`vapt360_test_p2c_browser` (VEX seed, recreated fresh for each VEX-dependent run). One command per suite, with an API
restart between suites to stay under the login rate limit, as in the earlier runs.

| Suite | Attempts and cause | Final |
| --- | --- | --- |
| Phase 2A `vulnerabilities.real.spec.ts` (VEX on) | 1: 12 passed, 1 failed, 1 not run. The `example.org` reference is now plain text (hardening 12.3), so the assertion was updated to the stricter behaviour (API `trusted: false`, no link). 2: 14/14. 3 (final code, after the SQL rewrite): 14/14 | **14/14** |
| Phase 2A `inventory.real.spec.ts` | first attempt | **15/15** |
| `disabled-vulnerabilities.real.spec.ts` (vulnerabilities off) | first attempt | **1/1** |
| `disabled.real.spec.ts` (SBOM off) | first attempt | **1/1** |
| `vex.real.spec.ts` (real asynchronous import in the API process) | 1: failed on the reworded duplicate message, so the assertion was updated. 2 (fresh database): 4/4. 3 (fresh database, final code): 4/4 | **4/4** |
| `phase2-completion.real.spec.ts` (new) | 1: failed correctly. The VEX suite records an analyst `not_affected` decision for CVE-2099-0001/p2b-lodash, so that promotion is blocked, which is right. The spec was restructured: it asserts that block (API 409 and UI message) and promotes CVE-2099-0002/p2b-left-pad, which only has an imported statement. 2: 4/4. 3 (fresh database, final code): 4/4 | **4/4** |
| `disabled-vex.real.spec.ts` (VEX off) | first attempt | **1/1** |

The new spec proves against the real backend:
- the list order equals the API's risk ranking;
- promotion through the UI with an explicit asset choice;
- one finding only, with a repeat returning 200 `created: false`;
- the finding's SBOM evidence on the Findings page;
- the analyst-decision block;
- analyst-only VEX status in the list;
- viewer: no action, API 403;
- no foreign network requests and no console errors.

All temporary API and Vite processes were stopped after each stage; ports 8010, 8011, 5183 and 5184 are free.

## 21. Regression results

* **Full backend PostgreSQL suite, final code** (fresh `vapt360_test_p2c_full`, 08:04-08:22Z, 1057 s): **3340
  collected, 3338 passed, 0 failed, 2 opt-in skips**. This covers every earlier area:
  - SBOM, SPDX, CycloneDX and inventory;
  - matching, OSV and NVD;
  - VEX;
  - Finding Management;
  - authentication, authorisation and RLS;
  - least privilege;
  - reports, dashboards and the scanner worker.
* The first full run (06:55-07:12Z) had 2 failures: `test_assets.py` pins the asset response's key set, and the two
  new fields were deliberate. The key set was updated and an HTTP test of the new fields added (`test_assets.py` 68/68).
* Mocked browser, all 115 specs, including every earlier screen: 115/115.
* Earlier adapted tests are listed in section 7. None was deleted or loosened; each list-only and migration assertion
  now names exactly what changed.

## 22. Performance measurements

**Method (run):**
- Disposable database `vapt360_test_p2c_full`, in-process API (TestClient), all modules on.
- 5,000 SBOM components linked to an asset with context; 2,500 OSV records with vectors; 100 KEV and 1,000 EPSS
  entries; 5,000 confirmed/probable pairs; one 5,000-statement OpenVEX document (849 KiB).
- Everything was inserted in the same transaction, so PostgreSQL had **no planner statistics**: a pessimistic case.
- Single runs, best of two where noted, on a developer machine. Not production measurements.

**Defect found by measuring.** The first version of the prioritised list never finished: the statement was still
running after 17 minutes and was terminated. Without statistics every intermediate result was estimated at one row,
so the planner chose per-row nested loops between them. Fixed in four measured steps:

| Step | Pipeline time (5,000 pairs) |
| --- | --- |
| Original (inlined CTEs, joins between intermediate results) | did not finish (> 17 min) |
| CTEs `MATERIALIZED` | 8.2 s |
| LATERAL index lookups on base tables; VEX summary merged by UNION ALL + GROUP BY (the corrective-task M2 technique) | about 2-7 s (the component lookup still scanned a whole document per pair) |
| Document context computed once + an `OFFSET 0` fence so the component lookup uses `(project_id, identity_key)` | about 1 s |
| KEV/EPSS as scalar lookups on their unique `cve_id` indexes | **0.30-0.35 s** |

After the fix, the SQL-versus-Python risk parity test and every prioritisation, VEX and analysis PostgreSQL test were
rerun (76 tests, 75 passed, 1 opt-in skip).

**Final measurements (run, `perf3.log`):**

| Operation | Time |
| --- | --- |
| SBOM upload, 5,000 components (real upload path) | 1.69 s |
| Vulnerability list, page of 50, sort severity / risk / exploited / criticality (HTTP; includes the page query and both whole-project summaries) | 0.73 / 0.86 / 0.77 / 0.75 s (best of 2) |
| List filtered by KEV; by VEX "no decision"; last page | 0.76 / 0.76 / 1.02 s |
| Risk summary (SQL only) | 0.52 s |
| All 5,000 pair rows with risk (SQL only) | 0.48 s |
| Vulnerability detail with per-component risk | 0.13 s |
| Promotion: first / idempotent repeat | 0.30 / 0.06 s |
| Asynchronous VEX import, 5,000 statements, upload to completed | 4.48 s |
| Vulnerability list with those 5,000 VEX statements, VEX filter on | 3.12 s (best of 2) |
| VEX reconciliation page with 5,000 statements | 0.26 s |

**Comparison with earlier measurements (different days and conditions; indicative only):**
- 5,000-statement VEX import: 17.2 s (Phase 2B report), 7.37 s (corrective task), 4.48 s here. It is now off the request path.
- VEX reconciliation page: 0.239 s (corrective) vs 0.26 s.

**Not measured:**
- more than 5,000 pairs or statements;
- concurrent users;
- the list with planner statistics present (production tables), which should only be faster;
- a separate API process for the asynchronous import (the real-browser run used one with small documents).

The list with 5,000 VEX statements (3.1 s) makes two whole-project passes per request: the page and the summary
cards. Caching the summary is the obvious next optimisation if production data is this large.

## 23. Documentation updates

* New: [phase2-completion.md](phase2-completion.md) (architecture, rules, risk model, ranking, Finding integration,
  VEX workflow, background import, operator commands, migration, ecosystems, limitations) and this report.
* Updated: root `README.md` (optional modules and flags), `docs/README.md`, `api-overview.md`,
  `known-limitations.md` (F14), `security.md`, `testing.md` (section 3.5), `vex.md`, `vulnerability-intelligence.md`.

## 24. Known limitations

[phase2-completion.md](phase2-completion.md), section 12:
- CVSS v4.0 is not calculated;
- KEV/EPSS are operator file imports;
- the risk constants are a documented heuristic;
- a component without an asset has a provisional risk;
- promotion needs an asset;
- executors and rate limits are per process;
- name case is not folded for NuGet/RubyGems/crates.io;
- distribution packages and container images are Phase 3.

## 25. Outstanding issues and next steps

Nothing required by the Phase 2 definition of done is open in code. Open items and decisions:

| # | Item | Type | Priority |
| --- | --- | --- | --- |
| 1 | Revisit the paused release: commit 2's staged documentation is now out of date (seven files `MM`/`AM`), and this work is uncommitted. Re-plan the commits (code, docs, reports) and resolve the two earlier questions (trailing blank line, system identifier in reports). | Release | HIGH |
| 2 | Approval and a verified backup before applying `a4c6e8f0b2d1` and `b6d8f0a2c4e6` (and earlier SBOM migrations) to `vapt360_test`, then `vapt360`. The current CLI rejects both databases for `rescore-cvss`, `import-kev` and `import-epss` (`protected_database` safety check): calculated CVSS scores for existing records stay NULL until an approved operator procedure exists, and KEV/EPSS imports into those databases also need an approved procedure. Never bypass the existing database safety checks. | Release | HIGH |
| 3 | Operator procedure for regular KEV/EPSS file imports (freshness). | Operations | MEDIUM |
| 4 | Multi-instance deployment: one API process, or a shared limiter and executor (L4). | Deployment | MEDIUM |
| 5 | Measure with production-like data and planner statistics; consider caching the list summary (3.1 s with 5,000 VEX statements). | Performance | MEDIUM |
| 6 | CVSS v4.0 calculation (MacroVector tables). | Feature | LOW |
| 7 | Case-folded package names for NuGet/RubyGems/crates.io (needs re-import of the catalogue). | Feature | LOW |
| 8 | Distribution packages (deb/rpm/apk) and container images. | Phase 3 | — |

**Before release:** items 1 and 2, the decision to enable the flags, and a production-like measurement.
**Before production deployment:** additionally items 3 and 4, monitoring of the in-process executors, and the
platform's own production checklist ([production-readiness-assessment.md](production-readiness-assessment.md)).

## 26. Protected operations intentionally not performed

* **Git:** no stage, commit, push, branch switch, reset, clean or stash. The paused release staging is untouched.
* **Protected databases:** `vapt360` and `vapt360_test` were never connected to; migrations were not applied to
  them. Their identity was read only through the `postgres` maintenance database: OIDs 16384 and 36318, system
  identifier matching the expected value in the restricted operator record (not stored in the repository). Every disposable database was verified by name, system identifier and marker
  comment, and the guard checked every connection.
* **Configuration and services:** no `.env` file, Compose file, container, volume or network was changed or
  restarted. DPDPA was not touched. Temporary API/Vite processes were started on 8010/8011/5183/5184 for the browser
  runs and stopped afterwards (section 20). All disposable databases created by this task (`vapt360_test_p2c_dev`,
  `_p2c_full`, `_p2c_browser`, `_p2c_p2a_browser`) were dropped ("still exists: False"); the final read-only gate shows
  `vapt360` 16384 and `vapt360_test` 36318 unchanged.
* **Flags:** no feature flag was enabled in any existing environment (flags were set only in the temporary test
  processes' environment).

## 27. Feature flag status

`FEATURE_SBOM_ENABLED`, `FEATURE_SBOM_VULNERABILITIES_ENABLED`, `FEATURE_SBOM_VEX_ENABLED`: unchanged, default
`False`. No new flag was introduced; the new capabilities live inside these modules. The asset fields are core API
fields, but nothing uses them while the modules are off.

## 28. Phase 2 completion matrix

Method: the 10 roadmap features of Phase 2, plus Finding Management integration, counted as one item each.
COMPLETE = implemented, integrated, tested on PostgreSQL and in the browser where it has UI; otherwise PARTIAL.

| # | Feature | Status | Evidence | Remaining (non-blocking) |
| --- | --- | --- | --- | --- |
| 1 | SBOM-based CVE analysis | COMPLETE | Phase 2A, full suite, real browser | — |
| 2 | CVE correlation | COMPLETE | aliases, KEV/EPSS by CVE id | live sync (by design: offline files) |
| 3 | Identifier and version matching | COMPLETE for the 8 supported ecosystems | 67 ecosystem tests, matching suite | distribution packages: Phase 3 |
| 4 | VEX management | COMPLETE | async import, re-import, PostgreSQL + real browser | — |
| 5 | CycloneDX VEX | COMPLETE (JSON 1.4-1.6) | parsing tests, real browser | XML/CSAF out of scope |
| 6 | OpenVEX | COMPLETE (0.2.0) | parsing tests, real browser | — |
| 7 | Vulnerability status management | COMPLETE | analyst status in list/filters, pair-specific stale rule, finding suggestions | — |
| 8 | Advanced vulnerability intelligence | COMPLETE | calculated CVSS, KEV/EPSS, provenance, freshness | CVSS v4 calculation |
| 9 | Prioritisation | COMPLETE | risk/exploited/criticality sorts, parity test, performance | summary caching at scale |
| 10 | Contextual risk assessment | COMPLETE | risk model, asset context, explanations, real browser | constants are a documented heuristic |
| — | Finding Management integration | COMPLETE | promotion/link/unlink, idempotency, real race, real browser | — |

Result: 11 of 11 items complete by this method (100%). This was ~70% at the audit, by the same method extended with the
integration item.

**Final assessment**
* **Is Phase 2 functionally complete?** Yes, for the agreed scope, with the limitations in section 24.
* **Is it security verified?** Yes, by automated tests: RBAC, IDOR/cross-tenant 404, RLS and WITH CHECK, worker
  denial, trust policy, bound SQL, reference allow-list, CLI target safety. There was no external penetration test.
* **Is it regression verified?** Yes: full PostgreSQL suite 3338/3340 (2 opt-in skips), mocked browser 115/115,
  real browser 31 + 9.
* **Is performance sufficiently tested?** For development: measured to 5,000 pairs and statements without
  statistics, with one serious defect found and fixed. Not for production scale (section 22).
* **Before release:** section 25, items 1 and 2: re-plan and approve the commits, and approve the migrations with
  backups.
* **Before production deployment:** additionally KEV/EPSS operations, the single-process or shared-limiter
  constraint, production-like measurement, and the platform production checklist.
* **Is Phase 3 ready to begin?** Yes, architecturally:
  - image scans can feed SBOM ingestion, the analysis, VEX, risk and promotion unchanged;
  - prerequisite: distribution-package matching (deb/rpm/apk), the first Phase 3 batch.
* **Next development task:** close the release (section 25, items 1 and 2). Then start Phase 3 with distribution-package
  version comparators and OSV distribution catalogues.
