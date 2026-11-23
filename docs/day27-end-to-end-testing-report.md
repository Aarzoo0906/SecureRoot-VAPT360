# Day 27: End-to-End Integration Testing and Defect Assessment

**Date:** 2026-11-13
**Branch / HEAD:** `main` @ `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e` (nothing staged, committed or pushed)

---

## 1. Executive summary

**Status: complete within the authorized, non-live scope.**

- **Workflow coverage:** the complete platform workflow, from authentication to the audit trail, was exercised through the real HTTP API and the real worker by a new 17-test end-to-end suite.
- **Defect found and fixed:** **D27-1 (security).** Credentials in an adapter's error text were stored in `scan_jobs.error_message` and returned by the scan-job API. It is fixed at two layers and regression-tested.
- **Results:**

| Suite | Result |
|---|---|
| Backend, full suite (guarded test DB) | **1,000 passed**, 0 failed, 0 skipped |
| Frontend tests | **251 passed** |
| TypeScript, ESLint, production build | Clean |
| Compile check, `pip check`, npm dependency check | Clean |

- **Category support:**
  - **Web, API and Network** are implemented, but their scanners (ZAP, Nuclei, Nmap) are tested only through fakes and mocks: **no live scan was executed** (not authorized).
  - **Mobile, Public cloud and Private cloud** are **adapter-only or unsupported**. There is no upload, import or execution path.
- **Not executed:** live scanner runs; a browser walkthrough (the development DB is three migrations behind and must not be migrated by me); DOM-level UI tests (no runner in the repository).
- **Day 28** can begin. Its first item should be the operator-run migration and a browser walkthrough (§13).

## 2. Environment and test setup

| Item | Value |
|---|---|
| OS / tooling | Windows 11, Python 3.12.5 (`backend/venv`), Node 22.19.0 |
| Test database | `TEST_DATABASE_URL` → `127.0.0.1:5433/vapt360_test`. `tests/db_guard.assert_safe_test_database` passed and the engine reported `current_database()` = **`vapt360_test`**, revision **`f4a1c9e7b2d6`** (head). No fallback to `DATABASE_URL` exists |
| Isolation | Each test runs in an outer transaction that is rolled back |
| PDF tests | `WEASYPRINT_DLL_DIRECTORIES=C:\msys64\mingw64\bin` set for the command only (Day 25 setup) |
| Development DB | **Not connected** today. It was last observed read-only (Day 24) at `c41f7b92d5e8` |
| Docker | No container, image, network or Compose change; no `docker` command run today |

**Commands run [exec]:**

```
cd backend
venv/Scripts/python.exe -c "<db_guard + SELECT current_database(), version_num>"   # vapt360_test | f4a1c9e7b2d6
venv/Scripts/python.exe -m compileall -q app tests                                  # OK
venv/Scripts/python.exe -m pip check                                                # No broken requirements found.
WEASYPRINT_DLL_DIRECTORIES='C:\msys64\mingw64\bin' venv/Scripts/python.exe -m pytest -p no:warnings -rfEs
                                                                                    # 1000 passed in 216.77s
cd ../frontend
npm test            # 251 passed, 0 failed
npx tsc -b --noEmit # exit 0
npm run lint        # exit 0
npm run build       # exit 0 (600.33 kB bundle; >500 kB advisory as before)
npm ls --depth=0    # no missing/invalid/extraneous
```

## 3. Six-category support matrix

**Classification legend:**
- (1) implemented and tested end-to-end (HTTP API + real worker; the scanner replaced by a labelled stand-in)
- (2) implemented and tested through integration or mocked tests
- (3) implemented but not execution-verified against the real tool
- (4) import-only
- (5) preview or adapter-only
- (6) unsupported or blocked

| Category | Capability | Class | Evidence |
|---|---|---|---|
| **A. Web** | Web asset management, scope, authorization, job lifecycle, cancellation | **1** | `test_e2e_workflow.py` |
| | Finding normalisation, deduplication, evidence redaction (through the worker) | **1** | E2E workflow (duplicate collapsed, token redacted) |
| | ZAP passive baseline (`zap-baseline`): spider and passive scan via the ZAP API, `ascan` unreachable, private-target refusal, timeout | **2 + 3** | `test_zap_adapter.py` (34 tests, fake ZAP API). The ZAP client notes behaviour checked against ZAP 2.17; **no live scan in Day 27** |
| | Failure and timeout handling | **2** | `test_worker.py` (timeouts, lease loss, stale recovery), E2E failure path |
| **B. API** | OpenAPI JSON/YAML validate and import, invalid documents, local `$ref`, external `$ref` rejection, inventory, redaction | **1** | `test_openapi_parser.py`, `test_specifications_api.py`; E2E import with **all sockets blocked** (no request made) |
| | Offline OpenAPI checks (`openapi-checks`, import mode) | **2** | `test_openapi_checks.py` (no network) |
| | Specification version binding | **2** | Recorded per job in audit metadata; rerun refuses a changed document (`test_scan_history.py`). Not pinned on the job row (§11) |
| | Nuclei API profile (`nuclei-api`): allowlisted templates, egress proxy required | **2 + 3** | `test_nuclei_adapter.py` (52 tests, process runner faked). **No live execution** |
| **C. Mobile** | MobSF static analysis (`mobsf-static`) | **5** | Registered, `implemented=False`. The worker fails such jobs without executing (`test_worker.py`). MobSF v4.6.4 was validated **in an isolated lab only** (Phase A2) |
| | APK/IPA upload, build storage, job binding, report ingestion | **6** | Not implemented (no route, model or migration). MobSF Phase B not started |
| **D. Network** | Nmap (`nmap-discovery`): argv allowlist, config restrictions, XML parser (malformed and truncated), timeout, inventory summary | **2 + 3** | `test_nmap_adapter.py` (31 tests, fake process). **Not run against any network** |
| | Network scope, worker pre-run re-validation, audit metadata | **1 / 2** | E2E (worker refuses changed target and revoked authorization), `test_worker.py` |
| **E. Public cloud** | Prowler (AWS/Azure/GCP posture) | **5** | Registered, `implemented=False`; no credential storage, no execution, no provider-specific code |
| | `cloud_account` asset registration; secret-like attributes refused | **2** | `test_assets.py` |
| **F. Private cloud** | Kubernetes posture (Kubescape) | **5** | Registered, `implemented=False` |
| | Private-cloud / VMware import (`private-cloud-import`) | **5** | Registered, `implemented=False`; **no import endpoint** |
| | Greenbone/OpenVAS import (`greenbone-import`) | **5** | Registered, `implemented=False`; **no import endpoint** |
| | VMware vCenter integration | **6** | None |

**Cross-cutting:** PDF reporting **1** (real WeasyPrint render, text extracted); scan history, rerun and comparison **1**; findings review (comments, status, history) **1**; audit trail **1**.

## 4. Complete workflow results (`tests/test_e2e_workflow.py`, 17 tests, all passed)

| # | Step | Result |
|---|---|---|
| 1 | Authentication and roles (401 anonymous; analyst and viewer cannot create clients) | Pass |
| 2–4 | Client → project → two web assets (HTTP, admin) | Pass |
| 5–6 | Authorization; include one asset, exclude the other with a reason; approve | Pass |
| 7 | Asset target changed after approval: refused at creation (Day 26 test) **and at worker pre-run** (job FAILED, audit `authorization.revalidation` denied with reason `target_changed_since_approval`, scanner never invoked) | Pass |
| 8–9 | Profile from `/scan-profiles`; excluded asset → 409 `asset_excluded`; viewer → 403; approved asset queued with the current authorization | Pass |
| 10 | Worker claim → re-validate → execute (stand-in) → ingest → complete; exact audit chain of 6 events | Pass |
| 11 | Ingestion: duplicate result collapsed to one finding; evidence token redacted | Pass |
| 12 | Detail, comments (viewer 403), status change with `expected_status`, stale 409, history | Pass |
| 13 | History filters with `X-Total-Count`; finding counts | Pass |
| 14 | Rerun → new job → second worker run | Pass |
| 15 | Comparison: new, severity increased, no longer observed (not declared resolved) | Pass |
| 16 | PDF preview counts; PDF contains the findings and comment; `<script>` printed as text; no secret | Pass |
| 17 | Audit: admin-only (analyst 403); full chain present; no secrets or comment text | Pass |
| 18 | Cross-project: a foreign asset can't be queued (422), compared (404 identical to unknown) or reported (422); project-filtered findings, jobs and audit contain only own rows | Pass |

Also covered: revoked authorization after queueing → worker refuses; cancelled job never claimed; specification import offline; 8 malformed or oversized payloads → 422 with no traceback; comparison and PDF generation with sockets blocked.

## 5. Security test results

| Area | Result |
|---|---|
| Cross-project leakage | No leakage via project-scoped routes (E2E §4.18). **Limitation:** roles are global, so any analyst can read any project (by design since Day 4) |
| Viewer / analyst boundaries | Viewer read-only for findings and comments; no job, rerun, report or audit access. Analyst has no audit or client creation |
| Expired, revoked, excluded, changed target | All refused at creation; revoked and changed target **also refused at the worker before execution** |
| Malformed / oversized input | Long names and descriptions, bad URL scheme, oversized target, >20 config keys, unknown config key (`command`), oversized enum list → 422, no traceback. (Comments, spec size, report and filter limits covered by Day 23–26 suites) |
| Secret leakage | API detail, occurrences, comparison, PDF, audit metadata: redacted (tests). **D27-1 found and fixed** for job error text |
| Job timeout and lease | `test_worker.py`: timeouts, lease loss discards results, stale lease recovery |
| Scanner proxy restriction | `test_nuclei_adapter.py`: Nuclei refuses to run without the egress proxy. The Compose topology was not changed or re-verified live today |
| Evidence isolation | Evidence only via project-owned findings; no file or download route exists (Day 24–25 tests) |
| PDF external resources | URL fetcher denies all; sockets blocked during PDF generation in E2E and Day 25 tests |
| Logs | The worker logs exception types only; audit `detail` and metadata are redacted. Process stdout and log files were not inspected (no live runs) |

## 6. Test counts

| Suite | Before Day 27 | Day 27 | New |
|---|---|---|---|
| Backend `pytest` (guarded test DB) | 983 | **1,000 passed, 0 failed, 0 skipped** | 17 (`test_e2e_workflow.py`) |
| Frontend `npm test` | 251 | **251 passed, 0 failed** | 0 (no UI change) |

## 7. Defects discovered

| ID | Severity | Defect | Status |
|---|---|---|---|
| **D27-1** | High (confidentiality) | An adapter error containing a credential (e.g. an upstream message echoing `Authorization: Bearer …` or `password=…`) was persisted verbatim in `scan_jobs.error_message` and returned by `GET /scan-jobs/{id}` and the history list. `AdapterError.safe_detail` and `scan_job_service.sanitize_error` trimmed but did not redact; only the audit service redacted. The adapter contract says "redact before raising", but nothing enforced it | **Fixed** |

**Observations** (by design or out of scope, not fixed):
- **O1:** profiles for unimplemented adapters (mobile, cloud, private cloud) are seeded *enabled* and accept jobs that the worker then fails. The UI labels them "Planned" and warns.
- **O2:** global roles, no per-project membership.
- **O3:** development DB three migrations behind.
- **O4:** no rate limiting.
- **O5:** history and audit immutability enforced by the application, not database triggers.
- **O6:** the Vite bundle is above 500 kB.

## 8. Fixes and regression coverage

**D27-1:**
- `app/scanners/errors.py`: `safe_detail()` now redacts (shared evidence patterns) **before** truncating, so every `AdapterError.detail` and `AdapterResult.error` is safe at the source.
- `app/services/scan_job_service.py`: `sanitize_error()` redacts before cutting, as defence in depth for any message persisted on a job.

**Regression tests:**
- `test_adapter_failure_text_is_redacted_everywhere`: the job row, `GET /scan-jobs/{id}`, the history list and audit events after a real worker run.
- `test_safe_detail_and_sanitize_error_redact_before_truncating`: unit level, including a secret placed after the truncation point.

The full backend suite was re-run after the fix: 1,000 passed.

## 9. Known limitations

1. No live scanner execution (ZAP, Nuclei, Nmap, MobSF): adapters are verified with fakes only.
2. Mobile, public-cloud and private-cloud categories have no executable path.
3. No browser walkthrough; no DOM-level component tests.
4. Global roles (O2); no rate limiting (O4).
5. OpenAPI document and MobSF build not pinned on the job row (verified via audit metadata; pinning needs a migration).
6. Rerun lineage only in the audit log.

## 10. Unsupported operations (as of Day 27)

- Upload or analyse APK/IPA; any mobile job (fails at the worker as `adapter_unavailable`-style "not implemented").
- Prowler cloud posture (AWS/Azure/GCP); storing cloud credentials.
- Kubescape cluster posture; connecting to a cluster.
- Greenbone/OpenVAS and private-cloud/VMware **imports** (no endpoint); vCenter integration.
- Active ZAP scanning (`ascan` unreachable by design); arbitrary Nuclei templates; Nmap service detection beyond the closed config.
- Reruns of unimplemented scanners, of changed targets, configs or OpenAPI documents (refused).

## 11. Tests not executed, and why

| Test | Reason |
|---|---|
| Live ZAP / Nuclei / Nmap scans | Not authorized; no controlled target agreed |
| MobSF in the integrated network | Phase B not approved; only the A2 isolated lab exists |
| Cloud, Kubernetes, Greenbone, VMware | Not implemented; no credentials or services may be used |
| Browser end-to-end walkthrough | The development DB lacks migrations `d7e2a9c4b1f3`, `e8f3b0d5c2a4`, `f4a1c9e7b2d6`; I may not migrate it. Running the UI against the test DB is inappropriate |
| DOM component tests | No DOM test runner in the repository (package decision) |
| Live egress-proxy / Compose network re-verification | No container changes or live runs allowed |
| Load / performance beyond PDF measurements | Out of scope |

## 12. Production-readiness gaps

1. **Development and target DB migration plus a full browser verification** (blocking).
2. Per-project access control (O2).
3. Live, controlled validation of each implemented scanner in a lab with owned targets.
4. Decide O1: disable unimplemented-adapter profiles, or reject them at job creation.
5. A containerised API with Pango for PDFs; secrets management; TLS; backups.
6. Rate limiting and DB-level immutability for audit and history.
7. Mobile (MobSF Phase B) and cloud/private-cloud categories remain to be built.

## 13. Prioritised Day 28 recommendations

1. **(P1)** Operator: `cd backend && python -m alembic upgrade head` on the development DB, then a scripted browser walkthrough of §4 (sign-in through PDF download), with `PDF_NATIVE_LIBRARY_DIR` set.
2. **(P1)** Resolve O1 (recommend disabling the seeded *Planned* profiles; a data change, so it needs approval).
3. **(P2)** Approve a controlled lab run of ZAP, Nuclei and Nmap against an owned test target, to move Web, API and Network from class 2/3 to class 1.
4. **(P2)** Design per-project membership (architecture decision).
5. **(P3)** Approve a DOM test runner (e.g. Vitest + Testing Library) for UI regression.
6. **(P3)** Documentation pass and deployment checklist (Day 29–30 plan).

## 14. Final Git status

- Branch `main`, HEAD `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e`; **0 staged**; no commit, push, branch, reset, stash or checkout.
- **Day 27 changes:**
  - modified tracked: `backend/app/scanners/errors.py`, `backend/app/services/scan_job_service.py`
  - new: `backend/tests/test_e2e_workflow.py`, this report
- All earlier uncommitted work (Days 21–26, MobSF reports) is preserved.
- **Databases:** test DB only (rolled-back transactions, no migration). Development DB not touched. **Migrations:** none. **Scanners, workers, containers, MobSF:** none started; Docker untouched. External services or API keys: none.
