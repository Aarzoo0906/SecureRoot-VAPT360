# Phases 1–3 remediation and acceptance-readiness report (2026-12-07)

Branch `feature/phase3-container-scanning`. HEAD is `a810bf4` (local commits `454042f`, `e22e1e7` and `a810bf4`,
not pushed). All work below is **uncommitted** in the working tree. The authoritative item list is
[phase1-3-defect-register.md](phase1-3-defect-register.md) (D-01 to D-23, R-P1).

**This report is not an acceptance decision. No phase is declared accepted.** Green tests do not accept a phase.
Technical acceptance (code and tests) is separate from operational release acceptance (deployment, migrations on
protected databases, flags, monitoring), and both need the owner's review. Section 13 lists what is complete and what
is outstanding.

Scratchpad evidence paths are relative to the session scratchpad `…/scratchpad/p3/`.

> **Update 2026-12-09.** This report describes the state on 2026-12-07 and is not re-validated. Since then:
> * the last full backend run over the 2026-12-07 code is `full3` (3,656 tests: 3,636 passed, **16 failed**, 4 skipped;
>   all 16 environmental argon2 memory failures in `test_role_permission_sweep`). `full2` (0 failed) predates the
>   final backend changes of 2026-12-07 and does not cover them (D-16, re-opened);
> * further fixes were made in the working tree (D-24, MATCH-1, SEC-1, KEV-1, CONT-1, RW-12, RW-13, RW-14). **None of
>   them has been integration- or browser-tested**. Their database-free tests were run later on 2026-12-09 and pass
>   (1,267 passing backend test executions in 12 groups, some overlapping, including regression; plus 873 frontend
>   unit tests; 2 symlink tests skipped on this host). See the 2026-12-09 section of the defect register;
> * D-18 was reviewed and is verified (representation-only ACL differences).
> * later on 2026-12-09 (master implementation prompt): RW-16 malformed catalogue record policy implemented (invalid
>   parts skipped or kept as markers, surfaced as insufficient information, never "not affected"); RW-11 whole-catalogue
>   severity aggregate replaced by a lateral lookup and dropped from the summary query; RW-08 opt-in low-memory test
>   hasher. **Unit-tested only** (249 + 7 + 590 backend, 873 frontend; see the register). No database, full-suite or
>   browser run.


## 0. Scope

Decisions the owner approved on 2026-12-07:
* D-03: project-aware write controls.
* D-07: the binary version in the Finding title and the source version in the evidence.
* D-09: Syft file entries hidden by default.
* D-10: a recommendation only; the default stays disabled.

This stage closed verification gaps: the full backend re-run, browser session reuse (D-23), F1 mobile, G1 (D-14),
D-05, D-08 and D-09 in a browser, and a review of the open register items.

## 1. Backend results

Run through the guarded runner (`p3/debfix/debfix_db.py`). It refuses any cluster other than the recorded test
cluster 127.0.0.1:5434 and any unlisted database name.

**Database verified before the run** (evidence `p3/debfix/full2_preverify.txt`):
* `vapt360_test_p3_debfix_20261207`;
* OID 23391, owner `p3b_admin`, disposable marker present;
* 0 other sessions, Alembic head `e5a7c9b1d3f4`.

**Full suite (re-run after the `my_access` test update), from `p3/debfix/full2.xml` and `full2.log`:**

| Tests | Passed | Failed | Errors | Skipped | Not run / deselected |
|---|---|---|---|---|---|
| 3,640 | **3,636** | **0** | **0** | 4 | 0 |

The 4 skips are by design:
* symlinks are unavailable on this Windows host (one registry-client test);
* three tests are opt-in: `VAPT360_LIVE_SBOM_DIR`, the destructive migration round trip (it creates its own database,
  which is not approved; see D-18), and the committed-transaction race.

The earlier run (3,639 tests, 2 failed) failed only on two `test_projects.py` exact-shape assertions that met the
new `my_access` key. The updated tests pin the values rather than loosen the check:
* `EXPECTED_KEYS` includes `my_access`;
* `None` on create;
* `"write"` for an analyst member.

**Focused tests:**
* D-04 fails without its fix (evidence `p3/debfix/d04_without_fix.*`).
* D-02's PostgreSQL route test fails on HEAD with `KeyError: 'kev'`.

**Python lint (D-17):** not run, because no linter is installed. A stdlib compile and AST scan of the 21 changed
backend files found 0 errors. That is partial evidence, not a lint pass.

## 2. Frontend (current working tree, 2026-12-07)

| Gate | Result |
|---|---|
| `tsc -b` | clean |
| ESLint (`npm run lint`) | clean (the e2e spec files and `session-reuse.ts` were also linted, clean) |
| Unit tests (`node --test`) | **873 / 873 passed**, 0 failed, 0 skipped |
| Production build | OK |

Evidence: `p3/e2e/out/fe_gates.log`. The e2e files also pass a standalone strict `tsc`.

## 3. Browser results (Microsoft Edge, Playwright, API 8002 and Vite 5175, isolated e2e database)

**Database verified before Runs 12 and 13** (`p3/e2e/out/verify_before_run12.txt`, `verify_before_run13.txt`):
* `vapt360_test_p3_e2e_20261207`;
* OID 25076, owner `p3b_admin`, disposable marker present;
* head `e5a7c9b1d3f4`, container profile enabled;
* the only sessions were this task's API pool.

**Session reuse (D-23).** Both suites now reuse sessions per role (`frontend/e2e-real/session-reuse.ts`); the login
limit (30 per 5 minutes per IP) was neither raised nor bypassed.
* Run 12 made **16 login requests and got 0 responses with 429**. Run 11 made 72 and was refused with 429.
* No restored session needed a fallback.
* State is kept in memory only, and no token is printed.

**Run 12, main suite** (`phase3-container.real.spec.ts`, B2 and B3 excluded): **12 / 12 passed**.

| Test | Result |
|---|---|
| A1 roles sign in, navigation | passed |
| C1 registry administration | passed |
| B1 image registration and canonicalisation | passed |
| B4 image SBOM and inventory reachable | passed |
| D1 imported VEX never closes anything | passed |
| D2 promotion and navigation | passed |
| E1 CSV, JSON and PDF exports | passed |
| P1 viewers read-only; other projects and organisations see nothing | passed |
| F1 tablet and F1 small tablet | passed |
| **F1 mobile** (outstanding since Run 11) | **passed** |
| **G1 existing pages** (stricter D-14 check, never run before) | **passed** |

**Run 12, remediation spec** (`phase3-remediation.real.spec.ts`):

| Test | Result |
|---|---|
| D-03 write controls follow effective project access; backend still refuses | passed |
| **D-08** image list (search, filters, sort, findings column incl. the outstanding last step) | **passed** |
| **D-09** inventory file hiding, Include file entries, explicit `type=file`, counts, pagination | **passed** |
| D-05 promote for a further asset | failed (test locator), see below |

**D-05 runs (D-05 test only):**

| Run | Result | Cause |
|---|---|---|
| 12r | failed | Test fault: the panel locator also matched `bsdutils-malformed-e2e`. |
| 13 | failed | Test fault: the chosen pair (bsdutils) carries the Debian E2E analyst "not affected" VEX decision, so the UI **correctly** refused promotion. The decision was not changed; the test now picks a pair that is promoted for the first asset and not VEX-blocked. |
| 14 | failed | Test fault: a strict-mode clash with a transient "Loading…" status region. The promotion itself succeeded. |
| **15** | **passed** | See the result below. |

Run 15 result:
* the existing link is kept;
* exactly the unlinked candidate assets are offered, and not the already-linked Debian asset;
* the button is disabled until a choice is made;
* the promotion succeeds;
* the API lists both links, and the second title uses the binary version (D-07).

Traces, screenshots and page snapshots of every failure are preserved (`p3/e2e/out/run12r_pw`, `run13_pw`,
`run14_pw`). Runs 13–15 made 3 logins each, with no 429.

**Not run in this stage:**
* **B2 Alpine and B3 Debian/Rocky scans.** They need the isolated worker `vapt360_p3e_worker`, which was removed
  earlier and was not recreated. They passed in Run 11 on this code, and B3 failed in Runs 8–9 for the D-22 keep-alive
  reason, since fixed.
* **The full remediation spec in one run after the D-05 fix.** D-03, D-08 and D-09 passed in Run 12 with unchanged
  test code; only the D-05 test was edited.
* **Phase 1 and Phase 2 browser regressions beyond G1.** G1 loads the existing pages, but the dedicated Phase 1
  and Phase 2 real-browser suites were not re-run (Phase 2's own browser test was deferred at Phase 2 closure). This
  is a gap.
* **Other browsers.** Edge only, against the Vite dev server (D-21).

Earlier runs are kept unchanged: Runs 1–7 on API 8001 with the earlier code, and Runs 8–11 (evidence
`p3/e2e/out/run8*` to `run11*`).

## 4. Debian end-to-end (D-01, D-07)

Real Syft data: debian:12-slim, scanned through the isolated worker, gave 3,078 components (88 deb packages). The
synthetic OSV advisories were derived from the real bsdutils purl
`pkg:deb/debian/bsdutils@1:2.38.1-5+deb12u3?…upstream=util-linux@2.38.1-5+deb12u3`.

| Requirement | Result |
|---|---|
| HEAD matcher gives `no_match` | yes (HEAD tree from `git archive HEAD`, same rows) |
| Corrected matcher gives `confirmed` | yes, in-process and through API 8002 |
| Source version recorded | `evaluated_version` 2.38.1-5+deb12u3; an evidence note names the source and the binary |
| Binary identity preserved | package, purl and identity key unchanged; `component_version` is the binary version |
| Binary-named advisories | evaluated at the binary version; the epoch-less one is not confirmed |
| Malformed source metadata | `insufficient_information` / `source_metadata_invalid`; no substituted version |
| Promotion | 201; "CVE-2099-0501 in bsdutils 1:2.38.1-5+deb12u3"; the source note is in the evidence |
| Deduplication | the same Finding and one occurrence on re-promote and re-analyse; libblkid1 is a separate Finding |
| Imported VEX | the Finding stays `open`, and the match is still reported |
| Analyst decision | 201 with history; the Finding is still `open`; a non-member viewer gets 403 |

The first run passed 40/42 checks: one check bug, and one real schema gap (`component_version`), now fixed. The
follow-up passed 5/5. Evidence: `p3/e2e/out/{debian_e2e,debian_e2e_followup,matcher_head,matcher_fixed}.json`.

## 5. D-02 status

* **Fixed:** the status queries are restricted to the catalogue sources (`osv`, `nvd`).
* **Tests:** an unstubbed PostgreSQL route test covers every state, including KEV only, and fails on HEAD with
  `KeyError: 'kev'`. With the related files: 104 tests, 0 failures.
* **Live on API 8002:** 200 with no traceback in seven states:
  * initial;
  * EPSS only;
  * KEV and EPSS;
  * a failed NVD import;
  * after OSV;
  * withdrawn and rejected records;
  * later KEV and rescore runs.
* **KEV-only live: outstanding.** The intelligence tables are global (not per tenant), and the e2e database already
  holds EPSS runs.
  * Reaching KEV-only would need either deleting import history or a new database. Data was not changed to
    manufacture the state, and a new database needs approval.
  * Status: the PostgreSQL route evidence is retained; the live check needs approval for a disposable database.

## 6. Permission and tenant-isolation evidence

* **Project access level (`my_access`, D-03).** Tested in backend unit and PostgreSQL tests and in the Run 12
  browser D-03 test:
  * admin, analyst and viewer;
  * an analyst capped to read because they are a viewer member of the project;
  * multiple projects.

  Results:
  * an outsider and a tenant-B admin get 404;
  * a read-only project returns 403 on write, and the backend refuses even if the UI were bypassed.
* **Backend gates unchanged:** `Need.WRITE` and `require_analyst_or_admin`. The UI change only hides controls.
* **Image list (D-08):** limited to the project; a tenant-B request gets 404; search terms are escaped (`%`, `_`).
* **Browser P1 (Run 12):** viewers are read-only; other projects and organisations see nothing.
* **D-05:** VEX blocking is preserved. A pair with an analyst "not affected" decision was not promotable in the UI
  (Run 13).
* **Worker isolation** (from the E2E environment, before the worker was removed):
  * read-only, `cap-drop ALL`, no-new-privileges, no ports;
  * test networks only, with a non-superuser login limited to the worker role;
  * no DNS or TCP reach to production, DPDPA, the host or the internet.
* **Session reuse:** separate per role and seed, kept in memory only. Authentication, refresh rotation, reuse
  detection and rate limits are unchanged.
* **Data:** synthetic only (CVE-2099-*). No credential or token was printed.

## 7. Image and inventory filtering and pagination

* **D-08 (image list):**
  * server-side search, status and findings filters, sort and order, with bounded pagination;
  * a fixed number of queries per page instead of about 3 per image; the query-count test shows the same count for
    `limit=5` and `limit=100`, at most 8;
  * tested in backend API and PostgreSQL tests, and passed in the browser (Run 10 steps plus the Run 12 last step).
* **D-09 (inventory):**
  * file entries are excluded by default;
  * `include_files` shows them, and an explicit `type=file` still returns them;
  * counts and pagination match the API;
  * passed in the browser in Run 12 on the real 3,078-component SBOM.

## 8. Migration status

* **No new migration in this stage.** The disposable databases (debfix, r6, e2e) are at head `e5a7c9b1d3f4`.
* **D-18, full downgrade and upgrade round trip: not run.** The opt-in test creates its own new database, which is
  not approved. Earlier evidence covers individual migrations only.
* **D-15: blocked.** Migrations have not been applied to `vapt360` or `vapt360_test`, and neither database was
  accessed. `pytest` auto-upgrades its configured test database, so tests must use only the guarded runner.

## 9. Performance and operational readiness (no production-scale claims)

**Measured so far:**
* **Multi-tenant autoanalyze gap (2026-12-04).** A VEX-heavy list query took 13.7 s with stale statistics and 0.55 s
  after `ANALYZE`; JIT added about 1 s on that query only.
* **Imports.** The 3,078-component Debian SBOM imported within the client timeout. Controlled imports took 5–13 s.
* **Full backend suite:** 3,640 tests in one run on a developer host.

**Not measured:**
* image-list and inventory latency at production scale (thousands of images, millions of components per tenant);
* concurrent scans and imports;
* analysis throughput;
* export size limits.

**Statistics maintenance (D-10):** it stays **disabled** in every configuration this stage started. Enabling it
needs:
* query-plan tests on production-like data;
* lock-impact testing (`ANALYZE` takes `SHARE UPDATE EXCLUSIVE`; it must not wait on, or block, imports);
* monitoring of duration and failures;
* a rollback, which is to turn the flag off.

See `sbom-statistics-maintenance-operational-recommendation.md`.

> Note: the earlier-stage test API on port 8001 (disposable database `…_browser_20261207_r6`, not production) was
> started with `FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED=true` for the Phase 3 browser runs. It is still running.
> It was not started or restarted in this stage, and it is not a production setting.

**Still needed before operational release:**
* production-like benchmarks: an image list and inventory with large tenants, `EXPLAIN (ANALYZE, BUFFERS)` on the
  list and aggregate queries, and index use under stale and fresh statistics;
* lock testing: imports, analysis and promotion run concurrently with statistics maintenance;
* monitoring: scan and import durations, a slow-import alert (D-13 suggests any import over 60 s with wait events),
  worker lease health and 429 rates;
* failure handling: worker lease expiry and cancellation (D-12 is unresolved in the harness), plus registry and
  network failures;
* rollback: frontend and backend are reversible by deployment; migrations need a verified downgrade (D-18) or a
  backup and restore plan;
* scanning scalability: a single isolated worker, Syft output size (3,078 components for a slim image; larger images
  will be bigger), and the egress proxy as a choke point;
* the keep-alive race (D-22): proxies need an upstream idle timeout below the server's keep-alive.

## 10. Open, blocked and accepted-limitation items

| Item | Status | Needed to close |
|---|---|---|
| D-02 KEV-only live | Outstanding (PostgreSQL route evidence only) | approval for a disposable database |
| D-06 RPM source packages (Rocky, Alma) | Open, **suspected**, not reproduced | real Rocky and Alma OSV advisory data (external fetch approval) |
| D-11 private and non-Docker-Hub registries | **Blocked** | a registry, a pull-only credential, allowlist approval |
| D-12 worker lease race | Open, root-cause **hypothesis** (harness-only shared Session); not reproduced in 21 runs; **not fixed** | an owner decision on the proposed test fix |
| D-13 15-minute import anomaly | Open, **unresolved**; cause not established | I/O and lock monitoring on recurrence |
| D-15 migrations on protected databases | **Blocked** | owner approval, backup, maintenance window |
| D-17 Python lint | Open | approval to install a linter (environment change) |
| D-18 full migration round trip | Open | approval for its own disposable database |
| B2 and B3 browser scans in this stage | Not re-run | recreating the isolated worker (approval) |
| Phase 1 and Phase 2 dedicated browser regressions | Not re-run | a scheduled run |
| R-P1 Phase 1 production-readiness items | Open (see known-limitations) | operational work |
| D-19 database marker wording | Accepted limitation | cosmetic, test-only |
| D-21 Edge and Vite dev server only | Accepted limitation | production-build and cross-browser run before release |
| D-10 statistics maintenance | Recommendation only; flag off | see section 9 |

Resolved in this stage:
* D-14: G1, browser.
* D-16: full suite, 0 failed.
* D-23: session reuse.
* D-05: browser.
* D-08: last browser step.
* D-09: browser.
* F1 mobile.

## 11. Git state (read-only; no Git operation was performed)

* **Branch** `feature/phase3-container-scanning`, **HEAD** `a810bf4`; nothing staged, nothing committed in this stage.
* **Modified (40):** 13 backend app files, 6 backend tests, 3 docs and 18 frontend source and test files.
* **Untracked:**
  * backend tests: `test_container_debian_source_matching.py`, `test_project_access_level.py`;
  * docs: `phase1-3-defect-register.md`, `phase1-3-final-acceptance-report.md`,
    `sbom-statistics-maintenance-operational-recommendation.md`;
  * `frontend/e2e-real/`: `phase3-container.real.spec.ts`, `phase3-remediation.real.spec.ts`,
    `playwright.p3.config.ts`, `playwright.p3r.config.ts`, `session-reuse.ts`;
  * `frontend/src/services/container.test.ts`;
  * `infra/lab/synthetic-apk/src/build/` (build output from an earlier stage; preserved, not reviewed for commit).

## 12. Resources

**Running, started by this remediation work on approved ports:**
* API 127.0.0.1:8002 on the e2e database, with the SBOM, vulnerability, VEX and container flags; **statistics
  maintenance not enabled**.
* Vite 127.0.0.1:5175.

**Running, from the earlier Phase 3 browser stage** (left untouched): API 8001 on the r6 database (see the note in
section 9) and Vite 5174.

**Containers:**
* test stack: `vapt360_p3b_postgres` (cluster 5434), `vapt360_p3b_worker`, `vapt360_p3b_proxy`;
* production VAPT360 containers: running, not touched;
* DPDPA: not touched.

**Stopped or removed earlier:** `vapt360_p3e_worker`.

**Retained databases** (test cluster 5434), for the owner's decision; none was dropped:
* `vapt360_test_p3_e2e_20261207`, which now also holds the D-05 test assets;
* `vapt360_test_p3_browser_20261207_r6`;
* `vapt360_test_p3_debfix_20261207`.

**Retained volumes:** `vapt360_p3b_pgdata`, `vapt360_p3b_scratch`, `vapt360_p3e_scratch`.

**Protected, not accessed:** `vapt360`, `vapt360_test`, `vapt360_migtest`, `vapt360_phase1_rehearsal`, and the DPDPA
VM.

## 13. Acceptance readiness (no phase is declared accepted)

**Completed verification:**
* backend: full suite 3,636 / 3,640, 0 failed;
* frontend: tsc, lint, 873 unit tests and the build;
* Debian E2E on real data (D-01, D-07);
* D-02 live in seven states;
* browser: main suite 12 / 12 including F1 mobile and G1; D-03, D-05, D-08 and D-09 in a browser;
* session reuse within the login limit;
* permission and tenant tests.

**Remaining technical blockers to a full Phase 3 technical acceptance:**
* D-06 (unverified for RPM distributions);
* D-18 (migration round trip);
* D-12 and D-13 (unresolved);
* the B2 and B3 scans not re-run in this stage;
* the Phase 1 and Phase 2 browser regressions not re-run;
* D-17 (lint).

**Blocked on credentials or approval:**
* D-11: credential;
* D-15: protected databases;
* D-18 and D-02 KEV-only: new disposable databases;
* D-06: external advisory fetch;
* D-17: linter install;
* B2 and B3: worker recreation.

**Accepted limitations:**
* D-19: cosmetic marker text on a test database.
* D-21: Edge and the dev server only. This is acceptable for a technical review, but not for release.
* D-10: statistics maintenance stays off until operations testing is done.

**Recommendation.** The working tree is **ready for a formal technical acceptance review**, scoped to the code
changes and the evidence above, provided the reviewer accepts that the open items are listed and not hidden. It is
**not** ready for operational release acceptance. Before release:
* approve and run D-18;
* gather real RPM evidence for D-06;
* complete the section 9 benchmarks;
* complete the D-15 migration procedure.

Phase 3 RPM-distribution coverage (D-06) and the unresolved D-12 and D-13 should be explicit review decisions:
fix, accept, or defer.
