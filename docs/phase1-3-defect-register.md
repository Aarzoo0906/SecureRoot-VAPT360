# Phases 1–3 master defect and acceptance register

Prepared 2026-12-07 (master directive, Step 2); updated 2026-12-09 (remediation directive), from the read-only audit of branch
`feature/phase3-container-scanning` at `a810bf4` plus the uncommitted working tree. The register will be updated as
items are fixed or verified. An item is closed only with evidence.

Severity: **P0** data loss, security breach or tenant leak; **P1** wrong security result, or a server error on a
supported path; **P2** a significant functional, performance or verification gap; **P3** minor, usability or hygiene;
**Deferred** agreed to be out of scope, with its impact documented; **Blocked** needs something outside this work
(a credential, or an approval to touch a protected database).

Status: Open · Fixed (working tree) · Verified (tests) · Verified (E2E) · Accepted limitation · Blocked · Needs decision.

Phase 1 production-readiness items (H1–H7, T1, T3, T5, F2, F4, F8, F9 in [known-limitations.md](known-limitations.md))
stay in that register and are not repeated here. They are summarised under R-P1 below.

## Correctness and security

### D-01 Debian/Ubuntu binary packages evaluated at the binary version, not the source version
* **Phase / feature:** 3, container OS-package matching (Phase 2 matcher).
* **Files:** `backend/app/modules/sbom/vulnerabilities/{purl,matching,classification}.py`.
* **Problem:** Debian and Ubuntu advisories are keyed by source package and source version. The matcher compared
  them with the binary package name and version. When the two differ (an epoch on the binary, or a binNMU), a
  vulnerable package was reported as `no_match`.
* **Evidence:** at HEAD, bsdutils `1:2.38.1-5+deb12u3` against util-linux fixed in `2.38.1-5+deb12u4` gives
  `no_match`. With the correction it gives `confirmed`. Real data from debian:12-slim (r6): 88 packages, 13 with a
  differing source version, 1 epoch case.
* **Severity:** P1 (false negative on a security result).
* **User impact:** missed vulnerabilities on Debian and Ubuntu images.
* **Security impact:** vulnerable packages reported as unaffected.
* **Root cause:** the Syft `upstream=src@ver` purl qualifier was ignored.
* **Fix:** use the source name and stated source version per advisory entry. Missing or malformed source metadata
  gives `insufficient_information` with reason `source_metadata_invalid`; no version is ever inferred. Binary
  identity is preserved.
* **Regression test:** `tests/test_container_debian_source_matching.py` (44 tests); focused (394) and relevant
  (1,931) suites passed.
* **Required E2E:** re-analysis of a real Debian image in a new isolated API process. It must show the old `no_match`
  becoming `confirmed`, the source version recorded in evidence, binary identity, promotion and unchanged VEX.
* **E2E (2026-12-07, approved environment).**
  * **Environment and scan.** Database `vapt360_test_p3_e2e_20261207` (test cluster, OID 25076); API 8002;
    worker `vapt360_p3e_worker`. The scan was real: debian:12-slim, digest `sha256:e67eeead…`, Syft 3,078
    components (88 deb packages).
  * **Advisories.** Synthetic OSV advisories were derived from the real bsdutils purl, not hand-written:
    * util-linux, fixed `2.38.1-5+deb12u3+syn1`;
    * bsdutils, fixed `1:2.38.1-5+deb12u3+syn1`;
    * bsdutils, epoch-less fixed `2.38.1-5+deb12u3+syn1`.
  * **Matcher comparison.** The HEAD tree (`git archive HEAD`) and the working tree ran on the same rows. HEAD gives
    `no_match` for bsdutils × util-linux; the corrected tree gives `confirmed` at `2.38.1-5+deb12u3`. The
    binary-named advisories give the same result in both.
  * **Through the API.** The match is confirmed and evaluated at the source version, with an evidence note naming
    the source and the binary. The purl and identity key are unchanged; `component_version` is the binary version
    (D-07). A binary-named advisory is evaluated at the binary version; the epoch-less one is not confirmed.
  * **Promotion.** The title is "CVE-2099-0501 in bsdutils 1:2.38.1-5+deb12u3" and the evidence has the source note.
    Re-promotion and re-analysis return the same Finding, with one occurrence. The libblkid1 control is a separate
    Finding without the note.
  * **VEX and decisions.** Importing an OpenVEX `not_affected` statement leaves the Finding `open`, and the match is
    still reported. The analyst decision is recorded with its history, and the Finding is still `open`. A non-member
    viewer gets 403.
  * **Malformed metadata.** A variant of the real SBOM with `upstream=util-linux@` gives `insufficient_information`
    with `source_metadata_invalid`, an evaluated version of null and a note that the binary was not substituted.
  * **Result.** 40/42 checks passed on the first run, then 5/5 in the follow-up. Of the two first-run failures, one
    was a check bug (it selected by name; fixed to select by purl). The other was a real gap: the API schema dropped
    `component_version`. It is now fixed and tested.
  * **Evidence:** scratchpad `p3/e2e/out/{debian_e2e,debian_e2e_followup,matcher_head,matcher_fixed}.json`.
* **Status:** Fixed (working tree), Verified (tests), Verified (E2E).

### D-02 `GET /sbom/vulnerability-intelligence/status` returns 500 (`KeyError: 'epss'`)
* **Phase / feature:** 2, vulnerability intelligence status (Vulnerabilities page header).
* **File:** `backend/app/modules/sbom_vulnerabilities/repository.py`, `intelligence_status`.
* **Problem:** the result dictionary is pre-filled for `osv` and `nvd` only. The last-import query groups every
  completed `vuln_sync_runs` row by source. Since migration `b6d8f0a2c4e6`, `source` may also be `kev` or `epss`.
* **Evidence:** the code path is shown below. The 500 was observed in browser acceptance once KEV and EPSS had been
  imported. The API tests replace the repository function with a stub (`test_sbom_vuln_analysis_api.py:128`), so the
  real function never ran with KEV or EPSS runs present.
* **Severity:** P1 (server error on a supported page after a supported import).
* **User impact:** the intelligence status is missing and the page reports an error.
* **Security impact:** none (no data exposed, no authorisation change).
* **Root cause:** a source enumeration not updated when the CHECK constraint was widened, hidden by a stubbed test.
* **Fix:** restrict both queries to the catalogue sources (`osv`, `nvd`) that the response describes.
* **Regression test:** an unstubbed PostgreSQL test in every state (empty, OSV only, NVD only, KEV only, EPSS only,
  all, failed runs), plus an offline SQL test.
* **Required E2E:** the status endpoint returns 200 in the isolated API after KEV and EPSS imports.
* **Reproduction (2026-12-07):** with the HEAD version of the function, the new PostgreSQL test fails with
  `KeyError: 'kev'` at its KEV-only step, through the real route. The offline test fails because neither query
  filters by source.
* **Fix applied:** `CATALOGUE_SOURCES = ("osv", "nvd")`; both queries filter on it.
* **Verification:** `test_intelligence_status_in_every_import_state_including_kev_and_epss_runs` (PostgreSQL,
  unstubbed) covers:
  * the current catalogue state;
  * KEV only, then KEV and EPSS: 200 and unchanged catalogue status;
  * a failed OSV run, a completed NVD run and a later EPSS run: only the NVD import time changes;
  * active, withdrawn and rejected records: the counts change by exactly one.

  `test_intelligence_status_reads_only_catalogue_sources` (offline SQL) covers the empty catalogue and the source
  filter. With the related files (`test_phase2_completion_database.py`, `test_sbom_vuln_analysis_api.py`,
  `test_sbom_vuln_database.py`): 104 tests, 0 failures, 0 errors, 1 skipped (the opt-in concurrency test). The run
  used the guarded test database `vapt360_test_p3_debfix_20261207`.
* **Live check 2026-12-07 (API 8002, isolated e2e database):** 200 with no traceback in seven states (initial, EPSS
  only, KEV and EPSS, failed NVD, after OSV, withdrawn and rejected records, later KEV and rescore runs).
  **KEV-only was not tested live.** The intelligence tables are global, not per tenant, and the e2e database already
  has EPSS runs. Reaching a KEV-only state would mean deleting import history or creating a new database. Neither was
  done: the rules forbid changing data just to manufacture a state, and a new database needs approval. The KEV-only
  step is covered by the unstubbed PostgreSQL test through the real route (above), which fails on HEAD.
* **KEV-only live, 2026-12-07 (final stage):**
  * **Environment:** new disposable database `vapt360_test_p3_rtdata_20261207` (OID 27027, test cluster 5434,
    marker present), created empty and migrated to head. No record was deleted to make the state. Test API 8003
    (`vapt360_app`, RLS).
  * **Results (`p3/rt/rt_live.py`, `out/rt_live.json`):**
    * KEV-only state (one KEV import into the empty catalogue): **200**, total_active 0, catalogue status unchanged;
    * then KEV + EPSS: 200;
    * a failed NVD import (malformed JSON, CLI exit 1): 200, and the NVD import time is unchanged;
    * after the OSV imports: 200, 9 active;
    * withdrawn OSV and rejected NVD records: 200, 1 withdrawn and 1 rejected;
    * a repeated KEV import and rescore: 200.
  * No traceback in the API log.
* **Status: Fixed and verified** (unstubbed PostgreSQL test plus live API in every state, including KEV-only).

### D-03 Promotion and analysis buttons gated by global role, not project write membership
* **Phase / feature:** 2 and 3, UI write actions (Run analysis, Promote, Scan, Import, PDF report).
* **Files:** `frontend/src/utils/sbomVulnerabilities.ts` (`canRunAnalysis`, `canPromote`),
  `frontend/src/pages/ContainerImages.tsx:86`.
* **Problem:** an analyst who is a viewer on the selected project sees write buttons and receives 403.
* **Evidence:** documented in `phase2-final-acceptance-report.md` (section N). Code shows `can(user?.role, ...)` only.
* **Severity:** P3.
* **User impact:** confusing 403 errors.
* **Security impact:** none. The API is authoritative (`Need.WRITE`, `require_analyst_or_admin`).
* **Root cause:** the frontend has no per-project role.
* **Decision (2026-12-07):** frontend write controls follow the effective project-level access returned by the
  backend; the backend stays authoritative.
* **Fix:**
  * Backend: `GET /projects/{id}` now returns `my_access: "read" | "write"`, computed by the same
    `access_service.effective_level` that guards every write. Admin is always write. Otherwise access is the lower
    of the membership role and the global role. Non-members still get 404.
  * Frontend: `canInProject` and `projectWritable` (`utils/permissions.ts`) gate these write controls: Scan, Import,
    SBOM upload (documents and overview), Run analysis, VEX write and the promotion panel. The backend checks are
    unchanged. A missing `my_access` (older API) falls back to the global-role check.
* **Regression test:** `backend/tests/test_project_access_level.py` (3 tests). It covers:
  * admin, analyst, viewer and a capped user (global analyst, viewer member gets read);
  * mixed access across two projects;
  * outsider 404, and tenant B 404;
  * a write endpoint that returns 403 on a read project.

  Frontend: `utils/permissions.test.ts`, "project-level write access (D-03)".
* **Required E2E:** `frontend/e2e-real/phase3-remediation.real.spec.ts` (D-03 test) against API 8002.
* **Status:** Fixed (working tree), Verified (tests). Browser check: see the final report.

### D-04 Linking an existing finding is not alias-aware (suspected)
* **Phase / feature:** 2, Finding Management link.
* **File:** `backend/app/modules/sbom_vulnerabilities/finding_link.py`.
* **Problem:** promotion detects a related finding under an alias, but linking may not. This is not verified.
* **Evidence:** `phase2-final-acceptance-report.md` section N, marked "suspected, not verified".
* **Severity:** P2 until investigated.
* **User impact:** possible duplicate links.
* **Security impact:** none expected.
* **Root cause (confirmed 2026-12-07):** `link_existing` relied only on the unique constraint
  `uq_sbom_finding_links_pair_asset`, which compares exact canonical ids. `promote` also looks for a link under any
  alias (`_existing_alias_link` over `vulnerability_identifiers`).
* **Reproduction:** with the fix removed, linking the CVE id while a link exists under the GHSA alias returns 201 and
  creates a second link for the same vulnerability, component and asset.
* **Fix:** `link_existing` runs the same alias check and refuses with 409 `already_linked`, the existing code for an
  exact duplicate.
* **Regression test:** `test_phase2_completion_database.py::test_linking_is_alias_aware_like_promotion` (PostgreSQL).
  It fails without the fix (201 != 409) and passes with it.
* **Status:** Fixed (working tree), Verified (tests).

### D-05 Promotion panel hides the form once any link exists, also for a second asset
* **Phase / feature:** 2, Finding Management link.
* **File:** the frontend vulnerability detail.
* **Problem:** a second asset cannot be promoted from the UI. The API still allows it.
* **Evidence:** `phase2-final-acceptance-report.md` section N.
* **Severity:** P3.
* **User impact:** a second asset must be promoted through the API.
* **Security impact:** none.
* **Root cause:** UI condition.
* **Fix (2026-12-07):** links are unique per (pair, asset) in the backend (`uq_sbom_finding_links_pair_asset`).
  The panel now offers the assets that have no link yet: `unlinkedAssetOptions` in `utils/sbomVulnerabilities.ts`.
  It shows "Promote for another asset" while any remain and always asks for an explicit asset choice in that case.
  An asset that was just linked drops out of the selection. VEX blocking and write gating are unchanged.
* **Regression test:** `utils/sbomVulnerabilities.test.ts`, "promotion for a further asset (D-05)". There is no
  component-render test (the project has no DOM test harness).
* **Browser check 2026-12-07** (`phase3-remediation.real.spec.ts`, D-05 test, Debian E2E project only): **passed in
  Run 15.** A second container asset with the same util-linux binary component (libblkid1) was analysed. The panel
  kept the existing link, offered exactly the unlinked candidate assets and not the already-linked Debian asset, and
  kept "Promote to finding" disabled until an asset was chosen. Promotion succeeded, and the API then listed links
  for both assets, the second titled with the binary version (D-07).
  * Runs 12r, 13 and 14 failed on **test** faults, kept as evidence: an ambiguous panel locator (it also matched
    `bsdutils-malformed-e2e`); a precondition pair (bsdutils) that carries an analyst "not affected" VEX decision from
    the Debian E2E, so the UI **correctly** refused promotion; and an ambiguous status locator (a transient
    "Loading…" region). The analyst decision was not changed. The test now picks a pair that is promoted for the
    first asset and not VEX-blocked.
  * Runs 12r and 14 created D-05 test assets (`docker.io/library/debian:d05-*`) in the e2e database; Run 14 also
    promoted one. They are synthetic, and they stay in the retained e2e database.
* **Status:** Fixed (working tree), Verified (unit and browser).

### D-06 RPM source packages (Rocky, AlmaLinux) not used
* **Phase / feature:** 3, OS-package matching.
* **File:** `matching.py`.
* **Problem:** RPM matching uses the binary name. Source RPM metadata is not consulted.
* **Evidence:** code; Run 7 matched rocky:9 packages by binary name.
* **Severity:** Deferred, pending investigation of how OSV Rocky and Alma advisories are keyed.
* **User impact:** possible false negatives if advisories name only the source RPM.
* **Security impact:** possible missed vulnerabilities.
* **Root cause:** not yet established.
* **Fix:** decide after inspecting real Rocky and Alma advisories.
* **Regression test:** to be decided.
* **Required E2E:** Rocky and AlmaLinux fixture in Step 5.
* **Investigation 2026-12-07:** not possible offline. The test environment holds only synthetic CVE-2099-* OSV
  records, and there is no copy of the real Rocky Linux or AlmaLinux OSV advisory feeds to inspect. Downloading
  them is an external fetch that this stage was not approved for. So it is still a **suspected** gap, not a
  reproduced one: no false negative has been observed. Next step: inspect the real feeds (does `affected[].package.name`
  name the binary RPM or the source RPM?), then decide between "no change" and "source-RPM fallback".
* **Investigation with real data (2026-12-07, final stage).** The public OSV Rocky Linux and AlmaLinux feeds were
  downloaded read-only into the scratchpad (`p3/d06/data`, with the scripts and results). Findings:
  * Most entries name the **binary** RPM (for example `bpftool`), with ECOSYSTEM ranges and `introduced: "0"`.
  * Some advisories carry entries named only after the **source** RPM: RLSA-2026:90365 names `kernel`, while the
    image installs `bpftool`, which is built from `kernel-5.14.0-…src.rpm`. For such packages the old matcher
    returned **no match: a reproduced false negative.**
  * Rocky publishes an epoch for every version. AlmaLinux omits epoch 0.
  * **Rocky feed defect:** epochs of 10 and above are truncated to their last digit (bind epoch 32 is published as
    `2:`), which turns an affected package into "no match".
  * Rocky SIG-cloud advisories (RXSA) use the same `Rocky Linux:9` ecosystem with `.cloud.` releases. For a standard
    build they produced a **false positive.**
* **Root cause:** the matcher used only the binary name and version for RPM. It ignored the `upstream` source-RPM
  qualifier Syft records, and it had no handling for the two feed quirks.
* **Fix (`matching.py`, `classification.py`):**
  * `_identify_rpm_source` parses the `upstream` qualifier (`name-version-release.src.rpm`) and applies the binary's
    epoch. The value is validated with the RPM scheme; an unusable value gives `source_metadata_invalid`, and no
    upstream means nothing is assumed.
  * Entries named after the source RPM are evaluated at the source version, with a note.
  * Rocky `.cloud.` variant entries are skipped unless the installed release is itself a cloud build.
  * Rocky truncated epochs: when the installed epoch is ≥10 and the advisory states `E % 10`, the event is
    re-expressed with the full epoch, and an AFFECTED result is reported as **probable** (never confirmed), with the
    new reason `source_epoch_unreliable` and a note. AlmaLinux is never rewritten.
  * Frontend label added for the new reason.
* **Reproduction → after (real advisories; `p3/d06/validation_results_before_fix.json` → `_after_fix.json`):**
  * case 11, bpftool / RLSA-2026:90365: no_match → **confirmed** (at source `5.14.0-503.21.1.el9_5`);
  * case 10a, SIG-cloud false positive: confirmed → **none**;
  * case 9a, Rocky bind epoch 32: no_match → **probable** (`source_epoch_unreliable`);
  * AlmaLinux equivalents are unchanged and correct.
* **Regression tests:** `test_container_rpm_source_matching.py`, 15 tests on verbatim excerpts of the real advisories.
  The RPM rows of `test_container_debian_source_matching.py` were updated: RPM now records its source.
  * Totals: 124 tests (RPM, Debian, container scanning, matching) and 256 tests (distro, purl, versions), 0 failures;
  * frontend utils 20/20.
* **Limitations (documented in known-limitations F16):**
  * an SBOM without the epoch or upstream qualifier cannot be source-matched (cases 4a, 4b and 8b);
  * Rocky module-stream advisories (for example RLSA-2019:0981 "legacy") can still match a non-module build. This is
    a probable false positive by inference only, with no module metadata in the SBOM.
  * The feed-epoch repair is a heuristic that is clearly marked "probable".
* **Browser:** not separately exercised. B3 in Run 16 scans `rockylinux:9-minimal` with synthetic advisories (see
  the final report).
* **Status: Fixed and verified** (real-advisory reproduction, unit and regression tests). Limitations above.

### D-07 Promoted finding titles show the source version after D-01
* **Phase / feature:** 3, promotion.
* **Problem:** for packages evaluated at a source version, the evaluated version in a new finding title is the
  source version. Existing findings are unchanged. Fingerprints do not use the version.
* **Severity:** P3 (presentation).
* **Decision (2026-12-07):** the title keeps the binary package name and version; the source package and version go
  in the evidence.
* **Fix:**
  * `repository.matches_for` returns the installed (binary) version as `component_version`.
  * `finding_link.py` uses it for the title and the link, and appends "Evaluated at version <source>: <notes>" to
    the occurrence excerpt when it differs.
  * `MatchOut` now exposes `component_version` (optional, additive). The live E2E showed the schema had dropped it.
  * The fingerprint (rule id, purl location, identity key; no title, no version) is unchanged.
* **Regression test:** `test_phase2_completion_database.py::test_a_debian_source_version_match_is_promoted_with_the_binary_identity_in_the_title`.
  It checks:
  * the title;
  * the excerpt;
  * that a second analysis gives the same Finding and one occurrence;
  * the fingerprint, recomputed with an arbitrary title;
  * that the API match carries both versions.
* **E2E:** D-01 E2E, checks 2e, 3b-3d and 4a-4g.
* **Status:** Fixed (working tree), Verified (tests), Verified (E2E).

## Phase 3 functionality and scale

### D-08 Container image list is unbounded, issues several queries per image, and has no search, filter, sort or pagination
* **Phase / feature:** 3, image list.
* **Files:** `backend/app/modules/container/service.py:186-195` (`_image_assets`, `list_images`, `_summary`) and
  `frontend/src/pages/ContainerImages.tsx`.
* **Problem:** every image of the project is returned in one response, with about 3 queries per image. No search,
  filters, sorting or pagination; per-image findings status is not in the list.
* **Severity:** P2. It was an agreed requirement (Step 4).
* **User impact:** slow pages and unusable lists for projects with many images.
* **Security impact:** none (read access is checked; result limited to the project).
* **Root cause:** first implementation scope.
* **Fix:** a bounded, paginated query with server-side search, filters and sort; findings status per image.
* **Regression test:** API tests (bounds, filters, sort, tenant isolation) and a query-count test.
* **Required E2E:** browser test of search, filters and pagination.
* **Fix (2026-12-07):** `container/service.list_images`. It runs:
  * one page query: the project's container assets, with `count() OVER ()` for the total; correlated subqueries for
    the last scan time and the active-finding count; escaped `ILIKE` search on name and reference; scan-state and
    criticality filters; sort by name, last scanned, active findings or criticality, with id as tie-breaker;
  * a fixed number of batch queries for the page's assets: latest results, latest jobs, current image, org
    registries and finding counts by severity. There is no per-image query.

  `GET /container/images` accepts `q` (≤200), `scan_state`, `criticality`, `sort`, `order`, `limit` (1-100,
  default 50) and `offset`, and returns `limit`/`offset` plus `findings` per image. In the frontend, the image list
  has search (debounced), filters, sort, pagination, an "Active findings" column and a filtered empty state.
* **Scope decisions:** findings are counted from Finding Management (active statuses), not from the SBOM analysis,
  so the column agrees with the Findings page. Cursor pagination was not needed at ≤100 rows per page.
* **Regression test:** `test_container_scanning.py::test_the_image_list_is_bounded_batched_filtered_and_sorted`. It
  covers:
  * bounds;
  * search with `%`/`_` taken literally;
  * filters and sorts;
  * tenant isolation;
  * 422 on invalid values;
  * the query count, which is the same for `limit=5` and `limit=100` and at most 8.

  Frontend: `services/container.test.ts` (3).
* **Status:** Fixed (working tree), Verified (tests and browser). The `phase3-remediation.real.spec.ts` D-08 test
  **passed in Run 12** (2026-12-07), including the last step that was outstanding: with images that have active
  findings, the first row in the findings sort holds the maximum open count, and the row shows it. Server search,
  filters, the empty state, sort and order had passed in Run 10.

### D-09 Syft file entries crowd the component inventory
* **Problem:** a search for `apt` returned 61 rows; the first page held only file paths.
* **Severity:** P3 (usability).
* **Decision (2026-12-07):** hide file entries from the inventory by default and keep them stored; offer an explicit
  option to include them; explicit file searches stay possible.
* **Fix:**
  * `sbom/repository.inventory_query(include_files=False)` drops aggregated entries whose latest `component_type` is
    `file`, unless `component_type` is requested explicitly. The total and pagination come from the same filtered
    statement, so counts stay consistent. Imports, stored components, document component lists and the matching
    are unchanged.
  * Route: `GET /sbom/components?include_files=true`.
  * Frontend: an "Include file entries" checkbox, persisted in the URL as `files=1`; it is checked and disabled when
    the type is `file`.
* **Regression test:**
  * `test_sbom_inventory_api.py` (2 new) and `test_sbom_inventory_database.py` (1 new, PostgreSQL): hidden by
    default, kept, listed on request, file type explicit;
  * frontend `utils/sbomInventory.test.ts` and `services/sbomInventory.test.ts`.
* **Status:** Fixed (working tree), Verified (tests and browser). The `phase3-remediation.real.spec.ts` D-09 test
  **passed in Run 12** (2026-12-07) on the real 3,078-component Debian SBOM:
  * file entries are hidden by default, and no Type cell on the default page reads "file";
  * the "Include file entries" option shows them, and the footer counts match the API (`of N components`, with and
    without files);
  * the Pagination footer moves to the next page (`offset=` in the URL);
  * an explicit `type=file` search returns file entries.

### D-10 Statistics maintenance off by default; fresh image imports can exceed the 8 s frontend timeout
* **Phase / feature:** 2 and 3, operations.
* **Evidence:** browser Run 2.
* **Severity:** P1 (operations).
* **Decision (2026-12-07):** do not enable it in production; the default stays disabled; prepare an operational
  recommendation.
* **Done:** [sbom-statistics-maintenance-operational-recommendation.md](sbom-statistics-maintenance-operational-recommendation.md).
  It covers:
  * a production-like benchmark plan: latency, plans, lock contention, cost and threshold;
  * a security review of the role and the SECURITY DEFINER function;
  * monitoring, failure handling, disablement and rollback;
  * a decision record.

  No setting was changed.
* **Status:** Accepted limitation (disabled by default). Enablement is not requested and not approved.

### D-11 Private registries and registries other than Docker Hub not verified live
* **Concern:** only anonymous Docker Hub pulls were exercised live. Authenticated pulls, other registries (GHCR,
  ECR, Harbor) and the credential path were exercised by unit and integration tests only
  (`test_container_registry_client.py`; one test is skipped because the host has no symlinks).
* **Investigated (2026-12-07):** nothing further is possible without a real registry and a pull-only credential. No
  credential was invented, and no registry restriction was relaxed (allowlist `docker.io` in the test API).
* **Required input:** a target registry, a pull-only test credential delivered outside the repository, and approval
  to add the registry to the test allowlist.
* **Severity:** Blocked.
* **Status:** Blocked (credential and approval).

## Verification gaps

| # | Item | Severity | Status |
| --- | --- | --- | --- |
| D-12 | Worker lease timing race (`test_cancel_while_running_stops_the_process_tree`, known-limitations R1): investigate the cause, do not just rerun (Step 7). **Investigated 2026-12-07:** not reproduced in 21 runs (20 isolated runs plus the full suite; JUnit verified). Code reading finds a harness-only hazard: the test's injected lease renewer uses the test's single Session under `SESSION_LOCK`, while the main thread also uses that Session in `_record_result` without the lock, and the keeper is still alive then (`scan_worker.py`, `with keeper:` encloses `_record_result`). A SQLAlchemy Session is not thread-safe. Production is not exposed: the default renewer and cancel checker each open their own session (`_default_lease_renewer`, `_default_cancel_checker`). This is a root-cause hypothesis, not a reproduction. Not reproducing it does **not** make it fixed. **Final stage 2026-12-07:** **reproduced deterministically**. A new test (`test_d12_a_second_thread_in_the_shared_session_during_commit_fails_deterministically`) has a `before_commit` hook start a second thread that renews the lease on the same Session, and it fails every time with `IllegalStateChangeError`/`InvalidRequestError`, the same failure mode as the flake. **Root cause confirmed:** the test's injected renewer shared the worker's Session. **Fix (test harness only):** the renewer touches the Session only under `SESSION_LOCK` and only while the subprocess is alive and no cancel has been requested; otherwise it returns True without the Session. A second new test pins that production's `_default_lease_renewer` and `_default_cancel_checker` each open their own `rls.worker_session(SessionLocal)`. **Verification:** cancel suite 22/22; the fixed test passed in **30/30 separate pytest runs** (1.98–5.2 s; JUnit `p3/debfix/d12x/run1..30.xml`). Production code unchanged. | P3 (test harness) | **Fixed and verified** |
| D-13 | 15-minute import anomaly not reproduced ([stats findings]): investigate (Step 7). **State 2026-12-07:** one SBOM import took ~1,400 s on 2026-12-04 in a test harness. It has not recurred: four controlled reproductions on 2026-12-04 took 5-13 s; today the real 3,078-component Debian SBOM (via the container import route) and its 1 MB malformed variant (via the upload route) both completed inside a 120 s client timeout; the full backend suite ran twice without a slow import. The cause is **not established**. Host disk contention (disk queue up to 28 with C: nearly full) is a hypothesis, not a finding. It stays visible as unresolved; it is not an accepted limitation unless the owner accepts it. Next step: I/O and lock monitoring (`pg_stat_activity` wait events, disk queue) whenever an import exceeds 60 s. **Final stage 2026-12-07, instrumented synthetic benchmark** (`p3/rt/rt_perf.py`, rtdata database, API 8003). While each import ran, `pg_stat_activity` and `pg_locks` were sampled every 0.5 s and the API working set was read. Results:<br>• **5,000 components** (986 KB): import 11.56 s, peak working set 159 MB.<br>• **20,000 components** (4.0 MB): import 48.66 s, peak working set 264 MB.<br>• **Scaling** is linear, about 2.4 ms per component; one transaction per import.<br>• **Wait events** are almost all `Client:ClientRead`: the database waits on the application, so the time is application-side CPU (parsing and normalisation), not I/O or locks.<br>• **Locks:** 0 ungranted throughout.<br>• **Cap:** 50,000 and 50,001 components are refused with 422 `too_many_components`.<br>At the measured rate, the largest accepted document would take about 2 minutes, so data volume within the cap **cannot explain ~1,400 s**. The anomaly stays **unexplained but bounded**: whatever caused it was external to the import's own work (the host-contention hypothesis remains unproven). | P2 | **Open and unresolved** (bounded; not reproduced) |
| D-14 | Browser test G1 takes the first matching heading, which can be the top-bar title. **Fixed 2026-12-07:** G1 now requires the title in the top bar AND a rendered heading inside `<main>` (stricter, not weaker). **Browser:** G1 **passed in Run 12** (2026-12-07) with the stricter check; it had never run before (the Run 9 reference was wrong and is corrected here). | P3 | Fixed (working tree), Verified (browser) |
| D-15 | Migrations not applied to `vapt360` or `vapt360_test` (protected). **2026-12-07:** not accessed, by rule. The Phase 2-3 heads were applied and verified only on disposable test databases (debfix, r6 and e2e at `e5a7c9b1d3f4`). Applying them needs an approved procedure, a backup and a maintenance window. Note: `pytest` auto-upgrades `TEST_DATABASE_URL`, so an unguarded test run against `vapt360_test` would apply them; always use the guarded runner. | Blocked | Blocked (owner approval) |
| D-16 | Full backend suite not run since D-01. **Run 2026-12-07** (guarded runner, `vapt360_test_p3_debfix_20261207`): 3,639 tests: 3,633 passed, 4 skipped (opt-in or host reasons, listed in the report), 2 failed. Both failures were `test_projects.py` exact-shape assertions that met the new `my_access` key (intended D-03 contract change). The tests were updated to pin its values (`None` on create, `write` for an analyst member) and pass (43/43 with the D-03 and D-04 tests). **Full re-run 2026-12-07** after that change, on the same guarded database (OID 23391, owner `p3b_admin`, marker present, 0 other sessions, head `e5a7c9b1d3f4`; evidence `p3/debfix/full2_preverify.txt`): **3,640 tests: 3,636 passed, 0 failed, 0 errors, 4 skipped** (JUnit `p3/debfix/full2.xml`; the four skips are the same host and opt-in reasons). **Correction 2026-12-09:** `full2` predates the backend changes made at 17:27–17:47 on 2026-12-07 and must not be read as covering them. The last full run over that code is `full3` (2026-12-07 18:04–18:24): **3,656 tests: 3,636 passed, 16 failed, 4 skipped**. All 16 failures are in `test_role_permission_sweep`: 15 argon2 `Memory allocation error` (host memory pressure) and 1 resulting 401. They are environmental, not yet re-run on a host with free memory. **The 2026-12-09 remediation changes (below) have not been run at all** (C: below the 6 GiB gate). | P2 | **Re-opened**: full3 has 16 environmental failures; 2026-12-09 changes unit-tested only (no full suite) |
| D-17 | Python lint not run: `ruff` is not installed in `backend/venv`. **2026-12-07:** no linter is available (`ruff`, `pyflakes` and `flake8` are absent in the venv and the system Python) and the repository has no lint configuration. As partial evidence, a stdlib check of the 21 changed backend files found 0 compile errors and 0 unused imports (the only hits were `from __future__ import annotations`, a false positive). This is not equivalent to ruff. Installing a linter needs approval (an environment change). **Update 2026-12-09:** a ruff run exists in the scratch evidence (`p3/lint/ruff_after_stats.txt`): **247 findings** (138 E702, 91 F811 all pytest fixture imports, 8 F401, 4 E741, 3 E731, 3 F841). The cleanup plan is in the 2026-12-09 section; nothing was changed and the existing ruff environment was not used. | P3 | Open (approval to install a linter) |
| D-18 | Downgrade/upgrade round trip for every migration through Phase 3 (includes known-limitations R4). **2026-12-07:** not run. The opt-in test (`VAPT360_RUN_MIGRATION_ROUNDTRIP=1`, `test_finding_models.py`) creates its own new database, which was not approved; the guard would also refuse an unlisted database name. Earlier evidence covers individual migrations only (for example, the `d3f5b7c9e1a2` downgrade restored the schema digest). **Update 2026-12-09 (review of `p3/d18/out/rt_full_results.json`; run 2026-12-07 on the dedicated cluster `vapt360_p3rt_postgres`, port 5436):** 34 revisions; upgrade 7.17 s, downgrade 5.36 s, re-upgrade 3.28 s; 0 autogenerate differences; final schema equals the first head; roles equal. 18 per-revision differences, all classified by script: 1 at base (`alembic_version` survives a downgrade to base, which is normal Alembic behaviour) and 17 that are only table ACL form (NULL `relacl` before, explicit `{owner=arwdDxt/owner}` after on the same tables: identical effective privileges). No functional difference. | P2 | **Verified** (representation-only ACL differences; future comparisons should normalise NULL `relacl` to `acldefault`) |
| D-19 | Debian fix validation database marker reuses the "browser acceptance" wording. | P3 | Accepted limitation |
| D-20 | `known-limitations.md` is dated 2026-11-25 and has no Phase 3 entries. **Fixed 2026-12-07:** F16 added (Phase 3 and remediation status); the header date was updated; F15 items were kept and pointed to their D-numbers. | P3 | Fixed (working tree) |
| D-21 | Browser tests run against the Vite dev server in Microsoft Edge only. | P3 | Accepted limitation |

### D-22 Browser suite polled at exactly the API's keep-alive timeout (found 2026-12-07)
* **Problem:** browser Runs 8 and 9 failed in B3 with `ECONNRESET` / `socket hang up` on a read-only poll of the
  image detail. The API stayed up, and the failing request never reached its log.
* **Root cause (measured):** `waitForScan` polled every 5,000 ms, which equals uvicorn's default 5 s keep-alive
  timeout. Playwright reused an idle socket while the server was closing it.
* **Probe (read-only `GET /openapi.json`):**
  * at 5,000 ms: 3 resets in 120 requests, with the same two error texts;
  * at 4,000 ms: 0 resets in 60 requests.

  Evidence: scratchpad `p3/e2e/keepalive/results.txt`.
* **Fix:** the poll interval is now 4,000 ms. The assertions and the 420 s timeout are unchanged.
* **Operational note:** any non-browser client that reuses connections idle for about 5 s can hit the same race
  (browsers retry idempotent requests). A production deployment behind a proxy should set the proxy's upstream idle
  timeout below the server's keep-alive. This is not an application defect.
* **Status:** Fixed (test), verified by browser Run 10 (see the final report).

### D-23 Browser suites exceed the per-IP login limit when run back to back (found 2026-12-07)
* **Problem:** in Run 11, F1 mobile and the remediation spec were refused with 429 at sign-in ("Too many sign-in
  attempts"). The API log shows 72 login requests in total; `LOGIN_PER_IP` allows 30 per 5 minutes.
* **Root cause:** each test signs in afresh, and the main suite plus the remediation spec exceed the limit. The rate
  limit works as designed.
* **Fix (2026-12-07, test harness only):** `frontend/e2e-real/session-reuse.ts`, used by both real suites. The API's
  limits and authentication are **unchanged**.
  * **Browser sessions:** one per role and seed (keys `p3:<role>` and `p3r:<role>`), so roles, tenants and seeds never
    share one. The latest storage state is kept in process memory only and taken when the context closes, because the
    refresh cookie rotates and replaying an old one revokes the family. Only one context per role is active at a time.
    A context left open by a failed test loses its state in `afterEach`. A restore that does not reach the app falls
    back to a real sign-in.
  * **API sessions:** one bearer token per role, reused until 80 % of its lifetime.
  * No file is written and no token or credential is printed.
* **Verification, Run 12** (main suite without B2/B3, then the remediation spec):
  * 16 login requests in total against 30 per 5 minutes, and 0 responses with 429;
  * main suite: 3 browser sign-ins, 14 restored sessions, 0 fallbacks, 5 API sign-ins, 6 reuses;
  * remediation spec: 4 browser sign-ins, 2 restored, 0 fallbacks, 4 API sign-ins, 1 reuse.

  Runs 13–15 (D-05 only) used 3 logins each, with no 429. Compare Run 11: 72 logins and 429s.
* **Status:** Resolved (test harness). F1 mobile, G1 (D-14), the D-08 last step and D-09 all passed in Run 12.

## Remediation 2026-12-09 (working tree; unit-tested, NOT integration- or browser-tested)

Prepared under the master remediation directive of 2026-12-09. When the code was written, free space on C: was below
the 6 GiB gate, so nothing was run. **Later on 2026-12-09 (C: 10.4–11.9 GiB) the database-free tests were run.** Every
run used the D: test environment, the no-database guard v2 (blocks PostgreSQL connects, IP sockets and
subprocesses), `--noconftest` and `-p no:cacheprovider`; evidence is under
`SecureRoot-VAPT360-Workspace/scratch/test-results/`. **No database-backed test, migration, full-suite run or browser
test was run** for these changes; those need separately approved disposable databases. Status words below:
*unit-tested* = database-free tests pass; *integration-tested* = database-backed tests pass; *browser-tested*.
Nothing was committed.

| Group (evidence folder) | Result |
|---|---|
| MATCH-1 (`pure_match1_rerun_20261209_114814`) | 12 passed (first run 11/1: the test input `"not-a-version"` is a valid dpkg version; changed to `":1.0"` with owner approval) |
| KEV-1 (`pure_kev1_20261209_115034`) | 37 passed |
| D-24 (`pure_d24_20261209_115408`) | 10 passed |
| SBOM fixtures, RW-13 (`pure_sbomfx_20261209_115631`) | 52 passed |
| CSV, RW-12 B (`pure_csv_20261209_115937`) | 37 passed |
| SEC-1 (`pure_sec1_rerun_20261209_124334`) | 18 passed, 2 skipped (symlinks unavailable: Developer Mode off, no `SeCreateSymbolicLinkPrivilege`). First run 17/1/2: test data `pw-of-a` did not match the fake registry's `bot:pw`; corrected with owner approval |
| SEC-1 edge cases, new file `test_container_credential_edges.py` (`pure_sec1_edges_20261209_125859`) | 12 passed |
| CONT-1 (`pure_cont1_20261209_125748`) | 9 passed |
| RW-12 C duplicate jobs (`pure_dupjob_20261209_125759`) | 8 passed |
| OSV/NVD/catalogue import (`pure_osvnvd_20261209_125950`) | 101 passed |
| Phase 1 pure regression (`pure_phase1_20261209_130032`) | 194 passed |
| Matching/VEX/parser regression (`pure_matching_20261209_130048`) | 777 passed |
| Frontend: `tsc -b`, ESLint, `node --test` (`frontend_20261209_120301`) | pass; 0 errors, 0 warnings; 873 passed |
| RW-16 malformed catalogue policy + OSV/NVD/import/matching/CPE/ranges (`rw16_policy_20261209_151358`) | 249 passed (30 new) |
| RW-11 query shape + RW-08 hasher policy (`rw11_rw08_20261209_151544`) | 7 passed |
| Wider vulnerability regression after RW-16/RW-11 (`vuln_wide_20261209_151558`) | 590 passed |
| Frontend after RW-16 labels: `tsc -b`, ESLint, `node --test` (`frontend_rw16_20261209_151420`) | pass; 873 passed |

### Database integration P1–P4 (owner-approved 2026-12-09; `vapt360_test_master_20261209`, 127.0.0.1:5434, OID 32352)

Read-only preflight first (system identifier 7716443035184963618, not the protected 5433 cluster; no protected
database names on the cluster; target absent), then creation of that one database only; it is **retained**. All runs
went through the disposable-DB runner v2 (connect guard, identity re-verified before each run, secret scan of all
evidence: 0 hits). Summary: `scratch/test-results/master_integration_20261209_152053/summary.md`.

| Plan (evidence folder) | Result |
|---|---|
| P1 CONT-1 + `test_container_scanning.py` (`disposable_db_p1_cont1_20261209_152115`) | 30 passed, 1 skipped (opt-in live SBOM), 0 failed. CONT-1 and RW-12 C **integration-tested** |
| P3 SEC-1: registry client + new `test_container_worker_secret_runtime.py` (`disposable_db_p3_sec1_20261209_152429`) | 89 passed, 2 skipped (symlinks), 0 failed. Real ScanWorker in-process: forged `registry_auth*` asset attributes replaced by the registry record; credential refused / Syft failure leave no secret in job row, audit or logs. SEC-1 **integration-tested** |
| P4 full suite with `VAPT360_TEST_ARGON2_LOW_MEMORY=1` (`disposable_db_p4_full_20261209_152516`) | **3,817 tests: 3,810 passed, 1 failed, 6 skipped; 0 argon2 errors.** The failure was the new RW-08 policy test reading the (intentionally swapped) live hasher; test corrected to check the production source + library defaults, re-run 3/3 (`disposable_db_p4_hasher_fix_20261209_153348`). Skips: 3 opt-in (committed race ×2, migration round trip), live SBOM, 2 symlink. **D-16 and RW-08 resolved** on this code |
| P2 RW-12 D: new `test_container_job_concurrency.py`, 20 committed rounds (`disposable_db_p2_rw12_race_20261209_153405`) | 2/2 passed: every round exactly one job created, one 409-equivalent conflict, one QUEUED row. The "two concurrent imports of one image" variant was not written |
| Post-check (read-only) | head `e5a7c9b1d3f4`; shared profile flag restored; cluster roles and all other databases unchanged |

**P4 rerun on the master database (15:39):** 3,800 passed, 11 failed, 6 skipped. All 11 are whole-table count
assertions that saw the rows committed by the P2 race (20 scan jobs, audit events); each passed before P2. Not a
product defect. **Clean P4 (owner-approved, new database `vapt360_test_p4_clean_20261209`, OID 34094, retained;
`disposable_db_p4_clean_20261209_155412`): 3,817 tests: 3,811 passed, 0 failed, 6 skipped, 0 errors**, with
`VAPT360_TEST_ARGON2_LOW_MEMORY=1`, corrected RW-08 tests included and passing, 0 guard refusals. **D-16 closed on
the current working-tree code.** Lesson: committed race tests must run in their own database.

**P5 migration round trip (owner-approved 2026-12-09; dedicated cluster 127.0.0.1:5436, sysid 7716534105419259943;
new database `vapt360_test_migration_p5_20261209`, OID 19752, retained; `p5_roundtrip_20261209_162314`):** 34/34
revisions upgraded base→head and downgraded head→base, re-upgraded to head. Only differences: table-ACL representation
(NULL vs explicit owner default) and `alembic_version` left at base — same as D-18, no functional difference. Final
head schema identical; 0 autogenerate differences. Data-preserving scenario (ported from
`test_migration_upgrade_and_downgrade_preserve_rows`, run in the P5 database, no drop) passed. D-24 exercised on 5436
only: `vapt360_worker` BYPASSRLS true at base, false after re-upgrade; role snapshot at end equals the start. 5434
read-only identity comparison: no change. **D-18 and D-24 re-verified on the current code.**

Terminology: older documents use "Phase 1" for multi-tenancy (organisations, RLS, invitations). In this register
Phase 1 means the same thing; Phase 2 is SBOM vulnerability intelligence and VEX; Phase 3 is container scanning.

### D-24 Downgrade of `f9b2d6e4a8c3` grants cluster-wide BYPASSRLS to the worker role
* **Problem:** `vapt360_worker` is a cluster-wide role. Downgrading `f9b2d6e4a8c3_worker_under_rls` restores
  `BYPASSRLS`, which then applies to every database on the cluster that grants the role anything, not just the one
  being downgraded.
* **Fix:** `downgrade()` now refuses before running any statement unless
  `VAPT360_ALLOW_CLUSTER_WORKER_BYPASSRLS_DOWNGRADE=1` (exactly `1`). The upgrade is unchanged. The opt-in round-trip
  test in `test_finding_models.py` is additionally skipped unless that variable is set. Recovery after an accidental
  downgrade: `ALTER ROLE vapt360_worker NOBYPASSRLS`, then confirm `rolbypassrls = false` in `pg_roles`.
* **Tests:** `tests/test_migration_downgrade_guard.py` (database-free; refusal for unset, empty, `0`, `true`, `yes`,
  `1 `, `TRUE`; the override runs the 6 original statements; upgrade unchanged). **10/10 passed 2026-12-09.** The
  migration itself was not run on any database.
* **Severity:** P1 (security). **Status:** Fixed (working tree), unit-tested.

### MATCH-1 An unparseable component version against a versions-only OSV record gave "not affected"
* **Problem:** when the component version could not be parsed by the ecosystem's comparator and the record lists
  explicit versions only, a miss in the list was reported as NOT_AFFECTED, although the comparison was impossible.
* **Fix:** `evaluate_osv_affected` (`ranges.py`) adds `UNPARSEABLE_VERSION` in that case, which classifies as
  INSUFFICIENT_INFORMATION. Exact string hits still match; comparable versions, empty lists and unsupported
  ecosystems are unchanged.
* **Tests:** `test_sbom_vuln_ranges.py` (`test_match1_*`, including Debian and Rocky Linux lists) and
  `test_sbom_vuln_matching.py` (2 tests). **12/12 passed 2026-12-09**; wider matching regression 777/777.
* **Severity:** P1 (false negative). **Status:** Fixed (working tree), unit-tested.

### SEC-1 Registry credentials were not bound to the organisation or the registry host
* **Problem:** a secret reference was resolved in one flat directory, so a registry record in one organisation could
  name another organisation's secret, and a secret could be sent to a host other than the one it was issued for. A
  container asset's own attributes could also supply credential keys.
* **Fix:**
  * Secrets live at `<CONTAINER_REGISTRY_SECRETS_DIR>/<organisation UUID>/<ref>.json` and must contain a `registry`
    field. `load_credentials` requires the organisation (a UUID) and the image's registry; it refuses a missing or
    mismatched `registry`, a symlinked organisation directory, and non-regular files. Docker Hub aliases fold to
    `docker.io`.
  * The worker strips `registry_auth`, `registry_auth_ref`, `registry_auth_org` and `registry_auth_host` from the
    asset's attributes and sets them only from the registered registry record. The adapter refuses when the image's
    registry differs from the record's host.
  * Flat secrets from the earlier layout are no longer read (no private registry has been configured anywhere, D-11).
* **Tests:** `test_container_registry_client.py` (cross-organisation, same reference name in two organisations,
  legacy flat file, traversal, host binding, missing `registry`, symlinked directory, adapter makes no registry call
  and logs no secret, worker strips attributes). **18 passed, 2 skipped 2026-12-09** (the two symlink tests are
  environment-blocked on this host). New `test_container_credential_edges.py`, **12/12**: size limit, oversized file
  never opened, directory or file in place of the secret or organisation, read `OSError`, non-UTF-8, and refusals
  that never carry the path, organisation, registry or secret. **Not covered:** the worker's runtime sanitisation and
  exception paths with a real database (needs approval); symlink refusal on a host that allows symlinks. Live
  verification still needs D-11.
* **Severity:** P0 (tenant isolation of secrets). **Status:** Fixed (working tree), unit-tested; integration
  pending approval.

### KEV-1 An older or truncated KEV file could replace the current catalogue
* **Problem:** a KEV import replaces the whole catalogue and marks absent CVEs removed. An older catalogue, a file
  whose `count` disagrees with its entries, or a file with rejected entries could silently remove KEV flags.
* **Fix:** `parse_kev` records file-level problems (`kev_count_missing`, `kev_count_invalid`,
  `kev_count_mismatch`, `kev_version_missing`, `kev_version_unparseable`, `kev_rejected_entries`); `store_kev`
  adds `kev_catalogue_older` (the same version is allowed) and refuses before writing anything. The operator can
  override with `--force-kev-catalogue` (KEV only, off by default); the override is recorded in the sync run's
  `error_codes` as `forced:<code>`. No live KEV feed was used.
* **Tests:** `test_vuln_exploit_import.py` (database-free) and
  `test_kev1_an_older_catalogue_is_refused_atomically_and_force_is_recorded` in
  `test_phase2_completion_database.py` (database-backed). Database-free tests **37/37 passed 2026-12-09**; the
  database-backed test was not run.
* **Severity:** P1. **Status:** Fixed (working tree), unit-tested; integration pending approval.

### CONT-1 An older scan result imported after a newer one replaced the image's current SBOM
* **Problem:** `finish_import` always made the result being imported the image's current one and archived the other
  documents, so a late-finishing older scan overwrote a newer SBOM.
* **Fix:** imports take `lock_project` first (the same lock as scans and promotions), then compare
  `(created_at, id)`. An older result never moves `last_seen_at`, the current document or the component count; its
  own document is archived unless shared; `first_seen_at` can only move earlier. The audit event records
  `superseded_by_newer_result`.
* **Concurrent imports (RW-12 D):** two imports for the same project are now serialised by that lock. A
  database-backed concurrency test has not been written or run; it needs an approved disposable database.
* **Tests:** `test_container_import_ordering.py` (database-free, 9 tests) and
  `test_cont1_an_older_result_imported_later_never_replaces_the_newer_sbom` (database-backed). Database-free
  **9/9 passed 2026-12-09**; the database-backed test was not run. Unit tests cover the ordering decision only, not
  the transaction, the lock or the stored rows: **not fully verified**.
* **Severity:** P1 (data integrity). **Status:** Fixed (working tree), unit-tested; integration pending approval.

### RW-12 Phase 3 improvements
* **A, image vulnerability paging:** the vulnerabilities panel on Container Images pages through results 50 at a
  time with the shared Pagination control and resets to the first page when the document changes. Not built or
  type-checked; no browser test.
* **B, CSV formula injection:** `_csv_cell` now also prefixes values that start with a control character, or with
  `= + - @` (including full-width forms) after leading blanks or control characters. New
  `test_container_csv_export.py`; the existing `test_csv_cells_cannot_become_formulas` expectations still hold.
* **C, duplicate active container jobs:** `create_scan_job` refuses (409) a container job when a QUEUED or RUNNING job
  exists for the same asset, profile and effective configuration. The check runs under the project lock taken at
  the start of `create_scan_job`, which every queued job passes through, so it is safe against concurrent requests
  at READ COMMITTED without a schema change. Completed, failed and cancelled jobs never block a retry; another
  platform or profile is another scan. Other modules are unchanged. A database constraint (partial unique index)
  would add defence in depth but needs a migration and was not made. Tests: `test_scan_job_duplicate_guard.py`
  (database-free) and `test_rw12_…retry_after_cancel_is_allowed` (database-backed). Database-free **8/8 passed
  2026-12-09**; database-backed and concurrency tests not run. `lock_project` is `SELECT … FOR UPDATE` on the
  project row, a database lock shared by all API and worker processes (not process-local). Every queued-job path
  (`POST /scan-jobs`, scan-history re-run) goes through `create_scan_job`.
* **B** was re-run: CSV **37/37 passed 2026-12-09**. **A** passes `tsc` and ESLint; no browser test.
* **Status:** Fixed (working tree), unit-tested; concurrency and browser pending approval.

### RW-13 Fixture and upload coverage
* New twin fixtures: `cyclonedx-1.4.xml`, `cyclonedx-1.5.json`, `spdx-2.2.spdx` (tag-value), with equivalence tests
  against their existing JSON or XML twins and inclusion in the normalisation fixture list.
* New `test_an_upload_without_content_length_is_refused_with_411` (chunked body gives 411; a non-numeric
  Content-Length gives 400 or 411; nothing is stored). SBOM fixture group **52/52 passed 2026-12-09**.
* **Static parser review 2026-12-09:** SBOM XML uses a hardened expat loader (`safe_xml.py`: DOCTYPE, entity,
  unparsed-entity and external-entity handlers refuse; parameter entities never parsed; depth and element caps);
  JSON refuses duplicate keys; `ParserLimits` bounds bytes, depth, nodes, components, dependencies and field sizes;
  duplicate `bom-ref`/SPDXID are errors. Greenbone (the only uploaded XML report) enforces strict UTF-8 and refuses
  DOCTYPE/ENTITY before an explicit UTF-8 parser. Nmap XML comes only from the worker's own scanner output and
  refuses entity declarations and internal DTD subsets. No defect found.

### RW-14 Example configuration
* `backend/.env.example`: the `TEST_DATABASE_URL` comment wrongly said tests fall back to `DATABASE_URL`; the guard
  refuses that. Corrected. Added a warning to choose another `POSTGRES_PORT` when another PostgreSQL already uses
  5432 on the host. The default stays 5432 to match the root `.env.example` and `docker-compose.yml`. No real
  environment file was touched.

### RW-16 Catalogue import strictness (investigated 2026-12-09; **implemented 2026-12-09**, unit-tested)
* **Finding (before):** OSV — one malformed severity, range, event, version string or affected entry rejected the
  whole record, losing its valid parts (possible false negative). NVD — one malformed metric rejected the whole CVE;
  a vulnerable `cpeMatch` whose criteria did not parse was kept in the tree but never indexed and skipped by
  `match_nvd`, so it could not produce even an UNDETERMINED candidate.
* **Policy implemented** (documented in the `osv.py` and `nvd.py` module docstrings; chosen under the directive
  because it only ever turns a silent loss into a visible "insufficient information", never into "not affected"):
  * **Still a whole-record rejection** (counted in `rejected_by_code`, position in `error_codes`): not an object,
    invalid id, schema version, timestamps or aliases; `affected`/`configurations` not a list; any size limit
    (a list more than 4× its limit is refused before it is walked); NVD configuration-tree structure errors
    (operators, negation, cpeMatch shape), because AND/OR semantics cannot be kept partially.
  * **Part skipped, record kept** with a fixed warning code plus `osv_record_partial` / `nvd_record_partial`:
    invalid affected entry (`osv_invalid_affected_skipped`), severity (`osv_invalid_severity_skipped`,
    `osv_invalid_cvss_vector_skipped`), reference (`osv_invalid_reference_skipped`, `nvd_invalid_reference_skipped`),
    NVD metric (`<code>_skipped`, e.g. `nvd_metric_version_mismatch_skipped`).
  * **Invalid version strings** are dropped and the list is marked truncated (`osv_invalid_versions_dropped`), so
    an unlisted version is insufficient information, never "not affected".
  * **Malformed OSV range** is stored as an explicit marker `{"type": "MALFORMED", "events": [], "malformed":
    "<code>"}` (`osv_malformed_range_kept_undetermined`). It evaluates UNDETERMINED with the new reason
    `source_range_malformed` → INSUFFICIENT_INFORMATION. A valid range beside it can still CONFIRM.
  * **Unparseable NVD criteria** whose literal part/vendor/product can be read (`cpe.lenient_identity`) are indexed
    by that identity (`nvd_unparseable_criteria_indexed_by_identity`); `match_nvd` yields an UNDETERMINED
    candidate with the new reason `nvd_match_criteria_unparseable` → INSUFFICIENT_INFORMATION. Criteria without a
    literal identity stay unindexed, as before.
  * **Traceability:** the importer now also notes `"<position>: record_partial"` in the bounded `error_codes` list.
  * **Preservation:** no change to the store. A rejected record never touches stored data, and each batch is
    applied atomically. A partial record now *replaces* an older stored version of the same advisory instead of
    being rejected — the newer source statement wins and its invalid parts are flagged.
* **Frontend:** labels for the two new reasons in `utils/sbomVulnerabilities.ts`.
* **Tests:** `tests/test_catalogue_malformed_record_policy.py` (30 tests, new); `test_vuln_catalogue_osv.py` and
  `test_vuln_catalogue_nvd.py` updated where they pinned whole-record rejection. Database-free:
  `rw16_policy_20261209_151358` **249 passed, 0 failed**; wider vulnerability regression `vuln_wide_*`
  **590 passed, 0 failed**; frontend `frontend_rw16_20261209_151420` tsc, ESLint, **873/873** unit.
* **Not verified:** import of a real OSV/NVD feed into PostgreSQL and a re-analysis against it (needs an approved
  disposable database). Existing stored records are not re-parsed until the next import.
* **Status:** **Fixed (unit-tested)**; database verification pending.

### RW-10 Lint cleanup plan (not executed)
From the 247 recorded ruff findings: (1) mark the 91 F811 pytest fixture imports with per-file ignores or
`conftest` re-exports instead of editing tests; (2) remove the 8 F401 and 3 F841 after checking each is truly
unused; (3) split the 138 E702 semicolon statements mechanically, file by file, with tests re-run per file;
(4) rename the 4 E741 variables and the 3 E731 lambdas. Prerequisite: approval to install a pinned ruff in the venv
and add a lint configuration.

### RW-11 D-10 query-plan investigation plan (not executed)
On an approved disposable database with a production-sized SBOM: capture `EXPLAIN (ANALYZE, BUFFERS)` for the
image vulnerability list with fresh statistics and with statistics deliberately stale, record
`pg_stat_user_tables` analyse counters, and compare against the 8 s frontend timeout. Statistics maintenance stays
disabled.

**Static analysis 2026-12-09 (no database used).** `list_vulnerabilities` (`sbom_vulnerabilities/repository.py`)
runs the grouped query twice (a `count(*)` over the whole grouped subquery, then the page), and the summary runs
it a third time. Each run outer-joins `_severity_scores()`, a `max(base_score) … GROUP BY record_id` over the
**whole** `vuln_severities` table with no analysis filter; PostgreSQL cannot push the join key into that
aggregate. The join indexes exist (`ix_sbom_vuln_matches_analysis_canonical`,
`uq_sbom_vuln_component_results_analysis_identity`, `ix_vuln_severities_record_id`), so this is query shape, not a
missing index. **Hypothesis:** with fresh statistics the cost is three full severity aggregations per page; with
stale statistics on the freshly inserted match rows (the multi-tenant autoanalyze gap, 13.7 s → 0.55 s after
ANALYZE on 2026-12-04) the planner can choose nested loops over that aggregate. **Proposed fix (no schema
change):** restrict the severity subquery to the analysis's `source_record_id`s (or use a correlated `LATERAL`
max), and return the total with `count(*) OVER ()` in the page query. **Acceptance:** identical rows, order and
totals to the current query on the same data (equivalence test); `EXPLAIN (ANALYZE, BUFFERS)` shows no full
`vuln_severities` scan; p95 under 2 s with fresh statistics and under the 8 s timeout with stale statistics, on a
production-sized SBOM.

**Implemented 2026-12-09 (partial, no database used):** `_severity_scores()` is now a correlated `LATERAL`
`max(base_score)` per match row (served by `ix_vuln_severities_record_id`), so no query aggregates the whole
`vuln_severities` table; and `vulnerability_summary` no longer computes `max_score` at all
(`vulnerability_groups(..., with_severity=False)`). Sorting by score, filters and totals are unchanged in the
compiled SQL. The `count(*) OVER ()` change was **not** made. Tests: `tests/test_vuln_list_query_shape.py`
(4 compiled-SQL tests: no `vuln_severities` in the summary, lateral lookup in the list, no whole-catalogue
`GROUP BY`, still analysis-scoped) — **passed 2026-12-09** (`rw11_rw08_*`, with RW-08: 7/7). **Not verified:**
the equivalence test and `EXPLAIN (ANALYZE, BUFFERS)` on PostgreSQL. **Status:** Fixed in code; database
verification pending.

### RW-08 Full-suite failures (analysis 2026-12-09, nothing changed)
All 16 `full3` failures are one parametrised test, `test_role_permission_sweep::test_only_the_super_admin_reaches_platform_routes`:
15 `argon2.exceptions.HashingError: Memory allocation error` and one 401 "Incorrect email or password".
Production hashing is argon2-cffi's default Argon2id (time 3, 64 MiB, parallelism 4; `app/core/security.py`), and
every login fixture hashes and verifies; the host had under 1 GB of free RAM. `verify_password` returns False on
`VerificationError`, so an allocation failure during verify becomes the 401. Classification: **environmental**,
not an application defect. `password_needs_rehash` has no caller, so a cheaper test hasher would not cause rehash
writes. **Proposed harness fix (needs approval; production unchanged):** a session-scoped test fixture that
replaces `app.core.security._hasher` with `PasswordHasher(memory_cost=8192, parallelism=1)` for database tests,
plus one test that asserts the production module still uses the library defaults. Alternatives: run the suite
with more free RAM, or serially by module. Verification needs the full suite on an approved disposable database.

**Implemented 2026-12-09 (opt-in, test harness only):** `tests/conftest.py` `pytest_sessionstart` swaps
`app.core.security._hasher` for `PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)` only when
`VAPT360_TEST_ARGON2_LOW_MEMORY=1` (exact value). Default off; production unchanged.
`tests/test_password_hasher_policy.py` (3 tests: production policy `m=65536,t=3,p=4`; off by default and not
enabled by `true`; opt-in hashes are `m=8192,t=1,p=1` and existing hashes still verify) **passed 2026-12-09**.
**Not verified:** the full suite with the option set (needs an approved disposable database). **Status:** Fix
available; full-suite confirmation pending.

### RW-01 Host storage
C: growth since 2026-12-07 is explained by 2026-12-09 application auto-updates (VS Code and its extensions, Wispr
Flow, Zoom, Defender). About 2.3 GB of superseded VS Code extensions are already marked obsolete and are removed by
VS Code on restart. Nothing was deleted. Evidence: `scratch/tmp/storage_rw01_20261209.md`.

## Summary of Phase 1 production-readiness items (R-P1)

Not part of the Phase 1–3 functional acceptance. They remain production prerequisites:
* dedicated non-superuser database login (H1, T1) and `FORCE ROW LEVEL SECURITY` (T3);
* TLS and a reverse proxy (H2), with trusted-proxy rate limiting (T5);
* SMTP (H3), secret storage (H4), backups (H5), monitoring (H6);
* npm advisories (H7);
* scheduled retention and token purge (F8, F9).

## 2026-12-09 (evening): concurrent image import, P6 plans and the integrated browser demonstration

* **Concurrent imports of the same image (outstanding Phase 3 edge case): verified.** `backend/tests/test_container_import_concurrency.py` is committing and opt-in (`VAPT360_RUN_COMMITTED_RACE=1`). Each round releases two real import requests together, with one database session per request, 10 rounds per scenario. It ran on `vapt360_test_p6_import_20261209` through the guarded runner and passed 3/3. The same result imported twice imports once, with one document and one audit event. Two identical rescans share one document. When an older and a newer digest are imported together, the newer stays current and the older is archived, in either order. No product change was needed.
* **P6 / RW-11: plans on a production-sized dataset.** The dataset had 20,000 components, 30,000 OSV records and 4,000 matched vulnerabilities. There is no N+1: page sizes 25 and 100 issue the same 14 statements. Buffer counts are identical to the committed HEAD `repository.py` for every statement, so there is no regression. `count(*) OVER ()` pagination is unchanged. Measured hotspot: `prioritisation.list_vulnerabilities` and `risk_summary` each rebuild the same per-vulnerability facts, about 107,000 buffers and about 0.4 s each, so a list request takes about 1 s. Recorded as a post-demo optimisation and not changed now. Evidence: `scratch/p6/summary.md`.
* **Integrated browser demonstration:** `frontend/e2e-real/demo-walkthrough.real.spec.ts` and `playwright.demo.config.ts`. 15 steps from image scan to export, plus the manual-SBOM path and organisation isolation. Real browser, API and database with no mocks; it passed and was recorded. The Syft step is replayed from the recorded real Syft 1.57.2 output, because the only scanning worker is bound to another test database. Evidence and provenance: `scratch/demo-evidence/README.md`.
