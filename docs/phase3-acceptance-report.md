# Phase 3 acceptance report: container image scanning

Branch `feature/phase3-container-scanning` (from `6332f40`). Implementation committed locally on 2026-12-07
(`454042f`, `e22e1e7`, `a810bf4`); not pushed. Implementation 2026-12-04; live integration verification 2026-12-07;
real-backend browser acceptance 2026-12-07 (Runs 1–7, see "Browser acceptance").

## Verdict

**Browser acceptance Run 7 passed: 14 passed, 0 failed, 0 skipped, 0 not run.** Phase 3 has also passed live
integration verification.

**Overall Phase 3 acceptance remains conditional.** It is pending review of:
- review of the Debian source-version correction (2026-12-07; implemented and unit/integration tested, not yet re-run
  in the browser or against a live image);
- the operational limitations listed below, in particular statistics maintenance being off by default in production;
- the areas not verified live: private registries and registries other than Docker Hub.

Phase 3 is not unconditionally accepted.

## Capabilities

"Live" means verified against real Docker Hub images, with the hardened worker, on PostgreSQL. "Browser" means
covered by the real-backend browser suite, Run 7 (no mocked API). "Automated" means backend and frontend unit and
integration tests and the mocked browser suite.

| # | Capability | Implemented | Automated | Live | Browser (Run 7) |
| --- | --- | --- | --- | --- | --- |
| 1 | Image identification and digest management | yes | yes | yes: tag and resolved digest identical; wrong digest → `image_not_found` | yes: B3 rescan keeps the digest, no drift, one current digest |
| 2 | Secure registry integration | yes | yes; private registry token and Basic flows tested in-process only | Docker Hub anonymous token flow and CDN redirect only | yes: C1 administration, operator allowlist, roles, no credential material in the browser |
| 3 | Isolated image scanning | yes | yes | yes: hardened container | yes: B2/B3 scans ran through the hardened test worker and the egress proxy |
| 4 | Image SBOM generation, ingestion, inventory | yes | yes | yes | yes: B2/B3 import; B4 image SBOM and inventory |
| 5 | Alpine, Debian and RPM matching | yes | yes | yes | yes: B2 apk; B3 dpkg and rpm (synthetic advisories) |
| 6 | CVE correlation | yes | yes | yes | yes: B2/B3 confirmed and no-match cases |
| 7 | VEX (Phase 2, reused) | reused | yes | — | yes: D1 |
| 8 | Risk prioritisation | reused; `document_id` scope added | yes | — | yes: B3 KEV-first ordering |
| 9 | Finding Management (Phase 2, reused) | reused | yes | — | yes: D2 promotion and navigation |
| 10 | Container Images and Registries pages, scan history, details | yes | yes | — | yes: A1, B1–B4, F1 |
| 11 | Reporting | yes | yes | — | yes: E1 CSV, JSON and PDF |
| 12 | Role permissions and tenant isolation | yes | yes (RLS, grants) | — | yes: P1, C1 |
| — | Yocto images | **not implemented** (deferred, as agreed) | — | — | — |

## Live verification (2026-12-07)

**Docker recovery.** The engine accepted commands but could not start new containers.
- `docker desktop restart` left Docker Desktop stopped, and starting it again stalled at "init control API".
- Recovery: quit Docker Desktop, `wsl --shutdown` (`docker-desktop` was the only WSL distribution), start again. No
  reset, prune or unregister.
- Afterwards all 14 previously running containers (VAPT360 and DPDPA) came back healthy, with identical volumes,
  images and networks (only the default `bridge` got a new ID, as on every engine start).
- `dpdpa-web` and `vapt360-egress-proxy` had been unhealthy before the recovery and are healthy after it.
- The three inert `Created` containers (`stoic_chatelet`, `competent_grothendieck`, `determined_euler`) and a fourth
  from this session (`brave_black`) had never started and were dropped by the engine at restart.

**Test environment** (all created for this task, all removed afterwards):
- `vapt360-worker:phase3-test`, built from `Dockerfile.worker`:
  - Syft archive checksum `OK`; `syft version` reports 1.57.2;
  - runs as user `vapt` (999); `/scratch` is a `0700` directory owned by `vapt`;
  - no `.env` in the image (`.dockerignore`).
- A test proxy, built from the unmodified existing proxy image, with the compose hardening. It listened only on the
  test control network.
- Internal network `vapt360_p3test_control` and outbound network `vapt360_p3test_egress`.
- Test worker hardening: read-only root, `cap_drop ALL`, `no-new-privileges`, pids 256, 1 GiB, 1 CPU, `/tmp` tmpfs,
  scratch volume. It was attached only to the internal network: no database, no existing network.

**Results** (`live_check.py`):

| Check | Result |
| --- | --- |
| Isolation facts | uid 999, CapEff 0, NoNewPrivs 1, app code and `/etc` not writable, direct internet blocked, cgroup memory 1 GiB, pids 256 |
| `alpine:3.19` by tag | succeeded: 1 layer, 3.4 MB; 96 components; CycloneDX 1.6; Syft 1.57.2 |
| `alpine` by the resolved digest | succeeded; same resolved and manifest digest (immutability) |
| `debian:12-slim` | succeeded: 28 MB compressed, 78 MB uncompressed; 3,077 components |
| `rockylinux:9-minimal` | succeeded: 50 MB compressed; 3,499 components |
| Redirect allowlist | first run refused the real CDN `production.cloudfront.docker.com` (not listed): control works; documented host corrected |
| Wrong digest | `image_not_found` |
| Registry not allowlisted (`ghcr.io`) | refused before any network access |
| Compressed limit 1 MiB | refused from the manifest, before any layer download |
| Uncompressed limit 8 MiB | stopped while streaming (decompression cap) |
| Pull deadline 1 s | `pull_timeout` |
| Syft timeout | real Syft process killed: "syft exceeded its time limit" |
| Controlled hostile layer (path traversal, absolute paths, symlink and hardlink escapes, setuid file, hostile entrypoint and labels) | scan completed; **no file outside the job directory**; nothing executed |
| Temporary artifacts | scratch empty after every scenario, including failures; volume empty at the end |

**Import and correlation on PostgreSQL** (disposable DB `vapt360_test_p3_live_20261207`, then dropped):

| Image | Distro packages identified | Advisory correlation |
| --- | --- | --- |
| alpine:3.19 | 15 / 15 as `Alpine:v3.19` | open advisory on source `alpine-baselayout` → confirmed; fixed-below → no_match |
| debian:12-slim | 88 / 88 as `Debian:12` (incl. `1:2.38.1-5+deb12u3`) | source `util-linux` → confirmed; fixed-below → no_match |
| rockylinux:9-minimal | 121 / 121 as `Rocky Linux:9` | source `chkconfig` → confirmed; fixed-below → no_match |

The advisories are synthetic, built from the images' real package data. No OSV data was downloaded.

## Browser acceptance (2026-12-07)

### Environment
The environment was isolated from all existing services and databases:
- **Database:** a test-only PostgreSQL container with its own cluster on `127.0.0.1:5434`, separate from the
  existing cluster. Each disposable database carries a marker and was verified by cluster, name, OID, owner and
  marker before every drop.
- **Test API:** port 8001, configured through environment variables only. Its database session role is
  `vapt360_app` (RLS enforced).
- **Feature flags, set only in the test API process:** SBOM, vulnerabilities, VEX, container scanning and statistics
  maintenance. `CONTAINER_REGISTRY_ALLOWLIST=docker.io`.
- **Frontend:** a Vite dev server on port 5174, pointed at the test API.
- **Test worker:** image `vapt360-worker:phase3-test`, hardened like production:
  - user `vapt`, read-only root, `cap_drop ALL`, `no-new-privileges`, 1 GiB, pids 256;
  - attached only to two internal networks (database and control);
  - its database login is a member of `vapt360_worker` only, with CONNECT on the disposable database only.
- **Egress proxy:** the only component on the outbound network, so every registry pull went through it.
- **Not touched:** `.env`, `backend/.env`, the production worker and image, the existing databases and DPDPA.
- **Data:** the seed holds two organisations, five users (admin, analyst, viewer, an outsider analyst on another
  project, and an org-B admin), three projects, three image assets and the Docker Hub registry records. Advisories
  are synthetic (`CVE-2099-*`, labelled "SYNTHETIC TEST ADVISORY"), with one KEV entry and two EPSS scores.
- **Suite:** 14 tests that run serially on Microsoft Edge (headless).
  - The suite stops at the first failure, so the remaining tests are reported as "did not run".
  - There are no retries.
  - Every test fails on any browser console error. The only exception is the 401 from the session-refresh check on
    page load, which is designed behaviour.

### Run history

| Run | Database | Passed | Failed | Not run | Failure and classification | Change made before the next run |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `…_20261207` | 0 | 1 (A1) | 13 | Console error: the designed 401 from `POST /api/v1/auth/refresh` on page load. **Test-spec defect.** | The console check allows exactly that 401 (path and status), nothing else. |
| 2 | same | 4 | 1 (B3) | 9 | The Rocky vulnerabilities tab hit the 8 s frontend timeout ("Request timed out or was cancelled"). The new tables had no planner statistics, and PostgreSQL's auto-analyse ran only after the query. **Environment issue / known Phase 2 statistics gap.** | Statistics maintenance (`FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED`) enabled **in the test API process only**. No manual ANALYZE. |
| 3 | same | 4 | 1 (B3) | 9 | The test's analysis helper polled with POST and received 429 (rate limit: 6 requests per user per 10 minutes). The suite was also not repeatable on a used database. **Test-spec defect.** | Helper rewritten: exactly one POST, then read-only polling, and it checks the analysis covers the imported documents. B1/B3 assertions made relative to the state before the step. Database recreated. |
| 4 | `…_r4` | 5 | 1 (B4) | 8 | The inventory search `apt` returned 61 rows (50 per page, sorted by name). Syft file entries such as `/etc/apt/...` filled page 1, so the `apt` package was not on it. **Test-spec defect.** | B4 searches `pkg:deb/debian/apt@`; the assertion is unchanged. Database recreated. |
| 5 | `…_r5` | 7 | 1 (D2) | 6 | `getByText(/New\|Confirmed\|Open/).first()` matched a hidden `<option>` of the Status filter. The finding's status was New. **Test-spec defect.** | Check scoped to the detail panel: `getByText("Current: New", { exact: true })`. Database recreated. |
| 6 | `…_r6` | 0 | 1 (A1) | 13 | Strict-mode violation: "Container Images" matched both the top-bar `<h1>` and the in-page `<h2>`. It was intermittent (timing) and failed on the analyst pass. **Test-spec defect.** | Heading checks at A1 scoped to `main` with `level: 2` (Container Images, Container Registries). The image-detail heading check (P1) was reviewed and is unambiguous. |
| 7 | `…_r6` (reused; no scans or analyses had run) | **14** | **0** | **0** | — | — |

The browser runs found no application defect. No assertion was weakened; every correction made a check stricter or
more precisely scoped.

### Run 7 results (07:57:40–08:03:47 UTC, 6.0 min, 14 passed / 0 failed / 0 skipped / 0 not run)

| Test | Roles | What was verified |
| --- | --- | --- |
| A1 | admin, analyst, viewer | Sign-in; Container Security navigation; both pages load by navigation, by URL and after reload. |
| C1 | admin; analyst, viewer; org-B admin | Registry validation messages and the operator allowlist (`registry_not_allowed_by_operator`). Disable and re-enable a registry. No credential material in local or session storage. Analyst and viewer get no edit controls, and API writes return 403. Org B sees only its own registry. |
| B1 | admin | Hostile and invalid image references are rejected. A unique tag is stored once as a `container_image` asset, canonicalised to `docker.io/library/alpine:<tag>`. |
| B2 | analyst | Real Alpine scan, SBOM import and analysis. CVE-2099-3101 confirmed by apk ordering. CVE-2099-3102 (installed ≥ fixed) and the Debian advisory are absent. |
| B3 | analyst | Debian: CVE-2099-3001 (apt; KEV, critical) and CVE-2099-3003 present; CVE-2099-3002 (adduser, installed ≥ fixed) absent; the KEV entry is the first row. Rocky: CVE-2099-3201 present (rpm ordering). Alpine rescan: exactly one more result, same digest, `digest_changed = false`, history one row longer, no "Tag moved", exactly one current digest. |
| B4 | viewer | Image → "Image SBOM" → SBOM document page; the component inventory finds `pkg:deb/debian/apt@…`. |
| D1 | analyst | An OpenVEX `not_affected` statement for CVE-2099-3003 is imported (202 → completed). The vulnerability is still listed and is **not** shown as not affected: only analyst decisions set the effective status. The statement appears as evidence on the vulnerability page. |
| D2 | analyst | CVE-2099-3001 on apt promoted to Finding Management (201). Navigation from the image to the vulnerability and to the finding. The finding's detail panel shows "Current: New". |
| E1 | analyst; viewer | CSV: file name contains the digest, the header row is correct, it contains CVE-2099-3001 and not Alpine's CVE-2099-3101. JSON: `image.digest` equals the current digest, and CVE-2099-3001 has `kev: true`. PDF: `VAPT360-Image-Report-*.pdf`, starts with `%PDF`. The viewer sees CSV but no PDF report button. |
| P1 | viewer; outsider; org-B admin | The viewer has no "Scan image" or "Import SBOM and analyse" button, and import via the API returns 403. The outsider (another project) gets 404 on the image list. The org-B admin gets 404 on the image, the scan-result import and the export. |
| F1 ×3 | analyst | At 1024×900, 768×1024 and 390×844: no horizontal overflow on the image list, image detail, vulnerabilities tab or registries page. "Refresh", "Scan image" and "CSV" are in the viewport. |
| G1 | admin | Dashboard, Assets, Authorizations, Scan Center, SBOM Documents, Component Inventory, SBOM Vulnerabilities, VEX, Vulnerabilities and Reports load with a heading and no console error. |

**Browser console:** clean in all 14 tests, with the designed refresh 401 as the only allowed exception.

**Test API log for Run 7 (754 requests):**
- No 5xx, no Python errors, no 429.
- 2 analysis requests (202), 1 VEX upload (202), 1 promotion (201), image report and exports (200).
- Every 403, 404 and 422 was an expected denial that a test asserted:
  - 2 × 403 and 1 × 422 on registry creation (C1);
  - 1 × 403 for the viewer's import (P1);
  - 4 × 404 for the outsider and the org-B admin (P1).
- The 401s are the designed refresh checks.

In Run 5 one Windows asyncio `ConnectionResetError` (WinError 10054) was logged when the browser closed a socket. It
had no effect on any request and is an artefact of the test host.

**Real Docker Hub integration:**
- Images pulled: `alpine:3.19`, `debian:12-slim` and `rockylinux/rockylinux:9-minimal`, plus an Alpine rescan.
- All went through the egress proxy into the hardened test worker.
- All 4 container scan jobs completed. The worker did not restart and was not killed for memory.

**Statistics maintenance (test API only):**
- After the larger analyses, `sbom_components` and `sbom_vulnerability_component_results` were analysed within
  about 0.3 s of the analysis commit.
- `sbom_component_vulnerability_matches` (27 rows) was correctly not analysed. The rule requires at least 1,000
  changed rows before the "never analysed" condition applies (migration `d3f5b7c9e1a2`).

### Scan-job investigation (Run 7 database, read-only)
After Run 7 the database held 5 completed `scan_jobs` but only 4 `container_image_scan_results`.

| Job | Module / scanner | Asset | Digest | Image scan result | Origin |
| --- | --- | --- | --- | --- | --- |
| `35b274df` | container / syft-image | alpine:3.19 | `sha256:6baf4358…` | `bacb7d84` (imported) | B2 scan |
| `48f99615` | container / syft-image | debian:12-slim | `sha256:e67eeead…` | `54a2f17b` (imported) | B3 scan |
| `4a353910` | container / syft-image | rockylinux:9-minimal | `sha256:96aef884…` | `9b675ecf` (imported) | B3 scan |
| `4f4bb6ad` | container / syft-image | alpine:3.19 | `sha256:6baf4358…` (unchanged) | `679df1c8` (imported; the image's latest result) | B3 rescan |
| `21b4f940` | **sbom / sbom-analysis** | debian:12-slim | — | none (not a container scan) | D2 promotion |

**Conclusion: expected behaviour.**
- The fifth job is not a container scan. It is the SBOM-promotion evidence job: `config.source =
  "sbom_vulnerability_promotion"`, with the `analysis_id` of the latest completed analysis.
- `finding_link._evidence_job` creates it when a vulnerability is promoted. It is created already completed and is
  never claimed by a worker (no worker, queue reference or lease), because a finding must reference a scan job.
- It was created at 08:02:27, the time of the promotion request (201).
- The promoted finding's first and last scan job both reference it.

**No data-integrity defect was found:**
- every container scan job has exactly one result;
- no result lacks a job;
- every image's `last_scan_result_id` points at its newest result.

## Known defects
1. **Phase 2, intelligence-status endpoint.** `GET /sbom/vulnerability-intelligence/status` returns 500 (`KeyError:
   'epss'`) after a KEV/EPSS import. No frontend screen calls it.
2. **Phase 3, Debian matching: corrected in the working tree on 2026-12-07; not committed; pending review.**
   - **Defect:** binary-versus-source version differences, including an epoch on the binary only, caused missed
     matches (false negatives). For example, `bsdutils 1:2.38.1-5+deb12u3`, built from `util-linux 2.38.1-5+deb12u3`,
     was compared at its binary version against `util-linux` advisories, so it never appeared affected.
   - **Correction:** advisories naming the source package are evaluated at the source version that Syft states in the
     purl `upstream` qualifier. Without a stated source version, the binary version is used, because dpkg omits the
     source version only when it is equal. Binary-named advisories keep the binary version. Unusable source metadata
     gives `insufficient_information` (`source_metadata_invalid`), never a match.
   - **Verification:**
     - 44 new regression tests, using verbatim Syft 1.57.2 purls from `debian:12-slim`. The key cases were checked
       against the previous code: before the correction, `bsdutils` against a `util-linux` fix was `no_match`.
     - The relevant backend suites passed: 1,931 passed, 0 failed, 4 opt-in skips. They ran on a guarded disposable
       database on the test-only cluster.
     - Applied read-only to the 88 Debian packages of the Run 7 image: all identified, none flagged malformed,
       13 evaluated at a stated source version, 1 with an epoch difference (`bsdutils`).
   - **Not yet done:** a browser re-run or a live image re-analysis with the correction.

## Known limitations
- **Operational:** statistics maintenance (`FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED`) is off by default in
  production. It was enabled only in the disposable test API process during browser acceptance. Run 2 showed that
  without it, freshly imported image data can exceed the frontend's 8 s request timeout.
- **Verification:** private-registry authentication has not been verified live; it was tested in-process only.
  Registries other than Docker Hub, and their redirect hosts, have not been verified live.
- **Usability (observation):** Syft file entries appear alongside package components in the component inventory,
  which makes short searches noisy. A search for `apt` returned 61 rows; every row on its first page of 50 was a file
  path.

## Untested areas
- A private registry with real credentials, and registries other than Docker Hub, both live and in the browser.
- Yocto images (not implemented).
- The browser suite drives the frontend dev server, not a production build; it uses Microsoft Edge only.
- G1 confirms that existing pages load without console errors. Its heading check takes the first matching heading,
  which can be the top-bar page title, so it does not verify the content of those pages.

## Security requirements

| Requirement | State |
| --- | --- |
| Credential protection, private registry auth | Implemented; tested in-process (token and Basic flows). Docker Hub anonymous token flow verified live. **Private registry not tested live.** |
| Digest verification, tag immutability | Verified live and in tests |
| Pull restrictions | Verified live: allowlist, redirect allowlist, limits, egress proxy only |
| Isolation and limits | Verified live: capabilities, read-only, network, memory, pids, pull deadline, Syft kill |
| Malicious image contents | Verified live with the controlled fixture |
| Temporary cleanup | Verified live and in tests |
| Audit, tenant and project isolation, access control, worker permissions | Tested on PostgreSQL (RLS, grants) |
| Migration upgrade and downgrade | Tested: up → down → up; downgraded schema matches Phase 2 exactly |

## Defects found and fixed

1. Syft defaults to CycloneDX 1.7, which import refuses. The adapter now pins `cyclonedx-json@1.6` and checks the
   output spec version.
2. Syft recorded the scratch path as the SBOM subject. The adapter now passes `--source-name` and `--source-version`.
3. An FK name was over PostgreSQL's 63-character limit. It now has an explicit short name.
4. A registry CHECK accepted a NULL `credential_ref` under `secret_ref`. It is now NULL-safe.
5. The asset route returned 500 for the feature-flag refusal. It now returns 422.
6. With the flag off, the container module leaked into profile and scanner-health listings. It is now gated.
7. The frontend reference validator missed `localhost:<port>` and backslashes. Both are fixed.
8. Found live: the documentation named the wrong Docker Hub CDN host. `config.py` comment and docs are corrected; no
   code change was needed.

## Test results

| Suite | Result |
| --- | --- |
| Backend full suite, run 1 (2026-12-04, before fixes) | 3,469 passed, 14 failed, 2 skipped. The failures were tests pinned to pre-Phase 3 values plus the genuine defects 3–6 below; all addressed. |
| Backend full suite, run 2 (2026-12-04) | 3,576 passed, 3 skipped, 1 failed: `test_cancel_while_running_stops_the_process_tree`, an `IllegalStateChangeError` from the test harness's shared session. Isolated reruns: 1 of 5 failed (a Docker build was loading the host); later 3 / 3 passed. |
| Backend full suite, run 3, final (2026-12-04) | **3,579 passed, 3 skipped, 1 failed**: `test_worker_renews_lease_while_adapter_runs`, the same harness race. Isolated reruns of `test_worker.py` and `test_job_outcome_and_cancel.py`: 3 / 3 passed (62 / 62 each). **No full run was completely clean**; the race is in pre-existing worker tests, not in Phase 3 code paths. |
| Container DB tests (2026-12-07, live DB) | 30 / 30 passed, including the 3 opt-in live-SBOM tests |
| Pure container tests | 164 passed, 1 skipped (Windows symlink) |
| Frontend unit / typecheck / lint / build | 863 / 863; clean; clean; built |
| Mocked Playwright | 119 / 120 in the full run; the failure is a pre-existing Phase 2 spec timing out at sign-in under host load, which passed 3 / 3 in isolation. The 5 new container specs pass. |
| Real-backend browser suite, Runs 1–6 (2026-12-07) | Each stopped at one failure: five test-spec defects and one environment issue (see "Browser acceptance") |
| **Real-backend browser suite, Run 7 (2026-12-07)** | **14 passed, 0 failed, 0 skipped, 0 not run** |
| Debian source-version correction, focused pure tests (2026-12-07, after Run 7) | 394 passed, 0 failed (44 new) |
| Debian source-version correction, relevant backend suites on a disposable test database (2026-12-07) | 1,931 passed, 0 failed, 4 skipped (opt-in) |
| Frontend unit / typecheck / lint after the correction's reason label | 863 / 863; clean; clean |

## Final environment state

After the live integration check (2026-12-07):
- **Docker:** containers, volumes, images and networks match the initial inventory, apart from the dropped inert
  containers. All services are healthy. The production worker image (`1d0f5b5e9c18`) is unchanged.
- **PostgreSQL cluster:** only `vapt360`, `vapt360_migtest`, `vapt360_phase1_rehearsal` and `vapt360_test`, none of
  them accessed. Both disposable databases and the role their migrations created are dropped.

After browser acceptance (2026-12-07): the browser-test environment is **kept, pending review**. Its cleanup needs
separate approval. It consists of:
- the test PostgreSQL container and its cluster, with disposable database `vapt360_test_p3_browser_20261207_r6`
  (databases from Runs 1–5 dropped);
- the test API (8001), the Vite server (5174), the test worker, the test proxy and the test networks.

The existing cluster, its databases, the production services and worker, the DPDPA resources and the `.env` files
were not accessed or modified.

## Remaining before acceptance and production

1. Review the Debian source-version correction and decide whether it needs a browser re-run or a live re-analysis
   before acceptance.
2. Decide how statistics maintenance will be enabled in production, given the Run 2 timeout.
3. Fix or accept the Phase 2 intelligence-status 500.
4. Test a private registry once a pull-only credential is available, and any non-Docker Hub registry intended for
   use, with its redirect hosts.
5. Apply the migration to an existing database only with separate approval.

## Remediation stage (2026-12-07)

The remediation stage approved on 2026-12-07 is reported in
[phase1-3-final-acceptance-report.md](phase1-3-final-acceptance-report.md). It covers:
* the Debian end-to-end check (D-01) and the live D-02 check;
* D-03 to D-09;
* the D-10 recommendation;
* browser Runs 8–11 on the corrected code.

The item list is [phase1-3-defect-register.md](phase1-3-defect-register.md). The earlier sections of this report
(Runs 1–7) are unchanged.
