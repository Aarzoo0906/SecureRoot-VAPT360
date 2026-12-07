# Phase 3 acceptance report: container image scanning

Branch `feature/phase3-container-scanning` (from `6332f40`), **uncommitted**. Implementation 2026-12-04; live
integration verification 2026-12-07. Final browser acceptance is deferred by instruction: it will run on the original
stack for the demo.

## Verdict

**Phase 3 has passed live integration verification.**
- Real images were pulled from Docker Hub by tag and by digest through an egress proxy.
- They were scanned by Syft 1.57.2 inside a worker container hardened like production.
- The resulting SBOMs were imported through the API on PostgreSQL and correlated.

Not verified live: a private registry with credentials (none available), and registries other than Docker Hub.
Browser acceptance is pending by design.

## Capabilities

| # | Capability | State | Evidence |
| --- | --- | --- | --- |
| 1 | Image identification and digest management | Implemented, tested, verified live | the tag and the digest it resolved to give identical digests; wrong digest gets 404; drift audit; pinned-digest CHECK |
| 2 | Secure registry integration | Verified live (Docker Hub, anonymous token flow, CDN redirect); private registry tested only in-process | operator allowlist plus organisation registry; credential-reference secrets |
| 3 | Isolated image scanning | Verified live in the hardened container | see "Live verification" |
| 4 | Image SBOM generation, ingestion, inventory | Verified live | CycloneDX 1.6; repository name and digest as subject (no scratch path); imported through the API |
| 5 | Debian, RPM, Alpine matching | Verified live on real images | every distro package identified: Alpine 15, Debian 88 (incl. epochs), Rocky 121 |
| 6 | CVE correlation | Verified live | open advisory on a real source package `confirmed`; fixed-below `no_match` (real comparators) |
| 7 | VEX (Phase 2) | Reused, unchanged | image view and export show analyst VEX status |
| 8 | Risk prioritisation | Reused; `document_id` scope added | image-scoped list and risk summary |
| 9 | Finding Management | Reused, unchanged | image vulnerabilities open in the Phase 2 detail (promotion, links) |
| 10 | Dashboard, scan history, details | Implemented, tested (unit and mocked browser) | Container Images and Registries pages; browser acceptance pending |
| 11 | Reporting | Implemented, tested | CSV (formula-safe), JSON, PDF image report (text verified) |
| — | Yocto images | **Not implemented** (deferred, as agreed) | — |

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

## Final environment state

- Docker: containers, volumes, images and networks match the initial inventory (apart from the dropped inert
  containers). All services are healthy. The production worker image (`1d0f5b5e9c18`) is unchanged.
- PostgreSQL cluster: only `vapt360`, `vapt360_migtest`, `vapt360_phase1_rehearsal` and `vapt360_test`, none of them
  accessed. Both disposable databases and the role their migrations created are dropped.
- Git: same branch; nothing staged or committed; untracked files preserved.

## Remaining before production

1. Test a private registry once a pull-only credential is available.
2. Run the browser acceptance (planned for the demo on the original stack).
3. Apply the migration to an existing database only with separate approval.
