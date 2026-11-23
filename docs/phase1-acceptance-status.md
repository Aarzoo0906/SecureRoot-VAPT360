# Phase 1 acceptance status (v0.1.0 candidate)

**Date:** 2026-11-20 · **Branch:** `main` @ `5c5dc7c` plus uncommitted work (nothing staged, committed or pushed)
**Evidence rule:** a scanner is LIVE TESTED only after a real job ran through browser → API → scope gate → queue → worker → scanner → normalisation → PostgreSQL → UI. Fixture and mock tests never count as live. All times UTC unless marked IST.

## 1. Verdict

**READY WITH DOCUMENTED LIMITATIONS — pending one item (§6.1: an analyst comment has not yet been posted live).**

All five executable scanners ran live against the approved lab assets, from the browser, through the scope gate, queue and worker, and their findings were normalised, persisted, deduplicated and shown in the UI. Status changes, false-positive handling, automatic reopening, scan comparison and PDF generation were demonstrated live. Prowler and Kubescape remain PREVIEW; Greenbone and VMware are IMPORT ONLY.

## 2. Authorization and scope

| Item | Evidence |
|---|---|
| Authorization | `SYNTHETIC-LAB-AUTH-2026-001` (`3c8563c9-244c-433a-abba-ffd2f2e1f5f8`), project *NexaTech Security Assessment 2026*; valid 2026-11-18 09:30 → 2026-11-30 18:29 (unchanged); party, signatory and document reference set |
| Owner confirmation | Asset ownership / testing permission confirmed by the project owner (2026-11-20) |
| Exclusion correction | *VAPT360 Lab Network Range* `10.250.250.0/24` → `10.250.250.0/29`, by the owner in the UI at 09:08:41; audited `asset.updated` (actor = owner, `target_before`/`target_after`) — K9 fix |
| Activation | `draft` → `active` by the owner at 09:12:11 (`authorization.updated`) |
| Scope approval | revision **v1** (`822b6012-05bb-4bf7-b4a4-2e5411d5f0da`) by the owner at **09:14:01** (`authorization.approved`); snapshot = 4 included + 1 excluded |
| Included (individually) | Lab Web `http://10.250.250.10/` (web_application) · Lab API `http://10.250.250.10/api/` (api) · Lab Network Host `10.250.250.20` (ip_address) · Lab Android App `com.example.vapt360.lab` (mobile_application). Backed by `vapt360-lab-web` / `vapt360-lab-net` (fixed `ipv4_address`, internal network `vapt360_scanner_lab`) and the synthetic APK |
| Excluded | `10.250.250.0/29`: gateway `.1` (fixed by Docker), egress proxy `.3` (**pinned** in Compose today; it had drifted `.2`→`.3`), worker `.2`. Exclusions always win. No range is included; unregistered addresses (e.g. `.50`) cannot be scanned |
| Enforcement | Every job: `authorization.revalidated` ("approval v1 still valid") by the worker before execution; jobs bound to the approval revision |

## 3. Live scanner results

| # | Scanner / version | Profile · mode | Asset | Job id | Lifecycle (queued → finished) | Result | Findings persisted | UI |
|---|---|---|---|---|---|---|---|---|
| 1 | Nmap **7.95** | network-discovery · polite, top-100, no service detection | Lab Network Host | `d7b3ec40-0b4a-4d27-a12c-dba210f81f90` | 09:18:40 → 09:19:24 | succeeded; XML; 1/1 host up, 3 open ports | **2** (Telnet 23/tcp medium, FTP 21/tcp low) | Scan History: 2 findings |
| 2 | Nuclei **3.11.1** | api-passive · `baseline-headers` (3 selectable of 7 vetted templates) | Lab API | `458e8993-1424-4abc-ae8d-4ae0a56f0d8a` | 09:27:39 → 09:27:55 | succeeded; JSONL; `via_egress_proxy: true` | **11** (10 missing headers, 1 tech detection; `info`→informational) | Scan History: 11 findings |
| 3 | ZAP **2.17.0** | web-passive · spider + passive, fresh session, serialised | Lab Web | `3facc29c-8ccc-4bb0-88f3-ab1889a16a65` | 09:42:33 → 09:43:14 | succeeded; 7 URLs, 35 alerts, 1 duplicate, **0 out of scope** | **34** (9 medium, 23 low, 2 info) | Scan History: 34 findings |
| 4 | openapi-checks/1 | api-openapi-checks · **offline static analysis of the imported spec** (`network_access: false`) | Lab API (spec v1) | `c9f7c579-d3dd-48b1-ba7c-067eac3b55b1` | 10:20:39 → 10:20:41 | succeeded; 4 rules fired | **8** (2 medium, 3 low, 3 info) | yes |
| 5 | MobSF **v4.6.4** | mobile-static · static only | Lab Android App (APK 8,585 B, `cac91e93…`) | `b62b4118-3221-4366-b8da-c6ac1a97306a` | 10:25:19 → 10:28:15 | succeeded; score 60; `mobsf_scan_deleted: true` | **10** (3 high, 3 medium, 2 low, 2 info) | yes |
| 6 | Nmap 7.95 (rerun of #1) | same | Lab Network Host | `200378ed-b232-4740-8fc6-cf447df93176` | 10:48:56 → 10:49:42 | succeeded | **0 new**, 2 updated, 1 reopened | yes |

**Network enforcement evidence:** proxy access log during Nuclei: only `GET`/`OPTIONS http://10.250.250.10/api/` from the worker; during ZAP: only 7 `GET http://10.250.250.10/…` from ZAP. Nmap runs directly on the internal lab network against the single approved address (hosts_total 1). OpenAPI checks send nothing. MobSF talks only to the MobSF container.

**OpenAPI import:** a spec with an external `$ref` was **rejected at validation** (owner, UI); the lab's own document imported as v1 (OpenAPI 3.0.3, `valid`, 3 paths / 3 operations, server `http://10.250.250.10/api` = asset origin), audited `api_spec.imported`.

**MobSF upload:** server-side signature, structure and zip-bomb checks; audited `mobile_artifact.uploaded` (sha256, 8,585 B, 6 entries). After the job: MobSF uploads/downloads empty, worker `/tmp` holds only its health file.

## 4. Findings lifecycle (live)

| Check | Evidence |
|---|---|
| Totals | 65 findings: MobSF 10, Nmap 2, Nuclei 11, OpenAPI 8, ZAP 34; each bound to the right asset and project, with scanner provenance and confidence |
| Deduplication / occurrences | Nmap rerun: `created 0, updated 2`; both findings `occurrence_count = 2`, first job `d7b3ec40`, last job `200378ed` |
| Status change | Telnet open → **confirmed** (owner, with reason) |
| False positive | Wappalyzer (Nuclei) open → **false_positive** (owner, with reason); unchanged by later scans |
| Reopening | FTP open → **resolved** (owner) → **open** by the system "reported again by nmap-discovery (scan job 200378ed…)", `reopened_count = 1` |
| Status history | 69 `finding_status_changes` rows (system "reported by <scanner>", 3 owner changes, 1 system reopen); `finding.status_changed` audit events |
| Comparison | `GET …/scan-jobs/{rerun}/comparison?baseline_job_id=…` 200 (UI) |
| PDF report | **VAPT-20261120-BF7036**: 261,445 B, 65 findings, 5 assets, history/comments/evidence sections, rendered in 16.3 s; audited `report.generated`; downloaded by the owner |
| Analyst comment | **OPEN** — not yet posted live (§6.1); the note was entered as a status-change reason instead |

## 5. Scanner support matrix

| Category | Scanner / integration | Execution mode | Actual test result | Status |
|---|---|---|---|---|
| Web | OWASP ZAP 2.17.0 | Live passive baseline | Job 3facc29c: 34 findings, 0 out-of-scope | **LIVE TESTED** |
| Web / API | Nuclei 3.11.1 | Live, 3 header/tech/OPTIONS templates via proxy (TLS templates disabled: they bypass the proxy) | Job 458e8993: 11 findings | **LIVE TESTED** |
| API | OpenAPI checks | Import + offline spec analysis (no requests) | Job c9f7c579: 8 findings; external `$ref` rejected | **LIVE TESTED** (spec analysis; no live endpoint probing) |
| Mobile | MobSF 4.6.4 | Live static (APK only; IPA not supported) | Job b62b4118: 10 findings, MobSF scan deleted | **LIVE TESTED** |
| Network | Nmap 7.95 | Live | Jobs d7b3ec40 + rerun 200378ed | **LIVE TESTED** |
| Network | Greenbone | Import (XML) | Suites pass; no live import today | IMPORT ONLY |
| Public cloud | Prowler | — | No binary, credentials or authorized account | PREVIEW |
| Private cloud | Kubescape | — | No binary/kubeconfig; Kubernetes API path blocked by design | PREVIEW |
| Private cloud | VMware posture | Import (JSON) | Suites pass; no live import today | IMPORT ONLY |

## 6. Open items and known issues

### 6.1 Open before sign-off
* **Post one analyst comment live** (Findings → *Telnet service exposed* → Comments) and confirm it is stored and audited.

### 6.2 Fixed today
| # | Issue | Fix | Evidence |
|---|---|---|---|
| K1a | ZAP logged its loaded API key (`AbstractParam`) | `infra/zap/log4j2.properties` (ZAP default + one logger), mounted and copied before start | throw-away proof 1/1→0/0; live 0 |
| K1b | ZAP logged rejected keys | `%replace` mask in both layouts; warning kept | live line `…not supplied: <redacted>…` |
| K1c | Deployment | forward rotation 14:15 IST `VERDICT: PASS`, 12 leak counts 0 | rotation output |
| K2 | rotation used `docker top -eo args` | `-eo pid,args` + test | — |
| K4 | PostgreSQL on `0.0.0.0:5433` | `127.0.0.1:5433:5432`, postgres only recreated, fresh backup first | non-loopback refused |
| K9 | asset create/update not audited | `asset.created` / `asset.updated` (before/after), 5 tests | owner's D1 edit audited |
| — | proxy lab address dynamic | pinned `10.250.250.3` + test; proxy only recreated | wiring 7/7, isolation ISOLATED ×3 |
| K11 | MobSF stored `scanner_severity = "scanner"` (source tag instead of label); platform severities correct | `mobsf_report.py` + test | **source only — not deployed** (needs a worker rebuild; until then `verify_worker_image.py` will report the source/image difference) |

### 6.3 Remaining limitations
| # | Limitation | Severity | Plan |
|---|---|---|---|
| K5 | No per-job egress allowlist; global proxy policy. Sufficient for the lab-only MVP (scope gate, exclusions, IP-literal lab targets, no public DNS, private/metadata denied); **not sufficient for internet targets** (off-target redirects). | Medium | Phase 2 (plan-per-job-proxy-allowlist.md) |
| K10 | Approval snapshot pins included targets only; narrowing an exclusion after approval needs no re-approval | Low | Phase 2 |
| K11 | MobSF fix not deployed; the 10 existing MobSF findings keep `scanner_severity = "scanner"` (left unchanged) | Low | Worker rebuild (approval) |
| K12 | OpenAPI checks are static; no live endpoint probing beyond Nuclei's templates | Info | Phase 2 (active API testing) |
| K13 | Worker health command needs ~5.5 s against a 10 s timeout; it timed out under heavy host load (test suite + build) and recovered alone (0 restarts) | Low | Raise healthcheck timeout to 30 s |
| K6 | Frontend bundle > 500 kB | Low | Code-splitting |
| K7 | C: free space ~11 GB; Docker data disk on C: | Low | Monitor |
| K8 | Worker exits when PostgreSQL restarts; Docker restarts it | Info | Expected |
| — | Egress proxy memory ~160 MB of its 256 MB limit | Low | Monitor; raise limit if needed |

## 7. Infrastructure (end of session)
VAPT360: egress-proxy `91ac2035c04d` healthy (lab `.3` pinned), postgres `b9c1621a93cc` healthy (127.0.0.1:5433), zap `f668c616cec7` healthy, worker `c0f8d1555419` healthy (0 restarts), mobsf `36fcd732ff0d` healthy, lab-web/lab-net up. API (127.0.0.1:8000, K9 code) and Vite (127.0.0.1:5173) run as session processes. DPDPA: 8 containers, IDs unchanged all day, never touched.

Backups: `vapt360-dev-pre-k4-20261120-135900.dump` (`b2651ce7…`), `…-pre-phaseD-20261120-112027.dump` (`bb59884d…`), `…-20261119-115304.dump` (`7a973078…`).

## 8. Test results (fresh, 2026-11-20, after all code changes)

| Suite | Result |
|---|---|
| Backend (pytest, guarded `vapt360_test`) | **`1556 passed, 1 skipped in 712.90s`** — includes scanner adapters, scope/authorization, worker lifecycle, finding ingestion, report import, PDF report, K1/K4/K9/K11/pin tests |
| Frontend `npm test` | **337 passed**, 0 failed |
| `tsc -b` / `eslint .` / `vite build` | exit 0 / exit 0 / exit 0 (chunk-size warning, K6) |

## 9. Phase 2 backlog
Per-job egress allowlist (K5); exclusion changes invalidate approvals (K10); worker rebuild with K11 and a longer healthcheck timeout (K13); Prowler and Kubescape enablement (pinned, checksummed binaries, read-only credentials, authorized account/cluster, identity check before scan) and a Kubernetes API egress design; authenticated/active ZAP; live API probing and BOLA/BFLA multi-identity testing; iOS (IPA); live Greenbone and vCenter connectors; server-side token revocation; frontend code-splitting; `vapt360_internal` network reconciliation.
