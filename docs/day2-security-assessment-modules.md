# Day 2 (final sprint): Web, API, Network and Mobile assessment modules

Status date: 2026-11-17. This document states what each module really does
and **how it was verified**. It is an internal MVP, not a production
release. No credentials or keys appear here.

## 1. Support matrix

| Label | Meaning |
|---|---|
| **Live-tested** | The real scanner ran inside the worker container against the isolated local lab, and its real output was parsed and checked |
| **Implemented, not live-tested** | Code and automated tests only |
| **Import-only / Offline** | No traffic to the target by design |
| **Preview** | Present, with limits stated |
| **Unsupported / Deferred** | Not available in this release |

| Capability | Status | Evidence (17 Nov 2026) |
|---|---|---|
| Web: ZAP passive baseline (spider + passive rules) | **Live-tested** | ZAP 2.17.0 against `http://10.250.250.10/`: 7 URLs, 34 findings, 0 out-of-scope, fresh session under the global lock, all traffic through the egress proxy, **0 POST requests** (after the fix in §4) |
| Web: ZAP active / authenticated scan | **Unsupported** (by design) | `ascan` is never called |
| Web/API: Nuclei restricted templates | **Live-tested** | Nuclei 3.11.1, templates v10.5.1, set `baseline-headers` only, via the proxy: 11 findings (10 missing headers + technology), 0 dropped |
| Nuclei TLS template set | **Disabled** | Still disabled in `TEMPLATE_ALLOWLIST` |
| API: OpenAPI import (JSON/YAML, safe YAML, 2 MiB cap, local `$ref` only) | **Implemented and tested** (automated); browser walkthrough pending | Parser and API test suites |
| API: offline baseline checks (12 `OAS-*` rules) | **Live-tested, offline** | 8 findings on the lab spec; **0 network requests** (proxy and lab logs empty during the run) |
| API: live endpoint testing (BOLA, fuzzing, auth testing) | **Unsupported / Deferred** | Never sends requests to imported endpoints |
| Network: Nmap TCP inventory | **Live-tested** | Nmap 7.95 against `10.250.250.20`: host up, 3 open ports (21, 23, 8080), 2 findings (Telnet medium, FTP low) |
| Network: unreachable target | **Live-tested** | `10.250.250.99` → `target_unreachable`, "not recorded as a clean result" |
| Network: cancellation + process-tree kill | **Live-tested** | /24 sweep cancelled at 4 s → `interrupted`, 0 nmap processes left |
| Network: UDP, scripts, OS detection, credentialed | **Unsupported** (by design) | |
| Mobile: APK upload + validation + storage | **Implemented and tested**, plus the synthetic APK validated by the platform validator; API upload through the browser pending | 36 upload tests |
| Mobile: MobSF static analysis | **Live-tested** | MobSF v4.6.4 (pinned digest) on the synthetic APK: 10 findings (manifest, permissions, certificate, code: logging, insecure RNG), score 60, scan deleted afterwards (0 scans, 0 upload directories left) |
| Mobile: MobSF network isolation | **Verified live** | See §3 |
| Mobile: iOS (IPA) | **Unsupported** | Refused at upload |
| Mobile: dynamic analysis | **Unsupported** | Never called |
| Full UI/API → queue → worker → ingestion on the dev DB | **Implemented and integration-tested**; **live end-to-end through the UI pending** | Needs an administrator to create the lab client, project, assets and authorization (§7) |
| AI features | **Not part of Day 2** | Core functions need no AI key |

"Live-tested" means the adapter level in the real worker. The database
ingestion of those results is covered by integration tests (same
`finding_service.ingest_result` code) and will be exercised live by the UI walkthrough.

## 2. Versions and licences

| Component | Version | Pin | Licence |
|---|---|---|---|
| OWASP ZAP | 2.17.0 (reported by the daemon) | Tag `stable`, local image `9624669db72f`; **not digest-pinned** | Apache-2.0 |
| Nuclei | 3.11.1 | SHA-256 of the release archive in `Dockerfile.worker` | MIT |
| nuclei-templates | v10.5.1 (3 vendored files) | `MANIFEST.sha256` | MIT |
| Nmap | 7.95 | Debian package, **not version-pinned** | Nmap Public Source License |
| MobSF | v4.6.4 | `sha256:cf1465a3…f2f74c`, `pull_policy: never` | GPL-3.0 |
| JADX (inside MobSF) | 1.5.6 | in the pinned image | Apache-2.0 |
| Squid (egress proxy) | Debian package | proxy image | GPL-2.0-or-later |
| apktool (synthetic APK build only) | 3.0.3 | inside the pinned MobSF image | Apache-2.0 |

## 3. Architecture, networks and isolation (verified live)

```
host API (127.0.0.1:8000) ─► postgres (vapt360)  ◄─ worker ─┬─ zap_control ──► zap ──┐
                                                            ├─ egress_control ───────┴─► egress-proxy ─┬─ scanner_egress (internet, policy-limited)
                                                            ├─ mobsf_control ──► mobsf (no other link)   └─ scanner_lab ──► lab-web 10.250.250.10
                                                            └─ scanner_lab (Nmap only) ───────────────────────────────────► lab-net 10.250.250.20
```

* **Lab** (`vapt360_scanner_lab`, internal, `10.250.250.0/24`): lab-web and lab-net have no DNS and no route to the internet, the host LAN (192.168.1.1), the Docker host (172.17.0.1), PostgreSQL or the proxy by name. Probe: `infra/lab/isolation_probe.py`; verdict ISOLATED for both.
* **Egress proxy policy** (`infra/egress-proxy/squid.conf`), probed with `infra/lab/proxy_probe.py`:
  * From scanners:
    * lab port 80 → 200;
    * lab ports 8080 and 21 → 403;
    * an empty lab address → 503;
    * host LAN, Docker host, cloud metadata `169.254.169.254` and `postgres` → 403.
  * From lab hosts: every request → 403 (`deny lab_src`, the first rule).
  * No public destination was contacted during these checks.
* **MobSF** (open item U1 from Phase A2, **resolved**):
  * Its only interface is `eth0` on `vapt360_mobsf_control` (internal; MobSF is its only container besides the worker).
  * It has no default route.
  * DNS is Docker's internal resolver only, and public names fail to resolve.
  * No reach to: the internet, the host LAN, the Docker host, the lab, ZAP, the proxy, PostgreSQL, or DPDPA hosts by name.
  * Runs as non-root uid 9901 with a read-only root, all capabilities dropped, 1.5 GiB memory, and no published port.
  * Key from a mounted secret file. A wrong key gets 401.
* **Worker**: on `db`, `zap_control`, `egress_control`, `mobsf_control` and `scanner_lab`.
  * `SCANNER_LAB_NETWORKS=10.250.250.0/24`.
  * ZAP and Nuclei accept private IPs **only** inside that subnet. The broad `*_ALLOW_PRIVATE_TARGETS` switches stay `false`.

## 4. Changes made during live verification
* **ZAP spider posted forms.** The first live run sent `POST /login` to the lab, because ZAP's spider submits forms by default. The adapter now calls `spider/setOptionPostForm=false` for every job before the spider starts. The rerun showed GET only. There is a regression test, `test_spider_never_posts_forms_and_option_precedes_the_scan`.
* **Migration `f7a3c1e9b5d2`** was corrected (server default `gen_random_uuid()` on `mobile_artifacts.id`) before it reached dev. It was verified on `vapt360_test` and with the disposable round trip, then applied to dev.

## 5. Images: offline refresh
* The Docker build cache did not survive Docker Desktop's restart. A normal `docker compose build` would re-download Debian and pip packages, so it was **not** used.
* Both images were instead rebuilt with `--network none` **from the existing local images**. Dependencies are unchanged: `requirements.txt` is byte-identical to the one in the image, and it holds Nmap 7.95 and Nuclei 3.11.1. Only application code, or `squid.conf`, is copied on top.
  * `infra/offline-refresh/Dockerfile.worker`: FROM `secureroot-vapt360-worker:pre-day2-20261117`.
  * `infra/offline-refresh/Dockerfile.egress-proxy`: FROM `secureroot-vapt360-egress-proxy:pre-day2-20261117`. It runs `squid -k parse`.
* Rollback tags kept:
  * `secureroot-vapt360-worker:pre-readiness-20261116`
  * `secureroot-vapt360-worker:pre-day2-20261117`
  * `secureroot-vapt360-egress-proxy:pre-day2-20261117`
* The canonical Dockerfiles are unchanged. A future online build produces an equivalent image.

```powershell
# from D:\SecureRoot-VAPT360 (code changed -> refresh worker image offline, then recreate only the worker)
docker buildx build --network none --pull=false -f infra/offline-refresh/Dockerfile.worker -t secureroot-vapt360-worker:latest backend
docker compose --profile worker up -d --no-deps worker
```

## 6. Configuration and start-up
Root `.env` (git-ignored) holds:
* `MOBSF_API_KEY`: 64 hex characters, generated locally. The same value is in `D:\VAPT360-secrets\mobsf_api_key`.
* `SCANNER_LAB_NETWORKS=10.250.250.0/24`.

Backend settings: `MOBSF_API_URL`, `MOBSF_API_KEY`, `MOBSF_REQUEST_TIMEOUT_SECONDS` (900),
`MOBILE_UPLOAD_MAX_BYTES` (100 MiB), `MOBILE_ZIP_MAX_ENTRIES` (30 000),
`MOBILE_ZIP_MAX_UNCOMPRESSED_BYTES` (1 GiB), `MOBILE_ZIP_MAX_RATIO` (200).

Start or check, always from `D:\SecureRoot-VAPT360`, always naming the service:
```powershell
docker compose --profile lab up -d --no-deps lab-web lab-net
docker compose --profile mobsf up -d --no-deps mobsf          # healthy after ~1-2 min
docker compose --profile egress up -d --no-deps egress-proxy
docker compose --profile worker up -d --no-deps worker
docker compose --profile worker --profile zap --profile egress --profile mobsf --profile lab ps
```
Never run `docker compose down`, an unnamed `up`, `restart`, `update` or `prune`. PostgreSQL is never recreated.

Worker health checks:
* `docker inspect -f "{{.State.Health.Status}}" vapt360-worker`;
* the `worker_instances` heartbeat, which should be under 90 s.

Repeating the isolation checks (each line prints a verdict):
```powershell
docker exec vapt360-lab-web python -I /lab/isolation_probe.py lab-web
Get-Content infra\lab\isolation_probe.py | docker exec -i vapt360-mobsf sh -c "cat > /tmp/p.py && python3 -I /tmp/p.py mobsf; rm -f /tmp/p.py"
```

Rebuilding the synthetic APK (offline, using the pinned MobSF image's own toolchain, with a throwaway key):
```powershell
docker run --rm --network none -v "${PWD}\infra\lab\synthetic-apk:/work" --entrypoint sh opensecurity/mobile-security-framework-mobsf@sha256:cf1465a3cc0c95488b9a6cdb1c7799d4b576d391ee28232c221f6a196bf2f74c /work/build.sh
# -> infra\lab\synthetic-apk\out\vapt360-lab.apk (git-ignored). Synthetic, no secrets; never install it.
```

Live adapter checks (inside the worker, lab only, nothing written to the DB):
`infra/lab/live_adapter_check.py` with `nmap | nmap-unreachable | nmap-cancel | nuclei | openapi | zap | mobsf <apk>`.

## 7. Known limitations and remaining items
* **End-to-end through the UI on dev is pending.** Creating the lab client, project, assets, authorization and scope approval needs an administrator. The only admin account belongs to the project owner. No admin account was created and nothing was done in the owner's name. See `day2-manual-browser-testing.md`.
* **MobSF per-method decompile errors are invisible to the API.** JADX writes `JADX ERROR` comments into sources, and MobSF reports success with fewer code findings. This was seen live with a defective synthetic APK, which has since been fixed. The completeness check only catches failures that MobSF's logs show.
* ZAP is on the `stable` tag rather than a digest, and Nmap is not version-pinned.
* The MobSF and Network execution summaries are admin-only (the audit trail); analysts see the findings.
* APKs are stored in PostgreSQL, which makes backups larger.
* MobSF's own start-up line `REST API Key: …` is redacted before it reaches `docker logs`. The redaction is a sed filter in the Compose `command`, with tini signalling the whole process group (graceful stop about 12.7 s, exit 0). The key was rotated on 17 Nov 2026 after the filter was in place: old key → 401, new key → 200, 0 occurrences in the logs. Remaining exposure: `docker inspect vapt360-worker` shows it as an environment variable, like `ZAP_API_KEY`, to anyone with Docker access.
* APK uploads are rate-limited to 10 per 10 minutes per user. Deleting an asset that has APKs writes one `mobile_artifact.deleted` audit event per APK (`reason: asset_deleted`).
* Memory: the Docker VM has about 2.8 GiB. Run ZAP and MobSF analyses one at a time.
* Evidence is stored as redacted excerpts in the database. There is no separate evidence file store.

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `unsupported_target: private, loopback or reserved` | The target is outside `SCANNER_LAB_NETWORKS`, or the setting is missing on the worker |
| `adapter_unavailable` (MobSF) | MobSF isn't healthy yet, or the keys in `.env` and the secret file don't match |
| `adapter_unavailable` (ZAP) | `ZAP_API_KEY` is unset |
| Nuclei fails closed | The proxy isn't running |
| Outcome **Partial** | A cap was hit, or MobSF logged a failed step |
| Outcome **Target unreachable** | Nothing answered; this is never reported as clean |
| Build tries to download packages | Use the offline refresh (§5); do not allow online builds without approval |
| Vite starts on 5174 | Something already holds 5173. Find it with `Get-NetTCPConnection -LocalPort 5173` instead of using 5174, which the API's CORS rejects |
