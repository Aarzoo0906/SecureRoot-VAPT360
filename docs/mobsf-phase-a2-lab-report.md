# MobSF Phase A2: Controlled Lab Validation Report

**Milestone:** Mobile Application Security Assessment, Phase A2 (lab experiment; no integration code)
**Date:** 2026-11-13 (lab run 06:16–06:42 UTC)
**Approval:** D0 approved by the project owner. Building the synthetic APK with the pinned image's own toolchain was approved separately during the lab, because no Android SDK exists on the host.
**Inputs:** `docs/mobsf-reconnaissance-report.md`, `docs/mobsf-phase-a-validation.md`, `README.md` phase table. The original 30-day plan is not in the repository; only the README's phase table was available.

### Evidence legend

| Tag | Meaning |
|---|---|
| **[O]** | Observed in the running lab (command executed, output recorded) |
| **[S]** | Read from source code (MobSF v4.6.4 source inside the pinned image, or Phase A source reading) |
| **[I]** | Inferred from observations or source; not directly demonstrated |
| **[NT]** | Not tested in this lab |

Source findings are never presented as runtime results.

---

## 1. Executive summary

**Recommendation: proceed to Phase B, with conditions** (§19).

**What worked [O]:**

- The exact pinned image (index digest `sha256:cf1465a3…f2f74c`) was pulled, inspected and run with `--network none`. **Network isolation was proven**: no interface except `lo`, no IPv4 route, and IPv4, IPv6, TCP, UDP, DNS and HTTP(S) all failed, with network failures distinguishable from DNS failures.
- **JADX 1.5.6 ships inside the image** (in `MOBSF_HOME/tools`) and decompiles offline.
- **Real reports were generated** from two synthetic APKs built for this lab. Five code findings, five manifest findings and one certificate item were produced from the deliberately vulnerable APK.
- Upload, scan, report and delete behave as the Phase A source analysis predicted. `{"deleted":"yes"}` left **zero residual files**. "Not found" also returns HTTP 200.
- A **hardened configuration is fully functional**: read-only root with five small tmpfs mounts, `cap-drop ALL`, `no-new-privileges`, PID, memory and CPU limits, API-only mode, and the key supplied by `MOBSF_API_KEY_FILE`.

**What failed or surprised [O]:**

1. **Silent code-analysis failure.** With a read-only root and no writable `~/.config`, JADX failed. The scan still returned **HTTP 200 with a normal-looking report**: no code findings, and a security score inflated from 52 to 62. The *only* signal is the `logs` section ("Decompiling with JADX failed…", `exception: None`). An empty `code_analysis.summary` (`{}`) is **also** what a genuinely clean app produces, so it cannot be used as a completeness signal.
2. **`re_scan=1` on a never-analysed hash persists nothing.** The scan returns a full 200 report, but `report_json` then returns **404**. This reverses the Phase A recommendation to "always send `re_scan=1`".
3. **Cached results survive configuration fixes.** After JADX was fixed and the same bytes re-uploaded, `scan` without `re_scan` returned the **old, broken** report in 0.15 s.
4. **The read-only root breaks the stock entrypoint.** `makemigrations` writes into the code tree. Without a writable migrations directory the DB is never migrated, yet the container stays "running" and every API call returns 500.
5. **The image health check fails in API-only mode** (`/login/` returns 500). A custom authenticated check works.
6. **MobSF accepts any zip as `.apk` or `.ipa`.** On the second upload of identical bytes, the response's `scan_type` is **not** what gets analysed.
7. **The API key is printed 6 times per container start**, once per Django process in the entrypoint, and never afterwards. The baseline default superuser `mobsf/mobsf` exists.
8. **The MobSF code tree, including its detection rules, is writable by the runtime user** in the stock configuration.
9. `docker stop` with the default 10 s grace period **SIGKILLs** MobSF (exit 137). A graceful stop needs 12–15 s.

**IPA:** not verified (no IPA exists or was built). Keep it disabled.

---

## 2. Exact image identity

| Item | Value | Tag |
|---|---|---|
| Reference used for every pull and run | `opensecurity/mobile-security-framework-mobsf@sha256:cf1465a3cc0c95488b9a6cdb1c7799d4b576d391ee28232c221f6a196bf2f74c` | [O] |
| Registry check before pull | `docker buildx imagetools inspect …:v4.6.4` → index digest identical to Phase A; linux/amd64 `sha256:60ee8c2a3fc57f41bd01d0c3636738e074be73c174d7b79d3da5d1748973f5ad`; linux/arm64 `sha256:85d20bf1e18892e1d171050d1e59097a0b28f0229f46a187aee04579aae9f450`; plus two attestation manifests | [O] |
| Pull | By digest only; `Digest: sha256:cf1465a3…f2f74c`. No tag, no `latest` | [O] |
| Image ID | `sha256:cf1465a3cc0c95488b9a6cdb1c7799d4b576d391ee28232c221f6a196bf2f74c` (containerd store: ID = index digest) | [O] |
| Platform resolved | linux/amd64 | [O] |
| Created | 2026-11-01T02:00:24.260475547Z | [O] |
| Size | 732,950,957 bytes | [O] |
| User / workdir | `mobsf` (uid/gid 9901) / `/home/mobsf/Mobile-Security-Framework-MobSF` | [O] |
| Cmd / entrypoint | `scripts/entrypoint.sh` / none | [O] |
| Exposed ports | 8000/tcp, 1337/tcp (nothing published in the lab) | [O] |
| Built-in health check | `curl --fail http://localhost:8000/login/` | [O] |
| Version in code | `mobsf/MobSF/init.py:24  VERSION = '4.6.4'`; banner "Mobile Security Framework v4.6.4"; report `version: "v4.6.4"` | [O] |
| Link to release commit `9e15fcc…` | **Not provable from the image**: no `.git`, no OCI revision label. The correspondence rests on the version string, the immutable v4.6.4 release (published 2026-10-31) and the tag push date (2026-11-01) | [I] |
| Image environment variables | `MOBSF_PLATFORM=docker`, `JAVA_HOME=/jdk-24.0.2`, `DJANGO_SUPERUSER_USERNAME=mobsf`, `DJANGO_SUPERUSER_PASSWORD` = the documented default | [O] |
| Bundled tools | JADX 1.5.6 (`/home/mobsf/.MobSF/tools/jadx/jadx-1.5.6`), apktool 3.0.3, baksmali 3.0.8, bundletool 1.17.2, `/usr/bin/{aapt,aapt2,apksigner,zipalign,adb}`, OpenJDK 24.0.2, APKiD 3.2.0 | [O] |

No other image was pulled.

---

## 3. Container startup results

Host: Docker Desktop 29.7.2 (WSL2), 4 vCPU, **2.84 GiB** VM memory, shared with the other running VAPT360 and unrelated containers.

| Run | Configuration | Result | Ready after | Tag |
|---|---|---|---|---|
| Baseline | `--network none`, `--memory 2g`, fresh named volume on `/home/mobsf/.MobSF`, image defaults otherwise | Started. API ready (authenticated `GET /api/v1/scans` 200) | **~70 s** | [O] |
| Hardened v1 | + `--read-only`, tmpfs `/tmp`, `cap-drop ALL`, `no-new-privileges`, `pids 512`, `cpus 2`, API-only, key file | **Unusable**: `makemigrations` → `OSError [Errno 30] Read-only file system: …/StaticAnalyzer/migrations`; DB unmigrated (`no such table`); container still `running`; every API call 500 | never | [O] |
| Hardened v2 | v1 + tmpfs on `mobsf/StaticAnalyzer/migrations` (uid 9901) | Started; API ready; but JADX fails during scans (§8) | **~51 s** | [O] |
| Hardened v3 | v2 + tmpfs on `~/.config`, `~/.cache`, `~/.local/share/apktool` | **Fully functional**, reusing v2's data volume (restart with existing DB and migrations regenerated into the fresh tmpfs) | **~43 s** | [O] |

- Startup sequence [O]: the entrypoint ran `makemigrations` ("No changes"), `makemigrations StaticAnalyzer` (generated `0001_initial.py`), `migrate`, `createsuperuser`, `create_roles`, then gunicorn. Each step is a separate Django process that prints the banner. A running container does **not** mean the API is ready; readiness was detected by polling the authenticated endpoint.
- First start creates in `MOBSF_HOME` [O]: `config.py` (145 lines), `secret` (50 bytes), `db.sqlite3`, `debug.log`, `downloads/`, `uploads/`, `screen/`. `signatures/` and `tools/` come from the image via named-volume copy-up.
- `~/.MobSF/config.py` reads every flag through `os.getenv(...)`, and `settings.py:575` re-reads flags after it loads [S]. Effective values matched the container environment [O]: `API_ONLY=True`, `DOMAIN_MALWARE_SCAN=False`, `ASYNC_ANALYSIS=False`, `VT_ENABLED=False`, `UPSTREAM_PROXY_ENABLED=False`, `DISABLE_AUTHENTICATION=False`.
- Shutdown [O]: `docker stop` with the default 10 s grace ended the baseline container with **exit 137** (SIGKILL). With `-t 30`, graceful stops took **15 s** and **12 s**.

---

## 4. Network-isolation verification

All checks ran **inside** the container with Python sockets (method in brackets). Container networking: `NetworkSettings.Networks = {"none"}`, `Ports = {}`, no IP address, no gateway [O].

| # | Check | Method | Result | Tag |
|---|---|---|---|---|
| 1 | Interfaces | `/sys/class/net` | `['lo']` only | [O] |
| 2 | IPv4 routing | `/proc/net/route` | **empty** | [O] |
| 3 | IPv6 routing | `/proc/net/ipv6_route` | 3 entries, all on `lo` | [O] |
| 4 | External IPv4 TCP | connect to 1.1.1.1:443, 8.8.8.8:53, 140.82.112.3:443 (GitHub), 142.250.183.14:443 (Google) | `OSError errno=101 Network is unreachable` (each) | [O] |
| 5 | Host / Docker addresses | 192.168.65.254:443 (Docker Desktop host), 172.17.0.1:5432 (bridge gateway / PostgreSQL), 10.0.0.1:80 | errno 101 (each) | [O] |
| 6 | External IPv6 TCP | [2606:4700:4700::1111]:443 | errno 101 | [O] |
| 7 | Raw UDP DNS | UDP to 8.8.8.8:53 and to the listed resolver 192.168.65.7:53 | errno 101 (resolver present in `resolv.conf` but unreachable) | [O] |
| 8 | DNS resolution | `getaddrinfo` for github.com, www.google.com, www.baidu.com, play.google.com, itunes.apple.com, reports.exodus-privacy.eu.org, firebaseremoteconfig.googleapis.com, www.virustotal.com, host.docker.internal | `gaierror -3 Temporary failure in name resolution` (each). `localhost` resolves via `/etc/hosts` only | [O] |
| 9 | Service discovery | vapt360-postgres, postgres, zap, egress-proxy, worker, dpdpa-redis | `gaierror -3` (each) | [O] |
| 10 | HTTP/HTTPS | `urlopen` http://example.com/, https://github.com/, https://play.google.com/ | `URLError` caused by `gaierror` (DNS stage; would be errno 101 at the TCP stage, per #4) | [O] |
| 11 | Proxy variables | environment scan for `*proxy*` | none | [O] |
| 12 | MobSF's own probe | `mobsf.MobSF.utils.is_internet_available()` | `False` in 0.0 s | [O] |
| 13 | MobSF behaviour offline | container log | "Internet Not Available. Skipping Update check"; "Google Play Store is not reachable. Skipping Play Store lookup."; "No Internet Connection. Skipping Trackers Database Update." Report: `playstore_details: {"error": true, …}` | [O] |

**Conclusion [O]:** with `--network none`, MobSF had no IP connectivity and no DNS in either address family, and could not discover any VAPT360 service. All API access was through `docker exec` to `127.0.0.1:8000` inside the container. **No port was published** and no existing network was attached or modified.

**Important limitation [I]:** the eventual integration cannot use `--network none`, because the worker must reach MobSF. The proposed `internal: true` Compose network has **not** been tested (§17). Its egress and DNS behaviour must be re-verified with the same checks in Phase D.

---

## 5. Container-security findings

| Item | Finding | Tag |
|---|---|---|
| Non-root | Runs as `mobsf` uid 9901 in every configuration | [O] |
| Privileged / capabilities | Baseline: not privileged, Docker default capability set. **`--cap-drop ALL` had no functional impact** (scans, JADX and API all worked) | [O] |
| `no-new-privileges` | No functional impact | [O] |
| PID / CPU / memory limits | `pids 512`, `cpus 2`, `memory 2g`: functional; observed ≤ 30 PIDs | [O] |
| Writable code tree (stock) | The runtime user can write `mobsf/`, `mobsf/StaticAnalyzer/views/android/rules`, `…/ios/rules`, `…/tools`. A compromised analyser process (e.g. a decompiler exploit from a hostile APK) could modify MobSF's own rules | [O] |
| Read-only root | **Feasible, with exactly these writable mounts:** `/tmp` (tmpfs), `mobsf/StaticAnalyzer/migrations` (tmpfs, uid 9901; `makemigrations` regenerates `0001_initial.py` at each start), `~/.config` (tmpfs, **required by JADX**), `~/.cache` (tmpfs), `~/.local/share/apktool` (tmpfs; empty in the image), and `~/.MobSF` (data volume) | [O] |
| Migrations-tmpfs caveat | Regenerating `0001_initial.py` each start against an already-migrated DB worked on restart. It relies on the model definition being stable, which the pinned digest guarantees. A derived image with the migration pre-generated would remove this mount | [O]/[I] |
| Secret file | `~/.MobSF/secret` is mode **0644** (50 characters). `config.py` and `db.sqlite3` are 0644 | [O] |
| Mounts in lab | Only the disposable named volume. **No** repository, home directory, `.env`, SSH keys, cloud credentials, Docker socket or existing volumes | [O] |
| Default web account | Superuser `mobsf` (`is_superuser=1`) exists after baseline start. Password = image default | [O] |
| `ps` | `ps: Permission denied` inside the hardened container. Irrelevant to function | [O] |

---

## 6. API-only operation results

| Item | Baseline (`MOBSF_API_ONLY` unset) | Hardened (`MOBSF_API_ONLY=1`) | Tag |
|---|---|---|---|
| `GET /login/` | 200 | **500** | [O] |
| `GET /` | — | **500** | [O] |
| Image health check | `healthy` | **`unhealthy`** (exit 1) | [O] |
| REST API | functional | functional | [O] |
| Custom check `python3 -c "…urlopen(Request('http://127.0.0.1:8000/api/v1/scans?page=1&page_size=1', headers={'X-Mobsf-Api-Key': <read from key file>}), timeout=10)"` | — | **exit 0** | [O] |

**Conclusion:** API-only mode works for the REST API, but the image's health check must be replaced with the authenticated check above. The check reads the key from the mounted file, never from argv.

---

## 7. API key and log-exposure findings

| Question | Finding | Tag |
|---|---|---|
| Auto-generated key | Without `MOBSF_API_KEY(_FILE)`: key = SHA-256 hex of `~/.MobSF/secret` (computed in-container; it authenticated successfully) | [O] |
| Key from mounted file | `MOBSF_API_KEY_FILE=<path>` with a 64-hex-character file (no trailing newline): authenticated 200; wrong key 401 | [O] |
| Key from `MOBSF_API_KEY` env | Not exercised (by design: env values are visible in `docker inspect`) | [NT] |
| Printed in logs | `REST API Key: <key>` and `Default Credentials: mobsf/mobsf` on stdout | [O] |
| How often | **6 times per container start** (once per Django process in the entrypoint). **0 additional** occurrences across scans, uploads, deletes and errors: total stayed 6 over 35 KB of logs | [O] |
| Written to files | Key occurrences in `debug.log`: 0; in `config.py`: 0 | [O] |
| Key in API responses / errors | Never observed in any response body (all bodies passed through redaction with a zero-hit check) | [O] |
| Suppression | No configuration flag. Gunicorn's `--log-level=critical` does not affect `print()` [S]. Options: log access control and rotation, or a derived-image entrypoint that filters the line [I] | [S]/[I] |
| Rotation | Replace the key file and restart (new container start re-reads it). Live re-read without a restart was not tested | [I]/[NT] |
| Required everywhere | 401 for missing, wrong and `Bearer <key>` headers; `OPTIONS` 200 without a key | [O] |

**Lab handling of the key [O]:**

- The baseline key never left the container.
- The hardened key was generated into a local temporary file, copied into the volume with `docker cp`, never printed, never passed as an argument, and **deleted after the lab**.
- Every displayed log or response passed through an in-container redactor. Where the key appears in this report, it is shown only as `<REDACTED-API-KEY>`.

---

## 8. JADX and offline-analysis results

| Question | Finding | Tag |
|---|---|---|
| JADX present? | **Yes**, `jadx-1.5.6` in `/home/mobsf/.MobSF/tools/jadx/` inside the image, i.e. inside `MOBSF_HOME` | [O] |
| Version | `jadx --version` → `1.5.6` | [O] |
| Executes offline? | **Yes** (network `none`), when `~/.config` is writable | [O] |
| Volume interaction | A **named** volume on `~/.MobSF` is populated from the image (tools present). A **bind mount** would hide `tools/` and trigger the startup download, which fails offline [S]/[I] | [O]/[I] |
| Invoked by MobSF? | Yes. Log "Decompiling APK to Java with JADX", then `java_source/` created, then "Code Analysis Started on - java_source" | [O] |
| Code findings generated? | **Yes** (5 rules on the synthetic APK, §9) | [O] |
| Failure mode | Read-only `~/.config` → JADX `RuntimeException: Failed to init common directories` → MobSF logs **ERROR** "Decompiling with JADX failed for classes.dex", "Some DEX files failed to decompile" | [O] |
| Does MobSF report it? | **Not in the API result.** The scan is HTTP 200, `code_analysis = {"findings": {}, "summary": {}}`, and the score rose to **62** (vs 52 with working JADX). The only report-level evidence is three `logs[]` entries whose `status` text contains "failed" (`exception: "None"`) | [O] |
| Distinguishable from a clean app? | **Not by `code_analysis`.** A clean control APK with working JADX also returns `summary: {}` and `findings: {}`. Only `logs` differs | [O] |

**Consequence:** missing code findings must never be read as "no issues". The adapter needs a **completeness gate** based on `logs` (see D15), plus the existing "no issues reported" wording.

---

## 9. Synthetic APK description and checksums

Both apps were hand-written as smali and a text manifest. They were assembled with the pinned image's bundled apktool 3.0.3 and aapt2, zipaligned, and signed with apksigner using a **throwaway lab key** (CN=VAPT360 Lab Throwaway Key, valid 2 days). The build ran in a separate disposable container from the same image (`--network none`, no mounts, removed afterwards) [O]. No real credentials, production URLs, personal data or third-party binaries were used. The APKs and sources are kept **outside the repository** in the session scratchpad.

| APK | Package / version | SHA-256 | MD5 | Size |
|---|---|---|---|---|
| `vapt360-lab.apk` (vulnerable) | `com.example.vapt360.lab` 1.0.0-lab, minSdk 24, targetSdk 34 | `9289d1831a3bb5e59e54493379875937f50d6237168304ca821c35116aad897d` | `4e42a0c2d1923eb2afa7cd920b016b32` | 8,585 B |
| `vapt360-lab-clean.apk` (control) | `com.example.vapt360.lab.clean` 1.0.0-lab-clean | `0169ce9d02bb3bb64358581509bef5877053cc61f3f078aea1cb04e1d7040d44` | `ff36dafd2a06ca0d089503088aec87d2` | — |

**Deliberate issues in `vapt360-lab.apk` and what MobSF reported [O]:**

| ID | Deliberate issue | MobSF result |
|---|---|---|
| LAB-ISSUE-1 | `android:allowBackup="true"` | `manifest: app_allowbackup` **warning** |
| LAB-ISSUE-2 | `android:debuggable="true"` | `manifest: app_is_debuggable` **high** |
| LAB-ISSUE-3 | `android:usesCleartextTraffic="true"` | `manifest: clear_text_traffic` **high** |
| LAB-ISSUE-4 | Exported service without permission | `manifest: explicitly_exported` **warning** |
| LAB-ISSUE-5 | Dummy key in `res/values/strings.xml` (`lab_api_key`) | `secrets` section, 1 entry (not a finding) |
| LAB-ISSUE-6 | Dummy key in a static field `API_KEY` | `code: android_hardcoded` **warning** (CWE-312) |
| LAB-ISSUE-7 | `Cipher.getInstance("DES/ECB/PKCS5Padding")` | `code: android_weak_ciphers` **high** (CWE-327) |
| LAB-ISSUE-8 | `MessageDigest.getInstance("MD5")` | `code: android_md5` **warning** (CWE-327) |
| LAB-ISSUE-9 | `new java.util.Random()` | `code: android_insecure_random` **warning** (CWE-330) |
| LAB-ISSUE-10 | `getSharedPreferences(name, 1)` (world-readable, literal `1`) | **Not detected** (the rule matches source text; the literal hides the constant) [I] |
| LAB-ISSUE-11 | `Log.d` with a dummy `password=` string | `code: android_logging` **info** (CWE-532) |
| LAB-ISSUE-12 | `http://insecure.example.invalid/api` | `urls` section, 1 entry (not a finding) |
| (unsolicited) | minSdk 24 | `manifest: vulnerable_os_version` **high** |
| (unsolicited) | Signed APK | `certificate: "Signed Application"` **info** |

Control APK [O]: `vulnerable_os_version` (high) and certificate info only. No code findings. JADX succeeded.

---

## 10. API upload / scan / report / delete results

All calls were made in-container to `http://127.0.0.1:8000` with `X-Mobsf-Api-Key` unless noted.

| Call | Observed status and body | Timing | Tag |
|---|---|---|---|
| Any API path without a key, with a wrong key, or with `Authorization: Bearer <key>` | 401 `{"error": "You are unauthorized to make this request."}` | <0.1 s | [O] |
| `Authorization: <key>` (raw) / `X-Mobsf-Api-Key` | 200 | <0.1 s | [O] |
| `GET /api/v1/upload`, `POST /api/v1/scans` | 405, empty body | — | [O] |
| `POST /api/v1/upload/` (trailing slash) | 404 HTML page | — | [O] |
| `OPTIONS /api/v1/upload` (no key) | 200 `{}` | — | [O] |
| upload without `file` | 400 `{"error": {"file": "This field is required."}}` | — | [O] |
| upload text file as `junk.apk` | 400 `{"error": "File format not Supported!"}` | — | [O] |
| upload a plain zip (one text member) as `fake.ipa`, then the same bytes as `fake.apk` | **200 both**. Second response says `scan_type: "apk"`, but the DB kept `ipa` and `scan` ran the **iOS** analyser → 500 `{"error": "IPA is malformed! MobSF cannot find Payload directory"}` | 0.06–0.14 s | [O] |
| upload `vapt360-lab.apk` (sent as `3f9a1c0e-lab.apk`) | 200 `{"analyzer":"static_analyzer","status":"success","hash":"4e42a0c2d1923eb2afa7cd920b016b32","scan_type":"apk","file_name":"3f9a1c0e-lab.apk"}`; **returned MD5 = locally computed MD5** | 0.31 s | [O] |
| `scan` (first analysis, no `re_scan`) | 200, full report (12–17 KB) | **8.55 s / 7.04 s** | [O] |
| `scan` missing hash / `NOTMD5` / uppercase MD5 / unknown MD5 | 422 `Missing Parameters` / 500 `Invalid Checksum` / 500 `Invalid Checksum` / 500 `The file is not uploaded/available` | — | [O] |
| `report_json` (stored) | 200 | 0.06–0.25 s | [O] |
| `report_json` missing / `NOTMD5` / unknown | 422 / **500 `{"error": "Invalid Hash"}`** / **404 `{"report": "Report not Found"}`** | — | [O] |
| `delete_scan` existing | **200 `{"deleted": "yes"}`**, then filesystem entries for the MD5 went 42/43/4 → **0** (uploads, extracted files, `java_source`, `smali_source`, `apktool_out`); `GET /scans` count 0 | 0.07–0.09 s | [O] |
| `delete_scan` repeat / unknown / `NOTMD5` / missing | **200** `{"deleted": "Scan not found in Database"}` / **200** same / **200** `{"deleted": "Invalid scan hash"}` / 422 | — | [O] |
| Client timeout (2 s) on `scan` | Client `TimeoutError`. **The server continued**: `report_json` 200 with 5 code findings at 8.2 s. A later `scan` returned 200 (cached) | — | [O] |

**Deletion interpretation is confirmed [O]:** only `{"deleted": "yes"}` means deleted. HTTP 200 is returned for "not found" and "invalid hash", where nothing was deleted. Async-busy deletion was not tested (async mode is off) [NT]. Partial-failure deletion (exception midway) was not provoked [NT].

---

## 11. Cached scan and `re_scan=1` results

| Step | Observation | Tag |
|---|---|---|
| A. Volume holds a **broken** analysis (JADX failed). Fixed container, `scan` without `re_scan` | 200 in **0.15 s**, original timestamp `06:33:22`, **no code findings**. The stale result is returned | [O] |
| B. Re-upload the same bytes, `scan` without `re_scan` | 200 in 0.08 s, still cached | [O] |
| C. `scan` with `re_scan=1` on that existing record | 200 in 8.47 s, new timestamp `06:36:25`, 5 code findings. Log "Updating Database..." | [O] |
| D. **New hash, first-ever `scan` with `re_scan=1`** | 200 in 6.25 s with a complete body, then `report_json` **404 `Report not Found`**. Log "Updating Database..." (it updated zero rows) | [O] |
| E. Same hash: delete, upload, `scan` without `re_scan`, then `scan` with `re_scan=1` | First: "Saving to Database", `report_json` 200. Second: "Updating Database...", `report_json` 200 with the newer timestamp | [O] |
| Source | `apk.py:266`: `if db_entry.exists() and not rescan:` returns cached. The `rescan` flag selects the update path in `save_or_update` regardless of row existence | [S] |
| Scan body vs `report_json` | `report_json` adds `base_url`, `dwd_dir`, `host_os`, `timestamp`. The scan body alone has `dynamic_analysis_done` | [O] |

**Revised client strategy (replaces Phase A "always `re_scan=1`", see D14):**

1. Call `delete_scan` **before** upload. `yes` means a stale record existed (record it); "not found" is the normal case.
2. Upload, then `scan` **without** `re_scan`. This is always a first analysis, which is persisted.
3. Call `report_json`. Require `md5 == build.md5`, `timestamp ≥ job start`, the version, and the completeness gate (D15).
4. `delete_scan` in `finally`.
5. The MD5-keyed advisory lock (Phase A §8.4) is still required, so that no other job re-creates the record in between.

---

## 12. Actual report JSON structure

Observed on the vulnerable APK; values sanitised. A sanitised full copy is kept outside the repository (§16).

**Top-level keys of `report_json` (56) [O]:**

`title, version, file_name, app_name, app_type, size, md5, sha1, sha256, package_name, main_activity, exported_activities (str), browsable_activities (dict), activities, receivers, providers, services, libraries, target_sdk, max_sdk, min_sdk, version_name, version_code, icon_path, permissions, malware_permissions, certificate_analysis, manifest_analysis, network_security, binary_analysis, file_analysis, android_api, code_analysis, niap_analysis, permission_mapping, urls, domains, emails, strings, firebase_urls, files, exported_count, apkid, behaviour, trackers, playstore_details, secrets, logs, sbom, average_cvss, appsec, virus_total, base_url, dwd_dir, host_os, timestamp`

Phase A listed 53 keys from source. **New at runtime:** `base_url` and `dwd_dir` (internal paths, to be dropped), `host_os`, `timestamp`.

**Section shapes [O]** (sanitised excerpt):

```json
{
  "version": "v4.6.4", "app_type": "apk", "package_name": "com.example.vapt360.lab",
  "version_name": "1.0.0-lab", "version_code": "1", "min_sdk": "24", "target_sdk": "34",
  "md5": "4e42a0c2d1923eb2afa7cd920b016b32", "timestamp": "2026-11-13T06:36:25.629Z",
  "manifest_analysis": {
    "manifest_findings": [
      {"rule": "app_is_debuggable", "title": "Debug Enabled For App <br>[android:debuggable=true]",
       "severity": "high", "description": "<text, 176 chars>",
       "name": "Debug Enabled For App [android:debuggable=true]", "component": []}],
    "manifest_summary": {"high": 3, "warning": 2, "info": 0, "suppressed": 0}},
  "code_analysis": {
    "findings": {
      "android_insecure_random": {
        "files": {"com/example/vapt360/lab/MainActivity.java": "8"},
        "metadata": {"cvss": 7.5, "cwe": "CWE-330: Use of Insufficiently Random Values",
                     "owasp-mobile": "M5: Insufficient Cryptography", "masvs": "MSTG-CRYPTO-6",
                     "ref": "https://github.com/MobSF/owasp-mstg/blob/master/Document/0x04g-Testing-Cryptography.md#weak-random-number-generators",
                     "description": "The App uses an insecure Random Number Generator.", "severity": "warning"}}},
    "summary": {"high": 1, "warning": 3, "info": 1, "secure": 0, "suppressed": 0}},
  "network_security": {"network_findings": [], "network_summary": {}},
  "certificate_analysis": {"certificate_info": "<REDACTED>",
    "certificate_findings": [["info", "<description>", "Signed Application"]],
    "certificate_summary": {"high": 0, "warning": 0, "info": 1}},
  "binary_analysis": [], "niap_analysis": {}, "firebase_urls": [],
  "secrets": ["<REDACTED: 1 entry>"], "urls": [{"urls": ["<REDACTED>"], "path": "<relative path>"}],
  "emails": [], "domains": {}, "strings": {"strings_apk_res": "<REDACTED>", "strings_so": "<REDACTED>", "strings_code": "<REDACTED>"},
  "playstore_details": {"error": true, "description": "Failed to identify the package name"},
  "trackers": {"detected_trackers": 0, "total_trackers": 432, "trackers": []},
  "permissions": {"android.permission.INTERNET": {"status": "normal", "...": "..."}},
  "logs": [{"timestamp": "<ts>", "status": "Decompiling APK to Java with JADX", "exception": "None"}],
  "appsec": {"high": ["…"], "warning": ["…"], "info": ["…"], "secure": ["…"], "hotspot": [],
             "security_score": 52, "total_trackers": 432, "trackers": 0, "app_name": "…", "file_name": "…",
             "hash": "…", "version_name": "…"},
  "average_cvss": null, "virus_total": null
}
```

**Comparison with the Phase A fixtures:**

| Fixture | Verdict | Corrections |
|---|---|---|
| F1 normal | Structure confirmed [O] | `code_analysis.summary` is **`{}` when there are no code findings** (F1 used zero counts). `trackers` also has a `trackers` list. Add `timestamp` and `logs` (needed by the completeness gate). Item `title` may contain `<br>` HTML → strip tags |
| F2 multiple | Confirmed [O] for manifest, code (incl. `cvss`, `cwe` "CWE-n: text", `masvs`, `owasp-mobile`, `ref`, `description`, `severity`), and certificate as a 3-item list `[severity, description, title]` | ELF (`binary_analysis` items) and `network_findings` items were **not** produced (no native lib, no network security config) [NT]. Keep the source-based shapes |
| F3 unknown severity | Not producible from a real scan (MobSF emitted no unknown labels) | Remains a parser unit fixture |
| F4 missing sections | Observed variant: sections present but empty (`binary_analysis: []`, `network_security` empty, `niap_analysis: {}`) | Add an "empty but present" fixture alongside "absent" |
| F5 sensitive | Confirmed sections: `secrets` (list of strings), `urls` (`[{urls, path}]`), `strings` (3 sub-keys), `files` (list of names), `certificate_info` (text), `base_url`/`dwd_dir` (internal paths) | Add `base_url`, `dwd_dir`, `strings.*` and `certificate_info` to the drop list |
| F6 failed | Observed failures: scan 500 `{"error": "IPA is malformed! …"}`; `report_json` 404 `{"report": "Report not Found"}` | **New fixture F7:** HTTP 200, complete-looking report, `code_analysis` empty, `logs` containing "Decompiling with JADX failed…". Expected: job **not** treated as complete (D15) |

`recommendations`/`remediation`: no such field exists in any section [O]. `description` and `ref` are the only guidance.

---

## 13. Severity mapping confirmation

| Label | Observed in items? | Where | Proposed VAPT360 mapping (Phase A §4.5) | Tag |
|---|---|---|---|---|
| `high` | Yes | manifest, code | high | [O] |
| `warning` | Yes | manifest, code | medium | [O] |
| `info` | Yes | code, certificate | informational | [O] |
| `good` | No (no positive-control code in the lab apps) | code rules (source) | skipped | [S] |
| `secure` | Only as a summary key (`code_analysis.summary.secure`) and an `appsec` bucket | network, firebase (source) | skipped | [O]/[S] |
| `hotspot` | Only as an `appsec` bucket (empty) | appsec | not ingested | [O] |
| `suppressed` | Only as a summary count | summaries | metadata | [O] |
| unknown | None emitted | — | informational, `severity_source="default"`, never fails the job | [O] (absence) |

The mapping is **confirmed for the observed labels**, and the unknown-label fallback remains necessary as a safeguard. `appsec.security_score` is **not** a reliable quality signal: it rose when code analysis silently failed (62 vs 52) [O]. If it is stored at all, label it as "MobSF score".

---

## 14. IPA feasibility

- No IPA was obtained or built, per instructions [NT].
- Observed: the API accepts a `.ipa`-named zip and routes it to `static_analyzer_ios`, which rejects a missing `Payload/` directory with a clear 500 error [O]. iOS tooling exists in the image (`mobsf/StaticAnalyzer/tools/ios`) [O]. The quality of results for real IPAs on Linux is unknown [NT].
- **Classification: unverified.** Keep D3: IPA disabled (`MOBILE_IPA_ENABLED=false`).

---

## 15. Resource measurements

Coarse sampling (`docker stats`, roughly every 2 s); scans were short. No stress tests were run.

| Metric | Value | Tag |
|---|---|---|
| Idle memory after start | 236 MiB (hardened v2), 274 MiB (v3 after scans) | [O] |
| Peak memory during scan (8.6 KB APK) | **~402 MiB** (sampled maximum) | [O] |
| CPU during scan | peaks **170–187 %** (limit 2 CPUs) | [O] |
| PIDs | idle 9–10, scan ≤ 30 | [O] |
| Scan duration | 8.55 s, 7.04 s (first analysis), 8.47 s / 4.13 s (`re_scan`), 6.25 s (control) | [O] |
| Startup | 70 s (first, baseline), 51 s (first, hardened), 43 s (restart with existing volume) | [O] |
| Graceful stop | 12–15 s (the default 10 s grace → SIGKILL) | [O] |
| Data volume | 189–197 MB at rest (mostly bundled JADX); `db.sqlite3` 200 KB | [O] |
| Per-scan working set | 180 KB for an 8.6 KB APK (APK + extracted files + `java_source` + `smali_source` + `apktool_out`), about 21× here; removed by `delete_scan` | [O] |
| `/tmp` growth | 4.4 MB | [O] |
| Behaviour after restart | Clean on the existing volume: DB intact, migrations regenerated, API ready in 43 s, stored scans still served | [O] |
| Large or real-world APKs | Not measured. The host VM has only 2.84 GiB | [NT] |

**Recommended limits for the integration [I]:**

- `mem_limit` **3g** to start (4g if large apps are expected; JADX heap grows with app size [I]).
- `cpus` 2, `pids_limit` 512, **`stop_grace_period: 30s`**.
- tmpfs: `/tmp` 512m, `~/.cache` 256m, `~/.config` 16m, `~/.local/share/apktool` 64m, migrations 4m.
- Data volume ≥ 10 GB.
- Re-measure with a realistic (self-built, larger) APK in Phase D.

---

## 16. Cleanup confirmation

| Action | Result | Tag |
|---|---|---|
| Lab scans deleted through the API | All `yes`; residue 0; `GET /scans` count 0 | [O] |
| Lab containers | `a2-inspect` (`--rm`), `a2-apkbuild` (×2, removed after each build), `a2-mobsf`, `a2-mobsf-h` (failed read-only run), `a2-mobsf-h2`, `a2-mobsf-h3`: **all stopped and removed** | [O] |
| Lab volumes | `a2-mobsf-home`, `a2-mobsf-home-h`, `a2-mobsf-home-h2`: **removed** after confirming no further information was needed | [O] |
| Throwaway API key file | Deleted | [O] |
| Pulled image | **Kept** (`cf1465a3cc0c`) | [O] |
| Pre-existing containers, networks and volumes | Snapshot before vs after: **identical** IDs, names, images and run state (VAPT360 ZAP, egress proxy and PostgreSQL, plus unrelated containers, untouched) | [O] |
| VAPT360 data | Not touched. No DB connection, no Compose change, no network attach | [O] |

**Retained lab evidence (outside the repository)**, in the session scratchpad `…/scratchpad/a2/`:

- synthetic sources (`apk-src/`, `apk-src-clean/`) and both APKs (`apks/`)
- build scripts, `lab.py` (in-container helper with key redaction), `analyze.py` (sanitising summariser)
- `sanitized-report-vuln.json` (contains no lab dummy values; checked)
- stats samples and Docker before/after snapshots

---

## 17. Risks and unresolved issues

| # | Issue | Status |
|---|---|---|
| U1 | Egress and DNS on the **Compose `internal` network** (the lab used `--network none`) | **Open.** Must be re-verified with the §4 checks in Phase D before any scan |
| U2 | Silent code-analysis failure is visible only in `logs` text, which is fragile across versions | Mitigate: pinned digest, completeness gate (D15), F7 fixture, version gate |
| U3 | `re_scan` persistence behaviour | Resolved by the revised strategy (§11, D14) |
| U4 | Real-world APK size and time (JADX memory) | Open [NT]. Phase D with a larger self-built APK |
| U5 | IPA | Unverified. Disabled (D3) |
| U6 | ELF (`binary_analysis` items), `network_findings`, `firebase_urls` and `good`/`secure` item shapes not produced | Open [NT]. Rely on source shapes; tolerant parser |
| U7 | MobSF accepts any zip; `scan_type` comes from the first upload | Mitigated by platform pre-validation (Phase A §7.3) and the pre-delete (D14) |
| U8 | Key printed at every start | Accepted with log controls, or filtered in a derived image (D4) |
| U9 | Concurrency (gunicorn 1 worker × 10 threads), delete during a running analysis, async mode | Not tested. Serialise per MD5 (advisory lock); keep concurrency 1 initially |
| U10 | Writable code and rules tree in the stock configuration | Resolved by read-only root (D10) |
| U11 | MobSF rule coverage gaps (LAB-ISSUE-10 missed) | Inherent tool limitation. Reports must not imply complete coverage |
| U12 | Default superuser `mobsf/mobsf` | API-only mode, no published port, override the password (unverified mechanism) |
| U13 | MobSF's own zip-bomb, traversal and symlink handling not exercised | Not tested by design. Platform pre-validation remains the control |

---

## 18. Revised D0–D13 decision table (plus new decisions)

| ID | Phase A recommendation | Lab evidence | Revised recommendation |
|---|---|---|---|
| D0 | Approve lab validation | Completed | **Closed** |
| D1 | Derived image vendoring JADX if absent | JADX 1.5.6 **is** in the image and works offline [O] | **No derived image needed for JADX.** Require a **named** volume (not a bind mount) for `~/.MobSF`, plus the D15 gate |
| D2 | In-house bounded AXML reader | MobSF accepted a non-Android zip as `.apk` [O] | **Unchanged**; platform validation is essential |
| D3 | IPA disabled until verified | Not verifiable here | **Unchanged: disabled** |
| D4 | Restrict log access; optional filter | Key printed 6× per start, never during operation [O] | **Restrict and rotate logs**; adding a stdout filter in a small derived image is **recommended** |
| D5 | `dns: [127.0.0.1]` and/or host firewall | `none` network fully isolates [O]; internal network untested | **Unchanged**, plus mandatory re-verification on the Compose network (U1) |
| D6 | Superseded builds selectable explicitly | n/a | Unchanged |
| D7 | Cleanup failure keeps findings, flags `cleanup_failed` | `yes` → zero residue; non-`yes` bodies returned with 200 [O] | Unchanged |
| D8 | Accept exactly 4.6.4 | Report `version: "v4.6.4"` [O] | Gate on `version == "v4.6.4"` **and** the pinned digest in Compose |
| D9 | `warning` → medium; unknown → informational | Observed labels high/warning/info only [O] | Unchanged |
| D10 | Attempt read-only root | **Works** with 5 tmpfs mounts + volume [O]; stock writable tree exposes the rules [O] | **Adopt read-only root** (mounts per §5) |
| D11 | Limits | Tiny-APK resources only | Unchanged; resource limits per §15 |
| D12 | Retention | n/a | Unchanged |
| D13 | `python-multipart` | n/a | Unchanged |
| **D14 (new)** | — | `re_scan=1` loses first-time results; the cache returns stale results [O] | **Pre-delete → upload → scan without `re_scan` → `report_json` → freshness and MD5 checks → delete** |
| **D15 (new)** | — | JADX failure shows only in `logs` [O] | **Completeness gate**: if any `logs[].status` matches the decompilation/analysis-failure patterns, or `java_source` analysis did not start, **fail the job** (`analysis_incomplete`, no findings ingested). Alternative needing approval: ingest manifest findings with an "incomplete" flag |
| **D16 (new)** | — | Image health check fails in API-only mode [O] | Use the authenticated health check from §6; `stop_grace_period: 30s` |
| **D17 (new)** | — | Migrations regenerated into tmpfs each start [O] | Accept for the pinned digest, **or** a derived image with the pre-generated migration (preferred if D4's derived image is approved) |

---

## 19. Recommendation

**Proceed to Phase B, with conditions.**

MobSF v4.6.4 functioned correctly offline under strict isolation and a hardened, read-only configuration. Its API matched the source-derived contract, deletion is verifiable, and real reports have a parseable, stable structure. Phase B (build storage and upload) does not depend on the open runtime items.

**Conditions:**

1. Approve D14 (scan sequence) and D15 (completeness gate). Both are needed before Phase D adapter work.
2. Approve D10, D16 and D17, the hardened container profile.
3. Treat U1 (Compose internal-network egress and DNS) as a **blocking pre-check for Phase D**. No scan runs on the integrated network until the §4 checks pass there.
4. Keep IPA disabled (D3).
5. Re-measure resources with a larger self-built APK in Phase D (U4).

Phase B was **not** started.

---

## Appendix: Git and environment verification (at report time)

| Item | State |
|---|---|
| Branch | `main` |
| HEAD | `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e` |
| Working tree | 49 pre-existing entries unchanged (tracked diff identical: 12 files, +75/−141), plus this report (untracked) |
| Staged / committed | Nothing |
| Application code, migrations, Compose, profiles, worker, scanners | Not modified |
| Databases | Not accessed |
| Existing containers, networks, volumes | Unchanged (before/after snapshot identical) |
| Packages installed on host | None |
| Images pulled | Only `opensecurity/mobile-security-framework-mobsf@sha256:cf1465a3…f2f74c` |
