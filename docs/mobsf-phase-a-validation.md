# MobSF Integration: Phase A Compatibility and Security Validation

**Milestone:** Mobile Application Security Assessment, Phase A (investigation and design only)
**Date:** 2026-11-13
**Repository:** `main` @ `5c5dc7c` (Day 21–23 work uncommitted, preserved)
**Inputs:** `docs/mobsf-reconnaissance-report.md`, `README.md` (phase table), the local source tree, and the public MobSF source at tag **v4.6.4**
**Status:** for review. Implementation must not start until this document is approved.

> The uploaded 30-day execution plan is not in the repository. Only the README's phase table and MVP scope statement (mobile row: "MobSF integration, static APK security analysis"; "dynamic mobile testing … outside the initial MVP scope") were available, and they were used.

### Evidence legend

Every important statement is tagged:

| Tag | Meaning |
|---|---|
| **[S]** | Verified from MobSF v4.6.4 source code (raw files at the tag), from the GitHub release or tag API, or from Docker Hub tag metadata |
| **[T]** | Verified from MobSF tests or fixtures |
| **[I]** | Inferred from the code or from the VAPT360 architecture; not executed |
| **[N]** | Not yet verified; must be confirmed in the controlled lab step (Phase A2) |

No MobSF image was pulled and no container was run. "Verified" therefore means *read in source*, never *observed at runtime*.

---

## 1. Executive verdict

**MobSF v4.6.4 can be integrated safely, provided six conditions are met.** All of them can be met within the existing architecture:

1. **MobSF must have no egress at all.** This includes the existing scanner egress proxy. Static analysis in v4.6.4 is *not* network-silent **[S]**:
   - It checks Play Store and App Store metadata using the app's identifier.
   - It sends unauthenticated `GET https://<host>/.json` to Firebase databases referenced by the app.
   - It sends a `POST` to `firebaseremoteconfig.googleapis.com` **using the Google API key extracted from the binary**.
   - It resolves app-extracted domains through DNS for geolocation.
   - It refreshes the Maltrail and Exodus tracker feeds, checks GitHub for updates, and may download JADX at startup.

   Using client credentials taken from a binary against third-party services is outside an authorized *static* assessment. The `mobile-static` profile says "no device or network interaction". Isolation is therefore a **scope requirement**, not hardening.
2. **The platform enforces its own upload limit.** MobSF enforces no effective cap on uploaded *file* size **[S/I]**. The "256 MB" setting is `DATA_UPLOAD_MAX_MEMORY_SIZE`, which Django does not apply to file parts. This corrects the reconnaissance report.
3. **The platform validates archives before MobSF sees them.** MobSF's own extraction has no entry-count or compression-ratio limit. It *skips* oversized entries and continues, which produces partial, silent extraction **[S]**.
4. **Every job pins an explicit, immutable build** (new `mobile_builds` table, plus `scan_jobs.mobile_build_id`). The worker re-verifies the stored file's SHA-256 before sending, and MobSF's returned MD5 after sending.
5. **Every analysis is forced fresh and cleaned up.** Always send `re_scan=1` (otherwise MobSF returns a cached report **[S]**). Interpret `delete_scan` by its **body**, not its status (HTTP 200 is returned when nothing was deleted **[S]**). Serialise MobSF access per MD5, because MobSF's scan namespace is global across projects **[I]**.
6. **A lab validation step (A2) runs before any adapter code**, because several runtime facts remain **[N]**: JADX availability offline, the API-only mode's effect on the health check, the startup log contents, Docker DNS behaviour on internal networks, real report samples, and IPA analysis quality on Linux.

**Recommended release:** **MobSF v4.6.4**, image pinned by digest (§2).

**Recommended next milestone:** **Phase A2, controlled lab validation.** This requires explicit approval to pull the image and run it isolated with self-built test apps. Phase B (build storage) follows.

### Corrections to the reconnaissance report

| Reconnaissance statement | Corrected finding |
|---|---|
| MobSF upload limit is 256 MB | `DATA_UPLOAD_MAX_MEMORY_SIZE` does not cover file parts. MobSF has no file-size check in `upload_api` or `handle_uploaded_file` **[S]**. The platform's limit is the only limit |
| Domain check uses Maltrail and URLhaus | Only Maltrail is downloaded **[S]**. Domains are also DNS-resolved locally for IP2Location and OFAC flags **[S]** |
| `report_json` invalid hash → 400 | It returns **500** `{"error":"Invalid Hash"}`. The 400 branch is unreachable **[S]** |
| Possible `hotspot` / `suppressed` severities | Neither is a finding severity in report sections. `hotspot` exists only in the appsec scorecard; `suppressed` is a summary counter **[S]** |
| Purge superseded build files automatically | **Withdrawn.** Builds are never deleted because a newer one is uploaded (§7.6) |
| Job uses "the current artifact" | **Withdrawn.** The job names an explicit build id; nothing is substituted (§8) |

---

## 2. Selected MobSF release and evidence

| Item | Value | Tag |
|---|---|---|
| Release | **v4.6.4**, published 2026-10-31T07:30:44Z, marked *immutable*, not a pre-release | [S] |
| Tag → commit | Lightweight tag, commit **`9e15fccef0dc3f8843ca94664300771c8faf1d48`** | [S] |
| Later releases | None as of this review. Master reports `4.6.5`, which is unreleased | [S] |
| Security fixes since | v4.6.2: "bounded outbound requests driven by scanned app content", OS-unzip fallback no longer follows external symlinks. v4.5.3: DNS-rebinding SSRF fix, path-traversal hardening, androguard zip-bomb bound, CSRF fix. v4.5.1: four GHSA advisories. v4.6.4 lists no security items. v4.6.3 has no release entry **[N]** | [S] |
| Image | `opensecurity/mobile-security-framework-mobsf:v4.6.4` | [S] |
| Immutable digest | Multi-arch index **`sha256:cf1465a3cc0c95488b9a6cdb1c7799d4b576d391ee28232c221f6a196bf2f74c`**; amd64 manifest `sha256:60ee8c2a3fc57f41bd01d0c3636738e074be73c174d7b79d3da5d1748973f5ad`; arm64 `sha256:85d20bf1e18892e1d171050d1e59097a0b28f0229f46a187aee04579aae9f450`. Pushed 2026-11-01 | [S] (Docker Hub API) |
| `latest` | Different digest (`sha256:0bfb5ee3…`), pushed 2026-11-07. **Not** equal to v4.6.4. The tag name alone is therefore not reproducible | [S] |
| Base image | `python:3.13-slim-bookworm` (not digest-pinned upstream; the pinned MobSF digest freezes it for us) | [S] |
| Runtime user | `mobsf`, uid/gid **9901**; workdir `/home/mobsf/Mobile-Security-Framework-MobSF` | [S] |
| Ports | Exposes 8000 (API/UI) and 1337 (dynamic-analysis proxy; unused here) | [S] |
| Process | `scripts/entrypoint.sh` on every start: Django `makemigrations` and `migrate`, then `createsuperuser --noinput` (**default `mobsf/mobsf`** from image environment variables `DJANGO_SUPERUSER_*`), `create_roles`, then `gunicorn -b 0.0.0.0:8000 --workers=1 --threads=10 --timeout=3600 --log-level=critical` | [S] |
| Image health check | `curl --fail http://localhost:8000/login/` | [S] |
| Database | **SQLite** at `MOBSF_HOME/db.sqlite3` unless all of `POSTGRES_USER`, `POSTGRES_PASSWORD`/`_FILE` and `POSTGRES_HOST` are set. **No supporting service is required.** The upstream compose file adds Postgres, nginx and a django-q container; none of these is needed for synchronous mode | [S] |
| Storage | `MOBSF_HOME` = `~/.MobSF` = `/home/mobsf/.MobSF` (override: `MOBSF_HOME_DIR`, which must be an existing absolute directory). It holds the secret, the SQLite DB, uploads (`<md5>/`), downloads, `scan_state/`, and tools (JADX) | [S] |

**Why v4.6.4:**

- It is the newest immutable release.
- It contains the 4.5.x and 4.6.x security fixes relevant to hostile input: zip-bomb bounds, symlink neutralisation, bounded outbound requests and the SSRF fix.
- It has a published multi-arch digest.

A later release is **not** required for our needs. Adopting 4.6.5 or later should be a deliberate version bump with the A2 checks re-run. The adapter will refuse other versions (`UnsupportedScannerVersion`).

> Digest values come from Docker Hub's API and must be re-confirmed at pull time in A2 (`docker buildx imagetools inspect …@sha256:cf1465a3…`) **[N]**.

---

## 3. Verified API contract (v4.6.4)

**Common facts:**

- Base `http://mobsf:8000`. Routes use the anchor `^api/v1/<name>$`, with **no trailing slash** **[S]**.
- Auth middleware runs on every path starting `/api/` *before* method checks. Only `OPTIONS` is exempt (returns 200 `{}`) **[S]**.
- Header: **`X-Mobsf-Api-Key: <key>`** (preferred; checked first) or the raw `Authorization: <key>` (no `Bearer` parsing), compared with `hmac.compare_digest` **[S]**.
- Auth failure: **401** `{"error":"You are unauthorized to make this request."}` **[S]**.
- Wrong method on a decorated view: **405**, empty body **[S]**.
- `print_n_send_error_response` returns `{"error": <text>}`. In `scan`, the outer handler sends `repr(exc.__doc__)`, the exception's *class docstring*, not its message **[S]**. MobSF error text is therefore not diagnostic, and must never be echoed to VAPT360 users.
- No rate limit applies to the static API views. `MOBSF_RATELIMIT` (`7/m`) decorates only `login_view` **[S]**.

| | **upload** | **scan** | **report_json** | **delete_scan** |
|---|---|---|---|---|
| Method / path | `POST /api/v1/upload` | `POST /api/v1/scan` | `POST /api/v1/report_json` | `POST /api/v1/delete_scan` |
| Request | `multipart/form-data`, field **`file`** **[S]** | Form field **`hash`** (required); **`re_scan`**, where only the exact string `"1"` forces re-analysis **[S]** | Form field `hash` **[S]** | Form field `hash` **[S]** |
| Success | **200** `{"analyzer":"static_analyzer"\|"static_analyzer_ios"\|…, "status":"success", "hash":"<md5>", "scan_type":"apk"\|"ipa"\|…, "file_name":"<as sent>"}` **[S]** | **200** full report context (same document as `report_json`) **[S]** | **200** stored report context **[S]** | **200** `{"deleted":"yes"}` **[S]** |
| Failures | 400 `{"error":<form error>}` (no file); 400 `{"error":"File format not Supported!"}` (extension, MIME and magic-byte check failed) **[S]**. Oversized body: Django behaviour, no MobSF message **[N]** | 422 `Missing Parameters`; **500** `Invalid Checksum` (not MD5); **500** `The file is not uploaded/available`; **500** `{"error":repr(...)}` on analysis failure **[S]** | 422 missing; **500** `{"error":"Invalid Hash"}`; **404** `{"report":"Report not Found"}`; **500** `{"error":"Cannot Generate PDF/JSON", "err_details":…}` **[S]** | 422 missing; **500** `{"error":…}` on exception; **200 for every other outcome**, see below **[S]** |
| Identification | MD5 computed in 8 KiB chunks while writing to `UPLD_DIR/<md5>/<md5><ext>` **[S]** | `hash` must match `^[0-9a-f]{32}$` (lowercase) **[S]** | as scan | as scan |
| Behaviour | Same bytes give the same MD5 and path. The file is rewritten. No duplicate DB row; the DB keeps the *first* `file_name` **[S]** | **Synchronous** when `MOBSF_ASYNC_ANALYSIS=0` (default): the full analysis runs inside the request **[S]**. **If an analysis already exists and `re_scan≠"1"`, the cached report is returned with no analysis** **[S]** (Android; iOS **[N]**). Unknown `scan_type` → `UnboundLocalError` (unreachable for apk/ipa) **[S]** | Read-only. A VirusTotal lookup runs here only if `VT_ENABLED` **[S]** | See below |
| Recommended timeout | Connect 10 s; total `min(300 s, 30 s + size/1 MB·s)` | Remaining job budget minus a 120 s reserve. Server side, gunicorn allows 3600 s **[S]**; internal tool limits are JADX 1000 s, SAST 1000 s, binary 600 s **[S]** | 60 s | 60 s |
| Retry safe? | **Yes** (idempotent by MD5), once, on connection errors only | **No.** The server keeps analysing after the client disconnects **[I]**. Never re-issue `scan` within the same job | **Yes**, once | **Yes** (idempotent: a repeat returns "not found") |

### 3.1 `delete_scan`: how to interpret it

Source logic (`home.py`) **[S]**:

```
not MD5_REGEX            -> 200 {"deleted": "Invalid scan hash"}
no RecentScansDB row     -> 200 {"deleted": "Scan not found in Database"}
async + unfinished task  -> 200 {"deleted": "A scan can only be deleted after it is completed"}
otherwise                -> deletes, then 200 {"deleted": "yes"}
exception                -> 500 {"error": "..."}
```

On `"yes"`, MobSF deletes, without a transaction:

- `EnqueuedTask`, `RecentScansDB`, `StaticAnalyzerAndroid`, `StaticAnalyzerIOS` and `StaticAnalyzerWindows` rows
- `rmtree(UPLD_DIR/<md5>)`
- `rmtree(MOBSF_HOME/scan_state/<md5>)`
- download entries prefixed `<md5>-`

An exception midway leaves partial state. If the DB row is gone but the files remain, later calls report "not found" and the files persist **[S]**.

**Client rule:**

| Body | VAPT360 cleanup status |
|---|---|
| HTTP 200 and `deleted == "yes"` | `deleted` |
| HTTP 200 and `deleted == "Scan not found in Database"` | `absent` (acceptable only as a retry after `yes`; otherwise record a warning) |
| HTTP 200 with any other string, any other status, or a timeout | `cleanup_failed` |

`cleanup_failed` **does not discard valid findings** (proposed, see Decision D7). It is recorded in run metadata (`mobsf_cleanup`) and in an audit event (`mobsf.cleanup_failed`), and surfaced to admins. An admin reconciliation command lists residual scans through `GET /api/v1/scans` and deletes those whose MD5 has no running job. Because files can outlive DB rows, the MobSF home volume is treated as disposable and can be wiped in a maintenance window.

### 3.2 Endpoints deliberately not used

`scans` is used only by the reconciliation command. The following are not part of the client's allowlist and must be unreachable by construction (as ZAP's forbidden components are):

- `scan_logs` (diagnostics only; may be enabled for A2), `tasks`, `download_pdf`, `scorecard`, `search`, `compare`, `view_source`, suppression endpoints
- all `dynamic/*`, `android/*`, `frida/*` and `ios/*` routes

---

## 4. Report schema and severity mapping

### 4.1 Android report: top-level keys **[S]** (`StaticAnalyzer/views/android/db_interaction.py`, `apk.py`)

The 49 context keys, plus 4 added at runtime:

| Group | Keys | Use in VAPT360 |
|---|---|---|
| Identity / metadata | `version` (MobSF version), `title`, `file_name`, `app_name`, `app_type`, `size`, `md5`, `sha1`, `sha256`, **`package_name`**, `main_activity`, `target_sdk`, `max_sdk`, `min_sdk`, `version_name`, `version_code`, `icon_path` | Integrity and identity checks; bounded run metadata |
| Components | `exported_activities`, `browsable_activities`, `activities`, `receivers`, `providers`, `services`, `libraries`, `exported_count` | Counts only |
| **Findings** | `manifest_analysis`, `code_analysis`, `network_security`, `certificate_analysis`, `binary_analysis`, `niap_analysis` | **Normalised** (§4.4) |
| Observations | `permissions`, `malware_permissions`, `permission_mapping`, `trackers`, `apkid`, `behaviour`, `android_api`, `file_analysis`, `sbom` | Counts only (e.g. dangerous-permission count, tracker count) |
| **Sensitive / bulk** | `secrets`, `strings`, `urls`, `domains`, `emails`, `firebase_urls`, `files`, `logs`, `playstore_details` | **Dropped** before `RawOutput` (`firebase_urls` see §4.4) |
| Derived | `appsec` (scorecard incl. `security_score`), `average_cvss`, `virus_total`, `dynamic_analysis_done` | `security_score` only, as metadata, labelled "MobSF score" |

- There is **no top-level `error` key** in a successful context **[S]**.
- `secrets` is a set of strings, `"<Label>: <match>"` or raw high-entropy strings **[S]**. `urls`/`emails` are lists of `{urls|emails: [...], path}` **[S]**. `domains` is a dict keyed by domain with `bad`, `geolocation`, `ofac` **[S]** (full shape **[N]**).

### 4.2 iOS report keys **[S]** (`views/ios/db_interaction.py`, 40 keys)

Identity: `bundle_id`, `app_version`, `build`, `platform`, `min_os_version`, `sdk_name`, `md5`, `sha256`, `app_name`.

Findings: `ats_analysis`, `binary_analysis`, `macho_analysis`, `dylib_analysis`, `framework_analysis`, `code_analysis`.

Sensitive: **`info_plist` (raw XML)**, `strings`, `secrets`, `emails`, `urls`, `files`, `appstore_details`.

The inner shapes of the iOS findings sections are **[N]**.

### 4.3 Findings sections: shapes and severity vocabulary

| Section | Shape | Severity values | Tag |
|---|---|---|---|
| `manifest_analysis` | `{manifest_findings: [{rule, title, severity, description, name, component}], manifest_summary: {high, warning, info, suppressed}}` | `high`, `warning`, `info` | [S] (item keys from the file's tail, partly summarised → confirm in A2) |
| `code_analysis` | `{findings: {<rule_id>: {files: {"<relative path>": "<line,line>"}, metadata: {cvss, cwe, owasp-mobile, masvs, ref?, description?, severity?}}}, summary: {high, warning, info, secure, suppressed}}`. File paths have the root prefix stripped | Rule YAML: **`high`, `warning`, `info`, `good`** | [S]; `metadata.description` and `metadata.severity` are injected by libsast **[N]** |
| `network_security` | `{network_findings: [{scope: [domains] \| ["*"], description, severity}], network_summary}`. **No rule id** | `high`, `warning`, `info`, `secure` | [S] |
| `certificate_analysis` | `{certificate_info: str, certificate_findings: [[severity, description, title]], certificate_summary}` | `high`, `warning`, `info` | [S] |
| `binary_analysis` (ELF) | List of `{name, nx, pie, stack_canary, relocation_readonly, rpath, runpath, fortify, symbol}`, each check `{severity, description, …}` | `high`, `warning`, `info` | [S] |
| `firebase_urls` | `[{title, severity, description}]` | `high`, `warning`, `info`, `secure` | [S] |
| `niap_analysis` | **[N]** | **[N]** | [N] |
| `appsec` (derived) | Buckets `high`, `warning`, `info`, `secure`, **`hotspot`** (`{title, description, section}`), `security_score = round(10 + 90·15/(15 + 3·high + warning))` | n/a (not ingested) | [S]; score values [T] (`tests.py`: 100 for no findings, 85 for one high) |

- **Suppression removes findings** and increments `summary.suppressed`; it does not mark them **[S]**. A known bug means `manifest_summary.info` is never counted **[S]**. Use the findings list, never the summary counts.
- **Complete Android vocabulary in the findings sections:** `high`, `warning`, `info`, `good`, `secure` **[S]**. `critical`, `hotspot` and `suppressed` do **not** occur as item severities **[S]**.
- **Real report fixtures:** none exist in the v4.6.4 tree **[S]**. `test_files` is a separate pinned repository, and `tests.py` asserts only HTTP 200, the JSON content type and the presence of `security_score`/`title` **[T]**. Real samples must be captured in A2 from self-built apps.

### 4.4 Normalisation rules (proposed; implemented through `finding_service.ingest_result` unchanged)

| Source | Granularity | `scanner_finding_id` | `location` | `identity_extra` | Confidence |
|---|---|---|---|---|---|
| manifest | per (rule, component) | `manifest:<rule>` | `AndroidManifest.xml` | component `name` (≤ 100) | `firm` |
| code | **per rule** | `code:<rule_id>` | first file path (sorted), validated relative, ≤ 500 | — | **`tentative`** |
| network_security | per item | `nsc:<sha256(description)[:16]>` | `network_security_config` | first scope entry | `firm` |
| certificate | per item | `cert:<title slug>` | `signing-certificate` | — | `firm` |
| binary (ELF) | per (library, check), only non-`info` | `elf:<check>` | library name | library name | `firm` |
| firebase_urls | per item, **only if `high`/`warning`** | `firebase:<title slug>` | `firebase-config` | — | **`tentative`**; description prefixed "Reported from static references; MobSF's live check was not performed in this environment" |
| secrets | **one aggregate** if any | `secrets:possible-hardcoded` | `application` | — | **`tentative`**; title "Potential hard-coded secrets (N) reported", **no values** |

- **Field rules:**
  - `title`: MobSF title, or the first line of the description, ≤ 300.
  - `description`: redacted, ≤ 20,000.
  - `cwe_id`: regex `CWE-\d{1,6}` from `metadata.cwe`, otherwise `None`.
  - `cvss`: **never set**. MobSF gives a bare number with no version or vector, and the schema forbids inventing one. The number goes to occurrence metadata.
  - `references`: `metadata.ref` if http(s).
  - `remediation`: `None` (MobSF has no remediation field **[S]**).
  - `evidence`: one `excerpt`, e.g. `files: a/B.java (12,40); c/D.java (7) +N more`, redacted, ≤ 2,000.
  - `masvs`/`owasp-mobile` go to occurrence metadata.
- **Skipped:** items with severity `good`/`secure` (positive controls), the `appsec` bucket, permissions, trackers, strings, urls, emails and domains (counts only).
- **Unknown severity labels must not crash a scan.** The parser calls the existing `map_severity("mobsf-static", label)`. On `InvalidScannerOutput` for a *single item*, it keeps the item as `informational` with `severity_source="default"` and `scanner_severity=<label[:32]>`, and increments `unknown_severity_count` in run metadata. `severity.py` is **not** changed (its `mobsf-static` row already covers `high/warning/info/secure/good`). See Decision D9.
- **Missing optional sections** are treated as empty and listed in `sections_missing`. **Required for success:**
  - `md5` equal to the uploaded MD5
  - non-empty `package_name` (Android) or `bundle_id` (iOS) equal to the asset target
  - `code_analysis` and `manifest_analysis` (Android) present as objects
  - no top-level `error`

  Otherwise → `InvalidScannerOutput`, job failed, no findings ingested.
- **Silent degradation:** `code_analysis()` returns an empty but well-formed structure on internal exceptions **[S]**. "No findings" can therefore mean "analysis failed". The adapter records `code_rules_matched`, `files_analysed` (if available **[N]**) and `sections_empty`. The UI and reports must say **"No issues were reported by MobSF's static rules"**, never "secure".
- **Caps:** 500 findings per job (existing). Code findings are ordered high → warning → info before truncation; `findings_truncated` is recorded.

### 4.5 Severity mapping proposal

| MobSF label | Occurs in | VAPT360 severity | Handling |
|---|---|---|---|
| `high` | all sections | **high** | finding |
| `warning` | all sections | **medium** | finding |
| `info` | all sections | **informational** | finding (code, manifest, certificate, network); skipped for ELF |
| `good` | code rules | — | **skipped** (positive control) |
| `secure` | network, firebase, code summary | — | **skipped** |
| `hotspot` | appsec only | — | not ingested |
| `suppressed` | summaries only | — | count → metadata |
| `critical` | never emitted | critical | mapping exists in `_COMMON`; harmless |
| anything else | — | informational, `severity_source="default"` | kept, counted, never crashes the job |

MobSF uses no `low` label. Mapping `warning` → `medium` follows the existing table (Decision D9).

### 4.6 Synthetic fixtures (sanitised, invented; no real app, secret or person)

Proposed location: `backend/tests/fixtures/mobsf/*.json`, created only in the implementation phase. All identifiers use `com.example.vapt360.fixture`. Hashes are placeholders that only match the regex.

**F1: normal Android report**
```json
{
  "version": "v4.6.4", "title": "Static Analysis", "file_name": "0f3c2a.apk", "app_type": "apk",
  "app_name": "Fixture App", "package_name": "com.example.vapt360.fixture",
  "version_name": "1.0.0", "version_code": "1", "min_sdk": "24", "target_sdk": "34",
  "md5": "0123456789abcdef0123456789abcdef", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "manifest_analysis": {"manifest_findings": [
    {"rule": "app_allowbackup", "title": "Application Data can be Backed up", "severity": "warning",
     "description": "android:allowBackup is not set to false.", "name": "allowBackup", "component": []}],
    "manifest_summary": {"high": 0, "warning": 1, "info": 0, "suppressed": 0}},
  "code_analysis": {"findings": {}, "summary": {"high": 0, "warning": 0, "info": 0, "secure": 0, "suppressed": 0}},
  "network_security": {"network_findings": [], "network_summary": {}},
  "certificate_analysis": {"certificate_info": "v2 signature: True", "certificate_findings": [], "certificate_summary": {}},
  "binary_analysis": [], "permissions": {}, "trackers": {"detected_trackers": 0},
  "appsec": {"security_score": 94}
}
```

**F2: multiple findings** (F1 identity fields plus):
```json
{
  "code_analysis": {"findings": {
    "android_logging": {"files": {"com/example/fixture/Log.java": "12,40", "com/example/fixture/Net.java": "7"},
      "metadata": {"severity": "info", "cwe": "CWE-532: Insertion of Sensitive Information into Log File",
                   "masvs": "MSTG-STORAGE-3", "cvss": 7.5, "description": "The App logs information."}},
    "android_insecure_random": {"files": {"com/example/fixture/Token.java": "21"},
      "metadata": {"severity": "warning", "cwe": "CWE-330: Use of Insufficiently Random Values",
                   "ref": "https://mas.owasp.org/", "description": "The App uses an insecure Random Number Generator."}},
    "android_root_detection": {"files": {"com/example/fixture/Guard.java": "3"},
      "metadata": {"severity": "good", "description": "This App may have root detection capabilities."}}},
    "summary": {"high": 0, "warning": 1, "info": 1, "secure": 1, "suppressed": 0}},
  "network_security": {"network_findings": [
    {"scope": ["*"], "description": "Base config is insecurely configured to permit clear text traffic.", "severity": "high"}]},
  "certificate_analysis": {"certificate_findings": [["warning", "Application is signed with SHA1withRSA.", "Certificate algorithm vulnerable"]]},
  "binary_analysis": [{"name": "lib/arm64-v8a/libfixture.so",
    "stack_canary": {"severity": "high", "description": "No stack canary.", "has_canary": false},
    "nx": {"severity": "info", "description": "NX enabled.", "nx": true}}]
}
```
Expected: 5 findings (logging/informational, insecure_random/medium, cleartext/high, cert/medium, ELF canary/high). `root_detection` (good) and ELF `nx` (info) are skipped.

**F3: unknown severity labels** (F1 plus):
```json
{"code_analysis": {"findings": {
  "android_new_rule": {"files": {"com/example/fixture/A.java": "1"}, "metadata": {"severity": "notice", "description": "Future label."}},
  "android_odd_case": {"files": {"com/example/fixture/B.java": "2"}, "metadata": {"severity": " WARNING ", "description": "Case and whitespace."}}}}}
```
Expected: job **succeeds**. `notice` → informational, `severity_source=default`, `unknown_severity_count=1`. `" WARNING "` → medium (existing normalisation strips and lower-cases).

**F4: missing optional sections**
```json
{"version": "v4.6.4", "app_type": "apk", "package_name": "com.example.vapt360.fixture",
 "md5": "0123456789abcdef0123456789abcdef",
 "manifest_analysis": {"manifest_findings": []}, "code_analysis": {"findings": {}}}
```
Expected: succeeds with 0 findings; `sections_missing` lists network_security, certificate_analysis, binary_analysis and others. The UI wording is "no issues reported", never "secure".

**F5: sensitive fields** (F1 plus):
```json
{"secrets": ["Generic API Key: EXAMPLE-NOT-A-SECRET-0000", "c2VjcmV0LWZpeHR1cmUtbm90LXJlYWw="],
 "emails": [{"emails": ["user@example.invalid"], "path": "com/example/fixture/About.java"}],
 "urls": [{"urls": ["https://api.example.invalid/v1?token=EXAMPLE"], "path": "com/example/fixture/Api.java"}],
 "firebase_urls": [{"title": "App talks to a Firebase database", "severity": "info", "description": "https://fixture-0000.firebaseio.com"}],
 "domains": {"api.example.invalid": {"bad": "no", "geolocation": null, "ofac": false}},
 "strings": ["password=EXAMPLE"], "info_plist": "<plist>…</plist>",
 "code_analysis": {"findings": {"android_hardcoded": {"files": {"com/example/fixture/Cfg.java": "9"},
   "metadata": {"severity": "warning", "description": "Hardcoded password=EXAMPLE-NOT-A-SECRET found."}}}}}
```
Expected:
- `RawOutput` contains **none** of `secrets`, `emails`, `urls`, `strings`, `domains`, `info_plist`.
- One aggregate "Potential hard-coded secrets (2)" finding with no values.
- The firebase `info` item is skipped.
- The code description is redacted (`password=[REDACTED]`).
- No fixture string appears in audit metadata.

**F6: unsuccessful or incomplete**
```json
{"error": "'NoneType' object is not subscriptable"}
```
and, separately, a report whose `md5` differs from the uploaded one, or that lacks `package_name`. Expected: `invalid_output`/`execution_failed`, job FAILED, **0 findings stored**, cleanup still attempted.

---

## 5. API-key security analysis

| Question | Finding | Tag |
|---|---|---|
| Key sources | `MOBSF_API_KEY_FILE` (read from file), then `MOBSF_API_KEY` (raw), then `sha256(<MOBSF_HOME>/secret)` (auto-generated 50-character secret, written with default permissions) | [S] |
| Env var or mounted secret? | **Both supported.** A Compose `secrets:` file mounted at `/run/secrets/mobsf_api_key` with `MOBSF_API_KEY_FILE` pointing to it is preferred. Whitespace and newline handling of the file **[N]**: generate without a trailing newline | [S]/[N] |
| Exposed in logs? | **Yes.** `print_version()` prints `REST API Key: <key>` and `Default Credentials: mobsf/mobsf` to stdout. No environment variable suppresses it | [S] |
| Printed once or repeatedly? | Call site of `print_version()` not located. Expected once per process start **[N]** | [N] |
| Suppression | Only by (a) wrapping the entrypoint with a stdout filter (a derived image), or (b) treating container logs as secret. Gunicorn `--log-level=critical` does not affect `print()` | [S]/[I] |
| Required for all endpoints? | Yes, every `/api/*` path except `OPTIONS` | [S] |
| Rotation | Replace the secret file, then restart `mobsf` and `worker`. Whether the key is re-read per request without a restart **[N]**. Always restart | [I] |
| Other credentials | Web UI superuser `mobsf/mobsf` is created on every start from image env vars; Django `MOBSF_SECRET_KEY` is otherwise generated into `MOBSF_HOME` | [S] |

**Recommended configuration:**

1. The operator generates the key locally (`python -c "import secrets,sys; sys.stdout.write(secrets.token_hex(32))" > secrets/mobsf_api_key`, file mode 600, gitignored). **The key never goes in chat or in the repository.**
2. Compose `secrets:` provides the same file to `mobsf` (`MOBSF_API_KEY_FILE`) and `worker` (a new VAPT360 setting `MOBSF_API_KEY_FILE`, read at client construction, validated at ≥ 32 characters and not a placeholder, then `register_secret()`).
3. `MOBSF_API_ONLY=1` (no web UI, though `/login/` behaviour is **[N]**). `DJANGO_SUPERUSER_PASSWORD` is overridden with a random value from a second secret, and `MOBSF_SECRET_KEY` is set from a third secret, so nothing default remains.
4. Container logs: `json-file` driver with rotation (`max-size: 10m`, `max-file: 3`). Access to `docker logs` is limited to operators. Wrapping the entrypoint to drop the `REST API Key` line is Decision D4.
5. The key never reaches the API process, the frontend, responses, audit metadata or ScanJob fields. The API host does not need it; only the worker talks to MobSF.

---

## 6. Network and internet-dependency analysis

### 6.1 Outbound behaviour of v4.6.4 static analysis

| Behaviour | Trigger | Gate | Offline effect | Tag |
|---|---|---|---|---|
| Update check `HEAD github.com/…/releases/latest` (after GETs to google.com and baidu.com) | `print_version()` thread | **none** | Logged and skipped | [S] |
| JADX 1.5.6 download | Startup, if `<home>/tools/jadx/jadx-1.5.6` is missing | none | **Java decompilation unavailable → code findings silently empty** **[I]**. Whether the image already contains JADX in `MOBSF_HOME` is **[N]** | [S]/[N] |
| Maltrail feed refresh | Every scan with URLs, if internet is available | `MOBSF_DOMAIN_MALWARE_SCAN` (default **`1`**; only `"1"` enables) | Shipped snapshot used | [S] |
| DNS resolution of **app-extracted domains** for IP2Location and OFAC | Domain check | same flag | Geolocation and OFAC flags missing | [S] |
| Exodus tracker DB refresh | Every Trackers construction (each scan) | none, beyond an internet probe | Shipped snapshot used | [S] |
| Play Store reachability and lookup (`google_play_scraper`, no MobSF timeout) | Every APK scan | **none** | `playstore_details: {error: true}` | [S] |
| App Store lookup `itunes.apple.com/lookup?bundleId=` | Every IPA scan | none | Error | [S] |
| **Firebase `GET https://<host>/.json`** (≤ 20 hosts) and **`POST firebaseremoteconfig.googleapis.com` with the extracted Google API key** | Every scan whose app references Firebase | **none** | Reports "talks to a Firebase database" instead of "open" | [S] |
| VirusTotal hash lookup and upload | Report generation | `MOBSF_VT_ENABLED=0` (default off) | n/a | [S] |
| AppMonsta | Play Store path | `MOBSF_APPMONSTA_API` empty (default) | n/a | [S] |
| Upstream proxy | All `requests` via `upstream_proxy()` | `MOBSF_UPSTREAM_PROXY_ENABLED` (off). With `MOBSF_PLATFORM=docker`, `127.0.0.1` is rewritten to `host.docker.internal` | must stay off | [S] |

**Conclusion:** the Play Store, App Store, Firebase, Exodus and update-check calls cannot be switched off by configuration. **MobSF must be unable to reach the internet and DNS**, not merely configured not to. It must also **not** join `egress_control`: the Squid policy permits public 80/443, which would let the Firebase probes through.

### 6.2 Required topology

```
             vapt360_db (internal)          vapt360_mobsf_control (internal, NEW)
 postgres ───────────────── worker ──────────────────────────── mobsf
                              │                                 (no other network,
                              ├── zap_control (internal) ── zap   no published port)
                              └── egress_control (internal) ── egress-proxy ── scanner_egress ── internet
```

- `mobsf` joins **only** `vapt360_mobsf_control` (`internal: true`). Its only peer is `worker`. It has no `ports:`, no `extra_hosts` (in particular no `host-gateway`), no `network_mode: host`, and `MOBSF_UPSTREAM_PROXY_ENABLED` unset.
- The API process and the frontend never resolve or reach `mobsf`. The API runs on the host and is not on that network; the browser has no route.
- **What `internal: true` does and does not guarantee [I]:** there is no default gateway and no NAT, so no IP route out. It does **not** by itself guarantee that Docker's embedded DNS (127.0.0.11) refuses to forward external names. That behaviour differs across Docker Engine versions **[N]**. DNS can be a data channel: app-extracted hostnames would be sent to the host's resolver.
- **Defence in depth (pick at least one, Decision D5):**
  - (a) set `dns: [127.0.0.1]` on `mobsf` so lookups go nowhere, after verifying that MobSF tolerates resolution failures (it must not need to resolve `worker`, because it never initiates connections to it)
  - (b) a host firewall rule dropping traffic from the `vapt360_mobsf_control` bridge subnet to anything outside it
- **Mandatory A2 verification:** from inside `mobsf`:
  - TCP to 1.1.1.1:443 fails
  - `getent hosts github.com` fails
  - `postgres`, `zap` and `egress-proxy` are unresolvable and unreachable

  From the host, nothing listens on 8000 or 1337.

### 6.3 Recommended MobSF environment for offline static analysis

`MOBSF_API_ONLY=1`, `MOBSF_ASYNC_ANALYSIS=0`, `MOBSF_DOMAIN_MALWARE_SCAN=0`, `MOBSF_VT_ENABLED=0`, `MOBSF_VT_UPLOAD=0`, `MOBSF_APPMONSTA_API=` (empty), `MOBSF_UPSTREAM_PROXY_ENABLED=0`, `MOBSF_API_KEY_FILE=/run/secrets/mobsf_api_key`, plus `MOBSF_SECRET_KEY` and `DJANGO_SUPERUSER_PASSWORD` from secrets. Leave `MOBSF_DISABLE_AUTHENTICATION` unset.

**Features lost offline:**

- Maltrail "bad domain" flags (or kept, using the shipped snapshot, if D5 allows DNS-free operation with the scan enabled; otherwise lost)
- domain geolocation and OFAC flags
- Play Store and App Store metadata
- live Firebase open-database verification
- refreshed tracker and malware feeds
- VirusTotal

**None** of these affects the manifest, code, certificate, network-config or binary findings that VAPT360 ingests, **provided JADX is present** (risk R1).

---

## 7. Secure upload and archive-validation design

### 7.1 Platform support

- **APK:** supported.
- **IPA:** MobSF's API path accepts IPA on any host OS; the Linux/macOS restriction is in the web upload page only **[S]**. Analysis quality on Linux is **[N]**, and App Store (FairPlay-encrypted) binaries yield limited results **[I]**. Proposal: implement IPA validation, but gate it behind `MOBILE_IPA_ENABLED=false` until A2 confirms useful output (Decision D3).
- **Rejected:** `xapk`, `apks`, `aab`, `jar`, `aar`, `so`, `dex`, `zip`, `appx`, `dylib`, `a`. MobSF accepts these **[S]**, but they are out of the MVP.

### 7.2 Limits (application level; MobSF's are weaker or absent)

| Limit | Proposed default (configurable, hard ceiling) | MobSF v4.6.4 |
|---|---|---|
| Upload size | **150 MB** (ceiling 250 MB) | No effective file cap **[S/I]** |
| Archive entries | **30,000** (ceiling 65,535; ZIP64 rejected) | None **[S]** |
| Declared uncompressed total | **1 GiB** | 3000 MB (raises midway; partial files remain) **[S]** |
| Declared uncompressed per entry | **300 MiB** | 400 MB (entry skipped silently) **[S]** |
| Compression ratio | total ≤ **50:1**; per entry ≤ **200:1** for entries > 1 MiB | None **[S]** |
| Manifest / Info.plist read | ≤ **2 MiB** decompressed, bounded `read()` | — |
| Per-user upload rate | 10 per hour (analyst), enforced in service | — |
| Store quota | `MOBILE_BUILD_MAX_TOTAL_BYTES` (default 20 GiB). Uploads are **rejected** when full; never auto-purged | — |

### 7.3 Pipeline (no extraction to disk; only two small members ever decompressed, in memory with caps)

1. **AuthZ and context:** analyst or admin. The asset exists, belongs to `{project_id}`, and is `mobile_application`. The project is not archived.
2. **Pre-checks:** reject when `Content-Length` is missing or above the limit (411/413). `python-multipart` (new dependency) is used with **streaming** parsing. The handler reads the part in 1 MiB chunks into `ARTIFACT_ROOT/.incoming/<random>` (`O_CREAT|O_EXCL`, mode 0600, same filesystem). It counts bytes and aborts past the limit, computes SHA-256 and MD5 incrementally, and never holds the body in memory. The default in-memory spooling of `UploadFile` must not be relied on; the implementation must use a streaming parser target (detail in Phase B; **[I]**).
3. **Name:** the original filename is reduced to a display label (basename only, NFC-normalised, `[A-Za-z0-9._-]`, ≤ 100 characters, control and bidi characters stripped). The extension must be `.apk` (platform android) or `.ipa` (platform ios); otherwise 422. **The name is never used for paths.**
4. **Type:** the client MIME type is ignored and recorded as `declared_content_type` for audit only. Magic `PK\x03\x04` is required at offset 0. The detected type is stored.
5. **Archive structure,** from the central directory via `zipfile.ZipFile` (stdlib). Reject on:
   - `BadZipFile`, an unreadable central directory, or ZIP64 (any ZIP64 extra or more than 65,535 entries)
   - entry count above the limit
   - an encrypted entry (`flag_bits & 0x1`)
   - **duplicate entry names** (APK ambiguity attacks)
   - names that are absolute, contain `..` segments, `\`, a drive letter, NUL or control characters, or are longer than 1,024
   - **symlink entries** (`(external_attr >> 16) & 0o170000 == 0o120000`) or device or FIFO modes
   - declared sizes or ratios above the limits
   - a compression method other than stored or deflate
6. **Nested archives** (`.jar`, `.zip` and `.apk` inside, e.g. in `assets/`) are allowed and **not** inspected. MobSF's `unzip()` extracts the top level only **[S]**. Recorded as a count.
7. **Identifier extraction:**
   - **APK:** read `AndroidManifest.xml` (must exist, ≤ 2 MiB) plus at least one `classes*.dex` present. The `package` attribute is parsed from binary AXML with a **minimal, bounded in-house AXML reader** (string pool plus the first `<manifest>` start tag only; strict bounds on chunk sizes and counts; any anomaly → reject "manifest unreadable"). The stdlib cannot parse AXML, and androguard would be a heavy new dependency (Decision D2).
   - **IPA:** exactly one `Payload/<name>.app/Info.plist` (≤ 2 MiB) → `plistlib.loads` (binary or XML; exceptions → reject) → `CFBundleIdentifier`, `CFBundleShortVersionString`.
8. **Identifier consistency:** extracted id ≠ `asset.target` → 422 "package identifier does not match the registered application" (no file kept). Missing id → 422.
9. **Duplicates:** the same SHA-256 already exists *for this asset* → 409 with the existing build id, so no second copy is stored. The same bytes in another asset or project are stored separately; there is no cross-project linkage.
10. **Commit:** `os.replace` into the final path, insert the `mobile_builds` row, write audit `mobile_build.uploaded` (build id, sha256, size, kind, package id; no path, no original name) in **one** transaction. On any failure the temporary file is unlinked in `finally`. An orphan sweeper removes `.incoming/*` older than one hour.
11. **Rejections:** audit `mobile_build.rejected` with a fixed reason code (`size`, `extension`, `magic`, `zip_structure`, `zip_limits`, `encrypted`, `traversal`, `symlink`, `duplicate_name`, `manifest`, `identifier_mismatch`). The error responses use fixed strings and never include paths, entry names or parser messages.

**Known gap [I]:** the central directory and local headers can disagree. MobSF's androguard (`apkinspector`) reads *local* headers. A full local-header cross-check is proposed as a stretch item; MobSF's own bounded decompression **[S]** covers the decompression-bomb side.

### 7.4 Storage scheme

- `ARTIFACT_ROOT` (new setting; unset → upload returns 503 and the mobile adapter is unavailable).
  - Development: a host directory outside the repository.
  - Compose: a bind mount, read-write for the API and **read-only** for the worker. **MobSF never mounts it.**
- Path: `ARTIFACT_ROOT/mobile/<project_id>/<storage_token>`, where `storage_token = secrets.token_hex(16)`. The token is random, has no extension, and is distinct from the build id, so the id never predicts the path. Directories 0700, files 0600, owned by the API user. The worker reads through group read permission on the mount (exact uid/gid mapping decided in Phase B).
- Path resolution: `resolve()` plus `is_relative_to(ARTIFACT_ROOT)`, and `O_NOFOLLOW` on POSIX.
- **No binary bytes in PostgreSQL. No download endpoint** for raw builds (role model is global; see recon §8.3).

### 7.5 Build states

`active` → `superseded` (a newer build was uploaded for the asset; still selectable explicitly, see D6) → `archived` (admin, with reason; not selectable) → `purged` (bytes deleted, row kept).

### 7.6 Retention and cleanup (no automatic deletion on new upload)

- A new upload **never** deletes, archives or purges an older build.
- A build referenced by a **queued or running** job cannot be archived or purged (409).
- A build referenced by **any historical** job is retained for `MOBILE_BUILD_RETENTION_DAYS` (proposed 365) after that job finished, or until the project is archived plus the same period. This keeps a re-run with the same bytes reproducible within the window.
- Unreferenced `superseded`/`archived` builds become purge-eligible after `MOBILE_BUILD_UNREFERENCED_DAYS` (proposed 30).
- Purge is an **explicit admin CLI command** (`python -m app.cli mobile-builds purge --dry-run` is the default). It deletes bytes only, sets `purged_at` and audits each item. There is no background auto-purge in the MVP.
- Asset deletion stays blocked by history (existing rule). A purged build keeps its sha256 so historical jobs remain auditable.

---

## 8. Build and scan-job data model

### 8.1 `mobile_builds` (new; immutable except state columns)

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | opaque build id |
| `project_id` | UUID FK projects, NOT NULL | denormalised, checked equal to the asset's project |
| `asset_id` | UUID FK assets, NOT NULL, `ON DELETE RESTRICT` | |
| `sequence` | int, unique per asset | display "build #n" |
| `platform` | `android`\|`ios` | must equal `asset.attributes.platform` at upload |
| `file_kind` | `apk`\|`ipa` | |
| `package_identifier` | varchar(255) NOT NULL | extracted (AXML / Info.plist) |
| `app_version` | varchar(50) NULL | extracted, bounded |
| `original_filename` | varchar(100) NULL | sanitised display label, **metadata only** |
| `declared_content_type` | varchar(100) NULL | audit only |
| `storage_key` | varchar(200) NOT NULL, unique | never serialised to responses |
| `size_bytes` | bigint | |
| `sha256` | char(64) NOT NULL | unique per asset |
| `md5` | char(32) NOT NULL | MobSF correlation only |
| `validation_status` | `valid`\|`valid_with_warnings` | rejected uploads create no row |
| `validation_summary` | JSONB | counts: entries, declared_total, max_ratio, nested_archives, dex_count |
| `uploaded_by_id` | FK users | |
| `uploaded_at` | timestamptz | |
| `superseded_at`, `archived_at`, `archived_by_id`, `archive_reason`, `purged_at` | state | |

There is no update route. Only state columns change, through services.

### 8.2 `scan_jobs` change

- Add `mobile_build_id UUID NULL REFERENCES mobile_builds(id) ON DELETE RESTRICT`.
- Add a check constraint: `module <> 'mobile' OR mobile_build_id IS NOT NULL`, for rows created after the migration (existing rows have no mobile jobs that completed; validate in Phase B).

### 8.3 Queue-time capture (no silent substitution)

- `ScanJobCreate` gains optional `mobile_build_id`. For module `mobile` it is **required**; the service never picks "the latest".
- The service validates, under the existing project lock:
  - the build exists, `build.asset_id == asset.id` and `build.project_id == project.id`
  - state `active` (or `superseded` if D6 allows); not archived or purged
  - platform equals the asset platform; `package_identifier` equals `asset.target`
  - the stored file exists (stat only)
- It then stores `mobile_build_id` on the job together with the existing authorization and approval ids.
- Audit `scan_job.queued` includes `mobile_build_id` and `build_sha256`.
- The frontend preselects the newest active build, but shows its number, SHA-256 prefix and upload time in the confirmation step.

### 8.4 Worker verification (before any byte reaches MobSF)

These run in `_revalidate` (mobile branch) and then in the adapter:

1. Existing checks: asset in project, authorization active and not expired, approval id and authorization id unchanged, profile enabled, adapter implemented.
2. `mobile_build_id` present, and the build row exists.
3. `build.asset_id == job.asset_id` and `build.project_id == job.project_id`.
4. Not archived or purged.
5. Stored file exists under `ARTIFACT_ROOT` (resolved and contained) and is a regular file, not a symlink.
6. **Streamed SHA-256 equals `build.sha256`** (and size equals `size_bytes`).
7. `build.platform == asset.attributes.platform`; `build.package_identifier == asset.target`.
8. A Postgres advisory lock keyed on `build.md5` is taken for the whole MobSF interaction. This prevents two jobs with identical bytes, possibly from different projects, from colliding in MobSF's global namespace. Lock unavailable → wait up to the job budget, then time out.
9. After `upload`: response `hash == build.md5` (otherwise delete and fail). After the report: `report.md5 == build.md5` and the identifier matches.

Any failure in steps 2–7 → job FAILED with a fixed reason (`build_missing`, `build_mismatch`, `build_integrity`, `build_unavailable`, `identifier_mismatch`), audit `mobile_build.verification_failed`. **Nothing is sent to MobSF and nothing is ingested.** Failures in step 9 → failed, no ingestion, cleanup attempted.

### 8.5 Adapter flow (for the implementation phase)

Verify → upload (multipart, filename `<build_id>.apk|ipa`, not the original name) → `scan` with `re_scan=1`, timeout = remaining budget → `report_json` → validate and reduce (§4.4) → `RawOutput(json, reduced document, scanner_version=report.version)` → version gate `>=4.6.4,<4.7` (Decision D8) → `finally:` `delete_scan` interpreted per §3.1, recorded in metadata.

**Cancellation:** unchanged platform rule. Only queued jobs can be cancelled. A running MobSF job ends only by completion or timeout; there is no MobSF cancel endpoint **[S]**.

---

## 9. Docker architecture (proposal; Compose not modified)

```yaml
secrets:
  mobsf_api_key:        { file: ./secrets/mobsf_api_key }        # gitignored, 0600
  mobsf_django_secret:  { file: ./secrets/mobsf_django_secret }
  mobsf_admin_password: { file: ./secrets/mobsf_admin_password }

services:
  mobsf:
    image: opensecurity/mobile-security-framework-mobsf@sha256:cf1465a3cc0c95488b9a6cdb1c7799d4b576d391ee28232c221f6a196bf2f74c  # v4.6.4
    profiles: ["mobsf"]
    restart: unless-stopped
    secrets: [mobsf_api_key, mobsf_django_secret, mobsf_admin_password]
    environment:
      MOBSF_API_KEY_FILE: /run/secrets/mobsf_api_key
      MOBSF_API_ONLY: "1"
      MOBSF_ASYNC_ANALYSIS: "0"
      MOBSF_DOMAIN_MALWARE_SCAN: "0"
      MOBSF_VT_ENABLED: "0"
      MOBSF_VT_UPLOAD: "0"
      MOBSF_UPSTREAM_PROXY_ENABLED: "0"
      # MOBSF_SECRET_KEY / DJANGO_SUPERUSER_PASSWORD: from the secret files via a
      # small wrapper or *_FILE support; mechanism to be confirmed in A2 [N]
    volumes:
      - vapt360_mobsf_home:/home/mobsf/.MobSF   # named volume (image content copied on first use)
    tmpfs:
      - /tmp:size=1g,mode=1777
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    pids_limit: 512
    mem_limit: ${MOBSF_MEMORY_LIMIT:-4g}
    cpus: ${MOBSF_CPU_LIMIT:-2.0}
    dns: [127.0.0.1]                             # D5 (a), after A2 confirms it is tolerated
    healthcheck:
      test: ["CMD-SHELL", "python3 -c \"import urllib.request as u;k=open('/run/secrets/mobsf_api_key').read().strip();u.urlopen(u.Request('http://127.0.0.1:8000/api/v1/scans?page=1&page_size=1',headers={'X-Mobsf-Api-Key':k}),timeout=10)\""]
      interval: 60s
      timeout: 15s
      retries: 3
      start_period: 180s
    logging:
      driver: json-file
      options: { max-size: "10m", max-file: "3" }
    networks: [mobsf_control]                    # nothing else; no ports

  worker:  # additions only
    secrets: [mobsf_api_key]
    environment:
      MOBSF_API_URL: http://mobsf:8000
      MOBSF_API_KEY_FILE: /run/secrets/mobsf_api_key
      ARTIFACT_ROOT: /srv/artifacts
    volumes:
      - ${ARTIFACT_HOST_DIR:?}:/srv/artifacts:ro
    networks: [db, zap_control, egress_control, mobsf_control]

networks:
  mobsf_control: { name: vapt360_mobsf_control, internal: true }
volumes:
  vapt360_mobsf_home: { name: vapt360_mobsf_home }
```

| Topic | Position |
|---|---|
| Image pinning | By **index digest** (the tag is informational only). Bumping means changing the digest deliberately and re-running A2 |
| Privileges | Image runs as uid 9901 (non-root) **[S]**; `cap_drop: ALL`, `no-new-privileges` |
| Read-only root FS | **Likely infeasible at first:** the entrypoint runs `makemigrations` on every start, which may write migration files into the code tree **[S/N]**, and JADX may need to be written into `MOBSF_HOME`. Plan: try `read_only: true` with the volume and `/tmp` in A2; fall back to a writable root documented as an accepted risk (Decision D10) |
| Persistent volume | `MOBSF_HOME` only: SQLite, uploads, secret, tools. **Disposable**: wipeable without losing VAPT360 data. Disk size: about 5× the largest build plus JADX output (proposed 20 GB) |
| Temporary files | `/tmp` tmpfs 1 GB (counts against memory). Uploads and extraction go to `MOBSF_HOME/uploads/<md5>`, which `delete_scan` removes |
| Resources | 2 vCPU / 4 GB to start. JADX on large APKs may need 6–8 GB **[N]**. `pids_limit` 512 |
| Health check | The image's `/login/` check may fail under `MOBSF_API_ONLY=1` **[N]**. Override it with an authenticated `GET /api/v1/scans` (above) |
| Restart | `unless-stopped`. The entrypoint is idempotent (migrate, createsuperuser with `set +e`) **[S]** |
| Logs | Contain the API key **[S]**. Rotate and restrict access. Optional stdout filter (D4) |
| JADX | If A2 shows that the image lacks `MOBSF_HOME/tools/jadx/jadx-1.5.6`, build a **derived image** that vendors JADX 1.5.6 verified against its published SHA-256 (same pattern as Nuclei in `Dockerfile.worker`), or set `MOBSF_JADX_BINARY` (Decision D1) |
| Worker | Keeps its existing restrictions. Gains only `mobsf_control`, the read-only artifact mount and the key secret |

---

## 10. Test matrix

**M** = fully mockable (pytest with in-test fixtures and a fake MobSF client or fake HTTP server). **C** = requires the controlled MobSF container (A2 or F, lab only, self-built apps).

| # | Case | Expected | Layer | M/C |
|---|---|---|---|---|
| 1 | Valid APK upload (in-test zip with manifest, AXML and dex) | 201, row, file 0600, audit | upload | M |
| 2 | Invalid extension (`.zip`, `.aab`, `.apk.exe`) | 422 `extension` | upload | M |
| 3 | Incorrect MIME (declared `text/plain`, valid zip) | accepted; declared type stored only | upload | M |
| 4 | Text file renamed `.apk` | 422 `magic` | upload | M |
| 5 | Oversized (header; header lies, streamed) | 413, temp file removed | upload | M |
| 6 | Malformed or truncated zip, bad central directory | 422 `zip_structure` | upload | M |
| 7 | ZIP bomb (ratio, per-entry, total) | 422 `zip_limits`, nothing decompressed beyond caps | upload | M |
| 8 | Excessive entries / ZIP64 | 422 | upload | M |
| 9 | Encrypted entry | 422 `encrypted` | upload | M |
| 10 | Path-traversal / absolute / backslash entry | 422 `traversal` | upload | M |
| 11 | Symlink entry; duplicate entry names | 422 | upload | M |
| 12 | Missing package identifier (no manifest, corrupt AXML) | 422 `manifest` | upload | M |
| 13 | Package identifier mismatch (APK and IPA) | 422 `identifier_mismatch` | upload | M |
| 14 | Duplicate SHA-256 same asset / other project | 409 / separate row | upload | M |
| 15 | Viewer upload; analyst archive | 403 | authz | M |
| 16 | Cross-project build access (build of P1 used in P2 job; P2 path id) | 404/422; no leak of existence details | authz | M |
| 17 | No raw download route exists; `storage_key` absent from all schemas | assert | api | M |
| 18 | Job without `mobile_build_id` for mobile | 422 | jobs | M |
| 19 | New build uploaded after queueing | job still analyses the **pinned** build; old build not purged | jobs | M |
| 20 | Archive/purge build referenced by queued or running job | 409 | retention | M |
| 21 | Stored binary missing at execution | FAILED `build_unavailable`, MobSF never called | worker | M |
| 22 | SHA-256 mismatch (file tampered) | FAILED `build_integrity`, MobSF never called | worker | M |
| 23 | Upload response MD5 ≠ build MD5 | FAILED, delete attempted | adapter | M |
| 24 | MobSF auth failure (401) | `execution_failed` "key rejected"; key absent from all outputs | adapter | M + C |
| 25 | MobSF unreachable / not configured | `adapter_unavailable` | adapter | M |
| 26 | MobSF timeout during `scan` | `timed_out`, delete attempted, no retry of scan | adapter | M + C |
| 27 | Upload failure (400 unsupported / 5xx) | failed, fixed message | adapter | M |
| 28 | Scan failure (500 `{"error":…}`) | failed, MobSF text not exposed | adapter | M + C |
| 29 | Report retrieval failure (404/500) | failed, delete attempted | adapter | M |
| 30 | **Deletion failure despite HTTP 200** (`Scan not found…`, `Invalid scan hash`, async-busy string) and 500 | findings kept (D7), `mobsf_cleanup=cleanup_failed`, audit event | adapter | M |
| 31 | `re_scan=1` always sent; cached report not accepted | assert request | adapter | M + C |
| 32 | Unknown severity label (F3) | succeeds, informational/default, counter | parser | M |
| 33 | Missing optional sections (F4) | succeeds, `sections_missing` | parser | M |
| 34 | Sensitive-field redaction (F5) | dropped sections; redacted text; no values anywhere | parser | M |
| 35 | Incomplete or error report (F6) | failed, 0 findings | parser | M |
| 36 | Duplicate finding ingestion (same build twice; two builds) | fingerprints stable; occurrences added, no duplicates | ingestion | M |
| 37 | Job cancellation (queued) / running | cancelled / not cancellable (existing rule) | jobs | M |
| 38 | Authorization expiry or revocation between queue and run | FAILED at revalidation, nothing sent | worker | M |
| 39 | Concurrent jobs with identical bytes | serialised by advisory lock | worker | M (lock) + C |
| 40 | Version gate (report `version` ≠ 4.6.4) | `unsupported_version` | adapter | M |
| 41 | **No egress:** TCP and DNS from `mobsf` fail; no host ports | network | C |
| 42 | JADX present offline; code findings non-empty for a self-built app with a known pattern | runtime | C |
| 43 | Startup logs: key line present or filtered, per D4 | runtime | C |
| 44 | Health check works under `MOBSF_API_ONLY=1` | runtime | C |
| 45 | Real report captured → schema conformance with §4 (keys, item shapes, labels) | parser | C |
| 46 | IPA (self-built, unsigned) analysis output usefulness on Linux | runtime | C |
| 47 | Read-only root FS feasibility | runtime | C |
| 48 | Frontend: upload flow, client validation messages, build selection shows sha, blockers, role gating, multipart helper | ui | M |

---

## 11. Implementation risks

| # | Risk | Likelihood / impact | Mitigation |
|---|---|---|---|
| R1 | JADX absent offline → empty code analysis that looks clean | Medium / **High** | A2 test 42; derived image vendoring JADX (D1); `sections_empty` metadata; "no issues reported" wording |
| R2 | MobSF reaches the internet or DNS (Firebase probes with extracted keys, DNS leakage) | Medium / **High** (scope breach) | No egress networks, `dns` lockdown or host firewall (D5), A2 test 41 |
| R3 | API key in container logs | Certain / Medium | Log access control, rotation, optional filter (D4) |
| R4 | Silent partial analysis inside MobSF (skipped entries, swallowed exceptions) | Medium / Medium | Strict pre-validation (stricter than MobSF), completeness checks, metadata, wording |
| R5 | Cached report reused across projects or after a version change | Medium / Medium | `re_scan=1`, delete after each run, advisory lock, version gate |
| R6 | Cleanup failure leaves client binaries in MobSF | Medium / Medium | Body-based interpretation, audit, reconciliation command, disposable volume |
| R7 | Report schema drift (unverified item keys, libsast-injected metadata) | Medium / Medium | A2 sample capture; tolerant parser; unknown labels never crash; pinned digest |
| R8 | Hand-written AXML reader bugs | Low / Medium | Bounded design, fuzz-style tests, post-analysis identifier re-check as a second line |
| R9 | Large APK memory or time exhaustion | Medium / Low | 150 MB cap, MobSF limits, job timeout, container memory limit |
| R10 | Global role model: analysts see all projects' build metadata | Certain / Low | No binary download; metadata only; platform-wide limitation already recorded |
| R11 | Default superuser `mobsf/mobsf` created at every start | Certain / Low (no UI exposure) | `MOBSF_API_ONLY=1`, overridden password, no published port |
| R12 | Upstream compose patterns (unpinned Postgres, hard-coded password) copied by mistake | Low / Medium | Use SQLite; do not adopt the upstream compose file |

---

## 12. Decisions requiring approval

| ID | Decision | Recommendation |
|---|---|---|
| D0 | Approve **Phase A2 lab validation**: pull the pinned image and run it isolated with self-built test apps only | **Approve.** Required before code |
| D1 | JADX delivery if the image lacks it offline | Derived image vendoring JADX 1.5.6 with SHA-256 verification |
| D2 | APK package extraction at upload | Minimal bounded in-house AXML reader (no new dependency), plus a post-analysis re-check |
| D3 | IPA support | Implement validation; gate behind `MOBILE_IPA_ENABLED=false` until A2 confirms usefulness |
| D4 | API key in MobSF stdout | Rotate logs and restrict access; optionally add a stdout filter in the derived image |
| D5 | DNS and egress defence in depth | `dns: [127.0.0.1]` on `mobsf` (if tolerated), plus a host firewall rule in production |
| D6 | Can superseded builds still be selected for new jobs? | Yes, explicitly (selection shows the build number and sha); archived builds cannot |
| D7 | Cleanup failure after a successful analysis | Keep findings, mark `cleanup_failed`, alert admins |
| D8 | Version policy | Accept exactly 4.6.4 (`>=4.6.4,<4.7`); a bump requires re-running A2 |
| D9 | Severity mapping | `warning` → medium; unknown labels → informational/default without failing the job |
| D10 | Read-only root filesystem for MobSF | Attempt in A2; accept a writable root with a documented risk if infeasible |
| D11 | Limits | 150 MB upload, 30k entries, 1 GiB declared total, 50:1 ratio, 20 GiB store quota |
| D12 | Retention | 365 days after the last referencing job; 30 days for unreferenced; purge only by admin CLI |
| D13 | New dependency | `python-multipart` (API only) |

---

## 13. Recommended implementation phases

| Phase | Scope | Gate |
|---|---|---|
| **A2: lab validation** (next) | Pull by digest; run isolated (no egress, no ports); verify tests 41–47; capture and sanitise real reports from **self-built** APK and IPA; confirm `/login/` vs API-only, the JADX location, the log lines, DNS behaviour and secret-file handling; finalise §4 shapes | D0 approved; findings appended to this document |
| **B: build storage and upload** | Settings (`ARTIFACT_ROOT`, limits); `python-multipart`; `mobile_builds` model and migration; streaming upload; archive validator; AXML and plist extraction; routes (upload, list, get, archive); audit; sweeper; purge CLI (dry-run); tests 1–17, 20 | A2 complete; D2, D11, D12, D13 |
| **C: job binding and worker checks** | `scan_jobs.mobile_build_id` migration; `ScanJobCreate.mobile_build_id`; queue-time validation; worker build verification and advisory lock; tests 18–22, 37–39 | B merged |
| **D: MobSF client, adapter and parser** | Stdlib client with endpoint allowlist, key file, bounded responses; adapter flow §8.5; reducer and normaliser §4.4–4.5; fixtures F1–F6; registry switch from `PlannedAdapter`; Compose `mobsf` service and worker additions (§9); tests 23–36, 40 | C merged; D1, D4–D9 |
| **E: frontend** | `mobile-security` route via the scanner assessment page with a `mobsf` descriptor; build section, upload drawer and status note; `requestMultipart`; explicit build selection in the confirmation step; test 48 | D merged |
| **F: integration, security review and docs** | Lab end-to-end with a self-built app; review of the upload path; README sections; implementation report | E merged |

Nmap, ZAP, Nuclei and OpenAPI code paths remain untouched throughout. Shared changes are limited to: the registry line for `mobsf-static`, a mobile-only branch in the job service and the worker re-check, one nullable `scan_jobs` column, settings, Compose additions, and the two existing test expectations that assert the adapter is unimplemented.

---

## Appendix: sources (MobSF v4.6.4 unless stated)

- Release and tag API: `api.github.com/repos/MobSF/Mobile-Security-Framework-MobSF/releases/tags/v4.6.4`, `…/git/ref/tags/v4.6.4`, `…/releases?per_page=5`
- Docker Hub: `hub.docker.com/v2/repositories/opensecurity/mobile-security-framework-mobsf/tags/v4.6.4` and `/tags/latest`
- `Dockerfile`, `scripts/entrypoint.sh`, `scripts/gunicorn_config.py`, `docker/docker-compose.yml`
- `mobsf/MobSF/{urls,settings,init,env,utils,tools_download,forms}.py`, `mobsf/MobSF/views/{home,scanning,helpers,authentication,authorization}.py`, `mobsf/MobSF/views/api/{api_static_analysis,api_middleware}.py`
- `mobsf/StaticAnalyzer/views/android/{db_interaction,static_analyzer,apk,app,manifest_analysis,network_security,cert_analysis,code_analysis,playstore,so}.py`, `…/android/kb/android_manifest_desc.py`, `…/android/rules/android_rules.yaml`
- `mobsf/StaticAnalyzer/views/common/{shared_func,appsec,suppression,secret_detection,firebase,pdf,sast_engine}.py`, `…/common/binary/{elf,lib_analysis}.py`
- `mobsf/StaticAnalyzer/views/ios/{db_interaction,ipa,plist_analysis,appstore}.py`
- `mobsf/StaticAnalyzer/tools/androguard4/{apk.py,apkinspector/extract.py,apkinspector/headers.py}`
- `mobsf/MalwareAnalyzer/views/{MalwareDomainCheck,Trackers,VirusTotal}.py`
- `mobsf/StaticAnalyzer/tests.py`
