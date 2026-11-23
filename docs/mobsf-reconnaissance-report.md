# MobSF Mobile Static Analysis: Reconnaissance Report

**Milestone:** Mobile Application Security Assessment (MobSF), Phase 1: read-only reconnaissance
**Date:** 2026-11-13
**Repository baseline:** `main` @ `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e`, with the Day 21–23 work uncommitted in the working tree
**Status of this document:** analysis and proposal only. No code, configuration, Docker, database or scanner was changed or run.

---

## 0. Repository safety check

| Check | Result |
|---|---|
| HEAD | `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e` (matches the expected baseline) |
| Branch | `main` |
| Working tree | 12 modified tracked files and 35 untracked entries. This matches the session-start snapshot, including the Day 21–23 reports, the OpenAPI specification feature (models, migrations `d7e2a9c4b1f3` / `e8f3b0d5c2a4`, parser, service, routes, adapter and tests), the network and scanner assessment pages, and the frontend utilities |
| Actions taken | Read-only `git rev-parse`, `git status` and `git diff --stat`. No stage, commit, stash, reset, checkout or clean |
| Files written | This report only |

---

## 1. Executive summary

**Short answer:** MobSF static analysis can be added safely on the current architecture. It is not a drop-in adapter, though. Three foundations are missing, and they matter more than the MobSF client:

1. **Binary artifact storage does not exist.** The `mobile_application` asset holds metadata only: `platform`, plus optional `file_name` and `version` strings. No file upload, multipart handling, filesystem storage or artifact table exists anywhere in the backend or frontend. Every earlier "upload" (OpenAPI, Day 23) deliberately sends JSON text into PostgreSQL. That approach does not fit 10–250 MB binaries.
2. **A scan job cannot be bound to a specific file.** `scan_jobs` binds the asset, profile, authorization and approval. It has no reference to *which build* is analysed. Without that binding, a build could be swapped between queueing and execution.
3. **Access control is global by role, not per project.** No per-project membership exists (stated in `backend/app/api/routes/findings.py`). Any analyst can read any project's assets. The requirement "raw binaries must not be exposed to unrelated project users" can only be met by **never offering raw-binary download at all** in this MVP. Per-project membership would be a separate, platform-wide change.

**Already in place and reusable:**

- the `mobile_application` asset type with validated metadata
- the `mobile` scan module and the `mobile-static` profile (seeded, **enabled**)
- a registered **planned** `mobsf-static` adapter (`HTTP_API` mode, `>=3.9`)
- a MobSF severity table
- module-to-asset-type scope gating
- the full queue → lease → authorization re-check → adapter → ingestion → audit pipeline
- a mature internal-API adapter precedent: the ZAP client and adapter, with the key registered for redaction, an internal-only network, bounded responses and typed errors

**MobSF itself is not installed or configured anywhere:** no container, no URL, no API key setting, no client, no parser.

Recommended target: **MobSF v4.6.x** (latest release v4.6.4; master is 4.6.5), pinned by digest, run **API-only** on a new **internal** Compose network reachable only from the worker, with **no egress**.

---

## 2. Existing mobile asset architecture

### 2.1 What exists

| Aspect | Current implementation | Source |
|---|---|---|
| Asset type | `AssetType.MOBILE_APPLICATION = "mobile_application"`, registrable | `backend/app/models/enums.py:33,49` |
| Target | Reverse-DNS application id (`com.example.banking`), validated by `_mobile_id` | `backend/app/schemas/asset.py:121-124` |
| Attributes | `platform` ∈ {`android`,`ios`} (required, lower-cased); `file_name` optional, `^[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.(apk\|ipa)$`, no path; `version` optional | `backend/app/schemas/asset.py:49-53,201-208` |
| Frontend form | Same fields and regex mirrored client-side | `frontend/src/utils/assets.ts:23-49,151-189` |
| Create / edit / delete | `require_admin` for create, patch and delete. Read is `require_analyst_or_admin`. Delete is refused when scan jobs, findings or authorization history exist | `backend/app/api/routes/assets.py`, `backend/app/services/asset_service.py:113-137` |
| Scope gating | `ScanModule.MOBILE → {MOBILE_APPLICATION}` | `backend/app/services/scope_service.py:54` |
| Ownership | `Asset.project_id` FK; jobs and findings carry `project_id` | models |

### 2.2 Answers to the specific questions

1. **Can mobile assets be registered?** Yes, by admins, as metadata.
2. **Supported metadata:** `platform`, `file_name` (label only), `version`.
3. **Can an APK or IPA be uploaded?** **No.** `file_name` is a text label. No route accepts a file. `python-multipart`, which FastAPI's `UploadFile`/`Form` require, is **not** in `backend/requirements.txt`.
4. **Does any file storage exist?** **No.** No storage directory setting, no Compose volume other than PostgreSQL's, no object storage. The worker container is `read_only: true` with a 256 MB `/tmp` tmpfs.
5. **Can asset records reference artifacts?** No. A new model is needed.
6. **Is artifact access project-scoped?** Not applicable yet. Any future artifact would inherit the global role model (see §8.3).
7. **Compatible with existing profiles?** Yes. `mobile-static` (module `mobile`) accepts `mobile_application`. A job can be **queued today** against an approved mobile asset. The worker then fails it with "adapter … is registered but not implemented" (covered by `backend/tests/test_worker.py:241`).

Registering a mobile asset does **not** mean upload is implemented.

---

## 3. Existing scanner architecture

### 3.1 Contract (`backend/app/scanners/base.py`, `schemas.py`, `errors.py`)

- `ScannerAdapter.run()` runs `prepare` (validate config, check target), then `execute` (returns a bounded `RawOutput`), then `parse` (returns `NormalizedFinding[]`). Every `AdapterError` becomes a typed `AdapterResult` status.
- `ExecutionMode.HTTP_API` already exists, and its docstring names MobSF.
- `RawOutput.content` is capped at **10 MiB** and limited to `json|jsonl|xml|sarif|text|csv`.
- `ScanTarget` is built **by the worker** from the approved asset. Its `attributes` must be flat and free of secret-like keys.
- A failed result must carry no findings. Partial success is therefore not representable: a run either fully succeeds or fails.
- Error categories include `adapter_unavailable`, `execution_timeout`, `scanner_execution_failure`, `output_parsing_failure`, `invalid_scanner_output` and `unsupported_scanner_version`. `safe_detail()` collapses messages to one line of at most 300 characters.

### 3.2 Worker lifecycle (`backend/app/workers/scan_worker.py`)

- The worker claims jobs through `FOR UPDATE SKIP LOCKED` and takes a lease (default 900 s). A `LeaseKeeper` thread renews the lease every 30 s for the whole adapter run and ingestion, so long MobSF runs are already supported.
- `_revalidate`, under the project lock, checks that:
  - the asset still exists in the job's project
  - `validate_asset_for_scan` passes
  - the authorization id and approval id are **identical** to those recorded at queue time
  - the profile is enabled and its adapter is unchanged
  - the adapter is implemented
- `_execute` runs `adapter.run()` and ingests findings in the same transaction as the COMPLETED transition. It discards everything if the lease was lost.
- **Cancellation:** only *queued* jobs can be cancelled (`scan_job_service.cancel_scan_job`). Running jobs cannot be cancelled. The job timeout is `max_duration_minutes × 60`. Stale leases are failed, never retried.
- **ProcessRunner** (`workers/execution.py`) is for subprocess adapters. MobSF does not need it.
- **Raw-artifact storage:** the base docstring says "the worker stores the full artefact under evidence control", but **no such store is implemented**. Only redacted 2,000-character excerpts and their SHA-256 reach `finding_occurrences`.

### 3.3 Ingestion and evidence (`backend/app/services/finding_service.py`)

- At most 500 findings per job. Evidence is reduced to one redacted excerpt of at most 2,000 characters plus its SHA-256. Metadata is capped at 20 keys and 200-character values. References are capped at 10 and CVEs at 10.
- Fingerprints are computed centrally from asset, scanner, rule id, title, location and `identity_extra`.
- Redaction (`workers/redaction.py`) uses key markers, token patterns and registered literal secrets.

### 3.4 Where MobSF fits

| Question | Recommendation |
|---|---|
| REST API adapter? | **Yes:** `ExecutionMode.HTTP_API`, modelled on `ZapClient` / `ZapBaselineAdapter`, using stdlib `urllib` only (no new dependency on the worker side). |
| Existing worker? | **Yes.** Same queue, lease, re-check and ingestion path. No new worker type. |
| Upload, analysis, report | All three happen inside one `execute()`: (1) `POST /api/v1/upload` (multipart, streamed from the stored artifact); (2) `POST /api/v1/scan` with `hash`, synchronous; (3) `POST /api/v1/report_json` with `hash`; (4) reduce the report to the allowed sections and return it as `RawOutput(format="json")`; (5) in a `finally:` block, best-effort `POST /api/v1/delete_scan`. |
| Cancellation | Same as today: queued jobs only. A running MobSF analysis cannot be aborted through the API (no cancel endpoint exists in `urls.py`). |
| Timeout | Deadline = `request.timeout_seconds`. The socket timeout of the blocking `scan` call is set to the remaining budget. On expiry, raise `ExecutionTimeout`; the `finally` block attempts `delete_scan`. |
| Errors | 401 → `ScannerExecutionFailure("MobSF rejected the API key")`. Connection refused → `AdapterUnavailable`. 400 "File format not Supported!" → `UnsupportedTarget`. 422/500 → `ScannerExecutionFailure` with a fixed message (never MobSF's body). Malformed JSON → `OutputParsingFailure`. Unexpected shape or label → `InvalidScannerOutput`. |
| Partial analysis | Treated as failure, as the contract already requires: no findings are ingested. A report missing the mandatory keys for its platform → `InvalidScannerOutput`. |

---

## 4. MobSF API capabilities and version compatibility

### 4.1 Repository state

| Item | Present? |
|---|---|
| MobSF container / Compose service | **No** |
| MobSF API URL setting | **No** (`core/config.py` has ZAP and Nuclei settings only) |
| MobSF API key setting | **No** |
| MobSF client or adapter | **No.** Only a `PlannedAdapter` registration (`registry.py:662-666`) |
| Mobile scan profile | **Yes:** `mobile-static`, enabled, adapter `mobsf-static`, config `{max_duration_minutes: 60, analysis: "static", include_third_party_libraries: false}` |
| Report parser / finding mapping | **No.** Only a severity table (`severity.py:32`) |

### 4.2 Confirmed API behaviour

Source: the MobSF `master` branch, version string `4.6.5`, files `mobsf/MobSF/urls.py`, `views/api/api_static_analysis.py`, `views/api/api_middleware.py`, `MobSF/settings.py`, `MobSF/init.py`, `views/home.py` and `views/helpers.py`. Latest tagged release: **v4.6.4**. Behaviour must be re-verified against the exact pinned image before implementation.

| Step | Endpoint | Method | Parameters | Confirmed responses |
|---|---|---|---|---|
| Upload | `/api/v1/upload` | POST multipart | `file` | 200 `{analyzer, status:"success", hash, scan_type, file_name}`; 400 form error or `File format not Supported!` |
| Start static analysis | `/api/v1/scan` | POST | `hash` (MD5) | 200 report; 422 `Missing Parameters`; 500 `Invalid Checksum` / `The file is not uploaded/available` / analyzer error |
| Logs | `/api/v1/scan_logs` | POST | `hash` | 200 `{logs:[…]}`; 400 `No scan logs found` |
| Async queue | `/api/v1/tasks` | POST | none | 200 task list; 400 `Scan queue empty` (only meaningful with `MOBSF_ASYNC_ANALYSIS=1`) |
| Report | `/api/v1/report_json` | POST | `hash` | 200 report JSON; 400 `Invalid scan hash`; 404 `Report not Found`; 500 `JSON Generation Error` |
| Scorecard | `/api/v1/scorecard` | POST | `hash` | 200; 400; 404; 500 |
| Delete | `/api/v1/delete_scan` | POST | `hash` | **Always 200 unless an exception occurs.** The body `{deleted: …}` is `"yes"` or an explanatory string, so the adapter must check the value. Async mode refuses to delete a running scan |
| Recent scans | `/api/v1/scans` | **GET** | `page`, `page_size` | 200 `{content, count, num_pages}` |

- Routes are anchored with `$` and have **no trailing slash**. A wrong HTTP method returns **405**.
- **Authentication:** the middleware covers every `/api/*` path. It checks the `X-Mobsf-Api-Key` header first, then the **raw** `Authorization` header (no `Bearer` prefix), using `hmac.compare_digest`. Failure returns 401 `{"error": "You are unauthorized to make this request."}`.
- **Key source**, in precedence order: `MOBSF_API_KEY_FILE` (Docker secret file), then `MOBSF_API_KEY`, then a SHA-256 derived from `<MOBSF_HOME>/secret`. MobSF **prints the API key and the default web credentials `mobsf/mobsf` to stdout at startup**, so container logs are sensitive.
- **Scan identifier:** the MD5 of the uploaded bytes. Identical bytes map to the same MobSF scan, which deduplicates on the MobSF side.
- **Upload validation inside MobSF:** extension **and** MIME type must match, plus magic bytes (ZIP `PK\x03\x04` for APK and IPA). APK MIME group: apk, xapk, apks, aab, jar, aar, so, dex. IPA group: ipa, dylib, a.
- **Hard limits:** `DATA_UPLOAD_MAX_MEMORY_SIZE = 256 MB`; `ZIP_MAX_UNCOMPRESSED_FILE_SIZE = 400 MB`; `ZIP_MAX_UNCOMPRESSED_TOTAL_SIZE = 3000 MB`. These are compiled in, not settable by environment variable.
- **Relevant environment variables:**
  - `MOBSF_API_ONLY` (default `0`)
  - `MOBSF_DISABLE_AUTHENTICATION` (`0`)
  - `MOBSF_ASYNC_ANALYSIS` (`0`)
  - `MOBSF_ASYNC_ANALYSIS_TIMEOUT` (`60` minutes)
  - `MOBSF_ASYNC_WORKERS` (`2`)
  - `MOBSF_JADX_TIMEOUT` (1000 s)
  - `MOBSF_SAST_TIMEOUT` (1000 s)
  - `MOBSF_BINARY_ANALYSIS_TIMEOUT` (600 s)
  - `MOBSF_VT_ENABLED` (`0`)
  - `MOBSF_VT_UPLOAD` (`0`)
  - **`MOBSF_DOMAIN_MALWARE_SCAN` (`1`, enabled by default; fetches Maltrail and URLhaus feeds)**
  - `MOBSF_APPMONSTA_API` (empty)
  - `MOBSF_RATELIMIT` (`7/m`; which endpoints it applies to is unconfirmed)
  - Since v4.6.2, boolean settings count as enabled **only when set to `1`**.
- **IPA:** static IPA analysis is served by the same `upload`/`scan` endpoints. The "Linux/macOS only" IPA restriction exists in the web upload page, not in the API path. Use the Linux Docker image. iOS *dynamic* analysis (Corellium) is out of scope.

### 4.3 Not confirmed (must be verified against the pinned image with a controlled test APK in Phase A)

- The exact top-level keys of the Android and iOS `report_json` documents for 4.6.x. Expected keys from earlier versions: `app_name`, `package_name`/`bundle_id`, `version_name`, `manifest_analysis`, `code_analysis`, `network_security`, `certificate_analysis`, `binary_analysis`/`macho_analysis`, `permissions`, `trackers`, `secrets`, `urls`, `domains`, `emails`, `appsec`, `security_score`.
- **The full severity label vocabulary.** The repository's table maps `high`/`warning`/`info`/`secure`/`good`. Newer MobSF versions may emit `hotspot` or `suppressed`. Today `map_severity` would raise `InvalidScannerOutput` and fail the whole job on any unknown label.
- Where the `ZIP_MAX_*` limits are enforced. The 4.5.3 changelog mentions bounded in-memory decompression in androguard; the enforcement code was not located.
- MobSF's behaviour when Play Store and other lookups have no network route (timeout length and whether they slow each scan).
- What happens if no API key source exists.

**Version pin recommendation:** `opensecurity/mobile-security-framework-mobsf:v4.6.4`, pinned by **digest**, with `version_constraint` raised from `>=3.9` to `>=4.6,<5`. The adapter should read the version and refuse others with `UnsupportedScannerVersion`, as the ZAP adapter does. No dedicated version endpoint was confirmed; the version may come from the report (for example a `version`/`mobsf_version` key), to be checked in Phase A.

---

## 5. File upload and storage architecture (proposed)

### 5.1 Storage location: local mounted volume, no new service

- New setting `ARTIFACT_STORAGE_DIR`, unset by default. Unset means the upload endpoints return 503 "artifact storage is not configured" (fail closed, like ZAP).
- Development: the API runs on the host, so this is a host directory outside the repository, or a gitignored `var/artifacts/`.
- Compose: a bind mount, **read-write for the API** and **read-only for the worker**. MobSF **does not** mount the artifact store; the worker streams the bytes to MobSF over the internal API network. This keeps MobSF from browsing other projects' builds.
- Layout: `<root>/<project_id>/<artifact_id>.bin`.
  - Server-generated UUID names; the original filename is **never** used on disk.
  - Directories mode `0700`, files `0600`. On POSIX, open with `O_NOFOLLOW`.
  - Resolved paths must stay under the root (`Path.resolve()` + `is_relative_to`).
- **No binary content in PostgreSQL.** Only metadata and hashes go there.
- MinIO is not needed: one node, local disk, no sharing requirement.

### 5.2 New table `mobile_artifacts`, append-only, mirroring `api_specifications`

`id`, `project_id` (FK, denormalised), `asset_id` (FK), `version` (int, unique per asset), `platform` (`android|ios`), `file_kind` (`apk|ipa`), `original_name` (sanitised display label, bounded, never a path), `storage_key` (`<project_id>/<id>.bin`, never returned by the API), `size_bytes`, `sha256`, `md5` (for the MobSF correlation id), `validation_summary` (JSONB counts: entries, uncompressed total, ratio), `declared_identifier` (from Info.plist for IPA; `NULL` for APK, see §5.3), `created_by_id`, `created_at`, `superseded_at`, `archived_at`, `archived_by_id`, `archive_reason`, `purged_at`.

- Partial unique index: one *current* artifact per asset, as `ix_api_specifications_current` does.
- **`scan_jobs.artifact_id`** (nullable FK, new column). For module `mobile`, the job service pins the asset's current artifact at creation and rejects the request if there is none (409 "upload a build first"). The worker re-checks that the artifact is still the job's artifact, belongs to the same asset and project, is not archived or purged, and that the **file's SHA-256 still matches**. This closes the time-of-check/time-of-use gap between queueing and execution.

### 5.3 Validation pipeline (stdlib only: `zipfile`, `plistlib`, `hashlib`)

Order: cheap checks first, and the body is never held in memory.

1. **Role and context:** `require_analyst_or_admin`; the asset exists, belongs to the path's project, and is a `mobile_application`.
2. **Size:** reject on `Content-Length` above `MOBILE_ARTIFACT_MAX_BYTES` (proposed default 150 MB, configurable, hard ceiling 250 MB, below MobSF's 256 MB). Also count bytes while streaming, because the header can lie, and abort the moment the limit is passed.
3. **Stream to a temporary file** inside `ARTIFACT_STORAGE_DIR/.incoming/` (same filesystem, so the final rename is atomic), computing SHA-256 and MD5 on the fly. Do not use the API process's general temp directory.
4. **Extension** must agree with the asset's `platform`: android → `.apk`, ios → `.ipa`. **Reject** xapk/apks/aab/zip/jar/so/dylib in the MVP. The filename is used **only** for this check and for a sanitised display label.
5. **Magic bytes:** `PK\x03\x04`. The client-supplied MIME type is ignored; it is informational only.
6. **Archive structure (central directory only; nothing is extracted to disk):**
   - `zipfile.ZipFile` opens the file → otherwise "malformed archive".
   - Entry count ≤ 50,000.
   - No entry name that is absolute, contains `..`, a drive letter, a backslash or a NUL (zip-slip names are rejected even though nothing is extracted).
   - No encrypted entries (flag bit 0).
   - Σ `file_size` ≤ 1 GB; any single entry ≤ 400 MB (stricter than or equal to MobSF's limits); overall ratio Σ uncompressed / compressed ≤ 100 (**zip-bomb guard**, decided from header data without decompressing).
   - **APK:** must contain `AndroidManifest.xml` and at least one `classes*.dex`. APK signature *verification* is out of scope; MobSF reports the certificate.
   - **IPA:** must contain exactly one `Payload/<name>.app/Info.plist`. Read **only that entry**, capped at 1 MB with a streamed read, and parse it with `plistlib` (binary or XML). Record `CFBundleIdentifier` and `CFBundleShortVersionString`.
7. **Identifier consistency:**
   - IPA: if `CFBundleIdentifier` ≠ `asset.target`, **reject** the upload ("bundle identifier does not match the registered application").
   - APK: the manifest is binary AXML, which the stdlib cannot parse. Instead, the adapter compares MobSF's reported `package_name` with `asset.target` after analysis. On mismatch the job **fails** with `UnsupportedTarget` and **no findings are ingested**. Adding a small, bounded AXML reader later is optional.
8. **Duplicates:** if the SHA-256 equals the asset's current artifact, return 409 "this build is already the current artifact" and keep the existing row. The same bytes under a *different* asset or project are allowed: separate rows and files, no cross-project linking or deduplication.
9. Atomic `os.replace` into the final path, insert the row, and write the audit event `mobile_artifact.uploaded` (sha256, size, kind; **never** paths or names beyond the sanitised label) in one commit. On any failure the temporary file is deleted in a `finally:` block.
10. A periodic sweep deletes `.incoming/` files older than one hour (crash leftovers).

### 5.4 Retention and deletion

- **Upload:** creates version *n+1* and supersedes the previous version. The superseded **file is purged** (bytes deleted, `purged_at` set) once no queued or running job references it. The metadata row stays for audit.
- **Archive:** admin only, with a reason. Sets `archived_at` and purges the bytes.
- **Asset deletion:** remains blocked by history (existing rule). Artifacts of a deletable asset are purged with it.
- **MobSF side:** the adapter always calls `delete_scan` after the report is retrieved, and on failure or timeout. MobSF must not become a second, unmanaged copy of client binaries. MobSF's working directory lives on a dedicated volume (§11) that can be wiped without data loss.
- **Disk quota:** `MOBILE_ARTIFACT_MAX_TOTAL_BYTES` per deployment (and optionally per project), checked before accepting an upload → 507/409 "storage quota reached".
- Retention period for *current* artifacts: kept until superseded, archived, or the project is archived. Proposed setting: `MOBILE_ARTIFACT_RETENTION_DAYS`, default none, with a documented purge command (`app.cli`).

---

## 6. Artifact security analysis

| Risk | Control |
|---|---|
| Proprietary code, certificates, embedded secrets in binaries | No download endpoint in the MVP. Files `0600` under a non-web-served root. Never in PostgreSQL. Never in logs or audit. Worker mount read-only |
| Unrelated users reading binaries | No per-project membership exists, so the only robust control is **no raw-binary read route**. Metadata (hash, size, label, status) is visible to analysts and admins, as other asset data already is. Viewers: no access |
| Path disclosure | `storage_key` excluded from every response schema. Errors use fixed strings. `safe_detail()` for adapter errors. Filesystem exceptions mapped to "artifact storage error" |
| API key leakage | `register_secret(MOBSF_API_KEY)` when the client is created (as for ZAP). Key passed as a header only, never in a URL. Settings field `repr=False, exclude=True`. A strength validator like `_zap_key_is_strong` |
| MobSF stdout prints the key and default credentials | Restrict `docker logs` access. Set `MOBSF_API_ONLY=1` so the web UI and its default login are not served. Use `MOBSF_API_KEY_FILE` (Docker secret) rather than a plain environment variable where possible |
| Hostile report content (MobSF echoes strings from the app) | Treat the report as untrusted: JSON size cap (10 MiB, response read capped), explicit section allowlist, type checks, length caps, `redact_text` on every string that is kept, and drop the `secrets`, `strings`, `urls`, `emails`, `firebase_urls` and `files` sections entirely |
| Malicious APK/IPA attacking the analyser (decompiler exploits, zip bombs) | MobSF runs isolated: no egress, no DB network, no artifact mount, `cap_drop: ALL`, `no-new-privileges`, memory, CPU and PID limits, non-root image user. Pre-validation rejects bombs, encrypted entries and traversal names before MobSF sees the file |
| Upload denial of service | Streaming size limit, quota, rate limiting by role (analyst/admin only), one current artifact per asset, cleanup of temporary files |

---

## 7. Mobile scan profile assessment (`mobile-static`)

| Property | Value |
|---|---|
| Key / id | `mobile-static` / `7b1d4a0e-0003-4f2a-9c1e-000000000003` |
| Module | `mobile` |
| Adapter | `mobsf-static`, **registered as `PlannedAdapter` (`implemented=False`)** |
| Execution mode | `HTTP_API` |
| Config schema | `MobileScanConfig`: `analysis: Literal["static"]`, `include_third_party_libraries: bool = False`, `max_duration_minutes` 5–480 |
| Enabled | **Yes** (`is_enabled=True`); API reports `adapter_implemented: false` |
| Asset types | `mobile_application` |
| Current behaviour | Job creation succeeds for an approved mobile asset. The worker fails it before any execution with "registered but not implemented" |

**Verdict:** a placeholder. No MobSF code is connected.

Proposed adjustments, in the MobSF phases only:

- Replace the `PlannedAdapter` with `MobsfStaticAdapter(implemented=True)`.
- Add an adapter-level closed config: `max_duration_minutes` 10–120, default 45, and keep `analysis: "static"`.
- `include_third_party_libraries`: MobSF has no confirmed API switch for this. Either implement it as a **parser-side** filter (drop code findings whose paths match well-known library prefixes, documented as heuristic) or remove it in a data migration. Do not let it imply a MobSF capability that does not exist.

---

## 8. Authorization and scope requirements

### 8.1 Already enforced (reused unchanged)

Job creation and worker re-checks require:

- the asset in the project
- an enabled profile supporting the asset type
- an **active, unexpired authorization** with an **approved scope** that *includes* the asset for module `mobile`
- an identical authorization id and approval id at execution time

### 8.2 New mobile-specific rules

- **An upload grants nothing.** Uploading a build does not create, include or approve scope, and does not touch `asset.is_in_scope`. This follows the Day 23 rule that "an imported endpoint is documentation, not an approved target".
- Upload is allowed for an asset that is not yet approved (analysts can prepare). The job still requires approval.
- The job pins `artifact_id`. The worker re-checks artifact ownership and integrity (§5.2).
- The application identifier must match (IPA at upload, APK after analysis).
- Change management: replacing the artifact should **not** invalidate the scope approval (the approved target is the application id). The job record and audit event carry the artifact's SHA-256, so the exact build analysed is auditable.

### 8.3 Roles (global; no per-project membership)

| Action | admin | analyst | viewer |
|---|---|---|---|
| Register/edit/delete mobile asset | ✔ | ✘ | ✘ |
| Upload artifact | ✔ | ✔ | ✘ |
| View artifact metadata | ✔ | ✔ | ✘ |
| Archive/purge artifact | ✔ | ✘ | ✘ |
| Download raw artifact | ✘ (not offered) | ✘ | ✘ |
| Queue `mobile-static` job | ✔ | ✔ | ✘ |
| View findings | ✔ | ✔ | per existing findings rules |

**Known limitation:** project isolation between analysts is not enforceable until per-project membership exists. This affects every module, not just mobile, and should be recorded as an accepted MVP risk.

---

## 9. Finding normalization strategy

### 9.1 Classification of MobSF report sections

Key names are *expected* and must be verified against 4.6.x fixtures.

| Section | Classification | Action |
|---|---|---|
| `manifest_analysis.manifest_findings[]` | Security findings (config) | **Normalise** |
| `code_analysis.findings{rule_id → {files, metadata}}` | Static-analysis findings (pattern matches; can be false positives) | **Normalise**, confidence `tentative` |
| `network_security.network_findings[]` | Security findings (network security config / ATS) | **Normalise** |
| `certificate_analysis.certificate_findings[]` | Security findings (signing) | **Normalise** |
| `binary_analysis` / `macho_analysis` | Hardening observations (PIE, NX, stack canary…) | Normalise **only** non-secure items, `low`/`info` |
| `permissions` | Application metadata | Run metadata (counts of dangerous permissions only), **not** findings |
| `trackers` | Informational observation | Run metadata (count) |
| `app_name`, `package_name`, `version_*`, SDK levels, `security_score` | Metadata | Run metadata (flat scalars, bounded) |
| `secrets`, `strings`, `urls`, `domains`, `emails`, `firebase_urls`, `files` | Sensitive or bulk content | **Dropped before `RawOutput`**. At most, one aggregate finding "N potential hard-coded secrets reported by MobSF; review in a controlled environment", **with no values** |
| `appsec` / scorecard | Derived summary that duplicates the above | Not ingested (avoids double counting) |
| Items labelled `secure` / `good` | Positive observations | **Skipped**, not stored as findings |

### 9.2 Field mapping

| NormalizedFinding | Source |
|---|---|
| `title` | `title` / `metadata.description` first line / rule name (≤ 300) |
| `description` | Description text, redacted (≤ 20,000) |
| `severity` | `map_severity("mobsf-static", label)`; table extended after verification (e.g. `hotspot` → `low` or `informational`; `suppressed` → skip) |
| `scanner_severity` | Raw label |
| `confidence` | `tentative` for code patterns; `firm` for manifest, certificate and network config facts |
| `asset_id` | The job's asset (the affected application) |
| `location` | Manifest: `AndroidManifest.xml` + component name. Code: first affected file path (relative, ≤ 500). Certificate: `signing-certificate` |
| `scanner_finding_id` | Rule id (`android_insecure_random`, manifest rule key…) |
| `identity_extra` | Component name for manifest findings; `None` otherwise |
| `cwe_id` | Parse `CWE-\d+` from MobSF's `cwe` string, otherwise `None` |
| `cvss` | **Not set.** MobSF gives a bare number with no CVSS version or vector, and the schema forbids inventing one. Keep the number in occurrence metadata if useful |
| `references` | `metadata.ref` if http(s) |
| `remediation` | Not provided by MobSF in a reliable field. Leave `None` or use a short per-section generic note (as `openapi-checks` does) |
| `evidence` | One `excerpt`: "files: a.java (lines 12,40), b.java (…) +N more", redacted, ≤ 2,000 |
| package / bundle id | Run metadata `package_name` / `bundle_id` and the identity check (§5.3) |
| `scanner` | `mobsf-static` |

**Granularity:** one finding **per rule** (not per file), with the affected files summarised in the excerpt. This keeps fingerprints stable across builds and stays under the 500-finding cap. Truncation is counted in run metadata (`findings_truncated`).

---

## 10. Frontend implementation proposal (smallest reusable)

Existing building blocks:

- `ScannerAssessmentPage` (descriptor-driven, `utils/assessment.ts`)
- `ScannerPicker`, `ScannerCapabilityPanel`, `AssessmentConfirmation`, `AssessmentResults`
- `JobDetailDrawer`
- `NetworkAuthorizationReview`
- the `SpecificationSection` / `SpecificationImportDrawer` / `SpecificationStatusNote` pattern (per-asset artifact plus status note)
- `Drawer`, `ConfirmDialog`, `FormField`, `States`, `SeverityBadge`, `Table`
- `PlaceholderPage` currently renders `mobile-security` ("MobSF planned")

**No upload component exists.** `services/api.ts` `request()` always sends JSON.

Proposal:

1. **Route `mobile-security`** to `ScannerAssessmentPage` with a new `mobsf` descriptor: module `mobile`, `profileKey: "mobile-static"`, asset types `["mobile_application"]`, behaviour, restrictions, warnings, `summaryKeys` matching the adapter's run metadata. This covers steps 1, 5, 6, 7, 8 and 9 (asset selection, authorization review, profile, confirmation, job monitoring, findings link).
2. **`components/mobile/ArtifactSection.tsx`**, modelled on `SpecificationSection`: shows the current artifact (label, kind, size, SHA-256 short form, uploaded by and at, version) and history, plus an **Upload build** button (analyst/admin) that opens `ArtifactUploadDrawer`. `ArtifactStatusNote` blocks submission when no current artifact exists (added to `submissionBlockers`).
3. **`ArtifactUploadDrawer.tsx`**: a file input with `accept=".apk"` or `".ipa"` chosen from the asset's platform. Client-side checks (extension, size limit, non-empty) are for usability only; the server is authoritative. It shows server validation errors verbatim (they are fixed strings). Upload state: idle, uploading, validated or rejected. Upload progress via `XMLHttpRequest.upload.onprogress` is optional; a spinner is enough for the MVP.
4. **`services/mobileArtifacts.ts`** plus a small `requestMultipart()` in `api.ts` that sends `FormData` with the bearer token and **does not** set `Content-Type` (the browser sets the boundary). Same timeout and error typing as `request()`.
5. **Report summary:** `AssessmentResults` already renders `summaryKeys` from the `execution.completed` audit metadata: package, version, SDK levels, dangerous-permission count, tracker count, security score, findings by section. No raw report viewer.
6. Tests mirror the existing `*.test.ts` style: descriptor, blockers, multipart service and validation helpers.

---

## 11. Docker and infrastructure requirements

Proposed for Phase A. **Not applied.**

```yaml
mobsf:
  image: opensecurity/mobile-security-framework-mobsf:v4.6.4@sha256:<pinned>
  profiles: ["mobsf"]               # opt-in, like zap
  environment:
    MOBSF_API_ONLY: "1"
    MOBSF_API_KEY_FILE: /run/secrets/mobsf_api_key   # or MOBSF_API_KEY from .env
    MOBSF_ASYNC_ANALYSIS: "0"       # synchronous scan call; worker owns timeout
    MOBSF_DOMAIN_MALWARE_SCAN: "0"  # default is 1 and needs internet
    MOBSF_VT_ENABLED: "0"
    MOBSF_VT_UPLOAD: "0"
  volumes:
    - vapt360_mobsf_home:/home/mobsf/.MobSF   # MobSF DB + uploads; wipeable (path to be verified)
  cap_drop: [ALL]
  security_opt: [no-new-privileges:true]
  mem_limit: ${MOBSF_MEMORY_LIMIT:-4g}
  cpus: ${MOBSF_CPU_LIMIT:-2.0}
  pids_limit: 512
  networks: [mobsf_control]         # ONLY this network; no ports published
networks:
  mobsf_control: { name: vapt360_mobsf_control, internal: true }
```

- **Worker:** joins `mobsf_control`. Gets `MOBSF_API_URL=http://mobsf:8000`, the key, and a **read-only** bind mount of `ARTIFACT_STORAGE_DIR`. Its 256 MB `/tmp` tmpfs is not used for artifacts; it streams from the mount.
- **MobSF is not on** `db`, `zap_control`, `egress_control` or `scanner_egress`: it has **no route to the internet, the database, ZAP or the proxy**. No new external route. No published port.
- **`read_only`:** MobSF writes to its home directory, so either the container stays writable with only the named volume, or a full tmpfs and volume layout has to be validated in Phase A. Treat the attempt as best effort and document the outcome.
- **Health check:** an authenticated call to a cheap endpoint (for example `GET /api/v1/scans?page=1&page_size=1` with the key read from the secret file) from inside the container.
- **API (host-run in development):** gets `ARTIFACT_STORAGE_DIR` and the upload limits. It does **not** need the MobSF key; only the worker talks to MobSF.
- **Configuration timing (no secrets in chat):** in Phase A, the operator generates the key locally (`python -c "import secrets; print(secrets.token_hex(32))"`) and sets it in the root `.env` (`MOBSF_API_KEY=`), or preferably writes it to a Docker secret file referenced by `MOBSF_API_KEY_FILE`. Compose passes the same value to `mobsf` and `worker`. Unset means the adapter reports `adapter_unavailable` (fail closed). `.env.example` gets an empty placeholder entry only.

---

## 12. Dependency and cost analysis

| Item | Requirement | Cost |
|---|---|---|
| MobSF | v4.6.x Docker image, GPL-3.0, self-hosted | Free |
| Image size | Large (JDK, jadx, apktool, Python tooling), several GB; first pull is slow | Disk only |
| Resources | Plan for 2 vCPU / 4 GB RAM for MobSF while analysing (jadx decompilation is memory-heavy; large apps may need 6–8 GB). Disk: MobSF home sized to roughly 3–5× the largest APK plus decompiled sources, wiped by `delete_scan`; artifact store sized to the quota | Host capacity |
| Backend Python | **`python-multipart`** (API only, required for FastAPI file upload). No new worker dependency (stdlib `urllib`, `zipfile`, `plistlib`) | Free |
| Frontend | None (native `FormData` / `fetch`) | Free |
| API key | Locally generated shared secret; not an external credential | Free |
| Paid services | **None.** VirusTotal and AppMonsta stay disabled | n/a |

---

## 13. Testing strategy (to be implemented; not run during reconnaissance)

### Backend (pytest, no live MobSF; fake MobSF client injected as `ZapClient` fakes are today)

- **Upload:**
  - valid APK (tiny fixture zip with `AndroidManifest.xml` and `classes.dex` built in-test)
  - invalid APK (no manifest, no dex, wrong magic, text file renamed `.apk`)
  - valid IPA with matching `CFBundleIdentifier`; IPA with a mismatched identifier; IPA without `Payload/*.app/Info.plist`
  - platform/extension mismatch; xapk/aab/zip rejected
  - size limit (header and streamed); quota
  - malformed or truncated zip; encrypted entry; traversal entry names
  - zip-bomb ratio and total-size limits, generated as highly compressible members
  - duplicate SHA-256 → 409
  - temporary file removed on every failure path
- **Isolation:**
  - storage key absent from responses
  - project A's path cannot reach project B's artifact
  - viewer gets 403; analyst can upload; only admin can archive
  - no download route exists
  - audit events carry no path, name or key
- **Jobs:**
  - mobile job without a current artifact → 409
  - job pins `artifact_id`
  - worker fails when the artifact was superseded, archived, purged or tampered with (hash mismatch)
  - authorization denial, expiry or mismatch (existing patterns)
  - upload never changes scope or `is_in_scope`
- **Adapter:**
  - unconfigured → `adapter_unavailable`
  - 401 → key rejected (key redacted)
  - unreachable → `adapter_unavailable`
  - 400 unsupported → `unsupported_target`
  - 500 / invalid JSON / oversized response
  - timeout during `scan` → `timed_out` and `delete_scan` attempted
  - `delete_scan` returning `{deleted: "…not found"}` handled
  - unsupported version
  - package-name mismatch → failed, no findings
- **Parser (fixtures captured once from the pinned MobSF with a controlled test APK, redacted and committed):**
  - section allowlist; `secure`/`good` skipped; unknown label → `invalid_output`
  - CWE extraction; per-rule aggregation; 500 cap
  - excerpt redaction and length
  - `secrets` / `urls` / `emails` never present in `RawOutput` or occurrences
  - fingerprint stability across two builds

### Frontend (node test runner, as existing `*.test.ts`)

- descriptor correctness; submission blockers (no artifact, not approved, viewer)
- multipart service (FormData, bearer, no manual Content-Type)
- client validation messages; loading and error states
- role gating of the upload button; findings link and summary-keys rendering

### Integration (manual, opt-in, lab only; Phase F)

- `docker compose --profile mobsf --profile worker up` with a **self-built** test APK (no third-party apps)
- connectivity and health check; one end-to-end job
- report retrieval, ingestion, audit trail
- `delete_scan` confirmed
- MobSF confirmed to have no egress (an outbound request from inside the container fails)

---

## 14. Implementation phases (adjusted order)

Storage and job binding come **before** the adapter, because the adapter cannot be tested end to end without a pinned artifact, and the security-critical code is the upload path.

| Phase | Content | Migrations | Docker | Main risk addressed |
|---|---|---|---|---|
| **A. MobSF service and API client** | Compose `mobsf` service (opt-in profile, internal network, limits, egress-off settings); settings `MOBSF_API_URL`, `MOBSF_API_KEY` (validated, redacted), `MOBSF_API_TIMEOUT_SECONDS`; `scanners/mobile/mobsf_client.py` (stdlib, endpoint allowlist: upload, scan, report_json, delete_scan, scans; bounded responses; typed errors); **capture and redact report fixtures** from a controlled APK; verify §4.3 open points | none | new service and network; worker joins `mobsf_control` | Unverified API assumptions |
| **B. Secure artifact upload and storage** | `python-multipart`; `ARTIFACT_STORAGE_DIR` and limits; `mobile_artifacts` model and service (streaming, validation pipeline, atomic store, purge); routes `POST/GET /assets/{id}/mobile-artifacts`, `GET …/{artifact_id}`, `POST …/{artifact_id}/archive`; audit events; temp sweep | `mobile_artifacts` table | API bind mount; worker read-only mount | File-handling vulnerabilities |
| **C. Adapter and job lifecycle** | `scan_jobs.artifact_id`; job-service pinning for module `mobile`; worker artifact re-check; `MobsfStaticAdapter` (stream upload, sync scan with deadline, report, reduce, delete); version gate; identifier check; replace `PlannedAdapter`; update `test_worker`/`test_scan_jobs` expectations (`mobile-static: True`) | `scan_jobs.artifact_id` column | none | Artifact swaps between queue and run; timeouts |
| **D. Parsing and ingestion** | `mobsf_results.py` (section allowlist, per-rule aggregation, severity table extension, CWE parse, redaction, metadata summary); `include_third_party_libraries` decision | possibly a data migration for the profile config | none | Ingesting sensitive or noisy data |
| **E. Frontend** | `mobsf` descriptor; route `mobile-security`; `ArtifactSection` / `ArtifactUploadDrawer` / `ArtifactStatusNote`; `requestMultipart`; `services/mobileArtifacts.ts` | none | none | Usability |
| **F. Testing, security review, docs** | Full suites; opt-in lab integration run; `backend/README.md` sections (Mobile artifacts, MobSF); implementation report; security review of the upload path | none | none | Regression |

Nmap, ZAP, Nuclei and OpenAPI code stays untouched. The only shared files touched are the registry line for `mobsf-static`, the `mobsf-static` entry of the severity table, `scan_jobs` (one nullable column), the job service (mobile-only branch), the worker re-check (mobile-only branch), settings, Compose, and the two test expectations that currently assert the adapter is unimplemented.

### Summary: existing vs missing

| | Existing | Missing |
|---|---|---|
| Backend | Asset type, profile, planned adapter, severity table, scope gating, worker pipeline, redaction, HTTP-API adapter pattern | MobSF client, adapter, parser, artifact model, service and routes, upload validation, storage settings, job-to-artifact binding |
| Frontend | Assessment page framework, drawers, job drawer, findings page, asset form | Mobile descriptor and route, artifact section and upload drawer, multipart request helper |
| Database | `assets`, `scan_jobs`, `scan_profiles` (seeded) | `mobile_artifacts`, `scan_jobs.artifact_id` |
| Docker | Internal-network pattern, worker hardening | `mobsf` service, `mobsf_control` network, MobSF home volume, artifact bind mount |
| External | none | MobSF image (pinned), locally generated API key |

---

## 15. Known limitations and blockers

**Blockers (must be resolved during implementation, not before):**

1. **No artifact storage.** Phase B is a hard prerequisite for any MobSF job.
2. **No job-to-artifact binding.** A schema change is required (Phase C).
3. **Report schema and severity vocabulary for 4.6.x are unverified.** Phase A must capture fixtures; an unknown label currently fails a whole job.
4. **`MOBSF_DOMAIN_MALWARE_SCAN` defaults to enabled and needs internet.** It must be disabled, and offline behaviour of other lookups (Play Store) verified, or every scan may stall on network timeouts.

**Accepted limitations (MVP):**

- No per-project membership: isolation of binary content relies on not offering a download route. This applies platform-wide.
- APK package id is verified **after** analysis (via MobSF), not at upload. IPA is verified at upload.
- APK signature validity is not checked by the platform (MobSF reports certificate findings).
- Only `.apk` and `.ipa`; no xapk, apks, aab or source zips.
- Running jobs cannot be cancelled, and MobSF analysis cannot be aborted mid-run. Timeouts are the only stop.
- Synchronous MobSF mode means one analysis per worker slot (`worker_max_concurrency` = 1 by default), which is adequate for an internal MVP.
- Static code findings are pattern matches. They are stored with `tentative` confidence and need analyst triage.
- No dynamic analysis, emulators, device farms, iOS instrumentation, hooking, advanced reverse engineering or exploitation. All are out of scope by design.
- MobSF prints its API key to container logs at startup, so log access must be restricted operationally.

---

## Recommendation

**MobSF static analysis can be integrated safely on the current architecture.** The scanner contract, worker lease and re-check model, typed errors, redaction, ingestion limits and internal-network pattern already established for ZAP all transfer directly. The integration should follow the adjusted order: **(A) verify MobSF on an internal, no-egress network and capture fixtures; (B) build secure artifact storage; (C) bind jobs to an exact artifact; (D) parse conservatively; (E) frontend; (F) review and document.** It should not proceed past Phase A until the report schema and severity vocabulary of the pinned MobSF version are confirmed. It must not ship any route that returns raw binaries while project-level access control remains role-based.
