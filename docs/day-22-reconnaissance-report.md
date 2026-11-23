# Day 22 — Phase 1: OWASP ZAP and Nuclei reconnaissance (read-only)

Date: 12 November 2026. Nothing was modified, staged, committed or pushed; no
migration, no database write, no worker, no scanner, no live scan. Only
`git` read commands and file reads were executed. Every claim cites the file
it was read from.

## 1. Git baseline

| Item | Value |
|---|---|
| Branch | `main` |
| HEAD | `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e` (Days 11–20 milestone, pushed) |
| Remote | `origin` = `https://github.com/Aarzoo0906/SecureRoot-VAPT360.git` |
| Modified (Day 21, uncommitted, preserved) | `frontend/src/App.tsx`, `frontend/src/components/scans/ScanJobForm.tsx`, `frontend/src/pages/PlaceholderPage.tsx`, `frontend/src/pages/ScanJobs.tsx` |
| Untracked (Day 21, preserved) | `docs/day-21-reconnaissance-report.md`, `docs/day-21-implementation-report.md`, `frontend/src/components/network/` (6 files), `frontend/src/components/scans/JobDetailDrawer.tsx`, `frontend/src/pages/NetworkAssessment.tsx`, `frontend/src/services/auditEvents.ts` (+test), `frontend/src/utils/network.ts` (+test), `frontend/src/utils/exclusive.ts` (+test) |

Day 21 conventions (read from both Day 21 reports and the code): page per
module key, pure helpers in `utils/<module>.ts`, services only for confirmed
endpoints, backend decision via `GET /assets/{id}/authorization-status`,
shared `JobDetailDrawer` with an `extra` slot, `runExclusive` submit guard,
verbatim limitation/warning strings, admin-only audit reads gated in the UI.

## 2. OWASP ZAP — architecture (`backend/app/scanners/web/`)

```
worker ──HTTP JSON (X-ZAP-API-Key)──► vapt360-zap (ghcr.io/zaproxy/zaproxy:stable, 2.17.0)
   │                                       │ all outbound via egress-proxy:3128 (Squid default-deny)
   zap_client.py  (allowlisted components)  └──► target origin only (context + subtreeOnly)
   zap_baseline.py (adapter)                           ▲
   zap_results.py  (alerts → NormalizedFinding)        │ ZAP never reaches PostgreSQL; no published port
```

| Component | File | Role |
|---|---|---|
| Adapter | `zap_baseline.py` — `ZapBaselineAdapter`, `scanner_id="zap-baseline"`, module `web`, asset types `{web_application}`, `execution_mode=http_api`, `implemented=True`, `version_constraint=">=2.14"` | context → spider → wait for passive scan → read alerts → cleanup |
| Config | `ZapBaselineConfig` (closed, `extra="forbid"`): `max_duration_minutes` 5–60 (default 20), `mode` = `"passive"` only, `max_depth` 1–5 (3), `follow_redirects` bool (informational), `spider_max_minutes` 1–10 (2), `spider_max_children` 1–50 (10), `max_alerts` 1–2000 (500) | seeded `web-passive` config validates unchanged |
| Client | `zap_client.py` — stdlib `urllib`, `X-ZAP-API-Key` header, hard timeout (`zap_api_timeout_seconds` 5–300, default 30), 10 MiB response cap; `_ALLOWED_COMPONENTS = {core, context, spider, pscan, alert}`; `_FORBIDDEN_COMPONENTS = {ascan, script, break, replacer, users, forcedUser, authentication}` refused before any request; API key registered with the redaction layer at construction | an active scan is unreachable by construction |
| Parser | `zap_results.py` — `parse_zap_results(content, asset_id, job_id, max_alerts)` | alerts → findings + `ParseStats` |
| Severity | `severity.py`: `zap-baseline` risk `3/2/1/0` (High/Medium/Low/Informational) + common labels → platform severity; `severity_source` recorded | |
| Container | `docker-compose.yml` `zap` service (profile `zap`): `-daemon -silent`, API key required (`api.disablekey=false`, empty key → random unusable key), `spider.maxDuration=10`, `spider.maxDepth=5`, `ajaxSpider.maxDuration=0`, `network.connection.httpProxy` → `egress-proxy:3128`; `read_only`, `cap_drop ALL`, `no-new-privileges`, 512 pids, 1.5 GiB/1.5 CPU; networks `zap_control` (internal) + `egress_control` (internal) | verified 4–5 Nov 2026 per README 1175–1220 |

### 2a. What a ZAP run actually does (`zap_baseline.py:136–189`)

1. `core/view/version` → refuses `< 2.14` (`UnsupportedScannerVersion`).
2. `context/action/newContext` `vapt360-<job_id>`; `includeInContext` with regex `^<origin>(/.*)?$` — **crawl confined to the approved origin**.
3. `pscan/action/setEnabled true`; spider options `maxDepth`, `maxChildren`, `maxDuration` from the closed config.
4. **Spidering: yes** — `spider/action/scan` with `subtreeOnly=true`; polled until 100 % or the deadline (then `spider/action/stop`, `ExecutionTimeout`).
5. **Passive scanning: yes** — waits until `pscan/view/recordsToScan == 0` (deadline → `ExecutionTimeout`).
6. **Active scanning: no** — `ascan` is in `_FORBIDDEN_COMPONENTS`; no code path calls it. No AJAX spider, no authentication, no scripts, no forced user.
7. **Alert collection: yes** — `alert/view/alerts?baseurl=<origin>&start=0&count=max_alerts+1` → one JSON document `{zap_version, target_origin, alerts}`.
8. **Cleanup: yes, best effort** — `alert/action/deleteAlerts baseurl=<origin>` and `context/action/removeContext` in a `finally`; failures never mask the outcome.
9. Deadline = `request.timeout_seconds` (= `max_duration_minutes*60`, ≤ 60 min) measured from execution start; poll interval 2 s.

### 2b. Alert normalisation (`zap_results.py`)

* Each alert needs `pluginId` and `alert`/`name`, else `InvalidScannerOutput`.
* Severity from `risk`/`riskcode` through `map_severity("zap-baseline", …)`; `scanner_severity` keeps the raw label.
* Confidence: `False Positive`/`0` → **dropped** (`dropped_false_positive`); low/medium → `tentative`; high → `firm`; user confirmed → `confirmed`; unknown label → `InvalidScannerOutput`.
* **Origin filter:** alert `url` must have exactly the target origin, otherwise `dropped_out_of_scope` — scanner output is data, not authorization.
* Duplicates by `(pluginId, url[:500], param)` → `dropped_duplicate`; hard cap `MAX_ALERTS_HARD = 2000`, `alerts_truncated` flag.
* `cweid` → `CWE-n`; references ≤ 20; description ≤ 20 000 chars; `location = url[:500]`.
* Evidence: `param`, `evidence`, `otherinfo` joined, **passed through `redact_text`**, cut to 1 500 chars, stored as one `EvidenceReference(kind="excerpt", reference="zap/<job>/<i>")`.
* Run metadata added to the job's audit (`run_metadata`): `zap_version`, `spider_percent`, `urls_found`, `alerts_returned`, `alerts_total`, `alerts_kept`, `dropped_out_of_scope`, `dropped_false_positive`, `dropped_duplicate`, `alerts_truncated`.

### 2c. Persistence
Findings are persisted by the Day 14 ingestion (`finding_service.ingest_result`) exactly like Nmap's; the README line "Findings are not persisted yet" (1227) predates Day 14. No additional web-specific table exists; the run metadata above lives only in the `execution.completed` audit event (admin-only route).

### 2d. Target restrictions
`check_target`: must be a valid `web_application` URL (`_http_url`), port 1–65535; unless `ZAP_ALLOW_PRIVATE_TARGETS=true`, non-global IPs (incl. CGNAT, multicast, IPv4-mapped) and internal/single-label hostnames (`localhost`, `.local`, `.internal`, `.lan`, `.home`, `.arpa`, `.corp`, `.intranet`) are refused with `UnsupportedTarget`. Checked at the worker (`adapter.run`), not at queue time. The Squid policy (`infra/egress-proxy/squid.conf`) additionally denies RFC 1918, loopback, link-local, CGNAT, documentation ranges, multicast, IPv6 ULA/link-local and the same internal name suffixes, allows only ports 80/443 and `CONNECT` to 443.

## 3. Nuclei — architecture (`backend/app/scanners/api/`)

```
worker ──ProcessRunner (allowlisted /usr/local/bin/nuclei v3.11.1, shell=False)──► nuclei
   nuclei.py          fixed-shape argv, -proxy egress-proxy:3128 mandatory, -t <7 vendored files subset>
   nuclei_results.py  JSONL → NormalizedFinding (origin-checked, redacted, no raw request/response)
   /opt/nuclei-templates  read-only, sha256sum -c MANIFEST.sha256 at image build
```

| Item | Actual value |
|---|---|
| Adapter | `NucleiAdapter`, `scanner_id="nuclei-api"`, module **`api`**, asset types **`{api}` only**, subprocess, `implemented=True`, `version_constraint=">=3.0"` |
| Nuclei version | `3.11.1`, pinned in `backend/Dockerfile.worker` with SHA-256 check of the release zip |
| Templates release | nuclei-templates `v10.5.1`, byte-exact, `MANIFEST.sha256` (7 lines), `LICENSE.nuclei-templates.md` (MIT) |
| Approved (selectable) templates | **3** — `TEMPLATE_ALLOWLIST["baseline-headers"]`: `http/misconfiguration/http-missing-security-headers.yaml` (1 GET), `http/technologies/tech-detect.yaml` (1 GET), `http/miscellaneous/options-method.yaml` (1 OPTIONS) |
| Vendored but **disabled** | **4** — `DISABLED_TEMPLATE_SETS["tls-baseline"]`: `ssl/tls-version.yaml`, `ssl/expired-ssl.yaml`, `ssl/self-signed-ssl.yaml`, `ssl/weak-cipher-suites.yaml`. Reason in code: Nuclei's `ssl` protocol dials directly and **ignores `-proxy`**; the worker has no direct route, so they would always return nothing. Not selectable through any config value. |
| Categories | http/misconfiguration, http/technologies, http/miscellaneous (enabled); ssl (disabled) |
| Config (`NucleiScanConfig`, closed) | `max_duration_minutes` 5–60 (default 10; run additionally capped at `NUCLEI_MAX_RUNTIME_SECONDS = 900`), `mode` = `"passive"` only, `spec_source` ∈ {`asset_attribute`, `none`} (informational; never a path/URL), `template_set` = `"baseline-headers"` only, `max_requests_per_second` 1–5 (default 2), `request_timeout_seconds` 1–10 (5), `max_findings` 1–500 (100) |
| Argv (`build_arguments`) | `-silent -jsonl -omit-raw -duc -nc -no-stdin -no-interactsh -disable-unsigned-templates -retries 0 -c 1 -bulk-size 1 -rate-limit <n> -timeout <s> -proxy http://egress-proxy:3128 -t <abs path>×3 -u <url>`; `FORBIDDEN_FLAGS` (tags/ids/workflows/fuzz/dast/headless/interactsh/update/headers/vars/secret files/etc.) asserted absent; `validate_arguments` token rules |
| Proxy | **fail-closed**: `prepare()` raises `AdapterUnavailable` when `SCANNER_EGRESS_PROXY_URL` is unset; `-proxy` always emitted; `-restrict-local-network-access` deliberately not used (it would blank out requests to a proxy on a private address) |
| Target | `approved_target_url`: asset type must be `api`, valid http(s) URL, port range, `reject_private_host` unless `SCANNER_ALLOW_PRIVATE_TARGETS` (same policy as ZAP); checked at worker time |
| Timeout | `min(max_duration_minutes*60, 900)` and the runner's own cap; process terminated with grace on expiry → `ExecutionTimeout` |
| Output parsing (`nuclei_results.py`) | JSONL ≤ 10 MiB, line ≤ 256 KiB, ≤ 5 000 lines examined, ≤ 500 findings hard; malformed lines skipped and counted (`skipped_invalid`), all-invalid output rejected; `matched-at` must share the exact origin (HTTP) or host:port (TLS) else `dropped_out_of_scope`; duplicates by `(template-id, matcher-name, location)`; severity via `map_severity("nuclei-api", info.severity)` (`unknown` → informational); CVSS/CVE/CWE from `classification` (≤10 CVEs, ≤10 references) |
| Evidence / redaction | **never read**: `request`, `response`, `curl-command`, `extracted-results`; excerpt = template id + matcher name + protocol type, through `redact_text`, ≤ 2 048 chars |
| Run metadata | `nuclei_version`, `templates_release`, `template_set`, `via_egress_proxy: true`, parse stats (`records_valid`, `skipped_invalid`, `dropped_out_of_scope`, `dropped_duplicate`, `results_truncated`, `by_severity`), `target_response_observed` (zero records = "nothing observed", **not** "clean") |
| Status | README 1334: "Integration complete and tested with a fake process. **No live scan has been run**." |

## 4. Scan profile compatibility (seed in `alembic/versions/2026_11_02_1423-7de083dd1c5c_…py`; no later profile migration exists)

| Profile key / id | Module | Adapter | `supported_asset_types` (adapter ∩ module, computed server-side) | Seeded config | Effective config after adapter validation | Enabled |
|---|---|---|---|---|---|---|
| `web-passive` / `7b1d4a0e-0001-…0001` "Web application - passive baseline" | `web` | `zap-baseline` | **`web_application` only** | `{max_duration_minutes: 60, mode: passive, max_depth: 3, follow_redirects: true}` | + `spider_max_minutes: 2, spider_max_children: 10, max_alerts: 500` | yes |
| `api-passive` / `7b1d4a0e-0002-…0002` "API - passive template checks" | `api` | `nuclei-api` | **`api` only** | `{max_duration_minutes: 60, mode: passive, spec_source: asset_attribute, max_requests_per_second: 5}` | + `template_set: baseline-headers, request_timeout_seconds: 5, max_findings: 100`; runtime capped at 15 min regardless of the 60 | yes |

The two scanners are **not interchangeable**: ZAP takes `web_application`
assets (module `web`), Nuclei takes `api` assets (module `api`). A web
application cannot be assessed with Nuclei through the API and an API asset
cannot be assessed with ZAP (`assert_profile_usable` → 422). Overrides may
only set the closed-schema fields (e.g. `max_depth`, `max_alerts`,
`max_requests_per_second`); anything else → 422. The Day 20 frontend never
sends overrides.

## 5. Backend API contract table (routes read in `backend/app/api/routes/*.py`)

All require a bearer JWT. Roles are global (`require_admin`, `require_analyst_or_admin`, `get_current_user`).

| Method / path | Roles | Request | Response | Errors | Pagination | Side effects |
|---|---|---|---|---|---|---|
| `GET /api/v1/scan-profiles?module=&include_disabled=` | analyst, admin | query | `ScanProfileResponse[]` (`id, key, name, description, module, scanner_adapter, adapter_implemented, supported_asset_types[], config{}, is_enabled, created_at, updated_at`) | 401 403 409 | none | read |
| `GET /api/v1/scan-profiles/{id}` | analyst, admin | — | `ScanProfileResponse` | 401 403 404 409 | — | read |
| `POST /api/v1/projects/{project_id}/scan-jobs` | analyst, admin | `{asset_id, profile_id, config_overrides?}` | 201 `ScanJobResponse` (`id, project_id, asset_id, profile_id, module, scanner, status, config{}, requested_by_id, authorization_id, scope_approval_id, queue_reference, worker_id, queued_at, started_at, finished_at, cancelled_at, cancelled_by_id, error_message, created_at, updated_at`) | 401 403 404 409 (`Scan not authorized (<reason>): …`, profile disabled, record conflict) 422 (foreign asset, unsupported type, invalid override) 503 | — | **creates job + `scan_job.queued` audit** |
| `GET /api/v1/projects/{project_id}/scan-jobs?status=&limit=&offset=` | analyst, admin | query | `ScanJobResponse[]` (no total, no module filter) | 401 403 404 | limit 1–200, offset | read |
| `GET /api/v1/scan-jobs/{id}` | analyst, admin | — | `ScanJobResponse` | 401 403 404 | — | read |
| `POST /api/v1/scan-jobs/{id}/cancel` | analyst (own), admin | `{reason?}` | `ScanJobResponse` | 401 403 404 409 | — | **mutates + audit** |
| `GET /api/v1/assets/{asset_id}/authorization-status?module=` | analyst, admin | query | `AssetAuthorizationStatus` (`approved, reason, detail, authorization_id/reference, approval_id/version, approved_by_id, approved_at, evaluated_at, evaluations[]`) | 401 403 404 | — | read |
| `GET /api/v1/findings?project_id=&asset_id=&severity=&status=&scanner=&search=&sort=&order=&limit=&offset=` | any authenticated | query (`severity`/`status` repeatable) | `FindingPage{items: FindingSummaryItem[], total, limit, offset}` | 401 404 (project) | yes | read |
| `GET /api/v1/findings/summary?project_id=` | any authenticated | query | `FindingSummaryCounts` | 401 404 | — | read |
| `GET /api/v1/findings/{id}` | any authenticated | — | `FindingDetailResponse` (+ `description, remediation, references[], cvss_version, cvss_vector, fingerprint, first/last_scan_job_id, evidence_excerpt, evidence_sha256, correlated_count`) | 401 404 | — | read |
| `GET /api/v1/findings/{id}/occurrences?limit=&offset=` | any authenticated | query | `OccurrencePage{items[{id, scan_job_id, seen_at, scanner_version, severity, raw_reference, evidence_excerpt, evidence_sha256, metadata}], total, limit, offset}` | 401 404 | yes | read |
| `GET /api/v1/findings/{id}/history` | any authenticated | — | `FindingStatusChangeResponse[]` | 401 404 | — | read |
| `PATCH /api/v1/findings/{id}/status` | analyst, admin | `{status, reason?, risk_accepted_until?}` | `FindingDetailResponse` | 401 403 404 409 422 | — | **mutates** |
| `GET /api/v1/audit-events?project_id=&scan_job_id=&event_type=&limit=&offset=` | **admin only** | query | `AuditEventResponse[]` | 401 403 | limit 1–500 | read |

**Finding filters available:** project, asset, severity (list), status (list), scanner, search, sort/order. **Not available:** `scan_job_id` (only `first/last_scan_job_id` on the detail and `scan_job_id` per occurrence). No scanner-specific endpoints exist for ZAP or Nuclei; no run-metadata endpoint outside the admin audit log.

## 6. Finding normalisation (common model)

Both adapters emit `NormalizedFinding` (`app/scanners/schemas.py`) → `app/scanners/identity.py` fingerprints (scanner + rule + asset + location) → `finding_service.ingest_result` upserts `findings` and appends `finding_occurrences` (Day 14). Differences the UI should state:

| | ZAP (`zap-baseline`) | Nuclei (`nuclei-api`) |
|---|---|---|
| Rule id | `pluginId` | `template-id` |
| Severity source | ZAP risk 0–3 → informational…high | template `info.severity` (incl. `unknown` → informational) |
| Confidence | from ZAP confidence; false positives dropped | not provided by Nuclei; parser default |
| Location | alert URL (≤500) | normalised `matched-at` (origin + path; query dropped) |
| Evidence excerpt | param / evidence / otherinfo, redacted, ≤1 500 | template id + matcher + type, redacted, ≤2 048; no request/response ever |
| Scope filter | exact origin of alert URL | exact origin (HTTP) or host:port (TLS) |
| Max per run | `max_alerts` (≤2 000) | `max_findings` (≤500) |

## 7. Frontend architecture (current)

| Piece | State |
|---|---|
| Page keys | `web-security` and `api-security` exist in `PageKey` and the sidebar; both still placeholders (`PlaceholderPage.tsx:11–12`) |
| Reusable from Day 21 | `JobDetailDrawer` (+`extra`), `runExclusive`, the step layout of `NetworkAssessment.tsx`, `NetworkAuthorizationReview` (module-agnostic apart from the "module: network" label — can be generalised with a `module` prop), `NetworkAssessmentConfirmation` (config rows are Nmap-specific via `describeNmapConfig` — needs a describer per scanner), `NetworkExecutionSummary` (counters are Nmap-specific), `NetworkResultsNotice` (limitation text is Nmap-specific) |
| Reusable from Day 20 | `ScanJobForm` (generic wizard; already offers `web-passive` for `web_application` and `api-passive` for `api` assets), `services/scanJobs.ts`, `services/scanProfiles.ts`, `utils/scans.ts` (`profilesForAsset`, `configSummary`, `scanJobErrorMessage`, `moduleLabel`) |
| Findings | `pages/Findings.tsx` already shows detail, occurrences (per scan job), history, status changes; `scannerLabel` maps `zap-baseline` → "OWASP ZAP", `nuclei-api` → "Nuclei"; **no asset filter in the UI** (service supports `asset_id`) |
| Services | `assets.ts` (`web_application`, `api` in `AssetType`; `getAssetAuthorizationStatus`), `findings.ts` (`listFindings` with `asset_id`/`scanner`), `auditEvents.ts` (admin) |
| Contexts / kit | `ProjectProvider`, `AuthProvider`, `useToast`, `Table`, `Drawer`, `ConfirmDialog`, `StatusBadge`, `SeverityBadge`, `FormField`, `Pagination`, `useResource` |

## 8. Web/API assessment workflow — step status

| Step | ZAP (web_application) | Nuclei (api) | Status |
|---|---|---|---|
| 1 Select project | `useProject` | same | supported |
| 2 Select authorised asset | project assets filtered to `web_application` | filtered to `api` | **frontend**: per-scanner asset filter (pattern from Day 21) |
| 3 Review authorisation & scope | `authorization-status?module=web` | `?module=api` | supported; generalise the Day 21 review component |
| 4 Select profile | `scan-profiles?module=web` → `web-passive` | `?module=api` → `api-passive` | supported; show only the server's list |
| 5 Scanner-specific restrictions | passive only, spider bounds, origin confinement, proxy, no auth/AJAX/scripts | 3 templates, TLS set disabled, proxy mandatory, `-omit-raw`, rate ≤5 rps, 15 min cap | **frontend**: `describeZapConfig`/`describeNucleiConfig` + fixed-restriction lists |
| 6 Review configuration | effective config rows | same | **frontend** |
| 7 Confirm | existing `ConfirmDialog` + `runExclusive` | same | **frontend** |
| 8 Submit | `POST …/scan-jobs {asset_id, profile_id}` | same | supported |
| 9 Monitor | `JobDetailDrawer` | same | supported |
| 10 Display findings | `GET /findings?project_id&asset_id&scanner=zap-baseline` | `scanner=nuclei-api` | supported via asset+scanner; **not per job** (backend limitation, state it) |
| 11 Finding details | `#/vulnerabilities/<id>` (detail, occurrences by job, history) | same | supported |
| 12 History | project jobs filtered client-side to module `web` / `api` | same | **frontend** (no server module filter) |
| Run metadata (urls found, alerts kept/dropped; template set, `target_response_observed`) | admin-only audit metadata | same | **limited**: admin only; analysts cannot see it |

## 9. Security findings (controls present; none to weaken)

**ZAP**
* Passive vs active: only `core/context/spider/pscan/alert` reachable; `ascan`/`script`/auth refused in the client (`zap_client.py:27–36`); tests `test_zap_adapter.py` (34).
* Proxy enforcement: daemon started with `httpProxy` → `egress-proxy`; ZAP has no other route (`zap_control`/`egress_control` are `internal`); verified 5 Nov (README 1210–1220).
* Target restrictions: `web_application` URL only, non-global IPs and internal names refused unless `ZAP_ALLOW_PRIVATE_TARGETS`; crawl confined by context regex + `subtreeOnly`; alerts outside the origin dropped at parse time.
* Cleanup: alerts and context removed in `finally` (best effort).
* Timeouts: `max_duration_minutes` ≤ 60 as a monotonic deadline across spider and passive scan; ZAP-side `spider.maxDuration=10`.
* External access: only through Squid (ports 80/443, public destinations); no published ZAP port; API key required and redacted.
* Observation: like Nmap, the private-target check runs at the worker, not at queue time → a job may be queued and then fail `unsupported_target` (fail-closed).

**Nuclei**
* Manifest and checksums: image build runs `sha256sum -c MANIFEST.sha256`, counts files = manifest lines, makes the directory read-only; `-disable-unsigned-templates` at run time.
* Disabled TLS templates: `DISABLED_TEMPLATE_SETS` not reachable from `template_set` (single literal value); keep as is.
* Proxy bypass: `-proxy` mandatory, run refused without it; `ssl` protocol templates excluded precisely because they bypass the proxy.
* Origin validation: `approved_target_url` (type `api`, URL shape, port, private-host rejection) before start; parser drops matches off-origin.
* Output redaction: `-omit-raw`; parser never reads request/response/curl/extracted results; `redact_text` on the excerpt.
* Evidence: excerpt only (template id, matcher, type).

**Application**
* Authorization/scope/exclusions/cross-project: identical path to Day 21 (`create_scan_job` under project lock → `validate_asset_for_scan`; worker revalidation with authorization/approval id match; foreign asset 422).
* Job creation permissions: analyst/admin; cancel requester-or-admin.
* Finding data isolation: list requires `project_id` to exist; detail routes are `get_current_user` (any authenticated user may read a finding by id — existing Day 14 behaviour, noted, unchanged).
* Sensitive error messages: adapter errors are category + detail (`error_message`), API key never present (redaction registry); the UI maps through `scanJobErrorMessage`.
* Scope granularity note: for web/API assets scope is per URL asset; no range semantics apply, so the Day 21 range warning is not needed here. A different honesty note applies: **ZAP crawls the whole origin subtree of the asset URL** (not only the registered path) — the UI must say so.

## 10. External dependencies

| Requirement | Existing | Future / optional |
|---|---|---|
| ZAP daemon | Docker image `ghcr.io/zaproxy/zaproxy:stable` (currently running as `vapt360-zap`, healthy, 7 days); compose profile `zap` | — |
| ZAP API key | **locally generated secret** shared by `zap` and `worker` via `.env` (`ZAP_API_KEY`, 64 hex, strength-validated by settings); no vendor account, no paid service; unset → adapter `adapter_unavailable` | — |
| Nuclei binary + templates | baked into `vapt360-worker` image (pinned 3.11.1, 7 vendored templates); no worker container exists at the moment | — |
| Egress proxy | `vapt360-egress-proxy` (Squid, running but **unhealthy** — not to be restarted without approval); mandatory for both scanners | — |
| Network access | both scanners reach targets only through the proxy to public 80/443 | lab targets would need a deliberate policy change |
| API keys / subscriptions / scanner accounts | none | none foreseen |
| Frontend | no new npm dependency | — |

No credentials are requested or needed for the frontend work; the frontend never sees the ZAP key.

## 11. Day 22 implementation plan (proposal — frontend only, mirrors Day 21 Option A)

### Existing backend / existing frontend
As in §§2–7: both adapters complete and unit-tested with fakes (ZAP 34 tests, Nuclei 52); profiles seeded; job/finding/authorization endpoints available; Day 20 wizard already queues both profiles; Day 21 components reusable.

### Missing frontend
1. `pages/WebAssessment.tsx` on `web-security` (ZAP, `web_application` assets) and `pages/ApiAssessment.tsx` on `api-security` (Nuclei, `api` assets) — or one `ScannerAssessmentPage` parameterised by a scanner descriptor; recommended: **one generic page component + two descriptors** to avoid duplicating Day 21 logic.
2. Generalise Day 21 pieces: `AuthorizationReview` (module prop), `AssessmentConfirmation` (rows from a describer), `ResultsNotice` (scanner-specific limitation text + findings query), `ExecutionSummary` (key/label list per scanner).
3. `utils/webAssessment.ts`: `describeZapConfig` (depth, spider minutes/children, max alerts, duration; fixed: passive only, origin-confined crawl, proxy, no auth/AJAX/scripts/active scan), `ZAP_FIXED_RESTRICTIONS`, `zapRunSummary(events)` (urls_found, alerts_total/kept, dropped_*, truncated).
4. `utils/apiAssessment.ts`: `describeNucleiConfig` (template set with the three file names, rate, per-request timeout, max findings, duration with the 15-min cap), `NUCLEI_FIXED_RESTRICTIONS` (3 templates, TLS set disabled, proxy mandatory, no raw bodies), `nucleiRunSummary(events)` (`records_valid`, `target_response_observed`, dropped counts) with the explicit "zero records ≠ clean" wording.
5. Findings integration per asset + scanner (as Day 21), with the honesty note on job association; link to the existing detail (occurrences show `scan_job_id`).
6. History: client-side module filter (`web` / `api`).
7. Placeholder entries for `web-security` and `api-security` removed; routes with `/<jobId>` deep links.

### TypeScript interfaces
`ZapConfig {max_duration_minutes, mode:"passive", max_depth, follow_redirects, spider_max_minutes, spider_max_children, max_alerts}`, `NucleiConfig {max_duration_minutes, mode:"passive", spec_source, template_set:"baseline-headers", max_requests_per_second, request_timeout_seconds, max_findings}`, `ScannerDescriptor {module, scanner, assetTypes, title, description, describeConfig, fixedRestrictions, limitation, summary(events)}`.

### Role permissions
Same as Day 21: admin/analyst queue and view; analyst cancels own; viewer 403 everywhere (project context dropped → empty state); audit summaries admin-only.

### Security constraints
No overrides sent; no scanner options beyond display; no client-side eligibility; verbatim restriction/limitation texts; ZAP "crawls the origin subtree" note; Nuclei "zero results ≠ clean" note; audit reads gated to admin; existing controls untouched.

### Tests
`utils/webAssessment.test.ts`, `utils/apiAssessment.test.ts` (config describers for the seeded configs and overrides, restriction lists, summary extraction incl. `target_response_observed=false`), descriptor-driven asset/profile filters (`web_application`→ZAP only, `api`→Nuclei only, cross-pairs excluded), error mapping; existing 150 stay green; `tsc -b`, eslint, build.

### Browser verification (isolated, as Days 20–21)
Admin/analyst/viewer on `vapt360_test` via API 8001 + `vite preview`; fixtures: approved `web_application`, excluded `web_application`, approved `api`, an `ip_address` (must not appear on either page); queue one ZAP job and one Nuclei job (never claimed: no worker), verify drawer/limitations/role gating/API refusals (409/422), cancel both, regressions (Days 19–21), responsive 360/768/1366. **No ZAP or Nuclei execution**; running/completed states remain unverified in the browser.

### Known blockers
None for the frontend. Backend follow-ups (separate approval): `scan_job_id` filter on findings; analyst-readable run summary on `ScanJobResponse`; module filter on job list; queue-time private-target check; the existing `vapt360-egress-proxy` is unhealthy (operational, outside Day 22 scope).

## 12. Known limitations (to state in the UI and report)

1. ZAP: passive baseline only — spider + passive rules; no authenticated areas, no AJAX/SPA crawling, no API definition import, no active checks; crawls the whole origin subtree of the asset URL within depth/children/time bounds.
2. Nuclei: three low-impact HTTP templates only; TLS templates vendored but disabled; results are "nothing observed" when the target does not answer through the proxy (`target_response_observed=false`), never "clean".
3. Run metadata (URLs found, alerts dropped, template set, response observed) lives only in admin-only audit events.
4. Findings cannot be filtered by job; association is asset + scanner; occurrences on the finding detail carry the job id.
5. Private/internal targets are refused by the adapters at execution time and by the proxy; the UI can only pre-warn (same pattern as the Day 21 range warning) using hostname/IP heuristics mirroring `_PRIVATE_SUFFIXES`/non-global IPs, with the backend authoritative.
6. No live ZAP or Nuclei scan has ever been run in this environment; browser verification will stop at the queued state.

STOP — reconnaissance complete; no application code was modified.
