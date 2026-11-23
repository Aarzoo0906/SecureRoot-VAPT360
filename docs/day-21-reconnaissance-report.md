# Day 21 — Phase 1: Nmap integration reconnaissance (read-only)

Date: 12 November 2026. Nothing was modified, staged, committed or pushed;
no migration, no database write, no worker, no scanner, no live scan. Every
statement below cites the file it was read from. Nothing was executed except
`git` read commands and `grep`/file reads.

## 1. Git baseline

| Item | Value |
|---|---|
| Branch | `main` |
| HEAD | `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e` — `feat: complete VAPT360 days 11-20 assessment management` |
| Parent | `0b6f892` (Day 10 baseline) |
| Working tree | clean (`git status --short` → 0 lines) |
| `origin/main` | same commit (pushed in the previous session) |

## 2. Nmap backend architecture

```
POST /projects/{id}/scan-jobs ──► scan_job_service.create_scan_job
      │  lock project → asset in project → profile enabled & supports asset type
      │  → effective_config = registry[nmap-discovery].validate_config(profile ∪ overrides)
      │  → scope_service.validate_asset_for_scan (409 if not approved)
      │  → ScanJob(queued, authorization_id, scope_approval_id) + audit scan_job.queued
      ▼
DB-backed queue (claim_next_job) ──► ScanWorker (app/workers/scan_worker.py)
      │  revalidate scope; authorization/approval ids must match the queued ones
      │  profile still enabled & same adapter; adapter implemented
      ▼
NmapAdapter.run (app/scanners/network/nmap.py, via ScannerAdapter.run in base.py)
      │  validate_config → check_target (/24 cap etc.) → build_arguments
      │  → ProcessRunner.run("nmap", argv)   [allowlist, shell=False, limits]
      │  → parse_nmap_xml → NetworkInventory  → RISK_RULES → NormalizedFinding[]
      ▼
Worker: finding_service.ingest_result (findings only) → COMPLETED
        audit execution.completed  metadata = run facts + inventory.summary()
        (hosts_total/up/down, open_ports, services_identified)
```

Components (all read):

| Component | File | Role |
|---|---|---|
| Adapter | `backend/app/scanners/network/nmap.py` | `NmapAdapter`, `NmapScanConfig`, argv builder, execution, parse, rule-derived findings |
| XML parser | `backend/app/scanners/network/nmap_xml.py` | `parse_nmap_xml` → `NetworkInventory`; entity/DOCTYPE-subset rejection, size and count ceilings |
| Inventory model | `backend/app/scanners/inventory.py` | `NetworkInventory`, `HostObservation`, `PortObservation` (Pydantic, in-memory only) |
| Registry | `backend/app/scanners/registry.py` | one shared adapter instance per `scanner_id`; `capabilities()` |
| Profile seed | `backend/alembic/versions/2026_11_02_1423-7de083dd1c5c_…py` lines 98–105 | `network-discovery` profile (id `7b1d4a0e-0004-4f2a-9c1e-000000000004`) |
| Profile service | `backend/app/services/scan_profile_service.py` | `effective_config` merges overrides and delegates validation to the adapter |
| Job service | `backend/app/services/scan_job_service.py` | create / list / get / cancel / claim / transition |
| Worker | `backend/app/workers/scan_worker.py` | claim, revalidate, execute under lease keeper, ingest, audit |
| Execution policy | `backend/app/workers/execution.py` | `ExecutableAllowlist`, `validate_arguments` (≤128 args, ≤1024 chars, no `; & | \` $ < > \n \r \0`), `ProcessRunner` (`shell=False`, `close_fds`, bounded stdout/stderr, timeout + grace) |
| Settings | `backend/app/core/config.py` | `scanner_executables` (default empty → nothing can start), `execution_max_duration_seconds` (3600, 30–28800), stdout cap 5 MiB, stderr cap 1 MiB, grace 10 s |
| Container | `docker-compose.yml` `worker` service | `user: vapt`, `read_only`, `cap_drop: ALL`, `no-new-privileges`, `pids_limit 256`, 1 GiB/1 CPU, networks `db`, `zap_control`, `egress_control` — all `internal: true` |
| Tests | `backend/tests/test_nmap_adapter.py` (31 tests, fake runner; nmap is never started) | config, argv, forbidden flags, targets, timeouts, parser ceilings, worker end-to-end, API flag smuggling |

**Inventory vs findings are distinct by design** (`inventory.py` docstring):
an open port is an *observation*; a finding is produced only by the explicit
`RISK_RULES` table in `nmap.py` (tcp/21 FTP low, tcp/23 Telnet medium,
tcp/512–514 r-services medium; all `confidence=tentative`, `CWE-319`). A
clean host yields an inventory and zero findings
(`test_clean_run_has_inventory_but_no_findings`).

## 3. Nmap adapter behaviour (execution contract)

| Aspect | Actual implementation |
|---|---|
| Configuration schema | `NmapScanConfig(_BaseConfig)`, `extra="forbid"`: `max_duration_minutes` 5–480 (default 60), `port_set` ∈ {`top-100`, `top-1000`, `custom`} (the generic `NetworkScanConfig.port_set="all"` is deliberately **absent**), `ports` (only with `custom`; `normalise_port_spec` → sorted, de-duplicated, ≤1024 ports, each 1–65535), `timing` ∈ {`polite`, `normal`}, `host_discovery` bool (default true), `service_detection` bool (default false). `_check_shape` rejects nested/secret-like keys first. |
| Seeded profile config | `{max_duration_minutes: 60, port_set: "top-100", timing: "polite", host_discovery: true, service_detection: false}` |
| Overrides | `POST …/scan-jobs.config_overrides` is merged onto the profile and re-validated by the adapter (`effective_config`). Proven by `test_api_cannot_smuggle_nmap_flags`: `{"port_set":"all"}`, `{"extra_args":"-sS"}`, `{"script":"vuln"}`, `{"target":…}` → 422; `{"port_set":"custom","ports":"22,80,443"}` → 201 and stored in `job.config`. |
| Permitted argv | `-sT -n -T2|-T3 --max-rate 50|200 [-Pn] (-p <list> | --top-ports 100|1000) [-sV --version-intensity 2] --host-timeout <max_duration*60>s --max-retries 2 -oX - <target>` — built in `build_arguments`; the target is the stored asset target only. |
| Prohibited (never emitted, no code path) | `-sS/-sU/-sF/-sX/-sN/-sI` (raw sockets), `-O`, `--script`/`-sC`, `-D`/`-S`/`-e`/`--spoof-mac`, `-f`, `-p-`, `-T4/-T5`, `-iL`, `--exclude*`, output files. Tested by `test_arguments_reflect_options_and_never_contain_forbidden_flags` and `test_target_cannot_be_overridden_by_config`. |
| Rate caps | fixed `RATE_LIMITS = {polite: 50, normal: 200}` packets/s; not user-controllable. |
| Target types | `AdapterCapabilities.asset_types = {ip_address, network_range, domain, host}`. Note `host` exists in the backend enum but is **not** in `REGISTRABLE_ASSET_TYPES` (`models/enums.py`), so it cannot be created through the API; the frontend `AssetType` union (`services/assets.ts`) also omits it. Effective UI-reachable types: `domain`, `ip_address`, `network_range`. |
| Network-range validation | Asset creation: `_network_range` (`schemas/asset.py`) → strict CIDR with host bits zero, prefix required. Adapter `check_target`: IPv4 prefix ≥ /24 (≤256 addresses), IPv6 ≥ /120; otherwise `UnsupportedTarget`. **This cap is enforced at worker time inside `adapter.run`, not at job creation** (`create_scan_job` calls `assert_profile_usable` for the asset *type* and `effective_config`, but not `check_target`). A `/16` asset can therefore be queued and will fail at the worker with `unsupported_target`. Nothing is scanned in that case. |
| Private/loopback targets | No private-target gate in the Nmap adapter (ZAP and Nuclei have one driven by `*_ALLOW_PRIVATE_TARGETS`). Internal ranges are the normal use case for network assessment; reachability is bounded by the container's networks instead (§8). |
| Timeouts | `timeout_seconds = max_duration_minutes*60` on the request, capped by `ExecutionLimits.timeout_seconds` (`execution_max_duration_seconds`, default 3600); `--host-timeout` is also passed to nmap; on expiry the runner terminates the process (grace 10 s) → `ExecutionTimeout` → job `failed`, audit `execution.timed_out`. Lease keeper renews the DB lease during the run. |
| Output collection | stdout only (`-oX -`), capped at `min(execution_stdout_limit_bytes, MAX_XML_BYTES=10 MiB)`; stderr capped 1 MiB; truncation flag propagates and makes parsing fail (incomplete XML is never partially trusted). Exit ≠ 0 → `ScannerExecutionFailure` with the first stderr line. |
| XML parsing | size check, empty check, `<!ENTITY` / DOCTYPE internal subset rejection, root must be `<nmaprun>`, ≤4096 hosts, ≤65535 ports per host, ≤20 hostnames per host; unknown host/port states or protocols rejected (`InvalidScannerOutput`); `scanner_version` from `nmaprun@version`; `runstats` for up/down/total. |
| Host representation | `HostObservation{address, address_type ipv4/ipv6/mac, state up/down/unknown/skipped, state_reason, hostnames[], ports[]}`; `.open_ports` property. |
| Port representation | `PortObservation{protocol tcp/udp/sctp, port 1–65535, state (6 nmap states), reason, service_name, product, version, extra_info, service_confidence 0–10}`; all strings whitespace-collapsed and cut to 200 chars (`_clean`). |
| Service information | only when `service_detection=true` (`-sV --version-intensity 2`); otherwise `service_name` is nmap's port-table name or null. |
| Error handling | adapter errors map to `AdapterResult.error.category` (`adapter_unavailable`, `unsupported_target`, `invalid_configuration`, `execution_timeout`, `scanner_execution_failure`, `output_parsing_failure`, `invalid_scanner_output`); the worker stores `"<category>: <detail>"` in `scan_jobs.error_message` and records `execution.failed`/`execution.timed_out`. |
| Normalisation | `findings_from_inventory` → `NormalizedFinding` (title, description, severity, `severity_source="default"`, `confidence=tentative`, `location="<addr>:<port>/<proto>"`, `scanner="nmap-discovery"`, `scanner_finding_id="exposed-<proto>-<port>"`, `cwe_id`, remediation, `raw_reference`). Day 14 `finding_service.ingest_result` persists these with fingerprint identity (`test_nmap_domain_asset_keeps_identity_across_dns_changes`). |
| Inventory persistence | **None.** `AdapterResult.inventory` lives in worker memory; only `inventory.summary()` (5 integers) is written, into the `execution.completed` audit event's `metadata` (`scan_worker.py` lines 245–246, 277–281). Per-host/per-port data is discarded after the run. The `inventory.py` docstring names a future `network_observations` table; no migration exists. |

## 4. API contract table (routes read in `backend/app/api/routes/*.py`, schemas in `backend/app/schemas/*.py`)

All routes require a bearer JWT (`get_current_user` base dependency). Roles are global.

| Method / path | Roles | Request | Response | Errors | Pagination |
|---|---|---|---|---|---|
| `GET /api/v1/scan-profiles?module=&include_disabled=` | analyst, admin | query only | `ScanProfileResponse[]`: `id, key, name, description, module, scanner_adapter, adapter_implemented, supported_asset_types[], config{}, is_enabled, created_at, updated_at` | 401, 403, 409 (registry inconsistency) | no (full list) |
| `GET /api/v1/scan-profiles/{id}` | analyst, admin | — | `ScanProfileResponse` | 401, 403, 404, 409 | — |
| `POST /api/v1/projects/{project_id}/scan-jobs` | analyst, admin | `ScanJobCreate{asset_id, profile_id, config_overrides?: object}` (overrides: flat object; validated by the adapter) | 201 `ScanJobResponse`: `id, project_id, asset_id, profile_id, module, scanner, status, config{}, requested_by_id, authorization_id, scope_approval_id, queue_reference, worker_id, queued_at, started_at, finished_at, cancelled_at, cancelled_by_id, error_message, created_at, updated_at` | 401, 403, 404 (project/asset/profile), 409 `Scan not authorized (<reason>): <detail>`, 409 record conflict, 422 (asset of other project, unsupported asset type, disabled profile, invalid overrides), 503 queue unavailable | — |
| `GET /api/v1/projects/{project_id}/scan-jobs?status=&limit=&offset=` | analyst, admin | query | `ScanJobResponse[]` (array, **no total**) | 401, 403, 404 | limit 1–200 (default 50), offset ≥ 0 |
| `GET /api/v1/scan-jobs/{id}` | analyst, admin | — | `ScanJobResponse` | 401, 403, 404 | — |
| `POST /api/v1/scan-jobs/{id}/cancel` | analyst (own), admin | `ScanJobCancel{reason?: ≤500}` | `ScanJobResponse` | 401, 403 (not requester), 404, 409 (not queued) | — |
| `GET /api/v1/assets/{asset_id}/authorization-status?module=` | analyst, admin | query `module` (ScanModule) | `AssetAuthorizationStatus{asset_id, project_id, asset_type, target, scan_module, approved, reason, detail, authorization_id, authorization_reference, approval_id, approval_version, evaluations[]{authorization_id, reference, status, outcome, detail}}` | 401, 403, 404 | — |
| `GET /api/v1/findings?project_id=&asset_id=&severity[]=&status[]=&scanner=&search=&sort=&order=&limit=&offset=` | any authenticated (`get_current_user`) | query | `FindingPage{items[], total, limit, offset}` | 401, 404 (project) | yes |
| `GET /api/v1/findings/summary?project_id=` | any authenticated | query | `FindingSummaryCounts` | 401, 404 | — |
| `GET /api/v1/findings/{id}` · `/occurrences` · `/history` | any authenticated | — | detail / `OccurrencePage{items[{scan_job_id, seen_at, scanner_version, severity, raw_reference, evidence_excerpt, evidence_sha256, metadata}], total, limit, offset}` / status changes | 401, 404 | occurrences: yes |
| `GET /api/v1/audit-events?project_id=&scan_job_id=&event_type=&limit=&offset=` | **admin only** (`require_admin`) | query | `AuditEventResponse[]{id, occurred_at, event_type, actor_type, actor_id, worker_id, project_id, scan_job_id, asset_id, outcome, detail, metadata{}}` | 401, 403 | limit 1–500 (default 100), offset |

**Network inventory retrieval: no endpoint exists.** The only HTTP-visible
trace of an Nmap run's inventory is the `execution.completed` audit event
(`metadata.hosts_total/hosts_up/hosts_down/open_ports/services_identified`),
and that route is admin-only. Findings cannot be filtered by `scan_job_id`
(filters: project, asset, severity, status, scanner, search); the link from a
job to "its" findings is `asset_id` + `scanner=nmap-discovery` (plus
`first_scan_job_id`/`last_scan_job_id` on each finding and `scan_job_id` on
occurrences).

## 5. Network inventory data structure (in-memory, `backend/app/scanners/inventory.py`)

```
NetworkInventory
  scanner: "nmap-discovery"      scanner_version: str|null
  started_at / finished_at: datetime|null
  hosts_total / hosts_up / hosts_down: int
  hosts: HostObservation[] (≤4096)
    address (≤100), address_type ipv4|ipv6|mac, state up|down|unknown|skipped,
    state_reason, hostnames[] (≤20, deduped), ports: PortObservation[] (≤65535)
      protocol tcp|udp|sctp, port 1..65535, state open|closed|filtered|unfiltered|open|filtered|closed|filtered,
      reason, service_name, product, version, extra_info (each ≤200 chars), service_confidence 0..10
  summary() → {hosts_total, hosts_up, hosts_down, open_ports, services_identified}
```

Persisted today: `summary()` inside audit metadata only. Persisted as
findings: only ports matching `RISK_RULES`.

## 6. Existing frontend architecture (read in `frontend/src`)

| Piece | State |
|---|---|
| Routing | hash routes `#/<page>[/<id>[/<section>]]` (`utils/routes.ts`); `PageKey` in `types/index.ts` already includes `network-security`; `navigation.ts` lists it under the Security Assessment group with the `Network` icon |
| `network-security` page | still a `PlaceholderPage` entry: `"network-security": "Days 19–20 (Nmap adapter ready)"` (`pages/PlaceholderPage.tsx:14`) |
| Scan Center | `pages/ScanProfiles.tsx` — profile cards + drawer; "Queue scan job" opens `components/scans/ScanJobForm.tsx` |
| Wizard | `ScanJobForm.tsx`: project (context) → asset (project assets) → profile (`profilesForAsset` against server `supported_asset_types`) → server decision via `getAssetAuthorizationStatus(asset, module)` → review + confirm → `createScanJob`. **No `config_overrides` input exists**; the wizard always queues the profile's config as-is. |
| Scan History | `pages/ScanJobs.tsx` — list + `JobDetailDrawer` (no separate `ScanJobDetail.tsx` file; the detail is a drawer inside this page), 10 s bounded polling while non-terminal, cancel dialog. Shows `config` key/values, `error_message`, authorization/approval ids, timings. |
| Services | `services/scanProfiles.ts`, `services/scanJobs.ts`, `services/assets.ts` (`AssetType` union without `host`), `services/authorizations.ts`, `services/findings.ts` (`listFindings` supports `project_id`, `asset_id`, `scanner`, …) |
| Utilities | `utils/scans.ts` (`moduleLabel`, `jobStatusLabel/Hint`, `isTerminal`, `canCancel`, `jobDuration`, `profilesForAsset`, `assetsForProfile`, `configSummary`, `parseNotAuthorized`, `scanJobErrorMessage`), `utils/assets.ts` (`assetTypeLabel`, per-type hints/validation), `utils/findings.ts` (`scannerLabel` includes `nmap-discovery`) |
| UI kit | `Card`, `Table` (sortable, `hideBelow`), `Drawer`, `ConfirmDialog`, `FormField/Input/Select/Textarea/FilterSelect`, `Pagination`, `States` (`ResourceState`, `LoadingState`, `EmptyState`), `StatusBadge`, `SeverityBadge`, `Toast`, `DemoNotice` |
| Hooks | `useResource` (keyed loader, `keepPreviousOnReload`, `reload`), `useProject` (context + localStorage), `useAuth`, `useToast`, `useRecentScanJobs` |
| Findings page | `pages/Findings.tsx` — project-scoped, filters severity/status/scanner/search; **no `asset_id` filter in the UI state** although the service and backend support it; route carries only a finding id |
| Assets page | `pages/Assets.tsx` — drawer shows the authorization decision per module and links to the authorization |

Fit: the Day 21 interface belongs on the existing `network-security` page key
(replace the placeholder), reusing `ScanJobForm` (pre-filtered to the network
module), `JobDetailDrawer` patterns, `useResource`, and the UI kit — no new
routing model, no new context.

## 7. Missing frontend functionality

| Workflow step | Backend | Frontend | Gap |
|---|---|---|---|
| 1 Select project | project context | `useProject` | none |
| 2 Select network asset | `GET /projects/{id}/assets` | wizard lists all project assets | needs a network-only pre-filter (`domain`, `ip_address`, `network_range`) and range-size hint (IPv4 ≥ /24) |
| 3 Review authorization | `GET /assets/{id}/authorization-status?module=network` | wizard step 4 | none; an "excluded assets in this project" reminder would be new (asset-level scope only, see §8) |
| 4 Select compatible profile | `GET /scan-profiles?module=network` | wizard step 3 (`profilesForAsset`) | pre-filter to `module=network` |
| 5 Review configuration | `job.config` / `profile.config` | `configSummary` | needs Nmap-specific rendering (port set, timing + rate cap, discovery, service detection, duration) and a human translation of what argv will be |
| 6 Confirm request | — | confirm checkbox | none |
| 7 Submit | `POST …/scan-jobs` | `createScanJob` | optional: `config_overrides` UI for `port_set/ports/timing/host_discovery/service_detection` (schema-bounded; server re-validates) — **not** required for the baseline workflow |
| 8 Monitor lifecycle | `GET /scan-jobs/{id}` polling | `JobDetailDrawer` | none; Nmap page can embed the same drawer |
| 9 Display inventory | **no endpoint; not persisted** | — | cannot be built without a backend change (see §10 option B); only summary counts via admin-only audit events |
| 10 Navigate to findings | `GET /findings?project_id&asset_id&scanner=nmap-discovery` | Findings page lacks asset filter and deep-link params | add `asset_id` (and optional `scanner`) filter wiring to `Findings.tsx` and a route form such as `#/vulnerabilities` + query-less filter state passed via navigation |

## 8. Security findings (controls in place; nothing modified)

| Concern | Status | Evidence |
|---|---|---|
| Out-of-scope IP / range / excluded asset | enforced at creation **and** at worker revalidation; exclusions override inclusions; approval snapshot must list the asset; ids must match | `scan_job_service.create_scan_job` (lock → `validate_asset_for_scan`), `scan_worker._prepare` lines 150–174; `test_unauthorized_target_cannot_even_be_queued`, `test_worker_rejects_nmap_job_when_authorization_changes`, `…approval_mismatch…` |
| Expired authorization | `effective_status` (validity window) evaluated at both points | `scope_service.validate_asset_for_scan`; `test_worker_rejects_expired_and_scope_changed` |
| Invalid approval snapshot | job stores `scope_approval_id`; worker refuses on mismatch (`authorization.mismatch`, outcome denied) | `scan_worker.py` 166–174 |
| **Scope granularity is asset-level, not address-level** (observation) | `scope_service.py` performs no `ipaddress` containment (0 references). An excluded `ip_address` asset that lies inside an approved `network_range` asset is still swept when the *range* asset is scanned, because the adapter never emits `--exclude`. Conversely, approving a range does not approve a separately registered host. This is consistent with the platform's asset-centric model but must be stated in the UI (and in SOW practice). | `scope_service.py`, `nmap.py` (no `--exclude`) |
| Network-range validation | strict CIDR at asset creation; `/24`–`/32` (IPv6 `/120`+) at the adapter; cap is only checked at the worker (§3) | `schemas/asset.py:89`, `nmap.py:153–166` |
| Prohibited Nmap arguments | closed argv builder; config schema `extra="forbid"`; `port_set=all` absent; smuggling via overrides → 422 | `test_api_cannot_smuggle_nmap_flags`, `test_arguments_reflect_options_and_never_contain_forbidden_flags` |
| Command injection | argv list, `shell=False`, allowlisted path resolved by name, token validation rejects shell metacharacters/newlines/NUL, ≤128 tokens; the only user-influenced token is the stored asset target, already validated by type | `workers/execution.py:35–127, 177–185`, `test_target_cannot_be_overridden_by_config` |
| Excessive intensity | `-sT` only, `-T2/-T3`, `--max-rate 50/200`, ≤1024 explicit ports or top-100/1000, `--version-intensity 2`, ≤256 IPv4 addresses | `nmap.py` module docstring + `build_arguments` |
| Timeout enforcement | request timeout ≤ `execution_max_duration_seconds`; `--host-timeout`; process terminated with grace; lease keeper | `nmap.py:202–217`, `test_process_timeout`, `test_timeout_is_capped_by_runner_limits` |
| Worker isolation | `user: vapt`, `read_only`, `cap_drop: ALL` (hence no SYN scan), `no-new-privileges`, pids/mem/cpu limits, networks all `internal` (no default route to the internet, no published ports); nmap does not use the egress proxy, so from the stock compose deployment it can reach only the compose-internal networks (`db`, `zap_control`, `egress_control`) | `docker-compose.yml` worker service; `backend/README.md` 1007–1015 |
| XML/parser hardening | entity and DOCTYPE-subset rejection, size and count ceilings, bounded strings, values never used as commands/paths | `nmap_xml.py` |
| Cross-project leakage | job listing is per project; asset must belong to the project (422 otherwise); worker re-checks `asset.project_id`; findings list scoped by `project_id` with existence check; audit events filterable by project but the route is admin-only | `scan_job_service.py:102–106`, `scan_worker.py:153–156`, `routes/findings.py:_require_project` |
| Observation: audit summary visibility | inventory summary reaches only `execution.completed` audit metadata, readable by admins only; analysts cannot see host/port counts for their own jobs | `routes/audit.py:24` |

No control was removed or weakened; none needs to be for Day 21.

## 9. External dependencies

| Requirement | Existing (today) | Future / optional |
|---|---|---|
| Nmap executable | **Required at run time, inside the worker image only** (`backend/Dockerfile.worker`: Debian `nmap` 7.95, `/usr/bin/nmap`, NPSL). Not installed on developer machines; the test suite uses a fake runner (`FakeRunner`) and never starts nmap. | — |
| Executable allowlist | `SCANNER_EXECUTABLES=nmap=/usr/bin/nmap;…` set by `docker-compose.yml` for the worker; empty on host/test → `AdapterUnavailable`, nothing starts | — |
| Docker images | `vapt360-worker` build (profile `worker`); `egress-proxy` is pulled in by the `worker` profile but nmap does not use it | — |
| Network access | None from the stock deployment: all worker networks are `internal`. Scanning a real lab target needs a deliberate extra network attachment (README 1007–1015). | lab network attachment per deployment |
| API keys / paid services / scanner credentials | **none** | none foreseen for Nmap |
| Additional packages | none (standard library XML parser, Pydantic) | a `network_observations` table + migration if inventory is to be persisted |
| Frontend | no new npm dependency needed | — |

No credentials are requested or needed.

## 10. Day 21 implementation plan (proposal)

### Backend capabilities already available
Profiles, job creation with adapter-validated overrides, authorization
decision endpoint, job lifecycle + cancel, polling-friendly job detail,
findings by asset/scanner, audit summary (admin). Worker and adapter are
complete and tested with a fake runner.

### Decision needed: inventory display (step 9)
- **Option A — frontend only (no backend change).** The Network Security
  page shows the assessment workflow, lifecycle, the Nmap-derived findings
  (asset + `scanner=nmap-discovery`) and, for admins, the summary counts read
  from `GET /audit-events?scan_job_id=&event_type=execution.completed`.
  Per-host/port inventory is explicitly labelled "not retained by the
  platform (Day 21 scope)". Honest, zero risk, fully verifiable without a
  worker.
- **Option B — persist inventory (backend + migration).** New table
  `network_observations` (job_id, asset_id, address, address_type, state,
  hostnames, port, protocol, port_state, reason, service fields, seen_at),
  written by the worker in the same transaction as findings; new
  `GET /scan-jobs/{id}/inventory` (analyst/admin, paginated, project-scoped)
  and the frontend table. Requires a migration — which the standing
  constraints forbid without explicit approval — plus worker tests.
  Recommend scheduling as Day 21 Phase 3 or Day 22 only with that approval.

Recommendation: implement Option A on Day 21 Phase 2; design B as a
documented follow-up.

### Phase 2 — frontend (Option A)
| Item | Proposal |
|---|---|
| Page | `pages/NetworkSecurity.tsx` on the existing `network-security` key (remove the placeholder entry); route `#/network-security[/:jobId]` |
| Sections | (1) network assets of the project with per-asset authorization decision for module `network` (`getAssetAuthorizationStatus`), type/target, range-size hint; (2) "Start network assessment" → reuse `ScanJobForm` with a new optional prop `module="network"` that pre-filters assets (`domain`/`ip_address`/`network_range`) and profiles; (3) recent network jobs (`listProjectScanJobs` filtered client-side to `module==="network"`, documented as client-side); (4) job drawer reusing `JobDetailDrawer` (export it from `ScanJobs.tsx` or move to `components/scans/JobDetailDrawer.tsx` without behavioural change) with an Nmap panel: config translated (port set, rate cap, discovery, service detection, duration), effective argv preview computed from the same rules as `build_arguments` (display only, labelled "as the worker will run it"), and when terminal: findings for the asset+scanner, admin-only summary counts |
| Services | `services/auditEvents.ts` (`listAuditEvents({project_id, scan_job_id, event_type, limit, offset})`, admin), no other new endpoints |
| Types | `NmapConfig` (mirrors `NmapScanConfig`), `NetworkSummary` (5 counters from audit metadata), `NETWORK_ASSET_TYPES` |
| Utils | `utils/network.ts`: `isNetworkAsset`, `describeNmapConfig(config)`, `previewNmapArgs(config, target)` (pure; parity-tested against the backend's documented argv), `rangeSize(cidr)` + "/24 maximum" check, `summaryFromAuditEvents(events)` |
| Findings link | `Findings.tsx`: accept an initial `assetId`/`scanner` filter via navigation state (or route section) so "View findings for this asset" lands pre-filtered |
| Tests (node:test) | `utils/network.test.ts` (argv preview parity cases from `test_nmap_adapter.py`: default, custom ports, normal timing, `-Pn`, `-sV`; range-size rules; summary extraction), `services/auditEvents.test.ts`; existing 133 must stay green; `tsc`, `eslint`, build |
| Browser verification | isolated harness as Day 20 (`api_testdb.py serve` against `vapt360_test` on 8001, `vite preview` 4173, headless Edge): queue a network job (never claimed — no worker), observe `queued`, cancel; verify excluded/unlisted assets refused; viewer 403; responsive 360/768/1366. **No worker is started, so `running/completed` and the summary panel are verified only with unit tests and, if desired, with a hand-inserted `execution.completed` audit row in `vapt360_test` created by the test helper (not by a worker).** |
| Security constraints | no new write endpoints; no client-side authorization logic beyond mirroring server roles; argv preview is display-only and never sent; overrides UI (if added) limited to the closed schema and still server-validated; audit reads gated to admin in the UI exactly as the backend does |

### Dependencies and blockers
- No blocker for Option A.
- Option B blocked on explicit approval for a migration and worker change.
- `host` asset type: not registrable through the API; do not expose it.
- Real scans remain impossible from the stock compose network layout without a deliberate network attachment (documented, intentional).

## 11. Risks and limitations

1. **Inventory is ephemeral.** The platform currently cannot show which hosts/ports an Nmap run observed; only rule-derived findings and five counters survive. Any UI promise beyond that would be false until Option B exists.
2. **Range cap enforced late.** A `/16` range queues successfully and fails at the worker. The UI should pre-warn (IPv4 prefix < 24) to avoid surprising failures; the backend behaviour (fail-closed) is safe.
3. **Asset-level scope.** Exclusions of individual addresses inside an approved range are not honoured by the sweep (no `--exclude`). Keep this visible in the authorization review step.
4. **Analyst visibility of summaries** depends on the admin-only audit route; the Day 21 page will show counters to admins only, or a backend policy change is needed.
5. **No `scan_job_id` filter on findings**; "findings from this job" is approximated by asset + scanner (+ `last_scan_job_id` on each item for an exact client-side match).
6. **Worker-driven states remain unverified in the browser** under the no-worker rule; verification relies on unit tests and the Day 11 fake-runner worker tests (31 + worker suites, part of the 796 passing).
7. `job.config` returned by the API is the *effective* config (overrides merged, normalised ports), so the UI must render that, not the profile's.

STOP — reconnaissance complete; no application code was modified.
