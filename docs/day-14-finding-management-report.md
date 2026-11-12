# Day 14 — Finding management: identity, ingestion, lifecycle, API, frontend

Date: 11 November 2026. Git HEAD: `0b6f892` (unchanged). All Day 11–14 work
is uncommitted by policy. Nothing was committed, pushed, staged or reset.

Evidence labels: **[executed]** run and observed; **[test]** proven by an
automated test; **[source]** read in code; **[not verified]**; **[blocked]**.

---

## A. Summary

Day 14 turns `AdapterResult` objects that previously died in memory into a
deduplicated findings store with history, exposes it through an API, and
puts a signed-in React UI on top.

| Layer | State |
| --- | --- |
| Identity (`identity.py`) | preserved from Phase 1; `identify()` is now the only path persistence uses |
| Models and migration `c41f7b92d5e8` | unchanged; applied to **test DB only** |
| Ingestion (`finding_service.py`) | new; `ON CONFLICT` upsert, idempotent occurrences, evidence re-redaction |
| Worker hook (`scan_worker.py`) | new; after lease re-check, before `COMPLETED`, same transaction |
| Severity provenance | `scanner_severity` now populated by ZAP, Nuclei and mock parsers |
| Lifecycle (`finding_lifecycle.py`) | new; transition table, history, reopen, expiry operation |
| API (`routes/findings.py`, `schemas/finding.py`) | new; 6 endpoints |
| Frontend | login, auth guard, findings page with detail and status changes, live dashboard counts |
| Tests | 684 → **752** collected; **752 passed** in 155 s **[executed]** |

**The development database still needs the approved migration**
(`python -m alembic upgrade head` in `backend`, after your approval). Until
then the API server on the host would fail on any findings endpoint, so the
UI could only be checked against the test database; a browser walkthrough of
the new pages is therefore **[not verified]**.

---

## B. Phase-by-phase

### Phase 1 — identity (verified, two additions)

No fingerprint behaviour changed. Added `scanner_severity` to
`NormalizedFinding` (parsers fill it) — a provenance field, not an identity
input, so fingerprints are unaffected. The ingestion service calls
`identify(finding, asset_type=asset.asset_type, asset_target=asset.target)`
with the asset row from the database **[test:
`test_nmap_domain_asset_keeps_identity_across_dns_changes`]**.

### Phase 2 — ingestion

`finding_service.ingest_result(db, job, result)`:

- refuses a result whose `job_id`, `scanner_id` or status do not match the job, or whose asset is missing/in another project **[test]**;
- synthetic results: counted, nothing written **[test]**; a per-finding `synthetic` flag or wrong asset/scanner is skipped/failed with a reason **[test]**;
- `INSERT … ON CONFLICT ON CONSTRAINT uq_findings_asset_id_fingerprint DO UPDATE` refreshing only descriptive columns; `RETURNING (xmax = 0)` tells insert from update;
- `INSERT … ON CONFLICT ON CONSTRAINT uq_finding_occurrences_finding_id_scan_job_id DO NOTHING`; when nothing was inserted the finding is left exactly as it was (`duplicate_count`) **[test: `test_ingest_is_idempotent_per_job`]**;
- on a new occurrence: `occurrence_count + 1`, `last_seen_at = greatest(...)`, `last_scan_job_id`; `first_*` never move **[test]**;
- `resolved` + reported again → reopened by the system with a history row **[test]**; the four analyst statuses survive re-detection **[test, parametrised]**; absence changes nothing **[test]**;
- cap 500 findings per job **[test with the cap patched to 3]**;
- two real connections racing on the same finding end with one row, two occurrences, count 2 **[executed test: `test_concurrent_ingestion_creates_one_finding`]**.

### Phase 3 — worker

In `ScanWorker._execute`, the `SUCCEEDED` branch now: ingest → `findings.ingested` audit → `COMPLETED` → `execution.completed` (with `findings_created/updated/persisted`). An ingestion exception rolls the job back and fails it with `findings.ingestion_failed`; no finding or occurrence row survives **[test: `test_worker_fails_job_when_ingestion_raises`]**. Lease loss still discards everything **[test: `test_worker_lease_loss_persists_nothing`]**. The Nmap, ZAP and Nuclei end-to-end tests now assert stored rows and secret-free excerpts.

### Phase 4 — severity

`scanner_severity` is set by the ZAP (`risk`/`riskcode` text), Nuclei (`info.severity`) and mock parsers; Nmap rule findings have none (`severity_source="default"`). Unknown labels still raise in `map_severity` and are counted as `skipped_invalid` by the parsers (existing tests). CVSS validation is unchanged.

### Phase 5 — evidence

`safe_evidence_excerpt()` reads only `kind == "excerpt"` items, redacts each part and the join, bounds at 2,000 and hashes the stored text. Planted bearer token, cookie, password, private key and AWS key id do not survive **[test]**; request/response evidence items are never read **[test]**; the API detail and summary responses and the audit metadata were checked for the planted token **[test]**. `safe_metadata()` drops secret-looking keys and nested values and bounds strings at 200 characters **[test]**.

### Phase 6 — lifecycle

Transition table exactly as specified **[test asserts the dict]**. Reason required (≥ 3 chars, ≤ 1000) for `resolved`, `accepted_risk`, `false_positive`. Same status → no row **[test]**. `risk_accepted_until` must be aware and in the future and only with `accepted_risk` **[test]**. `expire_risk_acceptances()` reopens (never resolves) and only when called **[test]**. History rows are never updated or deleted by the service **[test inspects the source]**.

### Phase 7 — API

Six endpoints; viewer can read, analyst/admin can change status, everything needs a token **[test]**. Query validation (limit 1–200, offset ≤ 100 000, enums, UUIDs, search 1–100 chars, LIKE wildcards literal) **[test]**. Unknown project → 404 **[test]**. Detail exposes the latest redacted excerpt and hash, `correlated_count`, never raw output **[test]**. Status change writes `finding.status_changed` audit without the reason text **[test]**.

### Phases 8–9 — frontend

- `services/api.ts`: `tokenStore` (memory + sessionStorage mirror), Bearer header, 401 → clear token and notify; `request()` gained `query`, `auth`, 204 handling and FastAPI error-detail extraction.
- `services/auth.ts`, `components/auth/AuthProvider.tsx`, `hooks/useAuth.ts`, `pages/Login.tsx`: login, `/auth/me` verification of a remembered token, logout, expired-session message, access guard in `App.tsx`; Topbar shows the user and a sign-out button.
- `services/findings.ts`: typed client; `utils/findings.ts`: label maps (`open` → "New").
- `pages/Findings.tsx`: table with severity/status/scanner filters, search, sort, pagination, loading/empty/error states, detail panel (facts, description, remediation, references, redacted evidence + hash, occurrences, status history) and a status form that only offers backend-allowed transitions and requires a reason where the backend does.
- Dashboard: `useFindingsOverview` feeds `SeverityOverview` (active findings by severity) and `RecentFindings` (most severe active); demo markers removed from those two cards; the still-synthetic cards keep their notice. The two synthetic finding datasets were deleted from `demoData.ts`.
- `npx tsc -b --noEmit`, `npm run lint`, `npm run build`: all pass **[executed]**.

---

## C. Files

**Created:** `backend/app/services/finding_service.py`, `backend/app/services/finding_lifecycle.py`, `backend/app/schemas/finding.py`, `backend/app/api/routes/findings.py`, `backend/tests/test_finding_ingestion.py` (24), `backend/tests/test_finding_lifecycle.py` (22), `backend/tests/test_findings_api.py` (22), `frontend/src/services/auth.ts`, `frontend/src/services/findings.ts`, `frontend/src/utils/findings.ts`, `frontend/src/hooks/useAuth.ts`, `frontend/src/hooks/useFindingsOverview.ts`, `frontend/src/components/auth/AuthProvider.tsx`, `frontend/src/pages/Login.tsx`, `frontend/src/pages/Findings.tsx`, this report.

**Modified:** `backend/app/workers/scan_worker.py`, `backend/app/api/__init__.py`, `backend/app/scanners/schemas.py`, `web/zap_results.py`, `api/nuclei_results.py`, `mock.py`, tests `test_worker.py`, `test_nmap_adapter.py`, `test_zap_adapter.py`, `test_nuclei_adapter.py`; `frontend/src/App.tsx`, `services/api.ts`, `types/index.ts`, `data/demoData.ts`, `pages/Dashboard.tsx`, `components/dashboard/RecentFindings.tsx`, `SeverityOverview.tsx`, `components/ui/StatusBadge.tsx`, `components/layout/Topbar.tsx`; `README.md`, `backend/README.md`.

---

## D. Verification

| Check | Result |
| --- | --- |
| `python -m pytest -p no:warnings` (backend) | **752 passed** (68 new: ingestion 24, lifecycle 22, API 22) |
| `python -m compileall -q app tests` | OK |
| `tsc -b --noEmit`, `npm run lint`, `npm run build` | OK |
| Development DB | `a3c368f65aad`, 0 findings, untouched |
| Test DB | `c41f7b92d5e8` |
| Live scans, worker service, Docker changes | none |

**Egress proxy (read-only check):** `vapt360-egress-proxy` reports
`unhealthy` (failing streak 57, healthcheck timing out since the host
resumed on 9 Nov). The squid process is alive but did not answer a request
from inside the container; Docker itself was slow to respond. Live scanning
is already blocked; the worker would fail closed (`all proxies are dead`).
Restarting the container needs your approval.

---

## E. Security notes

- Findings are attributed from the job row, never from scanner output; composite FKs enforce it; `wrong_asset` findings are counted and dropped.
- Evidence path: excerpt-only, double redaction, 2,000-char bound, hash of stored text; the API never returns anything else.
- Status history is insert-only by service design; `audit_events` and history tables still have no database trigger (debt, unchanged).
- Token in sessionStorage is readable by page scripts; the mitigation is the 15-minute lifetime and React escaping, not storage.
- Roles are global; any signed-in user can read any project's findings (existing design, documented in the route module).

## F. Known issues and debt

1. Development database migration pending approval.
2. UI not exercised in a browser against a running backend (needs 1).
3. Egress proxy unhealthy (needs a restart decision).
4. No per-project membership model; no finding comments.
5. Asset/project cascade bypasses the scan-job RESTRICT (documented on Day 14 Phase 1).
6. Repository-wide `.gitattributes` and the consolidated commit remain open.

## G. Next steps

1. Approve and run, in `backend`: `python -m alembic upgrade head`; `python -m alembic current`; `python -m alembic check`.
2. Start the API and the Vite dev server and walk through sign-in, the Vulnerabilities page and a status change. Note that mock jobs store nothing by design, so rows appear only after a real (approved) scan.
3. Decide on restarting `vapt360-egress-proxy`.
4. Consolidated commit of Days 11–14 when you are ready.
