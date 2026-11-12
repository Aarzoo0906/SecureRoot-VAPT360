# Day 19 — Phase 1: authorization & scope backend hardening

Date: 12 November 2026. Git HEAD `0b6f892` (unchanged); nothing staged,
committed or pushed. No migration created or applied; development database
untouched.

## Why this phase exists

The pre-Day-19 inspection (12 Nov) found, and re-inspection of the source
confirmed, three things that had to change before a UI exposes these
actions:

1. **No audit trail** for authorization create/update/revoke, scope
   add/remove or approval — the most consequential admin actions in the
   platform left no `audit_events` row (only scan-job, worker and finding
   events existed).
2. **Inverse lock order.** `scope_service.approve_scope` locked the
   *authorization row* and then the *project*; `update_authorization` /
   `revoke_authorization` locked the *project* and then wrote the
   authorization row. Two such requests at once could deadlock (PostgreSQL
   would abort one) and an approval could not be guaranteed to observe an
   in-flight scope change.
3. **Unsafe test fallback.** `tests/conftest.py` used the application engine
   (DATABASE_URL — the development database) whenever
   `TEST_DATABASE_URL` was unset.

## Changes made

### Audit events (`app/services/authorization_service.py`, `app/services/scope_service.py`)

All six events use the existing `audit_service.record` (single write path,
redaction, bounded detail) and are written **after the state change is
flushed and before `db.commit()`**, inside the same transaction. A failure
anywhere before the commit rolls the event back together with the change
(`test_failed_operations_record_nothing`).

| Event | When | `actor` | `project_id` | `asset_id` | Metadata (flat scalars only) |
| --- | --- | --- | --- | --- | --- |
| `authorization.created` | create | admin | ✓ | — | authorization_id, reference, status, valid_from, valid_until, has_document_reference |
| `authorization.updated` | PATCH | admin (route now passes `current_user`) | ✓ | — | …, changed_fields (comma list), invalidated_approval_id/version |
| `authorization.revoked` | revoke | admin | ✓ | — | …, revoked_at, reason_given, reason_length, invalidated_approval_id/version |
| `scope.entry_added` | add entry | admin | ✓ | ✓ | authorization_id, reference, scope_entry_id, asset_id, asset_type, decision, reason_given, invalidated_approval_* |
| `scope.entry_removed` | remove entry | admin (route now passes `current_user`) | ✓ | ✓ | authorization_id, reference, scope_entry_id, asset_id, decision, invalidated_approval_* |
| `authorization.approved` | approve | admin | ✓ | — | authorization_id, reference, approval_id, approval_version, entries, included, excluded, valid_until |

Policy: the **document reference text, the revoke reason text and scope
reasons are never copied into audit metadata or detail** — they stay on the
access-controlled rows; the event records that a reason was given and its
length. `audit_service.redact_mapping` still runs over everything as
defence in depth (`test_audit_metadata_contains_no_secret_like_values`).

### Lock order (`scope_service.approve_scope`)

Now: `get_authorization` → **`lock_project(project)`** → `SELECT …
authorizations FOR UPDATE` → state checks → read entries → snapshot →
audit → commit. `add_scope_entry`, `remove_scope_entry`,
`update_authorization` and `revoke_authorization` already took the project
lock first, so every writer now acquires locks in the order **project →
authorization**. The partial unique index `ix_scope_approvals_current`,
snapshot validation at scan time and all invalidation rules are unchanged.

### Effective-status filter (`GET /projects/{id}/authorizations?status=`)

Added as an optional query parameter (`EffectiveStatus` literal: draft,
pending, active, expired, revoked). Implemented in SQL by
`authorization_service.effective_status_predicate`, which mirrors the model
property exactly (pending = stored active and `valid_from > now`; expired =
stored active and `valid_until < now`). Response shape unchanged; no schema
change. Invalid values are 422 by FastAPI.

### Test database guard (`tests/db_guard.py`, `tests/conftest.py`)

`assert_safe_test_database(test_url, dev_url)` refuses when
`TEST_DATABASE_URL` is unset/empty, when its database name has no `test`
marker, or when it is the same server+database as `DATABASE_URL`. It runs
in `pytest_sessionstart` (fail-fast as a `UsageError`, before any fixture
connects) and again in `test_engine`. The fallback branch to the
application engine is **removed**. Messages show host:port/dbname only,
never credentials. Rolled-back-transaction fixtures and the migrate-to-head
behaviour are unchanged.

Verified by running pytest with the variable unset and with it pointing at
the development URL: both refused immediately with the expected message and
no connection was opened.

### Routes touched

`app/api/routes/authorizations.py` (`status` filter; `update` passes the
actor), `app/api/routes/scope.py` (`remove_scope_entry` passes the actor).
Paths, methods, request and response schemas are **unchanged**.

## Tests

New file `tests/test_authorization_audit.py` (19 tests): one per event with
actor/project/identifier assertions, API round-trip producing the six
events in order and visible via `GET /audit-events`, failure paths adding
no event, metadata whitelist + secret-word scan, effective-status filter
(all five states + 422), two **two-connection** concurrency tests
(approval blocks on an in-flight scope change and never leaves a stale
current approval; approve vs update do not deadlock and end consistent),
guard refusals (5 cases, credentials never echoed), guard acceptance,
"suite is on a test database", enum unchanged.

| Run | Result |
| --- | --- |
| `pytest tests/test_authorization_audit.py tests/test_authorizations.py tests/test_scope.py tests/test_scan_jobs.py tests/test_worker.py` | **174 passed** |
| Full backend suite (`pytest -p no:warnings`) | **796 passed** in 11 min 43 s (was 752 before Days 17–19 additions; +19 this phase) |
| `python -m compileall -q app tests` | OK |
| `pip check` | no broken requirements |
| `alembic check` / `alembic current` | no new operations / `c41f7b92d5e8 (head)` |

Existing approval-snapshot, exclusion-over-inclusion, expiry, revocation
and worker-revalidation tests pass unchanged.

## Security implications

- Every authorization/scope/approval mutation is now attributable (actor
  id, project, identifiers, time) and committed atomically with the change.
- Consistent lock order removes a deadlock path and guarantees an approval
  snapshot reflects every scope change committed before it.
- No semantic change: admin-only guards, exclusion precedence, snapshot
  immutability, invalidation on change, expiry, revocation and worker
  revalidation are exactly as before (covered by the pre-existing tests).
- Sensitive free text is kept out of the audit log by construction.
- Developers can no longer run the suite against the development database
  by accident.

## Migration decision

**None.** `audit_events` already holds event type, actor, project, asset,
outcome, detail and JSONB metadata; the new events need nothing else.

## Remaining limitations

1. Running scan jobs are not re-evaluated when an authorization is revoked
   or expires mid-run (cancel is queued-only). Unchanged; a later phase.
2. Exclusions belonging to a revoked authorization are ignored by design
   (`exclusion_revoked`); product decision to confirm.
3. Audit rows are application-insert-only; no database-level immutability
   (trigger/privilege split) yet.
4. The list filter evaluates "now" at request time in the API process
   clock, like the model property.

## Backend contract for the frontend (stable)

| Method & path | Role | Notes |
| --- | --- | --- |
| `POST /api/v1/projects/{id}/authorizations` | admin | `AuthorizationCreate`; 409 duplicate reference |
| `GET /api/v1/projects/{id}/authorizations?limit&offset&status=` | analyst, admin | `status` ∈ draft/pending/active/expired/revoked |
| `GET /api/v1/authorizations/{id}` | analyst, admin | includes `effective_status`, `current_approval_id/version` |
| `PATCH /api/v1/authorizations/{id}` | admin | invalidates current approval; 409 if revoked |
| `POST /api/v1/authorizations/{id}/revoke` | admin | `{reason}` required; irreversible |
| `POST/GET /api/v1/authorizations/{id}/scope` | admin / analyst+admin | `{asset_id, decision, reason?}`; reason required for `excluded` |
| `DELETE /api/v1/authorizations/{id}/scope/{entry_id}` | admin | invalidates approval |
| `POST /api/v1/authorizations/{id}/approve` | admin | no body; 409 unless active, unexpired, has entries, changed since last approval |
| `GET /api/v1/authorizations/{id}/approvals` | analyst, admin | newest first; snapshots; `is_current` |
| `GET /api/v1/assets/{id}/authorization-status?module=` | analyst, admin | reasoned decision |
| `GET /api/v1/audit-events?project_id=` | existing | now shows the six new event types |
