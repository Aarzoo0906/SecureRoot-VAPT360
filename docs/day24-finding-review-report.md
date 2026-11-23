# Day 24: Finding Detail, Analyst Review, Notes and Evidence

**Date:** 2026-11-13
**Branch / HEAD:** `main` @ `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e` (nothing committed)
**Status:** **Complete** for the Day 24 scope. The one schema change (`finding_comments`) was approved for, and applied to, the **isolated test database only**. The development database still needs the operator's `alembic upgrade head` (§6, §13). Analyst *file* attachments are documented as a proposal and not built (§4.3).

Evidence tags: **[test]** = covered by an automated test that passed; **[exec]** = command executed with the stated result; **[code]** = implemented, verified by reading/typecheck only.

---

## 1. Initial implementation audit

Day 14 already delivered most of the review surface. Gap analysis before any change:

| Requirement | State before Day 24 | Action |
|---|---|---|
| Finding list, filters, search, sort, pagination | **Complete** (Day 14) | Reused. The scanner filter lacked Day 23 `openapi-checks` → added |
| Detail: title, description, severity, status, confidence, asset, scanner, first/last seen, occurrence count, CWE/CVE/CVSS, remediation, references | **Partial**: project not shown; fingerprint not shown; missing description/remediation/references were *hidden*, so "not provided" was indistinguishable from "empty" | Added project name, fingerprint, scanner + rule, separate CWE/CVE rows; explicit "Not provided by the scanner" vs "None recorded" |
| Status history (actor, time, reason) | **Complete** (`GET /history`) | Reused; empty state and wrapped reasons added |
| Status transitions, required reasons | **Complete** (`finding_lifecycle.ALLOWED_TRANSITIONS`, `REASON_REQUIRED`) | Unchanged; the UI now shows "(reason required)" and validates length |
| Unauthorized transitions | **Complete** (viewer 403) | Reused |
| Concurrent updates | **Partial**: the `FOR UPDATE` lock serialised requests, but an analyst acting on an outdated screen was silently applied on top of someone else's change | **Added** optional `expected_status` → 409 |
| Confirmation for consequential actions | **Missing** | `ConfirmDialog` for resolved / accepted risk / false positive / reopen |
| Toast feedback | **Partial** (inline text only) | Toasts added (success, error, conflict) |
| Evidence excerpt + hash (latest) | **Complete** (Day 14, redacted at ingestion) | Reused; added when and which job recorded it |
| Evidence per occurrence, metadata | **Partial**: API returned it, UI showed only time/job/version | Per-detection expandable excerpt, hash, metadata, "show more" paging |
| Evidence read-path safety | **Partial**: relied solely on ingestion-time redaction | Added re-redaction and re-bounding on read (defence in depth) |
| Analyst-added evidence / attachments | **Missing**; needs a storage architecture | **Not built**; proposal in §4.3 |
| Analyst comments | **Missing**; no table | **Added** (`finding_comments`, approved migration) |
| Reopen on reappearance; no auto-resolve | **Complete** (`reopen_by_system`; absent ≠ resolved) | Reused; regression test with comments added |
| Unsafe or requiring correction | None found that weakened security. The "hidden when null" presentation was misleading and is corrected | — |

## 2. Completed requirements

| # | Requirement | Where | Evidence |
|---|---|---|---|
| 1 | Usable finding detail with all listed fields; unavailable vs empty distinguished | `pages/Findings.tsx`, `utils/findingReview.ts` | [test] (logic), [exec] tsc/lint/build |
| 2 | Analyst comments: analysts and admins write, viewers read, author + time, bound to the finding, append-only, validated, plain text | backend service/route + `FindingComments.tsx` | [test] |
| 3 | Evidence inspection: latest and per-detection excerpt, hash, time, job, scanner version, metadata; redaction and size bounds kept and reinforced | route `_safe_excerpt`, `EvidencePanel.tsx` | [test] |
| 4 | Status editing within the existing lifecycle; reasons; actor/time/reason history; stale-update 409; confirmation | route `update_status`, `StatusForm` | [test] |
| 5 | Review workflow: list → filter → open → inspect → read comments → add an observation → history → change status → confirmation feedback | `pages/Findings.tsx` | [code] + [test] (logic). Not exercised in a browser (§11) |

## 3. Existing functionality reused (not duplicated)

- `GET /findings`, `/summary`, `/{id}`, `/{id}/occurrences`, `/{id}/history`, `PATCH /{id}/status`: extended with fields only, no new parallel endpoints.
- `finding_lifecycle.change_status` / `ALLOWED_TRANSITIONS` / `REASON_REQUIRED` / `reopen_by_system`: unchanged.
- `finding_service.safe_evidence_excerpt`, `safe_metadata`, `MAX_EXCERPT`, `workers/redaction.redact_text`: reused for read-path and comment redaction.
- `audit_service.record`; `require_analyst_or_admin`, `get_current_user`.
- UI: `Card`, `Button`, `ConfirmDialog`, `States`, `SeverityBadge`, `StatusBadge`, `Table`, `useResource`, `useToast`, `canChangeFindings`, `riskAcceptanceUntil`.

## 4. New backend functionality

### 4.1 Comments

- **Model** `app/models/finding_comment.py`: `id`, `finding_id` (FK, CASCADE), `author_id` (FK users, SET NULL), `body` (Text, CHECK 1–4000), `created_at` (application wall clock, so ordering is stable).
- **Service** `app/services/finding_comment_service.py`:
  - **Normalisation:** CRLF/CR → LF; trailing spaces and surrounding whitespace trimmed; four or more consecutive newlines collapsed to three.
  - **Rejection:** control characters (incl. NUL) are rejected, not dropped; empty text and text over 4000 characters are rejected.
  - **Redaction:** the evidence redaction patterns are applied, and the result reports whether anything was redacted.
  - **Audit:** a `finding.comment_added` event with ids, length and the redacted flag, **never the text**.
- **Routes:**
  - `GET /api/v1/findings/{id}/comments`: any authenticated user; oldest first; paginated, `limit` ≤ 200.
  - `POST /api/v1/findings/{id}/comments`: analyst or admin; 201.
  - No `PATCH`, `PUT` or `DELETE` exists (405) [test].
- **Schemas:** `FindingCommentCreate` (`extra="forbid"`, transport bound of 8000 characters), `FindingCommentResponse`, `FindingCommentPage`.

### 4.2 Detail, status and evidence

- `FindingDetailResponse` gains `evidence_seen_at`, `evidence_scan_job_id`, `project_name` and `comment_count`. All additions; no existing field changed.
- `FindingStatusUpdate.expected_status` (optional). On mismatch, under the existing row lock, the server returns **409** and nothing is written. Omitting the field keeps the Day 14 behaviour, so existing clients and tests are unaffected.
- Read-path evidence guard: `_safe_excerpt()` (redact + 2,000 bound) on detail and occurrence excerpts; `safe_metadata()` on occurrence metadata.

### 4.3 Analyst-added evidence: proposal only (not implemented)

Attachments need durable file storage, which the current architecture lacks. Per §7 of the brief, I stopped here. Proposal for approval:

- A `finding_evidence_items` table: finding FK, uploader, kind (`text_excerpt` | `screenshot_png`), `sha256`, `size_bytes`, `storage_key` (opaque, never returned), redacted `caption`, `created_at`, plus `archived_at` (append-only).
- Text excerpts would live in PostgreSQL (≤ 2,000 characters, redacted like scanner evidence). Images would go to the local mounted artifact volume designed for MobSF builds (`docs/mobsf-phase-a-validation.md` §7.4): random storage tokens, 0600 files, magic-byte check, a size cap, re-encoding to strip metadata, and served only through an authorised, `Content-Disposition: attachment`, `nosniff` route.
- No binaries in PostgreSQL, no object storage, no raw APK/IPA download.

Until approved, analysts record observations as comments.

## 5. New frontend functionality

| File | Purpose |
|---|---|
| `src/utils/findingReview.ts` (new) | Pure logic: comment normalisation mirroring the server; `factText` / `cvssText` (unavailable vs empty, never invented); `transitionOptions` (mirror of the lifecycle table, with reason and confirmation flags); `reasonProblem`; `isStaleConflict`; `metadataRows`; `shortHash` |
| `src/components/findings/FindingComments.tsx` (new) | Thread (oldest first, author, `<time>`), loading, empty, error and "show more" states; form for analysts and admins only (counter, validation, toast, redaction notice); read-only note for viewers; bodies rendered as React text nodes |
| `src/components/findings/EvidencePanel.tsx` (new) | Latest excerpt with recorded-at and job; per-detection expandable excerpt, hash, scanner version, raw reference, metadata; paging. No download or path anywhere |
| `src/pages/Findings.tsx` (modified) | New facts (project, scanner + rule, fingerprint, CWE/CVE split); always-visible description, remediation and references with explicit placeholders; evidence and comments sections; status form with "(reason required)", inline reason validation, `ConfirmDialog` for closing and reopening, `expected_status`, 409 → toast + reload, success and error toasts; `min-w-0` to stop long fingerprints and evidence overflowing on narrow screens |
| `src/services/findings.ts` (modified) | `FindingComment` type, `listComments`, `addComment`, `expected_status`, new detail fields; import specifier `./api.ts` (consistent with the other services; needed by the Node test runner) |
| `src/utils/findings.ts` (modified) | `openapi-checks` label; `FINDING_SCANNERS` list |

The dashboard and the list page are unchanged apart from the extra scanner filter option.

## 6. Database changes

| Item | Value |
|---|---|
| Migration | `backend/alembic/versions/2026_11_13_0900-f4a1c9e7b2d6_finding_comments.py` (revision `f4a1c9e7b2d6`, down_revision `e8f3b0d5c2a4`) |
| Why | Comments are a new kind of record. No existing table fits; using one (e.g. status history or audit) would mix concerns and break their invariants |
| Objects | Table `finding_comments`; PK; FKs `finding_id → findings.id ON DELETE CASCADE`, `author_id → users.id ON DELETE SET NULL`; CHECK `ck_finding_comments_body_length` (1–4000); indexes on `finding_id`, `author_id`, `created_at` |
| Affected existing tables | None altered (new FKs reference `findings` and `users`) |
| Upgrade | Creates the empty table and indexes. No data migration |
| Downgrade | Drops the indexes and the table, and with them every comment (notes only; nothing references the table) |
| Applied to | **`vapt360_test` only** (approved 2026-11-13), automatically by the guarded `pytest` fixture. `alembic check` against it: "No new upgrade operations detected" [exec]. The round-trip test (`test_migration_upgrade_and_downgrade_preserve_rows`) now runs down to `a3c368f65aad` and back up through `f4a1c9e7b2d6` [test] |
| Development DB | **Not touched.** Read-only check: `vapt360` is at `c41f7b92d5e8` and has no `finding_comments` [exec]. The Day 23 migrations (`d7e2a9c4b1f3`, `e8f3b0d5c2a4`) and this one are pending there; the operator runs `cd backend && python -m alembic upgrade head` |

## 7. Security review

| Area | Finding |
|---|---|
| Authorization | All new endpoints need a token (401) [test]. Writing comments needs analyst or admin; viewers get 403 and nothing is written [test]. A viewer cannot change status even with `expected_status` [test]. **Limitation, unchanged:** roles are global, with no per-project membership, so any signed-in user can read any project's findings and comments (documented since Day 14) |
| Cross-project integrity | Comments are addressed only by finding id and bound by FK. Listing finding A never returns B's comments [test]. The audit event carries the finding's own project and asset ids [test] |
| HTML / script injection | Comments are stored and returned verbatim as JSON data [test]. The UI renders them as text nodes. A static guard asserts that no `dangerouslySetInnerHTML`, `innerHTML`, `eval` or `new Function` appears in the review UI and that bodies render via `{c.body}` [test]. Reference links keep `rel="noopener noreferrer"`; references are validated as http(s) at ingestion |
| Sensitive leakage | Pasted bearer tokens and `password=` values are redacted before storage; the response reports `redacted: true` [test]. Audit events never contain comment text [test]. Evidence is re-redacted on read: a raw token and AWS key id planted directly into an occurrence row did not appear in detail or occurrence responses, and a secret-named metadata key was dropped [test] |
| Size limits | Comments: 4000 (service + DB CHECK) [test], with an 8000 transport bound [test]. Evidence: the 2000 column limit is DB-enforced [test], and API excerpts are ≤ 2000 [test] |
| Path traversal / files | No file, path or download is exposed or accepted by any new code. The UI guard asserts the evidence panel has no download, `href`, `window.open` or raw-output access [test] |
| Audit history | Status history stays insert-only; comments are append-only with no mutation routes [test]. Database-level immutability triggers are still absent (existing debt) |
| Concurrency | `FOR UPDATE` serialisation (Day 14) plus the `expected_status` 409: a stale second analyst is refused with no history row [test], and a duplicate of an already-applied change is refused [test]. Comments are insert-only, so they have no write conflicts |
| Error leakage | Validation errors are fixed messages. The 409 message names the current status, which the caller is already allowed to read |
| Ingestion regression | A reappearing resolved finding is reopened by the system, keeps its id and comments, and is never auto-resolved [test]; the full ingestion suite passes [test] |
| Not addressed | No rate limit on comment creation (none exists elsewhere either). The redaction can also mask harmless text that looks like `password=…`; this is intended, and the user is told |

## 8. Backend test results [exec]

All runs used `TEST_DATABASE_URL` → `127.0.0.1:5433/vapt360_test`. Before the first database-backed run, `tests/db_guard.assert_safe_test_database` passed and the connected `current_database()` was `vapt360_test`. The guard refuses any fallback to `DATABASE_URL`.

| Run | Result |
|---|---|
| Baseline, finding suites before changes (`test_findings_api`, `test_finding_lifecycle`, `test_finding_ingestion`, `test_finding_models`, `test_finding_identity`) | **199 passed** |
| New `tests/test_finding_review.py` | **30 passed** (first run: 3 failures, fixed: same-transaction timestamp ties → application timestamps; 2001-character excerpt rejected by `varchar` → test accepts `DataError` too) |
| **Full backend suite** | **908 passed, 0 failed, 0 skipped** in 156 s (Day 23 report: 878; +30 new) |
| `python -m compileall -q app tests` | OK |
| `alembic check` (test DB) | No drift |

New backend tests cover:
- token required; viewer read-only; analyst and admin comment with author and time
- 404 for an unknown finding; cross-project binding; append-only (405); pagination
- 9 invalid-content cases; normalisation and verbatim HTML; redaction and audit text-freedom
- DB length CHECK; comments surviving re-ingestion and system reopen
- detail evidence context and project; read-path redaction of planted secrets; evidence size bound; per-occurrence evidence
- required reasons; disallowed transition; history actor, time and reason
- stale 409; duplicate-change 409; viewer with `expected_status`

`test_finding_models.THIS_REVISION` was updated to `f4a1c9e7b2d6`.

## 9. Frontend test results [exec]

| Run | Result |
|---|---|
| `npm test` (Node built-in runner) | **211 passed, 0 failed** (70 suites). New: 28 (`utils/findingReview.test.ts` 14, `services/findings.test.ts` 6, `components/findings/renderingSafety.test.ts` 8). The pre-existing tests (211 − 28 = 183) all pass |

New frontend tests cover:
- comment validation (empty, control characters, length, normalisation identical to the server, HTML kept as text)
- unavailable-vs-empty rendering values; CVSS never invented
- transition options identical to the service table and the lifecycle; viewer gets none; reason and confirmation flags
- reason validation; 409 detection
- evidence metadata and hash helpers
- comment list and create requests and errors (422, 403); `expected_status` sent; 409 surfaced; new detail fields
- static rendering-safety and role-gating guards

**Not covered:** DOM rendering of the React components. The repository has no DOM test runner (jsdom / Testing Library), and adding packages was out of scope. Component behaviour is covered through the extracted logic and the static guards.

## 10. TypeScript, ESLint, production build [exec]

| Check | Result |
|---|---|
| `npx tsc -b --noEmit` | exit 0 |
| `npm run lint` (`eslint .`) | exit 0, no findings |
| `npm run build` | exit 0. Bundle `index-*.js` 575.17 kB (gzip 160.98 kB) with Vite's "chunks larger than 500 kB" advisory. Earlier reports do not record sizes, so whether this advisory predates Day 24 is not verified. `frontend/dist` is git-ignored |

## 11. Browser verification

**Not performed.** The development database lacks the Day 23 and Day 24 migrations, so the comment endpoints would fail against it. Pointing a running API at the test database would be inappropriate. Responsive behaviour is designed (existing `lg:grid-cols-3` layout, `min-w-0`, wrapping) but not observed.

## 12. Known limitations

1. Development DB migrations pending (Day 23 + Day 24): operator action.
2. No per-project membership: read access is global by role (unchanged platform design).
3. No analyst file attachments (§4.3 proposal awaits approval).
4. Comments cannot be edited or deleted, by design (append-only); a correction is a new comment.
5. No DOM-level component tests; no browser walkthrough.
6. No rate limiting on comment creation.
7. No DB triggers enforcing append-only for history and comments (application-enforced).
8. Redaction may mask benign `key=value` text in notes (intended; the user is told).

## 13. Remaining work

1. Operator: `cd backend && python -m alembic upgrade head` on the development DB, then a browser walkthrough (sign in → Vulnerabilities → open a finding → evidence → add a comment as analyst → check that a viewer is read-only → change status with confirmation → provoke a 409 from two sessions).
2. Decide on the evidence-attachment proposal (§4.3).
3. Optional: a DOM test runner for component tests (needs a package decision).
4. Next milestone: **Day 25, PDF reporting** (not started).

## 14. Final Git status

Recorded after the report was written; see the closing summary for the exact listing.

- Branch `main`, HEAD `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e`; nothing staged, nothing committed.
- Pre-existing tracked modifications preserved. Day 24 additionally modified: `backend/app/api/routes/findings.py`, `backend/app/models/__init__.py`, `backend/app/schemas/finding.py`, `backend/tests/test_finding_models.py`, `backend/README.md`, `frontend/src/pages/Findings.tsx`, `frontend/src/services/findings.ts`, `frontend/src/utils/findings.ts`. Of these, `models/__init__.py` and `test_finding_models.py` already carried Day 21–23 edits, which are kept.
- New untracked files: the migration, `finding_comment.py` model and service, `tests/test_finding_review.py`, `frontend/src/utils/findingReview{,.test}.ts`, `frontend/src/services/findings.test.ts`, `frontend/src/components/findings/` (3 files), and this report.
- No worker, scanner, container, Docker network, Compose file or development database was modified or started. Only the isolated test database was migrated, as approved.
