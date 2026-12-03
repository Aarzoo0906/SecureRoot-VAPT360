# VEX and advanced vulnerability intelligence (Phase 2B)

Status as of 2026-12-02. Optional module `sbom-vex`, **off by default**
(`FEATURE_SBOM_VEX_ENABLED=false`). It is mounted only when
`FEATURE_SBOM_ENABLED`, `FEATURE_SBOM_VULNERABILITIES_ENABLED` and
`FEATURE_SBOM_VEX_ENABLED` are all true. Migration `a4c6e8f0b2d1` creates its
five tables. It has been verified on a disposable PostgreSQL database only; it
is **not** applied to `vapt360` or `vapt360_test`. Verification record:
[phase2b-vex-report.md](phase2b-vex-report.md).

VEX (Vulnerability Exploitability eXchange) documents state whether a product
is affected by a vulnerability. VAPT360 imports them per project, applies
their statements only to SBOM components with the **same exact identifier**,
and shows them next to the Phase 2A automated matches for analyst review.
VEX never changes an automated match, never creates or closes a finding, and
**"affected" never means "exploitable"**.

## 1. Supported documents

| Format | Versions | Serialisation | Detected by |
| --- | --- | --- | --- |
| CycloneDX VEX (`vulnerabilities[].analysis`) | 1.4, 1.5, 1.6 | JSON | `bomFormat: "CycloneDX"` and `specVersion` |
| OpenVEX | 0.2.0 | JSON | `@context: "https://openvex.dev/ns/v0.2.0"` |

Refused before any statement is stored (the attempt is recorded as a
*failed* document with its errors, and no content is kept): XML (refused
without parsing, so no entity expansion is possible), other OpenVEX contexts,
other CycloneDX versions, non-UTF-8, non-JSON, a CycloneDX `serialNumber`
that is not a `urn:uuid`, a document over 5 MiB, JSON deeper than 40 levels
or larger than 500,000 nodes, more than 10,000 statement rows (a statement
times its products), or more than 50,000 CycloneDX components.

Links inside documents (`@id`, references, advisories) are **never fetched**.
Signatures are **not verified**: every document is stored with
`provenance = 'unverified'`, and the UI says so wherever an author or
publisher is shown. Author and publisher are as stated in the document.

## 2. Status and justification mapping

Internal statuses are the four VEX statuses: `affected`, `not_affected`,
`fixed`, `under_investigation`. The original value is kept as
`status_source` / `justification_source`.

| CycloneDX `analysis.state` | Internal status |
| --- | --- |
| `exploitable` | `affected` |
| `in_triage` | `under_investigation` |
| `not_affected`, `false_positive` | `not_affected` |
| `resolved`, `resolved_with_pedigree` | `fixed` |
| *(missing)* | statement skipped, warning `no_analysis_state` |

| CycloneDX `analysis.justification` | Internal justification |
| --- | --- |
| `code_not_present` | `vulnerable_code_not_present` |
| `code_not_reachable` | `vulnerable_code_not_in_execute_path` |
| `requires_configuration`, `requires_dependency`, `requires_environment`, `protected_by_compiler`, `protected_at_runtime`, `protected_at_perimeter`, `protected_by_mitigating_control` | kept as is |

OpenVEX statuses map one to one; its five justifications
(`component_not_present`, `vulnerable_code_not_present`,
`vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary`,
`inline_mitigations_already_exist`) are kept. OpenVEX rules are enforced:
`not_affected` needs a justification or an impact statement, `affected` needs
an action statement. CycloneDX `detail` becomes the impact statement for
`not_affected`; `recommendation` / `workaround` become the action statement
for `affected` and `under_investigation`. CycloneDX `response` values
(`can_not_fix`, `will_not_fix`, `update`, `rollback`, `workaround_available`)
are kept.

Free text is truncated to 8,000 characters; a bounded copy (at most 16 KiB)
of every original statement is kept for audit.

## 3. Import lifecycle

> **Phase 2 completion (2026-12-03):** imports are **asynchronous** (202 with a `queued` document, then
> `processing` -> `completed` | `failed`), the bytes of a **withdrawn** document can be re-imported explicitly as a new
> document (`reimport=true`), and stale decisions are **pair-specific**. Details:
> [phase2-completion.md](phase2-completion.md), sections 7 and 8. The rules below still apply inside the background import.

* **Hash and duplicates.** SHA-256 of the exact bytes. The same bytes already
  queued, processing or imported (and not withdrawn) in the project → 409 `duplicate_document` (audited), checked before
  parsing; a partial unique index also refuses concurrent duplicates.
* **Versions.** Documents with the same format and source document id
  (`@id` / `serialNumber`) form a group. The same id and version with
  different bytes → 409 `document_version_exists`. A newer version (by
  version, then update/issue time, then upload time) **supersedes** the
  older ones (`lifecycle_status = superseded`, `superseded_by_id`).
* **Withdrawal.** An analyst or admin can withdraw an imported document (with
  an optional reason). Withdrawn and superseded documents keep their rows and
  history but no longer count in reconciliation.
* **Idempotency and atomicity.** One transaction per import: document,
  statements, correlation links and audit events commit together or not at
  all. Failed documents keep their validation errors, not their content.
* **Bounded processing.** Parsing, storage and correlation run in the VEX import
  executor (1 running, 4 waiting per API process; 503 `import_capacity_busy` with `Retry-After` when full). Statements are inserted in
  bulk, and correlation does one inventory read, one statement read, grouped
  updates and one bulk insert (no per-statement queries).

## 4. Correlation (VEX statement → SBOM component)

Only exact identifiers, only within the same project:

1. **Package URL** (preferred): type, namespace, name and version must equal
   the component's (PyPI names normalised as in PEP 503; GitHub, Bitbucket and
   Composer names case-folded). Qualifiers in the statement must all be present
   on the component.
2. **CPE 2.3**, when no PURL matched: part, vendor, product and version must be
   concrete and equal.

Results per statement:

| Correlation | Meaning | Applied? |
| --- | --- | --- |
| `resolved` | exactly one component identity | yes |
| `ambiguous` (`multiple_component_identities`) | more than one component identity (for example two `arch` qualifiers) | **no** |
| `unresolved` | `product_version_unspecified`, `cpe_not_specific`, `no_product_identifier`, `bom_link_not_supported`, `unresolved_reference`, `version_ranges_not_supported` | **no** |
| `not_in_project` | no component of this project has the identifier | no |

Names are never matched fuzzily. Another project's inventory is never read.
When SBOM documents are imported after a VEX document was correlated, the
overview shows a stale-correlation notice and an analyst can **re-correlate**
the document. Correlation is refused (422 `inventory_too_large`) above 200,000
distinct component identities in a project rather than being truncated.

Vulnerability identity follows the Phase 2A canonical rule: exactly one CVE
among the identifier and its aliases wins; otherwise the catalogue's
canonical id for the identifier; several CVEs → `ambiguous` (kept, flagged);
unknown → `not_in_catalogue` (kept under its own id).

## 5. Reconciliation and the trust policy

For every (vulnerability, component) pair that has a Phase 2A match, an
applicable statement or an analyst decision:

* Statements count only when correlated (`resolved`), from an active,
  completed document, with a non-ambiguous vulnerability identity.
* Per publisher (case and spacing ignored) only the **newest** statement
  counts; older ones are shown as superseded.
* Publishers whose newest statuses differ → **conflict**: no VEX status is
  chosen automatically.
* **Trust policy (corrective task M1, 2026-12-02).** Imported documents are
  unverified and their statements are **advisory**. A statement never becomes
  the effective status by itself, whatever its status, justification or
  stated publisher (a publisher name is not trust). The **effective status
  is only ever a current analyst decision**; otherwise there is none.
  Before this correction a single non-conflicting statement (for example a
  justified `not_affected`) became the effective status without review.
* **Accepting** a statement = an admin or analyst with project write access
  records a decision naming that statement with verdict `accepted` and the
  statement's own status (the server refuses another status:
  `accepted_status_mismatch`). The statement must belong to the same
  organisation and project, name the same vulnerability and be correlated to
  the same component (`statement_not_applicable` otherwise). **Rejecting** =
  verdict `rejected` with the analyst's own status; the rejected statement
  stays listed (with its document) for audit and never influences anything.
  Decisions are stored separately from documents and statements; Phase 2A
  matches are never written.
* **Review states** (per pair, in priority order): *Reopened for review*;
  *Stale*; *Accepted by analyst*; *Rejected by analyst*; *Analyst decision*
  (no statement named); *Conflicting*; *Awaiting analyst review* (statements
  exist, no decision); *No VEX statement*. Each statement is shown as
  *Imported / unverified*, *Accepted by analyst* or *Rejected by analyst*.
* **Stale rule.** A decision is stale, not effective and flagged when (a) an
  applicable statement was imported after the decision was last changed,
  (b) a Phase 2A analysis completed after it, or (c) it accepted a statement
  that no longer applies (document withdrawn or superseded, or the statement
  no longer correlated). An analyst must decide again.
* **Review required** when: statements await review; conflicting statements
  (also after a decision, which stays effective); `not_affected` without a
  justification or impact statement; a reopened or stale decision.
* Every pair carries an **explanation** built from fixed sentences, including
  that the automated match is unchanged and that affected does not confirm
  exploitability.

### 5.1 Bounded reconciliation (corrective task M2, 2026-12-02)

Before: every review page, the overview and every import loaded all of the
project's matches, applicable statements and decisions into the API process
and reconciled them in Python. Now:

* `repository.pair_summaries` / `pair_page` / `pair_counts` evaluate the
  rules above in **one PostgreSQL statement** (CTEs: applicable statements,
  newest per publisher via `DISTINCT ON`, matches of the latest completed
  analysis, decisions with a keyed join to the accepted statement). Filters
  (status, decided-by, review state, review required, conflict, search),
  ordering (review required, conflicts, identifier), pagination and the
  overview/review counts all run in the database; nothing project-wide is
  loaded into the application.
* The Python reconciler then runs only for the pairs of the requested page
  (≤ 200) to build statement lists and explanations; the vulnerability and
  component views are limited to 200 pairs; the conflict check after an
  import is limited to the vulnerabilities that document names.
* Parity of the SQL and Python rules is asserted on a mixed dataset
  (`test_sql_pair_summary_agrees_with_the_python_reconciler`), paging of
  5,000 pairs by `test_reconciliation_of_5000_pairs_is_paged_in_postgresql`,
  and RLS on the new statements by `test_pair_summary_sql_runs_under_rls`.
* Remaining bound: the database still evaluates the whole project's pairs per
  request (linear in pairs, no application memory); there is no row cap.
  Measurements: section 12.

## 6. Analyst decisions

One decision per (project, vulnerability, component): status, justification
(from the list above), comment, up to 20 evidence references (ticket ids or
http(s) links, at most 500 characters each, never fetched), remediation, and
optionally one statement marked `accepted` or `rejected` (it must belong to
the project, name the same vulnerability and be correlated to the
component). Changes use optimistic concurrency (`expected_version`; a stale
version → 409 `decision_changed`). A decision can be reopened (409
`decision_already_open` if it already is). Every create, change and reopen
appends a row to `vex_decision_events`, which the application can only
insert and read. Viewers can read decisions and history but never change them.

## 7. Advanced vulnerability intelligence

`GET /sbom/vex/vulnerabilities/{vuln_id}` adds catalogue intelligence for the
identifier, from the existing Phase 2A catalogue (no new sources, no network):
identifiers grouped as CVE / GHSA / OSV-style / other, each source record's
status, published / modified / withdrawn / imported times and highest CVSS
base score, the latest source import, the catalogue snapshot (last finished
sync run) and **conflicting source data**: sources disagreeing on status,
CVSS base scores differing by 2.0 or more, and aliases pointing to more than
one CVE. Absent values stay absent.

## 8. API (`/api/v1/sbom/vex`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| POST | `/documents?project_id=&file_name=` | analyst or admin + project write | upload (raw JSON body ≤ 5 MiB; 201, 409, 413, 415 multipart, 422 recorded failure, 429, 503) |
| GET | `/documents`, `/documents/{id}` | tenant member + project read | list (filters: import status, lifecycle, format, search) and detail with errors, warnings and correlation counts |
| POST | `/documents/{id}/withdraw`, `/documents/{id}/correlate` | analyst or admin + project write | withdraw (409 when not withdrawable); re-correlate with the current inventory |
| GET | `/statements`, `/statements/{id}` | tenant member + project read | statements with correlation, components and the bounded original statement |
| GET | `/reconciliation` | tenant member + project read | one page of pairs with review state, effective (analyst) status, conflicts, review reasons and explanations; filters `status`, `source` (`analyst` or `none`), `review_state`, `review_required`, `conflict`, `q`; counts for the whole project (computed in PostgreSQL) |
| GET | `/vulnerabilities/{vuln_id}`, `/components/{identity_key}` | tenant member + project read | VEX view of one vulnerability (with intelligence) or one component |
| GET | `/overview`, `/status` | tenant member + project read | dashboard counts; supported formats, `provenance: unverified`, `signature_verification: false` |
| POST | `/decisions` | analyst or admin + project write | create (409 `decision_exists`, 404 component not in project, 422 `statement_not_applicable`, 422 `accepted_status_mismatch` when an accepted statement's status differs) |
| PATCH | `/decisions/{id}` | analyst or admin + project write | change with `expected_version` |
| POST | `/decisions/{id}/reopen` | analyst or admin + project write | reopen with `expected_version` |
| GET | `/decisions/{id}/history` | tenant member + project read | append-only history |

Pages are capped at 200 items and offsets at 100,000. Uploads are rate
limited to 10 per user per 10 minutes; decisions and re-correlation to 60 per
user per 10 minutes. Error details are fixed codes or parser issue codes,
never exception text. Every route checks project access before reading.

## 9. Data model and security

| Table | Purpose | `vapt360_app` | `vapt360_worker` |
| --- | --- | --- | --- |
| `vex_documents` | uploads (completed and failed), provenance, lifecycle | SELECT, INSERT, UPDATE | none |
| `vex_statements` | normalised statements, correlation result | SELECT, INSERT, UPDATE | none |
| `vex_statement_components` | statement → component identity links | SELECT, INSERT, DELETE | none |
| `vex_decisions` | current analyst decision per pair | SELECT, INSERT, UPDATE | none |
| `vex_decision_events` | append-only decision history | SELECT, INSERT | none |

Every table carries `organization_id` and `project_id`, has row-level
security enabled with the standard `tenant_isolation` policy (tenant scope,
own organisation, project in own organisation; `USING` and `WITH CHECK`),
and PUBLIC has no privileges. Composite foreign keys `(id, project_id)` keep
children in their parent's project. CHECK constraints bound sizes, the
status and justification vocabularies, identifier formats, the
content/import-status relationship, `provenance = 'unverified'` and the
withdrawal timestamp. No DELETE is granted on documents, statements,
decisions or history.

Audit events (all with project and organisation): `sbom.vex_upload_requested`,
`sbom.vex_validation_completed`, `sbom.vex_import_completed`,
`sbom.vex_import_rejected` (duplicate, version exists, invalid or
unsupported), `sbom.vex_statements_correlated` (with counts),
`sbom.vex_document_superseded`, `sbom.vex_document_withdrawn`,
`sbom.vex_conflict_detected`, `sbom.vex_decision_created`,
`sbom.vex_decision_updated`, `sbom.vex_decision_reopened`.

The frontend renders every value from a VEX document as text (never HTML),
shows fixed messages for every refusal, validates URL state and decision
input before sending, and loads the VEX page and cards only while the module
is enabled.

## 10. User guide

* **SBOM Management → VEX** (visible only with the module). Tabs: Overview
  (counts, stale-correlation notice, recent documents), Documents, Statements
  (filter by status and by whether they were applied, with the reason),
  Review (every pair; "Needs review only" filter).
* **Upload VEX** (admins, analysts): choose a JSON file; a rejected document
  shows its errors and can be opened later from the Documents tab.
* **Review a pair:** open a row; read the review state, the explanation, the
  statements per publisher (each marked *Imported / unverified*, *Accepted* or
  *Rejected*) and the automated match. **Accept** prefills the form with that
  statement's status and justification; **Reject** asks for your own status.
  Nothing changes until you choose *Record decision*. Reopen later if needed;
  every change is in the history. Use the *Review state* filter (for example
  *Awaiting analyst review*) to work through unreviewed statements.
* **Vulnerability detail** and the **component Vulnerabilities tab** show a
  VEX card (status per component, intelligence and conflicts) with a link to
  the review.

## 11. Limitations

* Signatures (JSON Web Signature, CycloneDX `signature`) are not verified;
  provenance is always unverified.
* JSON only: CycloneDX XML VEX, CSAF VEX and OpenVEX versions other than
  0.2.0 are refused.
* No version ranges: CycloneDX `affects[].versions[]` and version-less
  product identifiers are recorded but not applied.
* BOM-Links (`urn:cdx:`) to other documents are not resolved.
* No automatic re-correlation after SBOM imports (the UI flags it).
* Asynchronous imports run in the API process; a restarted process leaves its documents `stalled`, marked failed
  (`abandoned`) at the next upload in that project after 30 minutes. Retry is a new upload.
* Reconciliation is evaluated by PostgreSQL per request over the project's
  pairs (no application memory, no row cap); projects beyond 5,000 statements
  / 4,500 pairs have not been measured.
* A publisher cannot be marked as trusted: every imported statement needs an
  analyst decision before it is effective, which is deliberate review work.
* No live synchronisation of vulnerability sources (unchanged from Phase 2A).
* VEX does not create, change or close findings, and does not change Phase 2A
  analysis results. Since the Phase 2 completion an **analyst** decision on a pair linked to a finding is shown on
  the finding with a suggested status change that a user applies explicitly
  ([phase2-completion.md](phase2-completion.md), section 5).

## 12. Performance (measured 2026-12-02)

Development machine with about 8 GB RAM, PostgreSQL 16 in Docker, one guarded
API process (vapt360_app, RLS) on a disposable database, through the real
HTTP API. One project, 5,000 SBOM components, one OpenVEX document with 5,000
statements (874 KB; 4,500 match a component, 500 do not):

| Operation | Time |
| --- | --- |
| VEX upload: parse, store, correlate, conflict check | 17.2 s |
| Reconciliation page (4,500 pairs computed, 50 returned) | 1.48 s |
| Reconciliation, "needs review" filter | 1.76 s |
| Statements page (200) / last page | 0.24 s / 0.27 s |
| Overview | 1.25 s |
| Component VEX view | 0.16 s |
| Re-correlation of the document | 9.5 s |

API process working set: about 122 MB before, about 149 MB after. The first
measurement found a defect: statement queries joined the document entity and
loaded the stored file (`content`) once per row, which ran out of memory at
5,000 statements. `vex_documents.content` and `vex_statements.source_statement`
are now deferred (never loaded with the row); the failed upload left no rows
(the import is one transaction). Larger projects were not measured;
reconciliation is computed per request and grows with the number of pairs.

### 12.1 Corrective task M2 (2026-12-02): before and after

Same procedure, fresh disposable database each time, real HTTP API as
`vapt360_app`, 5,000 components, one OpenVEX document with 5,000 statements
(4,500 pairs), measured immediately after the import:

| Operation | Before (whole project in Python) | After (SQL summary, one page in Python) |
| --- | --- | --- |
| Reconciliation page (50 of 4,500) | 2.061 s | 0.239 s |
| Reconciliation, "needs review" filter | 1.997 s | 0.245 s |
| Overview | 2.639 s | 0.143 s |
| Statements page | 0.145 s | 0.098 s |
| Upload, parse, store, correlate | 11.03 s | 7.37 s |
| Re-correlation | 7.02 s | 6.08 s |
| API working set before → after the run | 121 → 149 MB | 121 → 144 MB |

The earlier 17.2 s upload in section 12 was measured on another day under
other load; compare only rows of this table. Statement counts and pages were
unchanged by M2; the upload and re-correlation also run the conflict check,
now limited to the uploaded document's vulnerabilities. Without planner
statistics (data inserted in the same transaction) the summary statements
took about 0.2 s for 5,000 pairs after removing a redundant join condition
that caused one index scan of the whole project per statement.

## 13. Tests

| Suite | Command (from `backend/` or `frontend/`) |
| --- | --- |
| Parser, correlation, reconciliation, API, migration (no database) | `venv/Scripts/python -m pytest --noconftest tests/test_sbom_vex_parsing.py tests/test_sbom_vex_reconciliation.py tests/test_sbom_vex_api.py tests/test_sbom_vex_migration.py` |
| PostgreSQL (RLS, grants, constraints, real import / correlation / decisions, isolation, audit) | `tests/test_sbom_vex_database.py`, only through a guarded runner pointed at a fresh disposable database (conftest migrates its target) |
| Frontend unit | `npm test` (`src/utils/sbomVex.test.ts`) |
| Mocked browser | `npx playwright test e2e/sbom-vex.spec.ts` |
| Real browser | `e2e-real/vex.real.spec.ts` (VEX on) and `e2e-real/disabled-vex.real.spec.ts` (VEX off) with `-c e2e-real/playwright.real.config.ts` and the `CP4B_*` variables |

## 14. Troubleshooting

| Symptom | Cause / action |
| --- | --- |
| No "VEX" in the navigation; `/api/v1/sbom/vex/*` is 404 | One of the three flags is off, or migration `a4c6e8f0b2d1` is not applied. |
| 409 `duplicate_document` | The same bytes are already imported in this project; open the existing document. |
| 409 `document_version_exists` | Same document id and version with different content; the publisher must issue a new version. |
| 422 with `document_id` | The document was rejected and recorded; its errors are on the document. |
| Statements "Unresolved" / "Ambiguous" | See the reason shown; add versions or qualifiers to product identifiers, or use exact PURLs/CPEs. |
| Stale-correlation notice | SBOMs changed after correlation; open the document and choose Re-correlate. |
| 409 `decision_changed` | Someone changed the decision; reload and repeat the change. |
| 503 `parser_busy` | The bounded parser is full; retry after `Retry-After`. |

## 15. Future improvements

Signature verification (JWS / CycloneDX signatures) with trusted publisher
configuration; CycloneDX XML VEX and CSAF VEX; version-range evaluation for
`affects[].versions[]`; automatic re-correlation after SBOM imports;
cached or incremental reconciliation for very large projects; export of
analyst decisions as OpenVEX.
