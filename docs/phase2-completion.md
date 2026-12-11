# Phase 2 completion: prioritisation, contextual risk, Finding Management integration and VEX workflow

Status: implemented and tested on disposable PostgreSQL databases (2026-12-03). Not applied to `vapt360` or
`vapt360_test`. Not production-ready without the release steps in section 12. The verification evidence is in
[phase2-completion-verification-report.md](phase2-completion-verification-report.md).

This document extends [vulnerability-intelligence.md](vulnerability-intelligence.md) (Phase 2A) and
[vex.md](vex.md) (Phase 2B). Everything here is part of the existing optional modules; no new feature flag was
introduced:

| Capability | Module (flag) |
| --- | --- |
| Calculated CVSS, KEV/EPSS, contextual risk, prioritised list, Finding Management integration | `sbom-vulnerabilities` (`FEATURE_SBOM_VULNERABILITIES_ENABLED`, needs `FEATURE_SBOM_ENABLED`) |
| VEX status in the list, pair-specific stale decisions, asynchronous VEX import, withdrawn re-import | `sbom-vex` (`FEATURE_SBOM_VEX_ENABLED`, needs both) |
| Asset criticality and exposure | core asset API (two nullable fields) |

All three flags default to `false`. The migration is `b6d8f0a2c4e6` (section 10).

## 1. Calculated CVSS scores

OSV records usually carry a CVSS vector without a base score. Such records used to be "unscored".

* `app/modules/sbom/vulnerabilities/cvss.py` calculates base scores for CVSS **2.0, 3.0 and 3.1** exactly as the
  FIRST specifications define them (v3.1 floating-point-safe Roundup, v3.0 round-up, v2 round to one decimal).
* **CVSS 4.0 is not calculated.** Its score comes from the specification's MacroVector lookup tables, which are not
  implemented. A v4.0 vector without a source score stays unscored with the code `cvss_v4_calculation_unsupported`.
* Validation is strict: the version prefix must agree with the stated version; every base metric exactly once with
  an allowed value; temporal/environmental metrics must be known keys with allowed values. Any violation gives no
  score and a fixed code (`cvss_vector_malformed`, `cvss_missing_base_metric`, `cvss_version_mismatch`, ...).
  A malformed vector is never scored as 0.
* The result is stored in `vuln_severities.calculated_base_score` and `calculation_code`, **next to** the source's
  `base_score`, which is never changed. New imports fill both; rows imported earlier are filled by
  `python -m app.cli rescore-cvss` (section 9).
* The severity band of a vulnerability uses the highest **source** score when any source supplied one, otherwise
  the highest **calculated** score. The API reports `severity_origin` (`source` or `calculated`); the UI labels a
  calculated score as calculated. `max_cvss_score` keeps its old meaning (source only).

## 2. Exploitation intelligence (CISA KEV, FIRST EPSS)

Imported from files the operator downloads, with the same CLI and target safety as OSV/NVD (no request is ever made
by the application):

* `import-kev`: the CISA KEV JSON catalogue. A KEV file is the complete catalogue: entries are inserted/updated;
  entries missing from a newer file keep their row with `removed_at` set and no longer count as known-exploited.
* `import-epss`: the FIRST EPSS CSV (`.csv` or `.csv.gz`) with its `#model_version,score_date` line. Rows are
  upserted by CVE; an older file never overwrites a newer score (`score_date` decides).
* Every import is a `vuln_sync_runs` row (`source` `kev` / `epss`) with counts and rejection codes.
* A vulnerability's CVE ids are its canonical id (when a CVE), its records' CVE aliases and NVD source ids.

EPSS is a probability of exploitation activity, not proof; KEV is evidence of exploitation in the wild. Absence of
KEV/EPSS data is reported as unknown, not as safe.

## 3. Contextual risk model

`app/modules/sbom_vulnerabilities/risk.py` (Python) and `prioritisation.py` (the same rules in SQL; a PostgreSQL test
proves both agree pair by pair).

Unit: one (vulnerability, component) pair. Its asset context comes from the assets linked to the active SBOM
documents that contain the component.

Inputs, kept separate and all returned by the API:

| Input | Source |
| --- | --- |
| Severity | highest source CVSS score, else highest calculated score |
| Exploitation | KEV listing (not removed); highest EPSS of the CVE ids |
| Asset criticality | `assets.criticality` (`critical`, `high`, `medium`, `low`, or unknown) |
| Asset exposure | `assets.exposure` (`internet_facing`, `internal`, `isolated`, or unknown) |
| Match confidence | Phase 2A match class |
| Effective VEX status | **analyst decision only** (M1 trust policy) |

Score (0-100, integer, exact decimal arithmetic):

1. Base B = CVSS x 10.
2. Exploitation E = +25 with a KEV listing; otherwise +15 for EPSS >= 0.5, +8 for EPSS >= 0.1, else 0.
3. Multipliers: criticality critical 1.25 / high 1.10 / medium 1.00 / low 0.80; exposure internet-facing 1.20 /
   internal 0.90 / isolated 0.70.
4. Score = clamp(round half up((B + E) x criticality x exposure), 0, 100).

Levels: >= 85 critical, >= 65 high, >= 40 medium, otherwise low. A KEV listing raises the level to at least high.

Unknown values:

* An unknown criticality or exposure uses x1.00, **or the worst known value of the component's other assets if that
  is higher**. An unknown never lowers the risk.
* The numeric score is reported only when severity, criticality and exposure are all known. Otherwise the level is
  reported as **provisional**, the score is withheld and the unknown inputs are listed.
* No CVSS score of any kind: level `undetermined` (or `high` with a KEV listing), no score. Missing data is never
  scored as 0.

VEX: only an analyst decision `not_affected` / `fixed` changes the result (levels `not_affected` / `fixed`, ranked
last, reopenable). Imported statements, conflicts and awaiting-review states are explained but change nothing.

Match confidence does not change the score. It is reported as the certainty of the result and is the tie-break when
ranking. Each pair carries a plain-text explanation that names every input and how it was used.

## 4. Prioritised vulnerability list

`GET /api/v1/sbom/vulnerabilities` now evaluates, in one PostgreSQL statement, every pair of the latest completed
analysis and aggregates per vulnerability (its riskiest pair represents it). New parameters:

| Parameter | Values |
| --- | --- |
| `sort` | `severity` (default, unchanged), `risk`, `exploited`, `match`, `components`, `criticality`, `id` |
| `risk_level` | `critical`, `high`, `medium`, `low`, `undetermined`, `not_affected`, `fixed` |
| `exploited` | `kev`, `epss` (>= 0.1), `any`, `none` |
| `vex_state` | `affected`, `not_affected`, `fixed`, `under_investigation` (any component with that **analyst** status), `no_decision`, `stale`, `conflicting`, `awaiting_review`, `reopened` (ignored while the VEX module is off) |

New item fields: `severity_score`, `severity_origin`, `max_calculated_score`, `risk {level, score, provisional}`,
`exploit {kev, epss}`, `vex {effective, decided, stale, conflicting, awaiting_review, reopened}` (`null` while the VEX
module is off; `effective` is `none`, `mixed` or the single analyst status), `findings {linked, open}`. The summary
adds `risk` (counts per level, KEV, EPSS, calculated-only, unscored, stale decisions, linked to findings, and whether
KEV/EPSS data exist). Every order ends with the canonical id, so paging is deterministic.

`severity_score` follows "source score first": the highest source-supplied CVSS score of the vulnerability's pairs
when any pair has one, otherwise the highest calculated score; `severity_origin` says which, and the severity band and
`sort=severity` use the same value. (Corrected 2026-12-04: the score was the maximum over per-pair scores, so a higher
calculated score of one pair could be shown and banded while `severity_origin` said `source`. Pair-level risk always
used each pair's own score and is unchanged. Regression test:
`test_vulnerability_severity_prefers_a_source_score_over_a_higher_calculated_one`.)

The vulnerability and component detail add `risk` (per pair, with explanation). The vulnerability detail adds
`exploitation` (KEV entries and EPSS scores with their dates).

## 5. Finding Management integration

There is no second finding system. A promoted SBOM vulnerability **is** an ordinary `findings` row, created by
`finding_service.ingest_result`, the same path as a report import:

* one evidence-only scan job per (analysis, asset): module `sbom`, scanner `sbom-analysis`, status `COMPLETED`,
  `profile_id` NULL. It is never queued, claimed or re-run (re-run requires a registered adapter);
* fingerprint over scanner + canonical vulnerability id + component identity key (which includes the version), on
  the asset: the existing `(asset_id, fingerprint)` uniqueness and the occurrence/history mechanics apply unchanged;
* `sbom_finding_links` records why the finding relates to the pair (one link per project, asset, vulnerability and
  component; RLS tenant isolation).

Policy:

| Situation | Behaviour |
| --- | --- |
| CONFIRMED match | Eligible. An analyst/admin with project write access promotes it explicitly. |
| PROBABLE / INSUFFICIENT_INFORMATION | Refused (422 `match_not_confirmed`) unless `confirm_uncertain` and a reason of at least 10 characters are given; the class at promotion time is stored. |
| Asset | The asset of the SBOM document(s) holding the component; several -> the analyst chooses (422 `asset_ambiguous`); none -> `asset_required`; the asset must belong to the project. |
| Repeated promotion | Idempotent: the existing link and finding are returned (200, `created: false`). Also when the existing link uses a CVE/GHSA alias of the same vulnerability. |
| Concurrent promotion | Serialised by the project row lock (the same lock scans and imports take); the unique constraint is the final guard. Verified with two committed connections released together: one finding, one link, one job. |
| Existing finding from another scanner naming the CVE on that asset | 409 `related_finding_exists` with the finding ids: link to it (`POST .../links`) or ask explicitly for a separate finding (`allow_related`). Linking never changes the finding. |
| Analyst VEX decision `not_affected` / `fixed` on the pair | Not promoted (409 `vex_decision_not_affected` / `vex_decision_fixed`). |
| Imported VEX statement `not_affected` (no decision) | Never blocks, closes, suppresses or changes anything. |
| Accepted analyst decision on a linked finding | The Finding detail shows the decision and a **suggested** transition (not affected -> false positive, fixed -> resolved; a reopened/stale decision on a closed finding -> reopen) with a prepared reason. Applying it is an explicit click through the normal status workflow (`PATCH /findings/{id}/status`, `expected_status`, audited, reopenable). |
| SBOM removed or re-analysed | Findings are never deleted; link references to the analysis/document are cleared, the snapshot stays. |

Severity of a promoted finding (documented rule): the CVSS band of the source score, else of the calculated score
(`severity_source` `cvss`); no score at all -> `medium` with `severity_source` `default` (never low).

Endpoints (module routes, analyst/admin with project write for changes, rate limit 60 per user per 10 minutes):

    GET    /sbom/vulnerabilities/{vuln_id}/promotion?project_id=&identity_key=   eligibility, candidate assets, links, related findings, VEX
    POST   /sbom/vulnerabilities/{vuln_id}/promote?project_id=                  {identity_key, asset_id?, reason?, confirm_uncertain, allow_related}
    POST   /sbom/vulnerabilities/{vuln_id}/links?project_id=                    {identity_key, finding_id, reason?}
    DELETE /sbom/finding-links/{link_id}?project_id=                           manual links only (a promotion link is permanent)
    GET    /sbom/findings/{finding_id}/sbom-links                              SBOM evidence of a finding (404 when invisible)

Audit events: `sbom.finding_promoted`, `sbom.finding_linked`, `sbom.finding_unlinked`, plus the finding's own
history row.

## 6. Asset criticality and exposure

Two nullable fields on assets, set by tenant admins through the existing asset API (`POST`/`PATCH /assets`), shown
on the asset detail and in the asset form. `null` means unknown. Changes are recorded in the existing
`asset.updated` audit event with before/after values. The database refuses any other value (CHECK constraints).

## 7. Stale VEX decisions are pair-specific

Previously any later completed analysis made every decision stale. Now a decision stores `evidence_digest`: an md5
(a change detector, not a security function) over the pair's match evidence when the analyst decided (source,
source id, match class, evaluated version and the source record's content hash).

A decision is stale when:

* a newer applicable statement for this pair was imported (`new_intelligence_after_decision`);
* this pair's evidence changed, including the pair no longer being matched (`match_evidence_changed`);
* or the accepted statement no longer applies (`accepted_statement_no_longer_applicable`).

An analysis that leaves the pair's evidence unchanged keeps the decision effective. Decisions recorded before the
migration have no digest and keep the earlier, broader rule. History rows are never rewritten.

## 8. Asynchronous VEX import and withdrawn re-import

* `POST /sbom/vex/documents` answers **202** with the document in `queued` state. The `vex_documents` row is the job
  record (`queued -> processing -> completed | failed`, `processing_started_at`, `processing_finished_at`,
  `error_code`). Poll `GET /sbom/vex/documents/{id}`.
* Size (5 MiB), UTF-8, XML and "not a JSON object" are still refused at upload time (recorded as a failed document,
  nothing queued). Full validation, storage, correlation and the conflict check run in a bounded in-process executor
  (the Phase 2A analysis pattern, separate instance: 1 running, 4 waiting per API process; beyond that 503
  `import_capacity_busy` with `Retry-After`).
* One transaction per import: a document is reported `completed` only after it commits. A failure keeps no bytes
  and records the fixed code and validation errors.
* Duplicates: the same bytes while queued/processing/completed -> 409 `duplicate_document` (also enforced by the
  partial unique index `uq_vex_documents_project_sha256_live`).
* Restart safety: a document left queued/processing longer than 30 minutes is reported `stalled: true` and marked
  failed `abandoned` at the next upload in that project.
* Retry: upload the same file again (a failed attempt never blocks it).
* Withdrawn bytes: 409 `withdrawn_document` unless `reimport=true`. A re-import creates a **new** document
  (`reimport_of_id` = the withdrawn one, which stays withdrawn with its history). Its statements are new and
  unreviewed: nothing is reactivated, and a decision that accepted a withdrawn statement stays stale. Audit event
  `sbom.vex_document_reimported`.

## 9. Operator commands

    python -m app.cli import-kev   --file known_exploited_vulnerabilities.json --database NAME --expect-system-id ID [--dry-run]
    python -m app.cli import-epss  --file epss_scores-YYYY-MM-DD.csv.gz        --database NAME --expect-system-id ID [--dry-run]
    python -m app.cli rescore-cvss --database NAME --expect-system-id ID [--all]

Same safety as `import-osv`: `vapt360` and `vapt360_test` are refused by name, the cluster system identifier must
match, one catalogue import at a time (advisory lock), output is counts and fixed codes only.

## 10. Database migration `b6d8f0a2c4e6`

Additive (all new columns nullable). Upgrade:

* `scan_jobs` / `scan_profiles` scan-module CHECK accepts `sbom`;
* `assets.criticality`, `assets.exposure` (CHECKed);
* `vuln_severities.calculated_base_score`, `calculation_code`;
* `vuln_sync_runs` source CHECK accepts `kev`, `epss`;
* new global tables `vuln_kev_entries`, `vuln_epss_scores` (no RLS, `vapt360_app` SELECT only);
* new tenant table `sbom_finding_links` (RLS `tenant_isolation`, `vapt360_app` SELECT/INSERT/DELETE, worker nothing);
* `vex_documents`: `queued`/`processing` statuses, processing timestamps, `error_code`, `reimport_of_id`, and
  `uq_vex_documents_project_sha256_live` replacing `uq_vex_documents_project_sha256_completed`;
* `vex_decisions.evidence_digest`, `vex_decision_events.evidence_digest`.

Downgrade reverses each change. It **refuses** (raises, changing nothing) while rows exist that the old schema cannot
hold: `sbom` scan jobs, queued/processing VEX documents, KEV/EPSS runs, or a re-imported document. Dropped columns and
tables lose their data.

Apply it only with approval and a verified backup. **Protected databases:** the current CLI rejects `vapt360` and
`vapt360_test` for `rescore-cvss`, `import-kev` and `import-epss` (database target safety check, `protected_database`).
After the migration, calculated CVSS scores for existing vulnerability records therefore stay unavailable (NULL) in
those databases until an approved operator procedure exists, and KEV and EPSS data can only be imported into them
under an approved procedure as well. Never bypass the existing database safety checks.

## 11. Ecosystem support (Phase 2 completion)

| Ecosystem (purl type) | Version comparison | CONFIRMED possible |
| --- | --- | --- |
| npm, PyPI, Maven, Go | yes (Phase 2A) | yes |
| crates.io (`cargo`) | SemVer 2.0, no prefix | yes |
| RubyGems (`gem`) | Gem::Version ordering | yes |
| NuGet (`nuget`) | NuGet.Versioning ordering, case-insensitive pre-release labels | yes |
| Packagist (`composer`) | Composer normalisation and stability order | yes |
| Hex, Pub, Hackage, CRAN, SwiftURL | explicit version lists only | no (probable at most) |
| deb, rpm, apk, alpm, qpkg, oci, docker | not supported | no - **Phase 3 prerequisite** |

Package names are compared exactly as stored, except NuGet and Packagist (Composer), whose ids are
case-insensitive in their registries: since 2026-12-11 (P1-6) those are compared case-folded. Other ecosystems
(including RubyGems and crates.io) are still compared exactly; a differently cased name there is a missed match,
never a false positive. Branch versions (`dev-main`), wildcards and constraints are not versions and are never
CONFIRMED.

## 12. Known limitations

* CVSS 4.0 scores are not calculated (source-supplied v4 scores are used when present).
* KEV/EPSS are file imports; freshness depends on the operator importing current files (no live synchronisation).
* Risk inputs come from asset context; a component whose SBOM has no asset has unknown context (provisional level).
* The risk model is a documented heuristic, not a standard; its constants are in `risk.py`.
* Promotion needs an asset; SBOM documents without an asset need one chosen by the analyst.
* Executors and rate limits are per API process (see [known-limitations.md](known-limitations.md)): run ONE API
  process per deployment, or put a shared limiter in front, before scaling out.
* The prioritised list is evaluated per request by PostgreSQL and is sensitive to planner statistics. Controlled
  measurements (2026-12-04, disposable database, section 13): with fresh statistics the list and the risk summary take
  about 0.4-0.6 s for a 5,000-component project in ~100,000-row shared tables; a new project's 5,000-row import into
  those tables does NOT trigger PostgreSQL's auto-analyse and, without statistics maintenance, the list took ~12 s
  until statistics were refreshed. Section 13 describes the maintenance that closes this gap (off by default).
  An earlier note attributing a ~18 s regression to PostgreSQL JIT was wrong (its two runs used different planner
  statistics); JIT costs about 1 s only in the VEX-heavy list on analysed data. Not measured at production scale. The
  SQL avoids joins between intermediate results (LATERAL index lookups, UNION ALL + GROUP BY) because the planner,
  without statistics, otherwise chose per-row nested loops: the first version did not finish.
* An unexplained ~1,400 s SBOM import was observed once on 2026-12-04 in a test harness. Four faithful reproductions
  (fresh, vacuumed-while-empty, the exact original state, and SBOMs with 5,000 dependencies) took 5-13 s; the cause is
  NOT established (host disk contention is a hypothesis). See [known-limitations.md](known-limitations.md), F15.
* Name case is not folded for RubyGems/crates.io matching (NuGet and Packagist are folded since 2026-12-11, P1-6).
* Distribution packages and container images are Phase 3.

## 13. Statistics maintenance (migration `d3f5b7c9e1a2`, 2026-12-04)

**Problem.** PostgreSQL re-analyses a table only after 50 + 10 % of its rows changed. Every tenant writes to the same
shared tables, so a new project's import into large tables (e.g. 5,000 rows into ~100,000) never reaches that
threshold. The planner then treats the new analysis as nearly empty and chooses per-row lookups: in a controlled
benchmark the project's prioritised list took ~12 s (risk summary ~11.8 s) and stayed slow until statistics were
refreshed, after which both took ~0.4-0.6 s. The application role cannot refresh them: `ANALYZE` as `vapt360_app`
is skipped with only a WARNING (PostgreSQL 16 allows it only for the table owner, the database owner or a superuser).

**Design.** Off by default: `FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED=false`.

* After a vulnerability analysis or a VEX import has **committed**, its executor calls
  `app/db/maintenance.refresh_after_commit` with the scope (`analysis` or `vex`) and the row counts it just wrote.
  The call opens its own session (tenant context, so the usual `SET LOCAL ROLE vapt360_app` applies), runs one short
  transaction and never raises: a failure is logged (type and SQLSTATE) and the committed data is untouched. It refuses
  to run while the caller's transaction is still open. It never runs in the request path.
* The session calls `public.sbom_refresh_planner_statistics(scope, primary_rows, secondary_rows)`, a SECURITY DEFINER
  function owned by `vapt360_stats_maint`, with `search_path = pg_catalog, pg_temp`. Two fixed scopes map to fixed,
  schema-qualified tables (`analysis`: `sbom_components`, `sbom_vulnerability_component_results`,
  `sbom_component_vulnerability_matches`; `vex`: `vex_statements`, `vex_statement_components`). There is no table name,
  schema or SQL input; unknown scopes and invalid counts raise SQLSTATE 22023.
* For each table it applies the threshold rule; when needed it takes the table's ANALYZE lock with `LOCK ... NOWAIT`
  and runs `ANALYZE (SKIP_LOCKED)`. A table locked by a concurrent ANALYZE/VACUUM is reported `skipped_locked`
  (never waited for, never reported as analysed). Outcomes per table: `analysed`, `not_needed`, `skipped_locked`,
  `denied`; the application logs them.
* Rows written by the calling operation are passed in because PostgreSQL's per-backend table counters reach
  `pg_stat_user_tables` with a delay (up to ~10 s); `sbom_components` (written by the earlier upload) uses those counters
  only. Measured: refreshing only the result and match tables already restores the fast plan (0.50 s), so a lagging
  `sbom_components` counter does not matter for prioritisation.

**Threshold rule** (`public.sbom_statistics_maintenance_decision`): analyse when at least **1,000** rows changed AND
(the table was never analysed OR the change is at least **1 %** of its rows). Below 1,000 rows PostgreSQL's own
auto-analyse is left to act. Chosen from a sweep (maintenance off, imports into ~100,000-row shared tables, warm
medians, stale -> analysed list): 300 rows (0.3 %) 99 -> 63 ms; 600 (0.6 %) 289 -> 68 ms; 1,200 (1.2 %) 939 -> 107 ms;
2,500 (2.5 %) 2,922 -> 310 ms. The penalty grows about quadratically with the import's share; 1 % catches everything
above ~0.3 s of penalty, while a 2 % rule would have missed 1-2 % imports costing up to ~2.6 s.

**Least privilege.** `vapt360_stats_maint` is NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOBYPASSRLS,
NOREPLICATION, NOINHERIT and a member of no role. The migration moves the ownership of exactly the five tables above to
it (PostgreSQL rewrites each table's ACL for the new owner, so `vapt360_app`'s grants are preserved and
`vapt360_worker` still has none; RLS stays enabled, not forced, with the same `tenant_isolation` policy; constraints and
indexes are unchanged). It owns nothing else: not the database, not the schema, no other table. It is needed because
on PostgreSQL 16 only an owner may ANALYZE; the existing owner (`vapt360`) is a superuser and must not own the function.
EXECUTE on the function: `vapt360_app` only (not PUBLIC, not `vapt360_worker`). `pg_stats` remains hidden from
`vapt360_app` for these RLS tables, so the maintenance adds no cross-tenant visibility. Superuser migrations can still
alter the tables. On PostgreSQL 17+ a `MAINTAIN` grant could replace the ownership transfer.

**Measured with the implementation** (disposable database, ~100,000 shared rows, 5,000-component tenant import, warm
median of 7, JIT at server default and never used):

| Scenario | Prioritised list | Risk summary |
| --- | --- | --- |
| Maintenance disabled (stale statistics) | 12.07 s (11.28-13.04) | 11.79 s (11.26-13.64) |
| Function called as `vapt360_app` (5.32 s, all three tables `analysed`) | 0.44 s (0.39-0.53) | 0.56 s (0.46-0.76) |
| Flag on: the `run_analysis` hook after the commit (analysis + maintenance 13.6 s vs 9.3 s without) | 0.51 s (0.47-0.59) | 0.50 s (0.46-0.59) |
| Two concurrent maintenance calls (each table analysed exactly once, others `skipped_locked`, no blocking) | 0.46 s (0.39-0.52) | 0.45 s (0.42-0.68) |
| Small import, flag on (300 components: all `not_needed`) | 0.12 s | 0.10 s |

**Operations.** Apply the migration only with an approved procedure (it creates a cluster-wide role and briefly takes
an ACCESS EXCLUSIVE lock on each of the five tables while changing their owner). Note that `pytest` upgrades
`TEST_DATABASE_URL` to head automatically (tests/conftest.py), so a developer's next test run against `vapt360_test`
would apply this migration there. **Rollback:** set the flag to false and restart the API (settings are read at
start-up); or `alembic downgrade b6d8f0a2c4e6`, which drops both functions and returns the five tables to the migration
owner (verified: the schema digest returns exactly to the previous value). The role is kept on downgrade, like
`vapt360_app`/`vapt360_worker`, because other databases of the cluster may use it; drop it manually when unused.
