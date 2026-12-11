# SBOM planner-statistics maintenance: operational recommendation (D-10)

Status: **recommendation only (2026-12-07). Enablement is NOT approved.** The production default stays
`FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED=false`. This document changes no setting, flag or privilege. It states
what must be shown before an operator asks for approval to enable the feature.

Design and earlier measurements: [phase2-completion.md section 13](phase2-completion.md#13-statistics-maintenance-migration-d3f5b7c9e1a2-2026-12-04),
[phase2-final-acceptance-report.md](phase2-final-acceptance-report.md) (sections E, M, P).

## 1. Recommendation

1. Keep the feature **disabled** in production until steps 3-6 below are complete and signed off.
2. If prioritised-list latency becomes a production problem before then, a DBA can run a manual `ANALYZE` of the five
   tables during a quiet period. That is the documented fallback; it needs no code or flag change.
3. Enable the feature only on a **production-like staging copy** first, with the benchmark, monitoring and rollback
   below. Then enable it in production for a limited, observed window. Each step needs a separate approval.

## 2. What is established (test environments only)

| Evidence | Result | Limit |
|---|---|---|
| Stale statistics after a 5,000-component tenant import into ~100,000 shared rows | list 12.07 s, risk summary 11.79 s | synthetic data |
| Maintenance on (hook after commit) | list 0.51 s, summary 0.50 s; analysis + maintenance 13.6 s vs 9.3 s | one API process |
| Two concurrent maintenance calls | no blocking; each table analysed once, others `skipped_locked` | two callers only |
| Small import (300 components) | all tables `not_needed` | - |
| ANALYZE cost at ~120,000 rows | matches 1.4-3.6 s; components and results 0.4-0.9 s each | not production scale |
| Least privilege (role cannot escalate, read or lock other tables) | database tests pass (42501 for each attempt) | PostgreSQL 16 |

**Not established:** behaviour at production volume (millions of shared rows), with many concurrent tenants or
several API processes, with production autovacuum settings, or on the production host's storage.

## 3. Production-like benchmark (required before approval)

Run on a staging copy restored from an anonymised production snapshot (same PostgreSQL major version, settings and
storage class). Never run it against production.

* **Workload:** replay a realistic mix of SBOM imports (small, 1-2 %, >5 % of the shared tables), analyses, VEX
  imports and read traffic (prioritised list, risk summary, component inventory) for at least one working day's volume.
* **Query latency:** p50/p95/p99 of the prioritised list and risk summary per tenant, with the flag off and on, after
  each import size. The acceptance target is that p95 with the flag on is no worse than with it off for every import
  size, and clearly better after imports of 1 % or more.
* **Query plans:** `EXPLAIN (ANALYZE, BUFFERS)` of the list and summary before and after the maintenance call,
  for at least one large and one small tenant. Record any plan that regresses.
* **Lock contention:** record `pg_locks` waits and `pg_stat_activity.wait_event` during the run. `ANALYZE` takes
  SHARE UPDATE EXCLUSIVE. That lock conflicts with VACUUM, other ANALYZE runs, `CREATE INDEX CONCURRENTLY` and DDL,
  but not with SELECT, INSERT, UPDATE or DELETE. The function uses `LOCK ... NOWAIT` with `ANALYZE (SKIP_LOCKED)`, so
  it should never wait; the benchmark must confirm zero waits caused by it. Also measure the count of
  `skipped_locked` outcomes while autovacuum is active.
* **Cost:** the extra analysis duration per import, and the CPU and I/O of each `ANALYZE` at production table sizes.
* **Threshold:** re-check the 1,000-row / 1 % rule at production size. It was tuned up to ~120,000 rows only.

## 4. Security review items (required before approval)

* `vapt360_stats_maint` is NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOBYPASSRLS, NOREPLICATION, NOINHERIT, and a
  member of no role. Verify all of these on the target cluster after the migration.
* It owns exactly the five tables (`sbom_components`, `sbom_vulnerability_component_results`,
  `sbom_component_vulnerability_matches`, `vex_statements`, `vex_statement_components`) and the two functions,
  nothing else. Verify this with a catalogue query.
* The SECURITY DEFINER function has a fixed `search_path = pg_catalog, pg_temp`, takes no table name or SQL input,
  and accepts only two fixed scopes (other values raise 22023). Only `vapt360_app` has EXECUTE (not PUBLIC, not
  `vapt360_worker`). Re-check the grants on the target cluster.
* RLS stays enabled with the same `tenant_isolation` policy on the five tables. `pg_stats` stays hidden from
  `vapt360_app` for RLS tables, so no cross-tenant visibility is added. Confirm this as `vapt360_app`.
* On PostgreSQL 17 or later, prefer a `MAINTAIN` grant over the ownership transfer (a separate change, separate review).

## 5. Monitoring (required when enabled anywhere)

* The application logs one outcome per table per call: `analysed`, `not_needed`, `skipped_locked` or `denied`. Alert
  on **any** `denied` outcome, which means grants or ownership drifted. Alert on a persistent run of `skipped_locked`
  for the same table, which means maintenance never succeeds.
* Alert on any maintenance failure line (logged with type and SQLSTATE; failures never affect committed data).
* Dashboards: `pg_stat_user_tables.last_analyze` / `last_autoanalyze` and `n_mod_since_analyze` for the five tables;
  p95 of the prioritised list and risk summary; analysis duration.

## 6. Failure handling and rollback

* **Failure:** the maintenance never raises into the analysis or VEX import. A failure leaves the committed data
  unchanged and only the statistics stale (the same state as with the feature disabled).
* **Disable:** set `FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED=false` and restart the API processes (settings are read
  at start-up). There is no data migration.
* **Full rollback:** `alembic downgrade b6d8f0a2c4e6` (only with an approved procedure). It drops both functions and
  returns the five tables to the migration owner; the schema digest returns to its earlier value (verified). The role
  is kept and must be dropped manually once unused.
* **Migration risk:** applying the migration creates a cluster-wide role and briefly takes ACCESS EXCLUSIVE on each
  of the five tables. Schedule it in a maintenance window.

## 7. Decision record

| Item | State (2026-12-07) |
|---|---|
| Production flag | disabled (default); unchanged |
| Staging benchmark (section 3) | not done |
| Security review on target cluster (section 4) | not done |
| Monitoring in place (section 5) | not done |
| Approval to enable | **not requested, not granted** |
