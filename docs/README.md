# SecureRoot VAPT360 documentation

Start with the **current reference documents**. They describe the system as it
is now, at Alembic head `f1b3d5e7a9c2` (repository and development database), 2026-11-26.
The master completion sprint of 2026-11-26 is reported in
[master-sprint-20261126.md](master-sprint-20261126.md), with the fresh-organisation browser test plan.

The **historical reports** further down are dated records of how the system was
built. They are kept unchanged as evidence. Where they disagree with a current
reference document, the reference document wins.

## Current reference documents

| Document | Read it for |
| --- | --- |
| [../README.md](../README.md) | What the product is, quick start, where to go next |
| [architecture.md](architecture.md) | Components, technology stack and versions, how requests, jobs and data flow |
| [development-setup.md](development-setup.md) | Local setup on Windows, environment files, Docker services, migrations, troubleshooting |
| [multi-tenancy.md](multi-tenancy.md) | Organisations, the role matrix, PostgreSQL row-level security, identity lifecycle, audit integrity |
| [user-administration.md](user-administration.md) | Administrator guide: bootstrap, organisations, invitations, roles, project membership |
| [security.md](security.md) | Authentication, authorisation, RLS runtime design, secrets, audit, scanner safety, development vs production |
| [vulnerability-management.md](vulnerability-management.md) | Finding ingestion, de-duplication, severities, lifecycle, risk acceptance, bulk triage |
| [scanners-and-worker.md](scanners-and-worker.md) | The five scanners, Greenbone import, the job queue, leases, heartbeats, worker deployment |
| [api-overview.md](api-overview.md) | API modules, guards and error conventions (full schemas: `/docs` on the running API) |
| [testing.md](testing.md) | How to run every test suite, the last recorded results, known gaps |
| [known-limitations.md](known-limitations.md) | Everything not finished, plus production prerequisites |
| [frontend-conventions.md](frontend-conventions.md) | Frontend code conventions: the service layer, auth handling, pagination |
| [vulnerability-intelligence.md](vulnerability-intelligence.md) | Phase 2A vulnerability catalogue: OSV / NVD offline importers, supported formats, limits, idempotency, attribution and unresolved licensing |
| [phase2-completion.md](phase2-completion.md) | Phase 2 completion: calculated CVSS, KEV/EPSS imports, contextual risk model, prioritised list, Finding Management integration (promotion and links), asset criticality/exposure, pair-specific stale decisions, asynchronous VEX import, withdrawn re-import, migration `b6d8f0a2c4e6` |
| [phase2-completion-verification-report.md](phase2-completion-verification-report.md) | Phase 2 completion verification: tests, browser runs, performance, security, limitations |
| [vex.md](vex.md) | Phase 2B VEX module (`FEATURE_SBOM_VEX_ENABLED`, default off): CycloneDX VEX / OpenVEX import, exact-identity correlation, reconciliation, analyst decisions, catalogue intelligence, API, security, performance |
| [phase2b-vex-report.md](phase2b-vex-report.md) | Phase 2B implementation and verification report (2026-12-02) |
| [sbom-management.md](sbom-management.md) | Optional SBOM Management module (`FEATURE_SBOM_ENABLED`, default off): supported formats, architecture, API, security, user guide, limitations, verification status |
| [../backend/README.md](../backend/README.md) | Detailed backend reference: models, assets, scope rules, adapters, migrations. Long; its day-by-day sections describe each feature when it was added. |
| [../frontend/README.md](../frontend/README.md) | Frontend project notes |

## Acceptance and operations records

| Document | Content |
| --- | --- |
| [phase1-completion-report.md](phase1-completion-report.md) | The Phase 1 report: status per feature, plus the Approval 1, Approval 2, Docker/WSL recovery and OpenAPI-fix evidence. Corrections are at the end. |
| [infrastructure-recovery-20261119.md](infrastructure-recovery-20261119.md) | The Docker engine hang (`rtnl_lock`) and its recovery runbook |
| [worker-deployment-preflight.md](worker-deployment-preflight.md), [worker-operational-readiness.md](worker-operational-readiness.md), [scanner-worker-operational-audit.md](scanner-worker-operational-audit.md) | Worker build, deployment and rollback procedure, and readiness audits |
| [development-database-migration-report.md](development-database-migration-report.md) | An earlier development-database migration, with the backup procedure |

## Historical reports (dated; not updated)

These record what was built and verified on each day. Statements about "not yet
implemented" features in them are often out of date.

* Day 2 to Day 20: `day2-*.md`, `day-13-*` to `day-20-*`
* Day 21 to Day 28: `day-21-*` to `day-23-*`, `day24-*` to `day28-*`
* MobSF integration: `mobsf-reconnaissance-report.md`, `mobsf-phase-a-validation.md`, `mobsf-phase-a2-lab-report.md`
* Egress proxy design: `design-per-job-proxy-allowlist.md`, `plan-per-job-proxy-allowlist.md`
* Earlier status snapshots: `mvp-completion-traceability.md`, `production-readiness-assessment.md`, `phase1-acceptance-status.md`, `phase1-cloud-and-imports.md`. These predate multi-tenancy. Some of them still mention public and private cloud scanning, which was **removed in Phase 1**.

## Terminology used across the current documents

| Term | Meaning |
| --- | --- |
| Organisation | A tenant (customer). All assessment data belongs to exactly one. |
| Account role | `super_admin`, `admin` (shown as **Organisation Admin**), `analyst` (**Security Analyst**), `viewer` |
| Project role | `analyst` or `viewer`, given by a project membership |
| Super Admin | The platform operator. Has no organisation and no access to tenant data (no assessment data, no project names or codes). |
| Assessment category | `web`, `api`, `mobile`, `network`. In the code, the module of a scan profile or finding. |
| RLS | PostgreSQL row-level security |
| Worker | The container that claims and runs scan jobs from the PostgreSQL queue |
| Phase 1 / Phase 2 | Build and acceptance / production deployment and release |
