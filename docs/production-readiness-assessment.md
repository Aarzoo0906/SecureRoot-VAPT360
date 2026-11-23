# Production Readiness Assessment

**Date:** 2026-11-16

**Measured against:** the root `README.md`, the project's technical specification:
- 6 assessment modules;
- 10 core platform features;
- the 10-phase roadmap.

**Verdict:** the platform **runs without errors in the local development environment**, and every implemented feature passes its tests. It is **not production-ready**: three of the six specified assessment modules are not built, real scanners have never been verified against an authorized target, and the deployment is still a development setup. §4 lists what remains.

---

## 1. What was done in this session

| Area | Change | Verified by |
|---|---|---|
| Database | Development DB backed up (`D:\VAPT360-db-backups\vapt360-dev-pre-b5d2f8a1c3e7-20261116-171259.dump`, SHA-256 `3228566453FB…3DED`) and migrated `a9c3e1f7d2b4 → b5d2f8a1c3e7` | `alembic current` = head; `alembic check` reports no drift |
| Worker | Old image tagged `secureroot-vapt360-worker:pre-readiness-20261116`; image rebuilt from current code; smoke-tested; started with `--no-deps` (PostgreSQL not recreated) | container `healthy`; Nmap 7.95 and Nuclei v3.11.1 present. A real `docker stop` (SIGTERM) gave exit 0 in 3 s, registry `stopped`, audit `worker.stopped` reason `SIGTERM`; restarted healthy |
| Registration | **New sign-up page** (`#/register`). New public `GET /auth/registration` endpoint. "Get Started" on the landing page and "Create one" on the login page link to it. Validation mirrors the server's rules, and the page says so when sign-up is closed | browser walkthrough: account created through the UI, then signed in and redirected to the dashboard |
| Dashboard | **The synthetic demo statistics and scan rows were removed.** A new `GET /dashboard/summary` serves real, membership-filtered counts and recent scan jobs. Viewers get "—" for asset and scan figures they cannot read elsewhere either. Module cards corrected (API Security is integrated: OpenAPI import, inventory, offline checks, Nuclei) | backend tests (member, non-member, viewer, admin); browser screenshot |
| Settings | Placeholder replaced: account, **password change** (new `POST /auth/change-password`: current password required, same rules, rate-limited, audited), session sign-out, live system status | browser: changed through the form; old password then refused (401), new one accepted (200) |
| Worker banner | "Background worker operational." shown live on every signed-in page | browser screenshot |

## 2. Test and runtime evidence

| Check | Result |
|---|---|
| Backend suite (guarded `vapt360_test`) | **1,107 passed, 0 failed** |
| Frontend tests / typecheck / lint / build | **290 passed**; all exit 0 |
| Headless Edge walkthrough (landing, login, register, all 16 app pages, as analyst) | **0 console errors, 0 exceptions, 0 failed requests** |
| API journey | register 201 · duplicate 409 · weak password 422 · wrong password 401 · login 200 · `/auth/me` 200 · dashboard and lists 200 · admin-only 403 for analysts · unauthenticated 401 |
| Running services | API `127.0.0.1:8000`, frontend `127.0.0.1:5173` (dev servers), worker container healthy, PostgreSQL, ZAP and egress proxy healthy |

**Not verified in the development environment:**
- **Admin-only flows:** clients, projects, authorizations, scope approval, queueing a job, PDF reports. Creating a QA admin account was blocked by this session's permission policy.
- **A real scan job through the deployed worker container.** Queueing one requires an admin to create a client, authorization and approved scope.

The same flows pass in the automated suite on the test database, including the offline OpenAPI job's full lifecycle on the real worker path.

## 3. Specification coverage

| Specification item | State |
|---|---|
| Authentication and authorization | Done: JWT, Argon2id, roles, per-project membership, rate limits. **Added:** registration UI, password change |
| Client and project management | Done |
| Asset inventory | Done |
| Scan authorization and scope management | Done |
| Background scan execution | Done (worker deployed today). Nmap, ZAP and Nuclei **not yet run against a lab target** |
| Unified vulnerability management | Done |
| Evidence management | Partial: bounded, redacted evidence excerpts per finding. No file or artifact store |
| Analyst review and comments | Done |
| Scan history | Done (history, rerun, comparison) |
| PDF security reports | Done (needs the GTK/Pango runtime on the API host) |
| Web security (ZAP baseline) | Implemented; job isolation in the shared daemon still open (audit H2) |
| API security (OpenAPI import and inventory, checks, Nuclei) | Implemented; OpenAPI checks verified end to end in tests |
| Network security (Nmap) | Implemented; **no network path or private-target guard** in the container (audit C2, H1) |
| Mobile security (MobSF) | **Not implemented** (lab validation only) |
| Public cloud (Prowler) | **Not implemented** |
| Private cloud (Kubescape / VMware) | **Not implemented** |
| Greenbone import | **Not implemented** |
| AI integration (optional) | Not implemented |

## 4. What blocks production

**Feature scope (the specification):**
1. MobSF integration (upload, validation, storage, adapter): see `docs/mobsf-phase-a2-lab-report.md` §19.
2. Prowler, Kubescape/VMware and Greenbone: not started.
3. A file-based evidence store.

**Scanner operations** (see `docs/scanner-worker-operational-audit.md`):
1. An isolated lab network and an authorized lab target, so Nmap, ZAP and Nuclei can be verified for real.
2. ~~Nmap: a global-address guard, platform-side DNS resolution, and treating "no hosts reached" as a failure rather than a clean result.~~ **Done** (follow-up, 2026-11-16):
   - **Destination policy** (`app/core/netpolicy.py`):
     - public addresses are allowed;
     - loopback, link-local (including metadata), multicast and unspecified addresses are never allowed;
     - private or reserved space is allowed only inside `SCANNER_LAB_NETWORKS` (empty by default; validated at startup);
     - ranges must lie entirely inside allowed space.
   - **DNS pinning:** hostnames are resolved once by the platform, every address is checked, and Nmap gets the IPs (it runs with `-n`, at most 8 addresses).
   - **No false clean:** zero hosts up now fails the job ("Not recorded as a clean result").
   - **Verification:**
     - 22 new tests;
     - the worker image was rebuilt and redeployed, and inside the container the PostgreSQL container's address, `169.254.169.254` and `postgres` are all refused before Nmap starts;
     - the test suite now has a fail-closed DNS stub, so no test can resolve names over the network.
   - **Still open:** Nmap has no network path in Compose until the lab network exists (item 1).
3. ZAP: per-job session isolation and serialization.

**Deployment hardening:**
1. Production builds:
   - API under a process manager, not a dev server;
   - frontend as a static `vite build` behind a reverse proxy;
   - TLS.
2. PostgreSQL is published on `0.0.0.0:5433`. Bind it to `127.0.0.1`, or remove the published port, and reconcile the drifted container.
3. `ALLOW_PUBLIC_REGISTRATION=true` in development **creates analyst accounts on request**. Keep it `false` in production (the code default).
4. Rate limits are per process; use a shared store if the API is scaled out.
5. Scheduled backups, monitoring and alerting, CI pipeline, secret management.
6. Placeholders still visible: top-bar search ("coming soon"), notifications.

## 5. Accounts and services left running for you

**Synthetic QA analyst accounts** in the development DB, created during verification. Each sees nothing until added to a project. Deactivate them if unwanted:
- `qa.analyst.<timestamp>@example.com`
- `qa.walk.<timestamp>@example.com` (password rotated by the Settings test)
- `qa.ui.<timestamp>@example.com`

**Running:**
- the API and Vite dev servers (background processes of this session);
- the `vapt360-worker` container (stop with `docker compose --profile worker stop worker`).

**Rollback:** see `docs/worker-deployment-preflight.md` §F.
