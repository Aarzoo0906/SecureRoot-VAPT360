# Container image scanning (Phase 3)

Optional module `container-scanning`, flag `FEATURE_CONTAINER_SCANNING_ENABLED` (default `false`), migration
`e5a7c9b1d3f4`. Effective only together with `FEATURE_SBOM_ENABLED` and `FEATURE_SBOM_VULNERABILITIES_ENABLED`.
VEX (`FEATURE_SBOM_VEX_ENABLED`) is used when enabled. Yocto/OpenEmbedded image scanning is **not** part of Phase 3.

## What it does

1. An administrator registers a **container image asset** (`asset_type = container_image`, target = an image
   reference such as `ghcr.io/org/app:1.4.2` or `...@sha256:<digest>`), adds it to an authorization and approves the
   scope, exactly like any other asset.
2. An organisation administrator registers the image's **registry** (Container Security → Registries). The platform
   operator must also allow that registry (`CONTAINER_REGISTRY_ALLOWLIST`).
3. An analyst queues a **scan** (Container Images → Scan). This is an ordinary scan job with the profile
   `container-image-sbom` (module `container`, adapter `syft-image`): same authorization, scope approval, queue,
   lease, cancellation, audit and history as every other scan.
4. The **isolated worker** re-checks authorization, scope and the registry record, pulls the image itself
   (digest-verified, size-limited, through the egress proxy), and runs **Syft 1.57.2 offline** on the verified local
   OCI layout to produce a CycloneDX SBOM. It stores the SBOM and the verified digests with the job's completion.
5. **Import** (button "Import SBOM and analyse", or `POST /container/scan-results/{id}/import`) stores the SBOM through
   the Phase 1 SBOM import (same parser, limits, audit), links it to the image asset, archives the asset's previous
   image SBOM, records the digest, and starts the Phase 2 project vulnerability analysis.
6. The image's **vulnerabilities** are the Phase 2 prioritised list narrowed to the image's SBOM document (severity,
   contextual risk, KEV/EPSS, VEX decisions, promotion and links to Finding Management, unchanged). Export as CSV or
   JSON, or as a PDF image security report.

There is no second vulnerability system, no second finding store and no second job system.

## Distribution packages (new comparators)

| Distribution | purl (Syft) | OSV ecosystem | Version ordering |
| --- | --- | --- | --- |
| Debian | `pkg:deb/debian/<pkg>@<ver>?distro=debian-12&upstream=<src>` | `Debian:12` | dpkg `verrevcmp` (epoch, upstream, revision, `~`) |
| Ubuntu | `pkg:deb/ubuntu/...&distro=ubuntu-22.04` | `Ubuntu:22.04:LTS` (even-year `.04`), else `Ubuntu:YY.MM` | dpkg |
| Alpine | `pkg:apk/alpine/<pkg>@<ver>?distro=alpine-3.19.1&upstream=<origin>` | `Alpine:v3.19` | apk-tools (suffixes `_alpha`…`_p`, `-rN`) |
| Rocky Linux | `pkg:rpm/rocky/<pkg>@<ver>?epoch=N&distro=rocky-9.3&upstream=<src.rpm>` | `Rocky Linux:9` | `rpmvercmp` (`~`, `^`, epoch) |
| AlmaLinux | `pkg:rpm/almalinux/...` | `AlmaLinux:9` | `rpmvercmp` |

* Advisories are matched by the release-qualified ecosystem and by the **binary or source package name** (OSV
  distribution advisories name source packages: `libssl3` matches `openssl`).
* **Debian and Ubuntu: source versions (correction, 2026-12-07).** Debian/Ubuntu advisories name source packages and
  state source versions, and a binary can carry a different version from its source:
  - an epoch on the binary only: `bsdutils 1:2.38.1-5+deb12u3` from `util-linux 2.38.1-5+deb12u3`;
  - a binNMU suffix: `bash 5.2.15-2+b13` from `bash 5.2.15-2`.

  Syft writes the dpkg `Source:` field into the purl `upstream` qualifier:
  - `upstream=<source>@<version>` only when the versions differ;
  - `upstream=<source>` when only the name differs;
  - nothing when the source has the binary's name and version.

  An advisory entry that names the **source** package is therefore evaluated at that source version: the stated one,
  otherwise the binary's. An entry that names the **binary** package is still evaluated at the binary version. The
  evidence notes which version was compared. A stated source version or name that is not usable is never replaced
  or guessed: the entry is `insufficient_information` with reason `source_metadata_invalid`, never confirmed.
  Before this correction, the binary epoch made `bsdutils` look fixed against every epoch-0 `util-linux` fix (a
  false negative). RPM and Alpine are unchanged: the source RPM version in `upstream` is not used, and Alpine origins
  carry no version.
* A package of another distribution (RHEL, Fedora, Wolfi, …) is identified as `unsupported_distribution`; a package
  without a usable `distro=` qualifier as `distribution_release_unknown`. Both are reported as **not evaluated**, never
  as safe. An unparseable fixed version yields `probable` (needs review), never `confirmed`.
* The OSV catalogue importer already stores distribution ecosystems as stated; import the Debian / Ubuntu / Alpine /
  Rocky / Alma OSV exports with the existing `python -m app.cli import-osv` command.

## Security controls

| Requirement | Control |
| --- | --- |
| Registry credential protection | Credentials never enter the DB, API, UI, profiles, argv, environment or logs. A registry names only a **credential reference**; the operator mounts `<CONTAINER_REGISTRY_SECRETS_DIR>/<organization UUID>/<ref>.json` (`{"registry","username","password"}`) into the **worker only**. **Organisation- and host-bound (SEC-1, 2026-12-09):** the worker reads only the directory of the organisation that owns the registry record it looked up itself (never a value from a request or from asset data), and only if the secret's `registry` equals the image's registry after normalisation; a secret without `registry`, a symlinked file or organisation directory, or a non-UUID organisation is refused with a fixed code. Read immediately before the pull (regular file, size-capped), sent only to the registry and its token service (a token realm on an operator-listed auxiliary host receives the Basic credentials, by design), never to a blob/CDN redirect target, never to Syft. |
| Private registry authentication | Docker Registry v2 Bearer token flow (realm on the registry or an operator-listed auxiliary host) and Basic auth. Tested against an in-process registry (both flows); public registries tested live. |
| Digest verification, tag immutability | Manifest digest computed from received bytes; a pinned reference must match exactly; `Docker-Content-Digest` must agree; every blob verified (sha256 and exact size) while streaming. A tag is resolved once per scan; results record the resolved digest; a tag that moves is audited (`container.tag_digest_changed`) and shown as "Tag moved". |
| Pull restrictions | Operator allowlist **and** an enabled organisation registry record; `https` only; DNS names only (no IP literals, `localhost`, private suffixes); redirects only to the registry or listed auxiliary hosts (max 3); all traffic through the egress proxy (no proxy → no pull), which also refuses private address space. Only `linux/amd64` / `linux/arm64`; gzip or plain tar layers; zstd and foreign (URL) layers refused. |
| Scanner isolation, CPU/memory/disk/time | Worker container: read-only root, `cap_drop: ALL`, `no-new-privileges`, non-root user, pids/memory/CPU limits, internal networks only. Limits checked **before** any layer download (layer count, compressed size, config/manifest size); uncompressed size counted while streaming (decompression-bomb cap); free scratch space checked against the limits; pull deadline; Syft wall-clock timeout with process-group kill; SBOM size cap. |
| Malicious image contents | Nothing from the image is executed, interpolated or used as a path by VAPT360. The pull writes only digest-named blobs. Syft reads the layout offline with argv from a fixed vocabulary, a private working directory on the scratch volume and an environment without proxy or credentials. Verified live (2026-12-07) in the hardened test worker with a controlled hostile layer (path traversal, absolute paths, symlink/hardlink escapes, setuid file, hostile entrypoint and labels): the scan completed, no file appeared outside the job directory, nothing from the image ran, and the scratch volume was empty afterwards. |
| Temporary artifact cleanup | One private `0700` directory per job under `/scratch`, removed in a `finally` block on success, failure, timeout and cancellation (tested). The SBOM bytes are cleared from the scan-result row once imported. |
| Audit logging | `container.registry_created/updated/deleted`, `container.image_scanned`, `container.tag_digest_changed`, `container.sbom_imported`, `container.sbom_import_failed`, `container.vulnerabilities_exported`, `container.report_generated`, `container.profile_enabled/disabled`, plus the standard scan-job events. |
| Tenant and project isolation | All three tables carry `organization_id` and are under RLS (`tenant_isolation`); project tables also check project ownership. Every route calls `ensure_project`; registries are scoped to the caller's organisation. |
| Access control | Read: tenant members of the project; scan/import/PDF: analyst or admin with project write; registries: organisation admin. |
| Worker privileges | Only two new grants: `SELECT` on `container_registries`, `SELECT, INSERT` on `container_image_scan_results`. No access to SBOM, catalogue or analysis tables (tested). |

## Installation and operation

1. **Migrate** (separate approval for any existing database): `alembic upgrade head` applies `e5a7c9b1d3f4`. It adds
   the asset type and scan module, three tables, grants, RLS and the **disabled** profile `container-image-sbom`.
   Downgrade refuses while container assets, container jobs or extra container profiles exist.
2. **Worker image**: `docker compose --profile worker build worker` (Syft 1.57.2 archive verified against
   `ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b`). The compose service mounts the volume
   `vapt360_worker_scratch` at `/scratch` and adds `syft` to `SCANNER_EXECUTABLES`.
3. **Operator settings** (worker environment, root `.env`; API reads the allowlist from `backend/.env`):

   | Setting | Default | Meaning |
   | --- | --- | --- |
   | `CONTAINER_REGISTRY_ALLOWLIST` | empty (nothing allowed) | e.g. `docker.io,ghcr.io` |
   | `CONTAINER_REGISTRY_AUXILIARY_HOSTS` | empty | token services and blob CDNs, e.g. `auth.docker.io,production.cloudfront.docker.com` (Docker Hub, verified live), `pkg-containers.githubusercontent.com` (GHCR) |
   | `CONTAINER_REGISTRY_SECRETS_DIR` | unset | directory of per-organisation folders `<organization UUID>/<ref>.json` (worker only) |
   | `CONTAINER_SCAN_MAX_LAYERS` / `_MAX_COMPRESSED_BYTES` / `_MAX_UNCOMPRESSED_BYTES` | 128 / 512 MiB / 2 GiB | pull limits |
   | `CONTAINER_SCAN_PULL_TIMEOUT_SECONDS` / `_SCANNER_TIMEOUT_SECONDS` | 900 / 900 | time limits |
   | `CONTAINER_SCAN_MAX_SBOM_BYTES` | 20 MiB | SBOM cap (never above `SBOM_UPLOAD_MAX_BYTES`) |

   Private registries: create the secret file with mode `0400`, mount its directory read-only into the worker (for
   example with a compose override `volumes: - ./registry-secrets:/run/secrets/registries:ro`) and set
   `CONTAINER_REGISTRY_SECRETS_DIR=/run/secrets/registries`. Use a read-only (pull-scoped) registry token.
   Place each secret in the owning organisation's folder, `<organization UUID>/<ref>.json`, with
   `{"registry": "<host, e.g. ghcr.io>", "username": "…", "password": "…"}`. **Migration note (SEC-1):** secrets in the
   old flat layout (`<ref>.json` directly in the directory, no `registry`) are no longer read; move each into its
   organisation's folder and add `registry`. No private registry has been configured in any environment so far (D-11).
   Syft on large images needs memory: consider `WORKER_MEMORY_LIMIT=2g`.
4. **Enable the profile** (operator decision, audited):
   `python -m app.cli container-profile --enable --database <name> --expect-system-id <id>`.
5. **Enable the module**: `FEATURE_CONTAINER_SCANNING_ENABLED=true` (with the two SBOM flags) and restart the API.
6. Import the distribution OSV advisories into the catalogue (existing CLI) so OS packages can be matched.

## API

```
GET    /api/v1/container/registries                       tenant member
POST   /api/v1/container/registries                       admin   {name, host, auth_mode, credential_ref?, is_enabled}
PATCH  /api/v1/container/registries/{id}                  admin
DELETE /api/v1/container/registries/{id}                  admin
GET    /api/v1/container/images?project_id=               tenant member (project read)
GET    /api/v1/container/images/{asset_id}?project_id=    results, digests, jobs
POST   /api/v1/container/scan-results/{id}/import?project_id=&analyse=true   analyst/admin
GET    /api/v1/container/images/{asset_id}/vulnerabilities/export?project_id=&format=csv|json
GET    /api/v1/container/images/{asset_id}/report?project_id=                 analyst/admin, PDF
GET    /api/v1/sbom/vulnerabilities?project_id=&document_id=                 Phase 2 list, image-scoped (new filter)
POST   /api/v1/projects/{project_id}/scan-jobs  {asset_id, profile_id}       existing endpoint
```

## Verification notes

* Real Syft 1.57.2 (official build, checksum-verified) ran through the production adapter, offline, on synthetic Debian
  and Alpine images. Two integration defects were found and fixed: Syft defaults to CycloneDX **1.7** (SBOM import
  supports 1.4-1.6), so the adapter pins `cyclonedx-json@1.6`; and without `--source-name` Syft records the scratch path
  as the SBOM subject, so the adapter passes the repository name and manifest digest. The resulting SBOMs are test
  fixtures (`backend/tests/fixtures/container/`) imported and analysed on PostgreSQL in the test suite.
* Live integration (2026-12-07, `backend` test image built from `Dockerfile.worker`, hardened like the compose worker,
  attached only to an internal network with a test egress proxy): `alpine:3.19`, `debian:12-slim` and
  `rockylinux:9-minimal` pulled from Docker Hub by tag and by digest through the proxy (token service `auth.docker.io`,
  blobs redirected to `production.cloudfront.docker.com`), scanned by Syft 1.57.2 inside the container; limits, pull
  deadline, Syft timeout, wrong digest, unlisted registry and unlisted redirect host all refused as designed; isolation
  facts (no capabilities, read-only code, no direct internet, cgroup memory and pids limits) confirmed. The pulled SBOMs
  were imported through the API on PostgreSQL: every distribution package identified (Alpine 15, Debian 88, Rocky 121)
  and advisories correlated (opt-in test `test_live_pulled_image_sboms_import_identify_and_correlate`, set
  `VAPT360_LIVE_SBOM_DIR`).
* Browser acceptance (2026-12-07, real backend, no mocked API): **Run 7 completed successfully, with 14 passed,
  0 failed, 0 skipped, 0 not run.** The run used an isolated test API, test worker, egress proxy and a disposable
  database on a test-only PostgreSQL cluster. Detailed results, including the Run 1–6 history, are in
  `docs/phase3-acceptance-report.md`.

## Acceptance status

Browser acceptance passed (Run 7). **Overall Phase 3 acceptance remains conditional.** The following are outstanding:
- review of the Debian source-version correction (see "Distribution packages");
- the operational limitations: statistics maintenance is off by default in production;
- the areas not verified live: private registries, and registries other than Docker Hub.

See the acceptance report.

## Limitations (Phase 3)

* Yocto/OpenEmbedded images: not supported.
* Distributions other than Debian, Ubuntu, Alpine, Rocky Linux and AlmaLinux are inventoried but not matched (RHEL,
  Fedora, Amazon Linux, SUSE, Wolfi, distroless without dpkg status).
* zstd-compressed and foreign layers are refused; only `linux/amd64` and `linux/arm64`.
* Not tested live: a private registry with credentials (none available) and GHCR or other registries' redirect hosts.
  Only Docker Hub was pulled live; credential flows are tested against an in-process registry.
* The import step is explicit (UI button / API), not automatic on job completion: the worker has no access to SBOM
  tables by design.
* Image configuration (users, exposed ports, secrets in layers) is not assessed.
