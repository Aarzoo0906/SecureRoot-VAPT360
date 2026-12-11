# SBOM Management and Component Inventory

Reference for the optional **SBOM Management** module: what it does, which
formats it accepts, how it is built, its API, its security controls, how an
analyst uses it, and what it does not do.

Status as of 2026-12-01. The code is the source of truth. Where this
document cites a limit or rule, the file that enforces it is named.

| Item | State |
| --- | --- |
| Module key / version | `sbom` / `0.1.0` (pre-release) |
| Feature flag | `FEATURE_SBOM_ENABLED`, default **false** |
| Database migration | `a7c9e2f4b6d8` (`backend/alembic/versions/2026_11_27_1000-a7c9e2f4b6d8_sbom_management.py`) |
| Backend | `backend/app/modules/sbom/`, models in `backend/app/models/sbom.py` |
| Frontend | `frontend/src/pages/Sbom*.tsx`, `frontend/src/components/sbom/`, `frontend/src/services/sbom*.ts` |
| Verification | See [section 8](#8-verification-status). Real backend, PostgreSQL and real-browser integration (checkpoint 5D) passed on 2026-12-01 against a disposable database; performance was measured on small synthetic data only. |

---

## 1. Purpose and scope

A Software Bill of Materials (SBOM) lists the software components a product is
built from. The module lets a project team:

* upload SBOMs produced by build tools or vendors into a VAPT360 **project**,
  optionally tied to one of the project's **assets**;
* keep each original file, with its import result, warnings and provenance;
* browse one document's components and dependency relationships;
* see a **project-wide component inventory**: every component version found
  in the project's SBOMs, with where it occurs, its other versions, and what
  it depends on or is depended on by.

Typical uses: knowing which third-party packages an application under
assessment ships; finding every SBOM and asset that contains a given package
version; checking whether a component's dependencies were stated completely.

The module does **not** look up vulnerabilities, correlate CVEs, process VEX,
or create findings. See [section 9](#9-known-limitations).

### Integration with the platform

* **Projects and assets.** Every SBOM belongs to exactly one project; the
  optional asset must belong to the same project. Composite foreign keys in
  the database make cross-project references impossible.
* **Users and roles.** The platform's existing authentication, account roles
  and project memberships apply unchanged (section 4).
* **Audit.** Imports, failed imports, refused duplicates and downloads write
  to the platform's audit log (section 6.6).
* **No new services.** The module runs inside the existing API process. It
  adds no worker, queue, container or external dependency.

### Feature flag

`FEATURE_SBOM_ENABLED` (`backend/app/core/config.py`) is read once at start-up.

* **false (default):** no SBOM route code is imported or mounted, the module
  is not advertised, and the API is identical to a build without the module.
* **true:** the `/api/v1/sbom/*` routes are mounted, and
  `GET /api/v1/modules` lists `sbom`. The frontend shows the SBOM navigation
  items and pages only when that endpoint lists the module.

Apply migration `a7c9e2f4b6d8` to a database **before** enabling the flag
against it. Changing the flag needs an API restart.

---

## 2. Supported formats

Detection is by **content only**. The file name and declared Content-Type are
recorded for information and never used to choose a parser
(`parsers/detector.py`).

| Standard | Version | JSON | XML | Tag-value | YAML | RDF/XML |
| --- | --- | --- | --- | --- | --- | --- |
| CycloneDX | 1.4 | Supported | Supported | n/a | n/a | n/a |
| CycloneDX | 1.5 | Supported | Supported | n/a | n/a | n/a |
| CycloneDX | 1.6 | Supported | Supported | n/a | n/a | n/a |
| CycloneDX | 1.3 and older, 1.7 and newer | **Unsupported** | **Unsupported** | n/a | n/a | n/a |
| SPDX | 2.2 | Supported | n/a | Supported | **Unsupported** | **Unsupported** |
| SPDX | 2.3 | Supported | n/a | Supported | **Unsupported** | **Unsupported** |
| SPDX | 2.1 and older | **Unsupported** | n/a | **Unsupported** | **Unsupported** | **Unsupported** |
| SPDX | 3.x (JSON-LD) | **Unsupported** | n/a | n/a | n/a | n/a |
| Any other format (SWID, vendor formats, scanner output) | | **Unsupported** | | | | |

What "unsupported" means in practice:

* An unsupported or unrecognised document is **refused with a precise
  message** naming what was found (for example SPDX 3, RDF/XML or a
  YAML-looking SBOM). It is recorded as a failed import without the file
  (HTTP 422); nothing is guessed or partly imported.
* **SPDX YAML is not supported.** A YAML SBOM is recognised only so it can be
  refused with a clear message.
* A document that carries markers of more than one format is refused as
  ambiguous.

What "supported" covers, and what it does not:

* Documents are checked structurally by the parsers, with errors and warnings
  recorded per document. **Full JSON Schema / XSD validation is not
  performed**, so a document accepted here is not certified as
  standard-conformant.
* CycloneDX sections that are not imported are omitted **with a warning**:
  top-level `vulnerabilities`, `annotations`, `formulation`, `declarations`,
  `definitions`; component-level `pedigree`, `evidence`, `releaseNotes`,
  `modelCard`, `data`, `cryptoProperties`, `signature`
  (`parsers/cyclonedx/mapper.py`).
* A CycloneDX `signature` is **recorded** (`provenance.signed = true`) but
  **not cryptographically verified**.
* Package URLs (purl) are normalised conservatively: scheme and type are
  lower-cased and qualifiers sorted; namespace, name, version and subpath are
  kept exactly. An unusable purl is not stored as a purl; its original text
  stays in the component metadata.

The synthetic test fixtures for every supported combination are listed in
`backend/tests/fixtures/sbom/README.md`.

---

## 3. Architecture

```
 Browser (React)                       API process (FastAPI)                         PostgreSQL 16
 ─────────────────                     ─────────────────────                         ─────────────
 SBOM pages ── services/sbom*.ts ──▶   /api/v1/sbom/* (routes.py)
                                         │ auth + role (deps)  ── platform guards
                                         │ project access      ── access.py → ensure_project
                                         │ upload: rate limit, streamed size cap, SHA-256
                                         │ BoundedExecutor (execution.py, threadpool)
                                         │    parser engine (parsers/, normalization/, validation/)
                                         │    service.py: map → store in ONE transaction
                                         ▼
                                       repository.py (SQLAlchemy) ───────────────▶  sbom_documents
                                         inventory / detail / relationships          sbom_components
                                         = single SQL statements                     sbom_dependencies
                                                                                     (RLS per organisation)
```

### 3.1 Module structure (`backend/app/modules/sbom/`)

| Part | Role |
| --- | --- |
| `module.py` | Registers the `sbom` feature module; loads routes only when the flag is true |
| `routes.py` | HTTP layer: guards, parameters, status codes |
| `access.py` | Project and asset checks; delegates to the platform's `ensure_project` |
| `execution.py` | Bounded import execution (concurrency and waiting limits) |
| `service.py` | Import pipeline and its transaction boundaries; audit events |
| `parsers/` | Format detection, safe JSON and XML loading, CycloneDX and SPDX parsers |
| `normalization/` | Canonical model, component normalisation, identity key |
| `validation/` | Limits and structured parser errors |
| `repository.py` | All SQL: document reads, inventory, component detail, relationships |
| `schemas.py` | Response models |

### 3.2 Parser engine

1. **Decode.** UTF-8 only, strictly.
2. **Detect** serialization (JSON, XML, SPDX tag-value) from the first
   significant content, then format and version from structure
   (`bomFormat` + `specVersion`, `spdxVersion`, the CycloneDX XML namespace,
   the `SPDXVersion` tag).
3. **Load safely.** JSON with depth and node limits; XML on a hardened expat
   loader (`parsers/safe_xml.py`, section 6.2).
4. **Map** to a canonical model (`normalization/models.py`): document
   metadata, components with licences, checksums and references, and
   dependency relationships.
5. **Result:** `valid`, `valid_with_warnings`, `invalid` or `unsupported`,
   with up to 200 errors and 200 warnings recorded (further ones are counted).

### 3.3 Upload and ingestion flow

1. Authorisation for **write** access to the project (and the asset, if given)
   runs **before the body is read**.
2. Rate limit: 10 uploads per user per 10 minutes.
3. The raw body (no multipart) is streamed against the size cap; a missing
   Content-Length is refused.
4. SHA-256 of the bytes; if an active document with the same hash exists in
   the project, the upload is refused as a duplicate (HTTP 409) before parsing.
5. Parsing and storage run in the bounded executor (section 6.3).
6. Storage (`service.py`), each case exactly one transaction:

| Outcome | Stored | Audit event | HTTP |
| --- | --- | --- | --- |
| Valid / valid with warnings | Document row **with the original bytes**, every component, every dependency | `sbom.imported` | 201 |
| Invalid / unsupported | Document row with status `failed`, errors and warnings; **no bytes, no components** | `sbom.import_failed` | 422 |
| Duplicate (before parsing, or a concurrent upload hitting the unique index) | Nothing (the import transaction is rolled back) | `sbom.import_duplicate` | 409 |

A failure part-way through a completed import rolls back the whole
transaction: there is never a document without its components or components
without their document.

### 3.4 Data model (migration `a7c9e2f4b6d8`)

| Table | Content | Notes |
| --- | --- | --- |
| `sbom_documents` | One upload and its result: file name, media type, size, SHA-256, format, serialization, specification version, document name, serial number, namespace, provenance, import and validation status, errors, warnings, counts, importer, timestamps, archival | Original bytes in a deferred `BYTEA`, only for completed imports. Partial unique index `(project_id, document_sha256)` where not archived and not failed: the duplicate rule. |
| `sbom_components` | Components of one document, in source order (`ordinal`) | `identity_key` (64 lowercase hex), name, group, version, type, purl, CPE, supplier, publisher, description, licences, checksums, references. Unique `(document, ordinal)` and `(document, source_reference)`. Indexes on `(project_id, identity_key)` and `(project_id, purl)`. |
| `sbom_dependencies` | Relationships between components of the **same** document | Source and target component ids are nullable: an end that is not a component of the document keeps only its raw reference. `resolution_status`: `resolved`, `unresolved_target`, `unresolved_source`, `unresolved`. |

Every table carries `project_id`; composite foreign keys tie assets,
documents and components to the same project. Component and dependency rows
are immutable after import (the application role cannot update them).

### 3.5 Component identity

`identity_key` = SHA-256 of a versioned, explicit basis
(`normalization/components.py`):

* the **canonical purl** when the component has a usable one;
* otherwise **type, group, name and version**.

The same package at the same version in different SBOMs therefore gets the
same key; a different version gets a different key. The key is derived
data, never a source identifier, and is not guessable into another tenant's
data (all reads are scoped to an authorised project).

### 3.6 Inventory aggregation

The inventory is **read-only and derived** from stored rows; there is no
separate inventory table.

* One entry per `identity_key` over the project's **completed, non-archived**
  documents (`_active_document` in `repository.py`). Failed and archived
  documents never contribute.
* Each entry shows the latest-seen name, group, version, type and purl, the
  number of documents and occurrences, licences (first 10 on the list), and
  first and last seen times.
* **Search** (`q`, up to 200 characters) matches name, group or purl
  (case-insensitive, LIKE wildcards escaped). **Filters**: component type,
  asset, SBOM document. Filters are combined: a component matches when its
  active occurrences satisfy every given filter (different occurrences may
  satisfy different filters).
* **Sorting**: name (default ascending), documents or occurrences (default
  descending); ties broken by identity key so paging is stable.
* Total, page and licences come from **one SQL statement**, so they are
  consistent with each other.

**Component detail** adds: CPE, supplier, publisher, description, up to 50
licences, up to 20 checksums, up to 50 **other versions** of the same package
in the project (matched by the versionless purl path, or by type, group and
name), and a server-paged list of **occurrences** (each document, asset,
import time, position and source reference). Truncated lists are flagged.

### 3.7 Relationship resolution

* **At import**, each relationship's ends are resolved against the
  components of the **same document** by source reference. An end that is
  not a component of that document (an external SPDX reference, a missing
  bom-ref, NONE/NOASSERTION) is **kept** with its raw reference and an
  unresolved status. Nothing is dropped and nothing is invented.
* **Across documents** (component detail, Dependencies and Dependents):
  relationships of all occurrences of the component in active documents are
  grouped to **one row per (relationship type, related component)**.
  * A resolved related end is identified by its `identity_key`, so the same
    related package in several SBOMs is one row with a document count.
  * An unresolved related end has no identity; it is grouped by its raw
    reference and returned with `resolution: "unresolved"`,
    `related_identity_key: null` and no name, version or purl.
* `direction=dependencies`: this component is the **source** of the
  relationship. `direction=dependents`: it is the **target**. The
  relationship type is kept as stated by the SBOM, only re-spelled in
  lowercase with underscores (`dependsOn` becomes `depends_on`,
  `DEPENDENCY_OF` becomes `dependency_of`; the original spelling stays in
  the row's metadata). Its direction is not reinterpreted: an SPDX
  `DEPENDENCY_OF` is not flipped into `depends_on`, so a "dependency" of a
  component can appear under either tab depending on how the SBOM states it.

### 3.8 Frontend

| Screen | Route | Notes |
| --- | --- | --- |
| SBOM Overview | `#/sbom-overview` | Project summary, recent documents, upload |
| SBOM Documents | `#/sbom-documents` | Filtered, paged document list; upload drawer |
| Document detail | `#/sbom-documents/<id>/<tab>` | Overview (metadata, provenance, errors, warnings), Components, Dependencies; download |
| SBOM Components / SBOM Dependencies | `#/sbom-components/<documentId>`, `#/sbom-dependencies/<documentId>` | One document at a time, chosen with a document picker (the per-document API) |
| Component Inventory | `#/sbom-inventory?<filters>` | Project-wide inventory; debounced search; filters, sort and page in the URL; bounded asset picker (200 assets per request) |
| Component detail | `#/sbom-inventory/<identity_key>/<tab>?<inventory filters>` | Tabs Overview, Occurrences, Dependencies, Dependents |

Behaviour common to these screens:

* Every request carries the selected project. Without a selected project the
  pages ask for one and send nothing.
* A route identity key that is not 64 lowercase hex characters sends no
  request ("Invalid component link").
* Outdated requests are aborted and late answers ignored, so switching
  project, filters, page or tab never shows data from the previous selection.
* Error messages are chosen by HTTP status; server error text is never shown.
  Viewers see the platform's read-only and not-found states.
* Dependencies and Dependents load only on their own tab and only after the
  component's detail has loaded; they page on the server (50 per page) and
  reset to the first page when the project, component or direction changes.
  Resolved related components link to their own detail page; unresolved
  ones show the raw reference with an "Unresolved reference" marker and no
  link.

---

## 4. Authentication and authorisation

All SBOM routes use the platform's existing mechanisms. The module adds no
authorisation logic of its own (`access.py`).

| Layer | Enforced by | What it does |
| --- | --- | --- |
| Authentication | `get_current_user` (platform) | Valid, unrevoked access token of an active user in an active organisation |
| Account role | `require_tenant_member` (reads), `require_analyst_or_admin` (upload) | Super Admins have no tenant data access; viewers cannot upload |
| Project access (application) | `ensure_project` via `ProjectAccess.project` | Organisation boundary first, then project membership. **404** for a project the caller cannot see (same body as a missing one), **403** for a project role too low for the action (upload needs write) |
| Organisation isolation (database) | PostgreSQL RLS on all three SBOM tables | Rows are visible and writable only when the session's tenant scope matches the organisation that owns the row's project |

**RLS and project access are different controls.**

* **RLS** (policy `tenant_isolation`) works at **organisation** level:
  `app_current_scope() = 'tenant' AND project_id IN (projects of
  app_current_org())`. It gives no access to platform, auth or worker
  scopes, or to an empty context. RLS does **not** know about project
  memberships.
* **Project membership** (who in an organisation may see which project, and
  with which project role) is enforced **in the application** by
  `ensure_project` on every request, before any SBOM data is read.

Every document read (`_readable_document`) loads the document, then checks
read access to **its** project. A document of an invisible project returns
the same 404 as a missing one. Inventory, detail and relationship queries
filter by the authorised project id in SQL.

**Database privileges** (migration `a7c9e2f4b6d8`):

| Role | `sbom_documents` | `sbom_components`, `sbom_dependencies` |
| --- | --- | --- |
| `vapt360_app` | SELECT, INSERT, UPDATE, DELETE | SELECT, INSERT |
| `vapt360_worker` | none (revoked explicitly) | none |
| PUBLIC | none | none |

---

## 5. API reference

Base path `/api/v1`. The OpenAPI schema on the running API (`/docs`) is
authoritative for field-level detail. All endpoints exist only while the
module is enabled. Common responses: **401** unauthenticated; **404** project,
asset, document or component not visible (same body as missing); **403** role
or project role too low; **422** invalid parameters.

### 5.1 Module discovery

| Method | Path | Access | Response |
| --- | --- | --- | --- |
| GET | `/modules` | any signed-in user | `{"modules": [{key, name, description, version}]}`. Mounted only when at least one module is enabled; lists enabled modules only. |

### 5.2 SBOM documents

| Method | Path | Access | Purpose |
| --- | --- | --- | --- |
| POST | `/sbom/documents?project_id=&asset_id=&file_name=` | Analyst or admin with project write | Upload one SBOM |
| GET | `/sbom/documents?project_id=&asset_id=&import_status=&include_archived=&limit=&offset=` | Any tenant role with project read | Page of document summaries |
| GET | `/sbom/documents/{id}` | Project read | Document metadata (never the content) |
| GET | `/sbom/documents/{id}/download` | Project read (viewers included) | The original file |
| GET | `/sbom/documents/{id}/components?limit=&offset=` | Project read | The document's components, in source order |
| GET | `/sbom/documents/{id}/dependencies?resolution_status=&limit=&offset=` | Project read | The document's relationships, stable order |

**Upload request.** The request body is the raw SBOM file (not multipart);
`Content-Length` is required. `project_id` is required; `asset_id` (same
project) and `file_name` (display label, at most 255 characters, sanitised)
are optional.

**Upload responses.**

| Status | Meaning | Body |
| --- | --- | --- |
| 201 | Imported (valid or valid with warnings) | `SbomDocumentDetail` |
| 409 | The same bytes are already imported (active) in this project | `{"detail": {"message", "existing_document_id"?}}` |
| 411 | No Content-Length | error |
| 413 | Larger than the upload cap | error |
| 415 | Multipart body | error |
| 422 | Recorded as a failed import (invalid or unsupported), or invalid parameters | `{"detail": {"message", "document_id", "import_status", "validation_status", "detected_format", "specification_version", "errors", "warnings"}}` |
| 429 | Upload rate limit | error |
| 503 | Import capacity busy | error, `Retry-After: 30` |

**Document fields** (`SbomDocumentSummary`): `id`, `project_id`, `asset_id`,
`file_name`, `media_type`, `file_size`, `document_sha256`, `original_format`,
`serialization`, `specification_version`, `document_name`, `import_status`
(`completed`, `failed`, `pending`), `validation_status`, `component_count`,
`dependency_count`, `imported_by_id`, `imported_at`, `archived_at`. The detail
adds serial number, namespace, document version, source creation time,
`provenance`, `validation_errors`, `validation_warnings`, `created_at`,
`updated_at`.

**Download.** Content type by format (`application/vnd.cyclonedx+json`,
`application/vnd.cyclonedx+xml`, `application/spdx+json`, `text/spdx`),
`Content-Disposition: attachment` with the sanitised file name,
`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`. Failed imports
have no file (404). Each download is audited.

**Paging.** List endpoints return `{items, total, limit, offset}`. Documents:
`limit` 1–200 (default 50), `offset` 0–100,000. Document components and
dependencies: `limit` 1–200 (default 100), `offset` 0–1,000,000.

### 5.3 Component inventory

| Method | Path | Access | Purpose |
| --- | --- | --- | --- |
| GET | `/sbom/components?project_id=&q=&component_type=&asset_id=&document_id=&sort=&order=&limit=&offset=` | Project read | Inventory page |
| GET | `/sbom/components/{identity_key}?project_id=&limit=&offset=` | Project read | One component version: metadata, licences, checksums, other versions, one page of occurrences |
| GET | `/sbom/components/{identity_key}/relationships?project_id=&direction=&limit=&offset=` | Project read | Dependencies or dependents across the project's documents |

Parameters:

| Parameter | Rule |
| --- | --- |
| `identity_key` | 64 lowercase hex characters (otherwise 422) |
| `q` | at most 200 characters; matches name, group or purl |
| `component_type` | `^[a-z][a-z0-9-]{0,39}$` |
| `asset_id`, `document_id` | UUIDs; an asset or document outside the project gives 404 |
| `sort` | `name` (default), `documents`, `occurrences` |
| `order` | `asc` / `desc`; default asc for name, desc for counts |
| `direction` | `dependencies` (default) or `dependents` |
| `limit` / `offset` | `limit` 1–200 (default 50); `offset` 0–100,000. On the detail endpoint they page the **occurrences** only. |

Responses:

* **Inventory page** `{items, total, limit, offset}`; each item:
  `identity_key`, `name`, `group_name`, `version`, `component_type`, `purl`,
  `document_count`, `occurrence_count`, `licenses` (at most 10),
  `licenses_truncated`, `first_seen_at`, `last_seen_at`.
* **Component detail**: the item fields plus `cpe`, `supplier`, `publisher`,
  `description`, `licenses` (at most 50) / `licenses_truncated`, `checksums`
  (at most 20) / `checksums_truncated`, `other_versions` (at most 50:
  `identity_key`, `version`, `purl`, `document_count`, `last_seen_at`) /
  `other_versions_truncated`, and `occurrences` `{items, total, limit,
  offset}` (document id, name, file name, format, serialization,
  specification version, asset, import time, ordinal, source reference, and
  the component's fields as stated in that document). 404 when the component
  has no occurrence in an active document of the project.
* **Relationship page** `{direction, items, total, limit, offset}`; each item:
  `relationship_type`, `resolution` (`resolved` / `unresolved`),
  `related_identity_key` (null when unresolved), `related_reference`,
  `related_name`, `related_version`, `related_group_name`,
  `related_component_type`, `related_purl` (all null when unresolved),
  `document_count`. 404 when the component does not exist in the project.
  Existence, total and page come from one SQL statement.

Inventory reads are not audited (like the platform's other list endpoints).

---

## 6. Security controls

### 6.1 Upload limits

| Control | Value | Where |
| --- | --- | --- |
| Size cap | 20 MiB default (`SBOM_UPLOAD_MAX_BYTES`), configurable 1 KiB to 50 MiB; the body is streamed against it, so oversized uploads are refused before buffering | `core/config.py`, `routes.py` |
| Content-Length | required | `routes.py` |
| Multipart | refused (415) | `routes.py` |
| Rate limit | 10 uploads per user per 10 minutes (in-process, per API process) | `core/rate_limit.py` |
| Authorisation first | project write (and asset) checked before the body is read | `routes.py` |
| File name | display only; sanitised to `[A-Za-z0-9._ ()+-]`; never used as a path or for detection | `service.py` |

### 6.2 XML security (`parsers/safe_xml.py`)

The standard library's expat parser with protections applied inside the
parser (`defusedxml` is not installed):

* any DOCTYPE, entity, unparsed-entity or notation declaration aborts
  parsing, so XXE, entity expansion ("billion laughs") and external DTDs are
  impossible;
* external entity references abort parsing; nothing is opened or fetched;
* depth (100) and element count (1,000,000) are enforced in the
  start-element callback, so oversized documents stop before they are built;
* UTF-8 only; a declaration naming another encoding is refused.

### 6.3 Parser and resource limits (`validation/limits.py`, `execution.py`)

| Limit | Value |
| --- | --- |
| JSON / XML depth | 100 / 100 |
| JSON nodes | 3,000,000 |
| XML elements | 1,000,000 |
| Components per document | 50,000 |
| Dependencies per document | 200,000 |
| Reference length | 1,000 bytes |
| Text field (description, comments) | 64 KiB |
| Per-component metadata (licences, checksums, references) | 256 KiB as JSON |
| Document provenance | 1 MiB as JSON |
| Recorded issues | 200 errors and 200 warnings (the rest counted) |
| Concurrent imports | 1 per API process, at most 2 more waiting, wait at most 60 s; otherwise 503 with `Retry-After: 30` |

Parsing runs in a threadpool, never on the event loop. Earlier checkpoint
measurements: a document near the 20 MiB cap takes about 10–15 s and a few
hundred MiB of memory.

### 6.4 Duplicate detection

SHA-256 of the exact bytes, per project. Checked before parsing, and enforced
by a partial unique index (active, non-failed documents), so two concurrent
uploads of the same file cannot both be imported: the loser gets 409. Failed
imports and archived documents never block a new upload. A 409 reveals the
existing document id only to a caller who has write access to that project.

### 6.5 Transactions

See section 3.3: one transaction per outcome; a completed import is all or
nothing; an audit event is written only for something that happened.

### 6.6 Audit logging

| Event | Outcome | Metadata recorded |
| --- | --- | --- |
| `sbom.imported` | success | document id, format, serialization, specification version, SHA-256, size, component and dependency counts, warning count, unresolved references, validation status |
| `sbom.import_failed` | failure | document id, result, detected format, specification version, SHA-256, size, up to 5 error codes |
| `sbom.import_duplicate` | denied | SHA-256, size, existing document id |
| `sbom.downloaded` | success | document id, SHA-256 |

Audit entries carry the actor, project and asset. They **never contain SBOM
content**, component names or file text.

### 6.7 Data isolation summary

* Organisation isolation: RLS on every SBOM table, plus the platform's tenant
  context for every request.
* Project isolation: application checks on every request; SQL filters by the
  authorised project; composite foreign keys prevent cross-project rows.
* Super Admins, the worker role and unauthenticated contexts have no access
  to SBOM rows.
* Responses never include the original file except through the audited
  download endpoint; error responses never include parser stack traces.

---

## 7. User guide

The SBOM items appear in the navigation only when the module is enabled. Select
a project first (top bar); every SBOM screen works on the selected project.

1. **Open SBOM Management.** In the navigation, open **SBOM Overview**. It
   summarises the project's SBOMs and offers **Upload SBOM**.
2. **Upload an SBOM** (analysts and administrators with write access to the
   project). Choose **Upload SBOM**, pick the file, optionally an asset, and
   upload. The result shows the detected format and version, the component
   and dependency counts, and any warnings. A failed import shows why; a file
   already imported in the project is refused and links to the existing
   document.
3. **Review imported documents.** **SBOM Documents** lists every document
   with its format, status and counts; filter by asset or import status.
   Open a document to see its metadata, provenance, errors and warnings, and
   to **download** the original file.
4. **Inspect a document's components.** On a document, the **Components** tab
   lists its components in source order; **Dependencies** lists its
   relationships with their resolution status.
5. **Open Component Inventory.** **Component Inventory** lists every
   component version found across the project's active SBOMs, with document
   and occurrence counts and licences.
6. **Search and filter.** Type in the search box (name, group or package
   URL); filter by component type, asset or SBOM document; sort by name,
   documents or occurrences. Filters, sort and page are kept in the address,
   so a filtered view can be bookmarked or shared with project members.
7. **Inspect component details.** Select a row. The **Overview** tab shows the
   component's metadata, licences, checksums and other versions of the same
   package in the project.
8. **Review occurrences.** The **Occurrences** tab lists every SBOM document
   (and asset) that contains this component version. **Document** opens that
   SBOM.
9. **Review dependencies and dependents.** **Dependencies** lists the
   relationships in which this version is the source (usually what it depends
   on); **Dependents** lists those in which it is the target (usually what
   depends on it). Each row shows the relationship type exactly as the SBOM
   states it (read `dependency_of` or `contains` literally), its resolution
   and the number of documents stating it.
   An **Unresolved reference** row shows the raw reference from the SBOM: the
   related item is not a component of that SBOM, so it cannot be opened.
10. **Navigate between related components.** **Open** on a resolved row, or a
    row in **Other versions**, opens that component. The browser's Back button
    returns to the previous component; **Back to Component Inventory** returns
    to the list with its filters and page.

Viewers can read and download everything in their projects but cannot upload.

---

## 8. Verification status

| Area | State | Evidence |
| --- | --- | --- |
| Parser engine, normalisation, limits, security cases | Tested without a database | `backend/tests/test_sbom_parser_*.py`, `test_sbom_ingestion.py` |
| Migration rendering | Tested offline | `backend/tests/test_sbom_migration.py` |
| PostgreSQL behaviour (RLS, grants, constraints, concurrency, inventory and relationship aggregation, timings) | Tested in earlier checkpoints (3B, 5A, 5B) on **disposable** databases that were dropped afterwards | `backend/tests/test_sbom_*database*.py`, `test_sbom_postgres_gaps.py`. Last recorded: 232 passed, 1 skipped (DB regression); 381 passed (database-free), checkpoint 5B filter optimisation, 2026-11-30 |
| Backend regression on a disposable database (5D, 2026-12-01) | SBOM and feature-module suites: 515 passed. Full backend suite: 2441 passed, 1 skipped (opt-in migration round trip), 0 failed. Migrations: upgrade, downgrade to `f1b3d5e7a9c2` and upgrade again with identical schemas. | Disposable `vapt360_test_sbom_cp5d`, dropped afterwards |
| HTTP API against PostgreSQL (5D) | 86 of 86 checks: every endpoint, error and access case, inventory and relationships compared with independent SQL, RLS and privileges as `vapt360_app` / `vapt360_worker`, audit safety, concurrent duplicate uploads | In-process FastAPI client, real authentication and RLS |
| Real browser (5D) | `e2e-real/enabled.real.spec.ts` 13 passed; `e2e-real/inventory.real.spec.ts` 15 passed (inventory, detail, occurrences, dependencies, dependents, same-organisation and cross-organisation isolation, viewer, invalid keys, UI states, phone width); `e2e-real/disabled-inventory.real.spec.ts` 1 passed | Microsoft Edge (headless) against an isolated API on 127.0.0.1:8010 and Vite on 127.0.0.1:5183 |
| Inventory performance | See the table below. Timings on this machine vary up to about 6x with load between runs. | Small synthetic datasets: **not** evidence of production-scale performance |
| Frontend | Unit tests and mocked-API browser tests | `frontend/src/**/*.test.ts`, `frontend/e2e/sbom.spec.ts`, `frontend/e2e/sbom-inventory.spec.ts` |

Measured inventory timings (Intel Core i5-8265U, 8 GB RAM; API, PostgreSQL in Docker and the client on the same laptop;
2026-12-01; 120 synthetic CycloneDX documents, 48,000 components, about 36,000 relationships, 4,500 inventory entries;
HTTP over loopback, median of 5 after 1 warm-up request):

| Request | Median |
| --- | --- |
| Inventory page of 50 / 200 / offset 4,000 | 386 / 366 / 307 ms |
| Sort by documents / search | 326 / 287 ms |
| **Component type filter** | **908 ms** (146 ms in an in-process run earlier the same day; about 780 ms in checkpoint 5B) |
| Document filter | 55 ms |
| Component detail / occurrences page 2 | 66 / 64 ms |
| Dependencies / dependents page | 37 / 36 ms |

The component type filter is the slowest inventory request and the most sensitive to load; no index or tuning
work has been done for it.

---

## 9. Known limitations

**Formats and standards**

* SPDX YAML, SPDX RDF/XML, SPDX 2.1 and older, SPDX 3.x, and CycloneDX
  versions outside 1.4–1.6 are not supported (refused with a message).
* No full JSON Schema or XSD validation; accepted documents are not certified
  standard-conformant.
* Several CycloneDX sections are omitted with a warning (section 2).
* Signatures are recorded, not verified.
* Purl normalisation is deliberately limited; two spellings of the same
  package that differ in namespace or name case are different identities.

**Security intelligence: not provided**

* No vulnerability lookup, CVE correlation or vulnerability database in this
  module. Phase 2A adds them as a separate optional module
  (`sbom-vulnerabilities`, off by default, migrations unapplied):
  [vulnerability-intelligence.md](vulnerability-intelligence.md), section 9.
* No VEX import or processing.
* No automatic findings from SBOM contents.
* No licence compliance policy evaluation.
* No integration with external SBOM generators or scanners; SBOMs are
  uploaded by users.

**Functional**

* No API or UI to archive or delete an SBOM document (the schema supports
  archival; it is not exposed).
* The inventory covers one project at a time; there is no organisation-wide
  view.
* Relationship types are shown as stated; there is no reasoning about
  transitive dependencies or a dependency graph view.
* The occurrence page and relationship page are not kept in the URL; a
  browser reload returns to the first page of those lists.
* Opening a resolved related component starts on its Overview tab.
* Upload rate limiting and import capacity are per API process.

**Verification**

* Performance measured only on small synthetic datasets on a development
  machine; the component type filter took up to about 1 s at 48,000
  components (section 8).
* Real-browser tests ran in Microsoft Edge only, at desktop and 390 px widths.
