# Day 25: Professional Vulnerability Assessment PDF Reporting

**Date:** 2026-11-13
**Branch / HEAD:** `main` @ `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e` (nothing staged or committed)
**Status:** **Complete.** A PDF can be generated for an authorized project from live records, with validated filters, sanitized evidence, no cross-project data and correct pagination. Backend, frontend, typecheck, lint and build all pass. No migration was needed. Two qualifications:
- No interactive **browser walkthrough** was done (§12). The download is covered end to end through the API and by frontend service tests.
- **Visual** inspection of the PDFs relied on structural checks, because no rasterizer is installed. Sample PDFs are kept for you to open (§12).

Evidence tags: **[test]** passed automated test · **[exec]** executed command with the stated result · **[code]** implemented, typechecked or read only.

---

## 1. Initial architecture audit

| Area | Finding | Reused / decision |
|---|---|---|
| Route organisation | Project-scoped routers use `prefix="/projects"` (`assets.project_assets_router`, `scan_jobs.project_scan_jobs_router`) | New `reports.project_reports_router` → `POST /api/v1/projects/{id}/reports/{preview,pdf}` |
| Project and client data | `Project` (name, description, status, dates, `client_id`) and `Client` (name, industry). `GET /projects/{id}` is **analyst/admin only** | Reports are analyst/admin only (viewers cannot read project or client details elsewhere) |
| Findings | `Finding` columns and filters (`findings.py`); severity is a closed enum (DB CHECK) | Same filter semantics; queries always add `project_id` |
| Evidence | Latest-occurrence excerpt and hash, redacted at ingestion (Day 14) and on read (Day 24) | Re-redacted and bounded **again** in the report context |
| Comments and history | `finding_comments` (Day 24), `finding_status_changes` | Read in bulk per report; author **full name only** |
| Scan history | `scan_jobs` (status, module, scanner, queued/started/finished) | Completed jobs define "assessed" and the scan period |
| Authorization and scope | `scope_service.evaluate_asset` (read-only); `get_asset_authorization_status` refreshes a cached flag (writes) | Only `evaluate_asset` is used, so the report is read-only [test] |
| Audit | `audit_service.record` | `report.generated` event, ids and counts only [test] |
| `app/reports/` | Empty placeholder directory | Becomes the reporting package |
| Logo | Only `frontend/public/favicon.svg`, Vite's default mark, not a SecureRoot asset | **Text-based branding** ("SecureRoot" / "VAPT360"), as the sidebar does |
| Frontend | "Reports" navigation entry → `PlaceholderPage` ("Day 25"); shared project context; `request()` is JSON-only | New `ReportsPage` in that slot; new `requestBinary()`; reuses Card, Button, States, toasts, `listProjectAssets` |

**Gaps closed:** a template and PDF layer, the endpoints, report options, a binary download in the API client, and the Reports UI. **No duplication:** no second finding API, no new storage, no new tables.

## 2. Dependency inspection

| Item | Before | After |
|---|---|---|
| Jinja2 | **Missing** | 3.1.6 (BSD-3) |
| WeasyPrint | **Missing** | 70.0 (BSD-3) + pydyf 0.13.0, tinycss2 1.5.1, cssselect2 0.10.1, tinyhtml5 2.1.0, fonttools 4.68.0, pillow 13.0.0, pyphen 0.18.1, brotli 1.2.1, zopfli 0.4.3, webencodings 0.6.1 |
| pypdf (tests only) | Missing | 7.0.1 (BSD-3) |
| MarkupSafe | 3.0.4 present | unchanged |
| Native libraries | **None**: no Pango, GObject or HarfBuzz; no MSYS2 or GTK runtime | MSYS2 (winget `MSYS2.MSYS2`, installer hash verified by winget) + `mingw-w64-x86_64-pango 1.58.2` (pulls glib2 2.90.0, harfbuzz 14.5.0, fontconfig 2.18.3) |
| Fonts | Windows fonts via fontconfig (Segoe UI, Consolas embedded as subsets) [exec] | No font download |

All installs were **approved** beforehand ("Full install"). pip packages went into `backend/venv` and are pinned in `backend/requirements.txt`; `pip check` is clean [exec]. `.env` and `.env.example` were **not** edited.

The API runs on the host, so **no Dockerfile or Compose change** was needed; the worker image does not render reports. A future API container would need `libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b fonts-dejavu-core` (documented in `requirements.txt` and `backend/README.md`).

On Windows the native-library directory is set with the new optional setting `PDF_NATIVE_LIBRARY_DIR` (or WeasyPrint's own `WEASYPRINT_DLL_DIRECTORIES`). For this session's test runs it was set **per command only**.

## 3. Report architecture

```
Reports page (project from context) ─▶ options ─▶ POST …/reports/preview  (counts)
                                              └─▶ POST …/reports/pdf
  require_analyst_or_admin ─▶ ReportRequest (extra=forbid, enums, ≤200 assets, from ≤ to)
  ─▶ context.build_context (read-only, project-scoped; asset ids checked against the project;
     every row re-checked; untrusted text redacted + bounded; size budget)
  ─▶ renderer.render_html (Jinja2, autoescape, StrictUndefined)
  ─▶ renderer.render_pdf (WeasyPrint, url_fetcher denies all URLs, in memory)
  ─▶ audit report.generated ─▶ Response(application/pdf, attachment, no-store)
```

Nothing is persisted except the audit event. Report options are a request payload, so **no migration** is needed.

## 4. Backend implementation

| File | Content |
|---|---|
| `app/schemas/report.py` (new) | `ReportRequest`: severities, statuses, asset_ids (1–200), detected_from/to (validated order), include_evidence, include_comments, include_status_history, classification (Confidential, Restricted or Internal); deduplicated; `extra="forbid"`. `ReportScopePreview` |
| `app/reports/context.py` (new) | `preview()` and `build_context()`. Project and client resolution (404); asset-ownership check (422 "N selected asset(s) do not belong to this project", which never reveals whether an id exists elsewhere); finding filter (project, assets, severity, status, window); bulk loads of latest occurrence, comments (newest 20), history (newest 30); per-row ownership re-check; `clean()` (redact, strip control characters, bound with "… [truncated]"); `severity_meta()` (unknown → "Unclassified", never folded into another level); coverage (authorized via `evaluate_asset`, assessed via completed jobs, scan period); remediation grouping; `safe_filename()` |
| `app/reports/renderer.py` (new) | Jinja2 environment (autoescape, StrictUndefined); `deny_all_urls` fetcher; lazy WeasyPrint import (`RendererUnavailable` → 503); in-memory `write_pdf()` |
| `app/reports/templates/report.html.j2`, `report.css` (new) | Layout (§6, §8) |
| `app/api/routes/reports.py` (new) | Preview and PDF endpoints; generic 500 with report id; 503 if no renderer; audit; headers `Content-Disposition`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Report-Id` |
| `app/api/__init__.py` | Router registered |
| `app/main.py` | CORS `expose_headers=["Content-Disposition", "X-Report-Id"]`, so the browser can read the filename |
| `app/core/config.py` | Optional `pdf_native_library_dir` |
| `requirements.txt`, `README.md` | Pins and documentation |

**Bounds (measured, §8):** ≤ 300 findings and ≤ 800,000 characters of included text per report, with a 422 and guidance otherwise [test]. The preview flags `too_large` [test].

## 5. Frontend implementation

| File | Content |
|---|---|
| `src/pages/Reports.tsx` (new) | Project from the shared context ("Choose a project" otherwise); viewer notice; options (severity and status checkboxes, all or selected assets, detection window, include toggles, classification) as fieldsets with inline errors; **Review scope** (server counts by severity, assets selected / authorized / assessed, scan period, too-large and no-findings warnings, staleness note when options change); **Generate PDF** with busy state, re-entry guard, success and error toasts, friendly 403/404/503 messages |
| `src/services/reports.ts` (new) | `previewReport`, `generateReportPdf` (Blob, filename, report id), `filenameFromDisposition` |
| `src/services/api.ts` | `requestBinary()`: same token, 401 session clearing and `ApiError` handling as `request()`; 120 s default timeout (180 s for reports) |
| `src/utils/reports.ts` (new) | Defaults, `validateReportOptions`, `buildReportRequest` (sends only non-defaults, canonical order, de-duplicated), `describeOptions`, `safeDownloadName` (accepts only a plain `[A-Za-z0-9._-]+.pdf` without separators or `..`, otherwise a local slug) |
| `src/utils/download.ts` (new) | `saveBlob` via a temporary object URL, revoked after one second |
| `src/App.tsx` | `reports` page → `ReportsPage` |

No new frontend packages. The frontend never builds report content.

## 6. Report sections

| Section | Content |
|---|---|
| Cover | Text branding (SecureRoot / VAPT360), "Vulnerability Assessment Report", project, client, report id (`VAPT-YYYYMMDD-XXXXXX`), generation time (UTC), generated by (full name), classification badge, distribution notice |
| Contents | Section list with real page numbers (`target-counter`) |
| 1. Assessment overview | Client, project, planned engagement dates, **scan period** (completed jobs), assessment categories, tools, report options, an **authorized versus assessed** table per asset (authorized with reference or reason; "Not assessed"; finding count), authorizations on record. The text states that authorized-but-unassessed assets carrying no findings is not evidence of security |
| 2. Executive summary | Total and active counts, severity tiles, status table (new, confirmed, in progress, resolved, false positive, accepted risk), coverage line. For zero findings, an explicit callout that this **does not mean the assets are secure** [test]. No risk score |
| 3. Severity distribution | Critical → Informational (+ "Unclassified" only if present), counts and relative bars |
| 4. Detailed findings | Index table, then per finding: title, severity, status, asset and type, location, scanner and rule, scanner severity, confidence, CWE, CVE, CVSS, first and last detected, detections, reopened, risk-accepted-until, description, remediation, evidence (latest excerpt, SHA-256, detection time, scan-job reference, scanner version), analyst comments, review history |
| 5. Remediation summary | Grouped by severity; scanner guidance quoted (truncated at 600 characters) or "Not supplied by the scanner". Nothing invented |
| 6. Scope notes and limitations | Automated-testing limits, severity provenance, evidence policy, meaning of "not provided" vs "none recorded" |

## 7. Security controls

| Risk | Control | Evidence |
|---|---|---|
| Unauthenticated or unauthorized download | Token required (401); viewer 403; analyst and admin allowed | [test] |
| Cross-project leakage | All queries filter `project_id`; asset ids validated against the project; each row re-checked; the other project's finding title and name are absent from the PDF text | [test] |
| Arbitrary identifiers | Unknown and foreign asset ids get the same 422 with no id echo; unknown project 404; malformed UUID 422 | [test] |
| HTML/script injection | Jinja2 autoescape, no `|safe` on data, `StrictUndefined`; `<script>`, `<img src=http://…>` and `javascript:` in a title or description appear escaped in the HTML and as literal text in the PDF | [test] |
| External resources | `deny_all_urls` fetcher; all sockets refused during PDF tests (rendering still succeeded); stylesheet inline; local fonts only | [test] |
| Sensitive evidence | Raw bearer token, cookie, password, AWS key id planted **around** ingestion (directly into occurrence, description and comment) are absent from the PDF; `[REDACTED]` present | [test] |
| Reviewer identity | Full names only; the analyst's e-mail is absent | [test] |
| Filename / header injection | ASCII slug (`[A-Za-z0-9-]`, ≤ 40 characters per part), `.pdf`; CR/LF, quotes, `../` and backslashes cannot pass; the client re-checks | [test] |
| Unbounded generation | Finding cap, text budget, per-field bounds, comments and history capped per finding | [test] |
| Memory / temp files | PDF built in memory (`write_pdf()` returns bytes): **no temporary file**, nothing stored | [code] |
| Error leakage | Generic 500 "Report generation failed (reference …)", with details only in the server log; 503 when the renderer is missing | [test] |
| Database writes | Context and preview write nothing (`is_in_scope` and row counts unchanged); only the audit event is written | [test] |
| Caching | `Cache-Control: no-store`, `nosniff` | [test] |

## 8. PDF rendering details

- A4 with 22/17/20 mm margins. Running header (project, classification) and footer (report id, "Page X of Y") via CSS `string-set` and margin boxes. The cover page has no header or footer. A bookmarks outline is produced.
- Repeating table headers (`thead` as `table-header-group`); rows avoid page breaks; long text uses `pre-wrap` with `overflow-wrap: anywhere`. A 300-character unbroken token wrapped at about 82 characters per line [exec]. Finding headers avoid breaking away from their content.
- **Performance tuning:** WeasyPrint's automatic table layout dominated the cost (0.3 s per page). `table-layout: fixed` with explicit header widths cut it to about **0.1 s per page** [exec]:
  - 40 short findings: 12.4 s → 4.6 s
  - 300 short findings: 26 s, 264 pages
  - 150 maximal findings: 26 s, 289 pages
  - the 82-page stress test: 33 s → 15.8 s
- Unicode round-trips exactly (Latin accents, CJK, Devanagari, Cyrillic) [exec][test].

## 9. Backend test results [exec]

Guard check before the DB-backed runs: the engine reported `current_database()` = `vapt360_test`, revision `f4a1c9e7b2d6`. `tests/db_guard` refuses any fallback.

| Run | Result |
|---|---|
| `tests/test_reports.py` | **38 passed, 0 skipped** (with `WEASYPRINT_DLL_DIRECTORIES` set for the command) |
| **Full backend suite** | **946 passed, 0 failed, 0 skipped** in 180 s (Day 24: 908; +38) |
| `compileall`, `pip check`, `pip install --dry-run -r requirements.txt` | OK |

Report tests cover:
- authentication; roles (viewer, analyst, admin); unknown and malformed project
- 12 invalid-filter cases; foreign and unknown assets; preview counts equal to the findings API
- too many findings; text budget; generic rendering error; renderer unavailable (503)
- unknown severity and status; `clean()`; filename safety (4 cases); autoescaping and URL refusal; read-only context
- successful PDF (headers, content, absence of the other project, page footer, audit event)
- admin; filters reflected (severity, classification, asset, window); status filter, comments, history and toggles
- secret redaction; missing metadata labels; empty project; a project without assets
- a 40-finding long, Unicode and hostile report (≥ 20 pages, "Page N of N", coverage and scan period)

Regression: every Day 14–24 suite passes in the full run, including findings, comments, evidence, history, scan jobs (Day 20), network (Day 21), ZAP/Nuclei (Day 22) and OpenAPI (Day 23).

## 10. Frontend test results [exec]

| Run | Result |
|---|---|
| `npm test` | **227 passed, 0 failed** (Day 24: 211; +16) |

New frontend tests cover:
- **Option logic:** defaults, empty and unknown selections, the 200-asset limit, date validity and order, the minimal canonical request body, toggling, and the scope description.
- **Filenames:** server name kept only when plain; paths, `..`, non-PDF and backslashes replaced; a local slug otherwise.
- **Service:** preview request; PDF bytes, filename and report id; 422/403/503/500 → `ApiError` with the server message; 401 clears the session; unreachable backend; `Content-Disposition` parsing.

**Not covered:** DOM rendering of `Reports.tsx`, because there is no DOM test runner and adding packages was out of scope.

## 11. Build and lint [exec]

`npx tsc -b --noEmit` exit 0; `npm run lint` exit 0; `npm run build` exit 0. Bundle 588.83 kB (gzip 165.60 kB); the same Vite "> 500 kB" advisory as Day 24.

## 12. Browser verification

**Not performed.** The development database is still at `c41f7b92d5e8` (the Day 23 and Day 24 migrations are pending and were deliberately not applied). Reports read `finding_comments`, so a live API on that database would fail. Running the app against the test database is not appropriate.

**PDF appearance:** poppler is not installed, so pages could not be rasterised here. Layout was verified structurally: page count, header and footer text on every page, contents page numbers, wrapping, embedded fonts and bookmarks. Generated samples are kept for manual review in `C:\Users\HP\AppData\Local\Temp\claude\b70689978c8871e5\c9043299-656a-42ac-b51d-a76685fe0898\scratchpad\d25\`, for example:
- `test_pdf_generated_from_project_records_only-1.pdf`
- `test_long_unicode_and_hostile_content_paginates-13.pdf` (82 pages)
- `test_status_filter_and_review_section-6.pdf`

## 13. Known limitations

1. The development DB needs `alembic upgrade head` (Day 23 + 24) before reports work there.
2. No browser walkthrough; no rasterised visual check (§12).
3. Generation is synchronous (worst case about 30 s within the bounds). There is no background queue and no stored report history (no retention design approved).
4. Preview `too_large` checks the finding count only; the text budget is enforced at generation time (422 with guidance).
5. Finding `references` (scanner URLs) are not printed, to avoid external links in the deliverable. Scanner-supplied remediation is quoted.
6. Roles are global (no per-project membership): any analyst can generate any project's report, consistent with the project API.
7. Fonts depend on the host: Segoe UI/Consolas on Windows, DejaVu or Noto on Linux, if installed.
8. No DOM-level UI tests.

## 14. External dependencies and costs

No external API, API key, paid service or cloud storage. All components are open source (BSD-3 for the Python packages; MSYS2 and Pango are free, Pango LGPL). Host footprint: MSYS2 base plus the Pango stack under `C:\msys64`.

## 15. Approvals

- **Granted during Day 25:** installation of Jinja2, WeasyPrint (+ deps), pypdf, MSYS2 and the MSYS2 Pango package.
- **Still required (operator):** migrating the development database (`cd backend && python -m alembic upgrade head`), and setting `PDF_NATIVE_LIBRARY_DIR=C:\msys64\mingw64\bin` (or `WEASYPRINT_DLL_DIRECTORIES`) in the API's environment on this Windows host.

## 16. Final Git status

- Branch `main`, HEAD `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e`; **0 staged**; nothing committed or pushed.
- **Modified tracked files (Day 25 changes, additions only):** `backend/README.md`, `backend/app/api/__init__.py`, `backend/app/core/config.py`, `backend/app/main.py`, `backend/requirements.txt`, `frontend/src/App.tsx`, `frontend/src/services/api.ts`. Pre-existing Day 21–24 modifications in these and other files are preserved.
- **New files:** `backend/app/api/routes/reports.py`, `backend/app/reports/{__init__.py, context.py, renderer.py, templates/report.html.j2, templates/report.css}`, `backend/app/schemas/report.py`, `backend/tests/test_reports.py`, `frontend/src/pages/Reports.tsx`, `frontend/src/services/reports.ts`, `frontend/src/services/reports.test.ts`, `frontend/src/utils/reports.ts`, `frontend/src/utils/reports.test.ts`, `frontend/src/utils/download.ts`, this report.
- **Databases:** only the isolated test DB was used (tests in rolled-back transactions; no migration applied, already at head). The development DB was **not touched**.
- **Migrations applied:** none. **Containers, workers, scanners, MobSF:** none started or modified; no images pulled; Docker and Compose unchanged.
