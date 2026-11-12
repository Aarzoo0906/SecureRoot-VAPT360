# Day 17 — Project management frontend

Date: 11 November 2026. Git HEAD `0b6f892` (unchanged); nothing staged,
committed or pushed. Initial state: 41 modified / 62 untracked; final: 41
modified / 68 untracked (+6 new frontend files, this report). Backend
untouched.

## Backend API contract (source: routes/projects.py, routes/clients.py, schemas/project.py, services/project_service.py)

| Method & path | Role | Behaviour |
| --- | --- | --- |
| `POST /api/v1/clients/{client_id}/projects` | admin | 201 `Project`; body `ProjectCreate` = `name` (1–200, non-blank), `description?` (≤10 000), `status?` (default `planning`), `start_date?`, `end_date?` (ISO dates); `client_id` in the body → 422 (`extra="forbid"`); 404 unknown client; 422 `end_date < start_date`; 409 duplicate name **per client**, case-insensitive (`uq_projects_client_id_name`) |
| `GET /api/v1/clients/{client_id}/projects?limit&offset` | analyst, admin | `Project[]` — **no total; the only list endpoint** |
| `GET /api/v1/projects/{id}` | analyst, admin | `Project`; 404 |
| `PATCH /api/v1/projects/{id}` | admin | partial update, `null` clears description/dates; 422 when no field; 409 duplicate name; **409** `end_date must be on or after start_date` (checked against stored values); the client cannot be changed |
| `DELETE /api/v1/projects/{id}` | admin | 204; **409** `Project has N asset(s), N scan job(s) and N authorization record(s); archive it instead of deleting`; 404 |

`Project` = `id, client_id, name, description|null, status, start_date|null,
end_date|null, created_by_id|null, created_at, updated_at`. Statuses:
`planning, active, on_hold, completed, archived`. Viewers get 403.

## Architecture

`pages/Projects.tsx` → `services/projects.ts` → `services/api.ts request()` →
FastAPI. Because there is no global list, the page loads the clients (one
request) and then projects per client: one request when a client filter is
set, otherwise one request per client **in parallel** (`Promise.all`) — the
only way to show "all projects" with this API; documented as a backend
improvement (`GET /projects`). Client names come from the loaded clients
map, never from per-row lookups. Search and status filters are client-side
over loaded rows and the UI says so.

## Files created

`frontend/src/services/projects.ts`, `frontend/src/utils/projects.ts`,
`frontend/src/components/projects/ProjectFormDrawer.tsx`,
`frontend/src/pages/Projects.tsx`, `frontend/src/services/projects.test.ts`
(8 tests), `frontend/src/utils/projects.test.ts` (11 tests), this report.

## Files modified

`frontend/src/pages/Clients.tsx` (client drawer: project count, "New project",
"Open project", stale-drawer fix), `frontend/src/App.tsx` (`projects` route
with `#/projects/:id`, client↔project navigation), `frontend/src/pages/PlaceholderPage.tsx`
(`projects` entry removed).

## Project CRUD

- List: table (project + description, client, status badge, date range,
  created, actions), client filter, status filter, search, clear, honest
  counts ("N of M loaded projects match", "across K clients").
- Detail drawer at `#/projects/<id>`: client (link to the client drawer),
  status, dates, description, context state, id; Edit / Delete (admin) and
  **Open in context**.
- Create (shared `ProjectFormDrawer`): client select (required) unless the
  caller fixes the client, name, status, start/end dates (`<input type=date>`,
  `min` on end), description. Client-side validation mirrors the backend:
  blank name, lengths, real calendar dates, end ≥ start. 409s are routed to
  the right field (name vs end date) by the backend's detail text.
- Edit: prepopulated; client shown but not editable (backend rule); PATCH
  body is a diff (`toProjectUpdateBody`), cleared dates/description → `null`,
  status change included; "No changes to save" short-circuits.
- Delete: typed-name confirmation; 409 keeps the dialog open with the
  server's counts and the "archive instead" advice; no cascade, no retry.

## Client–project relationship

`GET /clients/{id}/projects` (confirmed path) drives the client drawer's
"Projects (N)" section with status badges, "Set current", "Open project"
(navigates to `#/projects/<id>`) and "New project" (opens the shared form
with the client fixed; the list reloads on success). Day 16 behaviour and
its 32 browser checks still pass.

## Project context integration

"Open in context" calls the existing `useProject().select(id)`; the
`ProjectProvider` validates it with `GET /projects/{id}` and the Topbar
`ProjectSwitcher` shows the name (verified). Opening a detail drawer does
**not** change context. Deleting the current project now clears the
selection immediately (previously it was only cleared on the next load via
the 404 path). No second store was introduced.

## Validation and security

Admin-only mutations are enforced by `require_admin` on the backend; the UI
hides the buttons for others. All client-side rules are mirrors of
`ProjectCreate`/`ProjectUpdate`. The client is taken from the URL, so the
frontend can never attach a project to a client it did not select from the
server's own list. Deletion refusals (409) are surfaced, not bypassed.
Error text is the backend's curated `detail` for 404/409/422 and generic
sentences for 5xx/network (unit-tested).

## Tests

| Command | Result |
| --- | --- |
| `npm test` | **76 passed, 0 failed** (57 → +8 service, +11 utils) |
| `npx tsc -b --noEmit` | OK |
| `npm run lint` | 0 problems |
| `npm run build` | OK |

## Browser verification (performed)

Headless Edge via DevTools protocol, `vite preview`, API on port 8001 bound
to **`vapt360_test`** with a temporary admin (deleted afterwards); preview
bundle rebuilt with the default API URL (0 references to 8001 in `dist`).

**38/38 checks passed** covering all 16 requested steps: login → Projects →
list → create (missing client/name flagged; end-before-start rejected;
success; toast) → appears with client name and dates → duplicate per client
→ 409 on name → client/status/search filters and empty states → detail
drawer + hash → edit prepopulated, client read-only → status→active and
description saved (server-confirmed) → drawer refreshed → Open in context →
switcher shows the project and localStorage holds the id → client drawer
lists it as current → New project from the client drawer (client fixed) →
list refreshed to 2 → Open project navigates → asset created via API →
delete → **409 explained, project kept** → asset removed → delete succeeds →
current project cleared from the switcher → logout → `#/projects` requires
login → no horizontal overflow at 360/390/768/1024/1366/1920. Console: no
exceptions; only the provoked 409/422 responses. Day 16 journey re-run:
32/32.

Two defects were found by this run and fixed before completion: the detail
drawer showed stale data after an edit (also latent in the Day 16 client
drawer — fixed there too), and deleting the current project left it in the
switcher. Cleanup verified: 0 test clients/projects/assets/users left in the
test DB; development DB counts unchanged (1 user, everything else 0),
revision `c41f7b92d5e8`.

## Known limitations

1. "All projects" fans out one request per client (the API has no global list or totals); fine at this scale, noted for the backend.
2. Dates are plain calendar dates; the browser's `<input type=date>` UI varies by platform.
3. No DOM unit tests for components (covered by the browser run); journey scripts live in the scratchpad.
4. Projects cannot be moved between clients (backend rule, surfaced in the UI).

## Day 18 preparation (Assets)

Backend ready: `POST/GET /projects/{id}/assets`, `GET/PATCH/DELETE /assets/{id}`,
`GET /assets/{id}/authorization-status` (`AssetCreate` = name, asset_type,
target, attributes). Build `services/assets.ts`, `utils/assets.ts`
(per-type target validation mirroring the backend), `pages/Assets.tsx`
scoped to `useProject()` (show "pick a project" when none), register
`assets`, add an "Assets" section to the project drawer, and remove `assets`
from `PlaceholderPage`.
