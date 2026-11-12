# Day 16 — Client management frontend

Date: 11 November 2026. Git HEAD `0b6f892` (unchanged); nothing staged,
committed or pushed. Backend code untouched.

## Objective

An authenticated Clients page that lists, searches, shows, creates, edits
and deletes clients against the real `/api/v1/clients` API, with backend
validation surfaced per field, honest conflict handling and the Day-15
loading/empty/error patterns.

## Architecture inspected

`App.tsx`, `utils/routes.ts`, `hooks/useNavigation.ts`, `PlaceholderPage`,
`Sidebar`, the Day-15 kit (`Table`, `FormField`, `Drawer`, `ConfirmDialog`,
`Toast`/`useToast`, `States`, `Pagination`, `useResource`), `services/api.ts`,
`services/clients.ts`, `services/findings.ts`, `ProjectProvider`/`Switcher`;
backend `routes/clients.py`, `schemas/client.py`, `services/client_service.py`,
`models/client.py`, `api/deps.py`, `tests/test_clients.py`.

## Backend contract (source of truth)

| Method & path | Role | Behaviour |
| --- | --- | --- |
| `GET /api/v1/clients?limit&offset` | analyst, admin | `Client[]` ordered by name; `limit` 1–200 (default 50); **no total, no search** |
| `POST /api/v1/clients` | admin | 201 `Client`; 409 "A client with this name already exists" (case-insensitive, unique index) |
| `GET /api/v1/clients/{id}` | analyst, admin | `Client`; 404 |
| `PATCH /api/v1/clients/{id}` | admin | partial update: only sent keys change, explicit `null` clears; 422 when no field; 409 on name clash |
| `DELETE /api/v1/clients/{id}` | admin | 204; **409 "Client has N project(s); delete or archive them first"**; 404 |
| `GET /api/v1/clients/{id}/projects` | analyst, admin | `Project[]` |

`Client` = `id, name, industry, contact_name, contact_email, notes,
created_by_id, created_at, updated_at`. Validation: `name` 1–200 non-blank,
`industry` ≤100, `contact_name` ≤150, `contact_email` valid e-mail ≤255,
`notes` ≤10 000, unknown fields rejected. Viewers get 403 everywhere; the
page therefore shows mutation controls to admins only and the backend is
still the enforcer.

## Files created

- `frontend/src/pages/Clients.tsx` — page, detail drawer, create/edit drawer, delete dialog
- `frontend/src/utils/clients.ts` — `filterClients`, `validateClientForm`, `toCreateBody`, `toUpdateBody`, `formFromClient`, `clientErrorMessage`
- `frontend/src/services/clients.test.ts` (11 tests), `frontend/src/utils/clients.test.ts` (13 tests)
- this report

## Files modified

- `frontend/src/services/clients.ts` — contract docblock, `ClientCreate`/`ClientUpdate` types, `createClient`, `updateClient`, `deleteClient`, `MAX_CLIENT_PAGE`; `./api.ts` extension import so Node can test it
- `frontend/src/services/auth.ts` — `canViewClients`, `canManageClients`
- `frontend/src/App.tsx` — `clients` route (`#/clients`, `#/clients/:id`)
- `frontend/src/pages/PlaceholderPage.tsx` — `clients` entry removed

## Components reused

`Table` (responsive `hideBelow`, keyboard rows, selected row), `FormField` +
`Input`/`Textarea`, `Drawer` (create/edit and details; `closeDisabled` while
saving), `ConfirmDialog` (`tone="danger"`, `requireText`), `useToast`,
`ResourceState`/`EmptyState`/`LoadingState`, `useResource`
(`keepPreviousOnReload` so a refresh does not blank the table), `Button`,
`Card`, `StatusBadge` (project statuses in the detail drawer), `useProject`
("Set current" on a client's project). No kit defects found; no component
was modified.

## Features

- List: 200-per-page load, count shown as *loaded* count (the API has no total), Previous/Next appear only when a page is full or offset > 0 and say so.
- Search: client-side over name, industry, contact name, e-mail; clear button; "no clients match" state naming the loaded count. Not presented as server search.
- Detail drawer at `#/clients/<id>` (deep-linkable, `replaceState` on select/close): all fields, projects with status and "Set current project"; "Client not found" for an unknown/deleted id.
- Create: required name, client-side mirrors of backend limits, e-mail shape check, submit disabled while saving, drawer closes only on success, list reloads, toast.
- Edit: form prepopulated; **PATCH body is a diff** — unchanged fields are not sent, cleared fields are sent as `null`; "No changes to save" short-circuits.
- Delete: dialog names the client, requires typing its name, prevents repeat clicks, **409 keeps the dialog open with the server's reason**, client stays in the list; 404 refreshes; no cascading anywhere.
- Roles: analysts see read-only list/detail; admins see Create/Edit/Delete.

## Validation and error handling

`ApiError` from `services/api.ts`: 422 → `fieldErrors` mapped onto the form
fields (`aria-invalid`, `aria-describedby`, `role=alert`); 409 → on the name
field (create/edit) or in the delete dialog; 400/401/403/404/5xx/network/timeout
→ `clientErrorMessage()` text shown in a banner or toast. 5xx and network
failures never echo server text (tested). 401 is handled globally (token
cleared, sign-in with banner).

## Security considerations

Mutation buttons are hidden for non-admins, but authorization is enforced by
`require_admin` on the backend — the UI check is convenience only. All
client-side validation is duplicated server-side (`ClientCreate`/`ClientUpdate`
with `extra="forbid"`). Deletion respects the server's 409 instead of
retrying or cascading. Error text shown to users is either the backend's
curated `detail` (404/409/422) or a generic sentence (5xx/network); stack
traces and DB errors never reach the UI. Path parameters are
`encodeURIComponent`-ed. Notes are rendered as text (React escaping), not HTML.

## Tests

| Command | Result |
| --- | --- |
| `npm test` | **57 passed, 0 failed** (was 33; +11 service, +13 utils) |
| `npx tsc -b --noEmit` | OK |
| `npm run lint` | 0 problems |
| `npm run build` | OK — `index-*.js` 359.95 kB │ gzip 107.51 kB |

Service tests run the real `request()` against a recorded `fetch`: method,
URL, query, Bearer header, JSON body, 204 handling, 409/422/403/401/network
propagation. Page behaviour (loading/empty/list/search/create/edit/delete/
409) is covered by the browser run below, not by DOM unit tests (no DOM
runner in the project).

## Browser verification (performed)

Headless Edge via DevTools protocol against `vite preview` and an API bound
to the **test database only** (`DATABASE_URL` overridden with
`TEST_DATABASE_URL`, port 8001; temporary admin created with the project
CLI; the preview bundle built with `VITE_API_BASE_URL` for 8001 and rebuilt
with the default afterwards — verified 0 occurrences of 8001 in `dist`).

**32/32 checks passed:** sign in → sidebar Clients → list → create drawer
focus → empty-name error → bad e-mail error → create success + toast → row
appears → duplicate name (upper-cased) → 409 on the name field → search
narrows / no-match state / clear → row click opens detail and sets
`#/clients/<id>` → projects "none" → Edit prepopulated → industry set and
e-mail cleared → server confirms (`industry="Retail"`, `contact_email=null`)
→ table updated → project created via API → Delete dialog requires typed name
→ **409 explained, dialog open, client preserved** → Escape → project removed
via API → delete succeeds, row gone, server 404 → deep link to deleted client
shows "Client not found" → sign out → `#/clients` requires login → no
horizontal overflow at 360/768/1920 → create drawer fits 360 px as a bottom
sheet. Console: no exceptions; only the provoked 409/404/422 responses.

Cleanup verified: 0 `Day16%` clients/projects and 0 journey users left in
`vapt360_test`. Development DB counts unchanged (1 user, 0 clients/projects/
assets/findings/audit events), revision `c41f7b92d5e8`.

Test-harness notes (not product defects): the credentials file had CRLF
endings; two selectors first matched the wrong element (the Topbar's
disabled search box; the underlying detail drawer instead of the confirm
dialog).

## Known limitations

1. No server-side search or total: search covers the loaded page (≤200) and the count is "loaded", stated in the UI.
2. Delete requires typing the client name — deliberate friction for a destructive admin action.
3. `#/clients/:id` deep links work; there is no `/clients/:id/projects` section yet.
4. The Topbar global search is still a disabled placeholder.

## Day 17 preparation (Projects)

Backend ready: `POST/GET /clients/{id}/projects`, `GET/PATCH/DELETE /projects/{id}`
(`ProjectCreate`: name, description, status, start/end dates). Add
`createProject/updateProject/deleteProject` to `services/clients.ts` (or a
`services/projects.ts`), build `pages/Projects.tsx` with the same four pieces
(table, detail drawer, form drawer, confirm dialog), add "New project" to the
client detail drawer, register `projects` in `App.tsx`, drop it from
`PlaceholderPage`, and wire `useProject().select` so "Open in context" sets
the current project for Assets (Day 18).
