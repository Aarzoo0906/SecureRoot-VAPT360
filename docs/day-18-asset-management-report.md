# Day 18 — Asset management frontend

Date: 11 November 2026. Git HEAD `0b6f892` (unchanged); nothing staged,
committed or pushed. Initial 41 modified / 68 untracked → final 41 / 74
(+6 frontend files, this report). Backend untouched.

## Backend API contract (routes/assets.py, routes/scope.py, schemas/asset.py, schemas/scope.py, services/asset_service.py)

| Method & path | Role | Behaviour |
| --- | --- | --- |
| `POST /api/v1/projects/{project_id}/assets` | admin | 201 `Asset`; `AssetCreate` = `name` (1–200), `asset_type`, `target` (1–500), `description?`, `attributes?`; project from URL only; 404 unknown project; 422 per-type rules; 409 "An asset with this target already exists in this project" (case-insensitive) |
| `GET /api/v1/projects/{project_id}/assets?limit&offset` | analyst, admin | `Asset[]` (no total) |
| `GET /api/v1/assets/{id}` | analyst, admin | `Asset`; 404 |
| `PATCH /api/v1/assets/{id}` | admin | `{name?, target?, description?, attributes?}`; **asset_type cannot change**; target/attributes re-validated against the stored type (422); `attributes` replaces the object (`{}` clears); 409 duplicate target |
| `DELETE /api/v1/assets/{id}` | admin | 204; **409** "Asset has N scan job(s), N finding(s) and N scope entr(y/ies); it cannot be deleted while assessment history or authorization history exists" |
| `GET /api/v1/assets/{id}/authorization-status?module=` | analyst, admin | `AssetAuthorizationStatus`: `approved`, `reason` ∈ `approved · no_authorization · asset_excluded · not_in_scope · asset_type_unsupported`, `detail`, authorization reference/approval version/approved_at, `evaluations[]`, `evaluated_at` — read-only, no network activity |

`Asset` = `id, project_id, name, asset_type, target, description|null,
attributes, is_in_scope, created_at, updated_at`. `is_in_scope` defaults to
false and is only written by the authorization workflow (a cached
projection of "approved right now"); the inventory API cannot set it.

### Supported asset types and target rules (mirrored client-side in `utils/assets.ts`)

| Type | Target | Attributes |
| --- | --- | --- |
| `domain` | bare hostname, ≥2 labels, no scheme/path/port/wildcard, non-numeric TLD | — |
| `ip_address` | one IPv4 or IPv6 address | — |
| `network_range` | CIDR with prefix, host bits zero (v4 and v6) | — |
| `web_application` | http(s) URL with host; no credentials, fragment, whitespace | — |
| `api` | http(s) URL as above | `spec_url` optional http(s) URL |
| `mobile_application` | reverse-DNS id (`com.example.app`) | `platform` **required** (android/ios); `file_name` `*.apk/*.ipa` no path; `version` |
| `cloud_account` | AWS 12 digits / Azure GUID / GCP project id, by provider | `provider` **required** (aws/azure/gcp); `region` |

Generic attribute shape: ≤20 snake_case keys, scalar values ≤500 chars,
≤4 KiB, no credential-like keys. All rules are also enforced server-side.

## Architecture

`pages/Assets.tsx` → `services/assets.ts` → `request()` → FastAPI. The page
is scoped to `useProject().projectId`: with no project it renders a "No
project selected" state with a Go-to-Projects action and loads nothing. One
request lists the project's assets; the table shows `is_in_scope` as an
"Approved scope / Not approved" badge (no per-row requests); the detail
drawer makes one extra request for the authoritative decision. Search, type
and scope filters are client-side over the loaded rows.

## Files created

`frontend/src/services/assets.ts`, `frontend/src/utils/assets.ts`,
`frontend/src/components/assets/AssetFormDrawer.tsx`, `frontend/src/pages/Assets.tsx`,
`frontend/src/services/assets.test.ts` (8), `frontend/src/utils/assets.test.ts` (19), this report.

## Files modified

`frontend/src/pages/Projects.tsx` (Assets section in the project drawer:
count, list with scope badges, Register asset, Open asset),
`frontend/src/App.tsx` (`assets` route, `#/assets/:id`, open-asset wiring),
`frontend/src/pages/PlaceholderPage.tsx` (`assets` removed),
`frontend/src/components/ui/Table.tsx` (header cells `relative` — see defects).

## Asset CRUD

- List: name+description, type, mono target, assessment badge, registered
  date, actions; search; type filter; assessment filter; honest counts
  ("N assets · K in approved scope").
- Detail drawer (`#/assets/<id>`): type, target, project, description,
  attributes rendered as text, id, and an **Assessment authorization**
  panel: decision label, backend detail, authorization reference /
  approval version / approved-at, per-authorization evaluations, evaluated
  time, and the note that exclusions override inclusions and the page
  cannot change the outcome.
- Register (shared `AssetFormDrawer`): type select drives the target
  label/placeholder/hint/validator and the per-type attribute fields
  (required choices shown before the target); client-side validation
  mirrors the backend; changing type resets target/attributes; a visible
  notice states that registration does not authorize assessment.
- Edit: prepopulated, type locked, PATCH diff (`toAssetUpdateBody`):
  name/target when changed, description `null` when cleared, whole
  attributes object when changed with unknown stored keys preserved.
- Delete: typed-name confirmation; 409 keeps the dialog open with the
  server's counts; no cascade, no retry.
- No scan action exists on this page or its drawers (verified).

## Project integration

Project drawer → "Assets (N)" with scope badges, "Register asset" (opens
the shared form with the project fixed, list reloads on success) and "Open
asset" (selects that project as context and navigates to `#/assets/<id>`).
Opening a project drawer itself does not change context.

## Authorization and scope representation

Two layers, both from the backend: the list badge from `is_in_scope`, and
the drawer decision from `/authorization-status` with reason labels
(`approved` → "Approved for assessment", `no_authorization` → "No active
authorization", `asset_excluded` → "Excluded from scope", `not_in_scope` →
"Not included in approved scope", `asset_type_unsupported`). The frontend
never computes or writes approval.

## Security review

Admin-only mutations enforced by `require_admin`; UI hides controls for
others. Project id travels in the URL from the selected context, never
from user input. Validation is a mirror, not a replacement; the server
re-validates targets and attributes by type and rejects credential-like
attribute keys. Deletion refusals respected. Error text curated
(404/409/422 detail; generic for 5xx/network; tested). No network activity
in validation; no scan action.

## Defects found by verification and fixed

1. **Horizontal overflow at 360/390/1024 px** on Assets with a long target:
   the `sr-only` "Actions" header text is `position:absolute` and, inside
   a horizontally scrolling table, anchored to the viewport and widened the
   document. Fixed in `Table.tsx` (`th` now `relative`). Clients/Projects
   tables had the same latent issue.

## Tests

| Command | Result |
| --- | --- |
| `npm test` | **103 passed, 0 failed** (76 → +8 service, +19 utils) |
| `npx tsc -b --noEmit` | OK |
| `npm run lint` | 0 problems |
| `npm run build` | OK |

## Browser verification (performed)

Headless Edge via DevTools protocol, `vite preview`, API on port 8001
bound to **`vapt360_test`** with a temporary admin (deleted afterwards);
bundle rebuilt with the default API URL (0 references to 8001).

**42/42 checks passed:** login → no-project state → Go to Projects →
Open in context → project drawer shows "Assets (0)" + Register asset →
Assets page scoped to the project → register drawer with authorization
notice → web_application target label → `shop.example.com` rejected as a
URL → web asset registered → API type shows spec URL → bad spec URL flagged
→ API asset registered → cloud type shows required Provider → AWS id must
be 12 digits → duplicate target (upper-cased) → 409 on target → list with
types, "Not approved", "0 in approved scope" → type/scope/search filters →
detail drawer with "No active authorization" → edit prepopulated, type
locked → description saved via PATCH, scope still false → drawer refreshed
→ **authorization created, asset included, scope approved via API** → list
shows "Approved scope", "1 in approved scope" → drawer shows "Approved for
assessment" with the reference and evaluation → delete → **409 (1 scope
entry), asset kept** → API asset deleted → project drawer lists the asset
with its badge → Open asset navigates → no scan control → logout →
`#/assets` requires login → no horizontal overflow at 360/390/768/1024/1366/1920.
Console: no exceptions; only the provoked 409/422. Regression: Day 16
clients 32/32, Day 17 projects 38/38.

Cleanup: assets and scope entries removed through the API; the project
could not be deleted via the API because authorization history remains
(by design), so the test project/client/authorization rows were removed
directly from **`vapt360_test`**; verified 0 leftovers. Development DB
unchanged (1 user, everything else 0), revision `c41f7b92d5e8`.

## Limitations

1. No server totals/search for assets; filters cover the loaded page (≤200).
2. IDN domains must be entered in punycode (the backend converts; the client only checks ASCII).
3. Authorization status is fetched per opened asset, not per row (deliberate, avoids N+1).
4. No DOM unit tests; behaviour covered by the browser run.

## Day 19 preparation (Authorizations & scope)

Backend ready: `POST/GET /projects/{id}/authorizations`,
`GET/PATCH/POST revoke /authorizations/{id}`, `POST/GET/DELETE scope`,
`POST approve`, `GET approvals`. Build `services/authorizations.ts`,
`pages/Authorizations.tsx` (project-scoped like Assets): authorization list
with status/validity, scope editor (include/exclude assets with reasons),
approve action with a confirmation that explains what approval means, and
revoke. Then the asset badges on Day 18 light up from the UI end to end.
