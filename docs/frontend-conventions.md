# Frontend conventions (Day 15 foundation)

How screens in `frontend/src` talk to the backend, load data, navigate and
share the building blocks. Written for whoever implements the Day 16–30
pages; everything here is in use by the Vulnerabilities page and the
project switcher, so copy from those.

## 1. API requests — `services/api.ts`

One function, `request<T>(path, options)`, does everything: base URL,
`Authorization: Bearer`, JSON encoding, an 8 s timeout, query building,
and error typing. Never call `fetch` from a page.

```ts
// services/<resource>.ts — one file per backend router, typed to its schemas
import { request, type Page } from "./api";

export interface Asset { id: string; name: string; /* mirror app/schemas/asset.py */ }

export const listProjectAssets = (projectId: string, params: ListParams = {}, signal?: AbortSignal) =>
  request<Asset[]>(`/api/v1/projects/${encodeURIComponent(projectId)}/assets`, { query: { ...params }, signal });

export const createAsset = (projectId: string, body: AssetCreate) =>
  request<Asset>(`/api/v1/projects/${encodeURIComponent(projectId)}/assets`, { method: "POST", body });
```

Rules:

- **Paths** are absolute (`/api/v1/...`); path parameters go through
  `encodeURIComponent`.
- **Query parameters** go in `query`; `undefined`, `null` and `""` are
  dropped, arrays repeat the key (`status=open&status=confirmed`), which is
  what FastAPI's `list[...]` parameters expect.
- **Reads** accept an optional `AbortSignal` as the last argument and pass it
  through, so `useResource` can cancel them.
- **Writes** return the server's record; callers feed it to
  `resource.setData()` or `reload()`.
- **Auth**: on by default. Only `/health` and the public `/auth/*` routes
  (login, refresh, password reset, invitation preview/accept) pass
  `auth: false`. The access token lives in memory only (never
  sessionStorage/localStorage); the session survives reloads through the
  httpOnly `vapt360_refresh` cookie, renewed by `refreshAccessToken()` with
  the `X-VAPT360-Request: 1` header. Refreshes are single-flight, because the
  server rotates the cookie and treats a reused one as theft. On a 401 the
  client refreshes once and retries the request once; if that fails it
  clears the token and signs the user out with a banner. Pages do not handle
  401 themselves.
- **Development origin**: open the app at `http://127.0.0.1:5173` when the API
  is on `127.0.0.1:8000`. `localhost` versus `127.0.0.1` is cross-site, so
  the `SameSite=Strict` refresh cookie is not sent and a reload signs you out.
- **No fake data**: a service exports only functions that hit a real route
  in `backend/app/api/routes`. If the backend lacks an endpoint, the page
  shows an honest empty/placeholder state (see `PlaceholderPage`).

### Pagination responses

Findings return `Page<T> = { items, total, limit, offset }`. Clients,
projects, assets, authorizations and scan jobs currently return plain
arrays with `limit`/`offset` query parameters and **no total**. Type them as
`T[]`; when a total is needed, extend the backend to return `Page<T>` rather
than guessing on the client. `Pagination` and `pageWindow()` work with any
`total/limit/offset` triple.

### Errors

`request` throws `ApiError` for every failure: `message` (human text),
`status` (HTTP code or `null` for network/timeout), `detail`, and
`fieldErrors` (for 422s, `{ fieldName: message }`, nested fields joined with
dots, the `body`/`query` prefix removed). `errorMessage(err)` from
`hooks/useResource` turns any thrown value into text for a banner or toast.

### Form submission

```ts
const [errors, setErrors] = useState<FieldErrors>({});
const toast = useToast();
try {
  const created = await createAsset(projectId, values);
  toast.success("Asset created");
  onCreated(created);
} catch (err) {
  if (err instanceof ApiError && err.isValidation) setErrors(err.fieldErrors); // show next to the fields
  else toast.error(errorMessage(err));                                        // 403/409/network: banner
}
```

Pair `errors.name` with `<FormField error={errors.name}>`; the field gets
`aria-invalid` and `aria-describedby` automatically. Disable the submit
button while the request is in flight; do not close a Drawer while busy
(`closeDisabled`).

## 2. Data loading — `hooks/useResource.ts`

```ts
const assets = useResource(
  `assets:${projectId}:${JSON.stringify(params)}`,     // key = everything the loader depends on
  (signal) => listProjectAssets(projectId, params, signal),
  { enabled: Boolean(projectId) },
);
<ResourceState state={assets.state} onRetry={assets.reload} isEmpty={(rows) => rows.length === 0}
               empty={<EmptyState title="No assets yet" />}>
  {(rows) => <Table rows={rows} … />}
</ResourceState>
```

- The result is stored with the key that produced it; a different key reads
  as `loading`, so stale rows are never shown under new filters and a late
  response for an old key is discarded (`resolveState`, unit-tested).
- Every load has an `AbortController`; unmount or key change aborts it.
- `reload()` refetches the same key; `setData()` replaces the data after a
  mutation; `keepPreviousOnReload` keeps old rows visible during a refresh.
- Do not put the loader in a `useEffect` dependency list: the key is the
  contract. Put every input of the loader into the key.

## 3. Navigation — `hooks/useNavigation.ts`, `utils/routes.ts`

Hash routes, no router dependency: `#/<page>[/<id>[/<section>]]`.

```ts
const { route, navigate, navigateTo, hrefFor } = useNavigation();
navigate("clients");                                   // #/clients
navigateTo({ page: "clients", id: client.id });        // #/clients/<uuid>
navigateTo({ page: "projects", id, section: "assets" });
<a href={hrefFor({ page: "projects", id })}>…</a>       // real link: middle-click, copy
navigateTo(target, { replace: true });                 // selection changes that should not add history
```

Only page keys in `components/navigation/navigation.ts` are routable; ids
are limited to `[A-Za-z0-9._~-]{1,100}` (UUIDs fit), anything else falls
back to the list page. `App.tsx` switches on `route.page` and passes
`route.id`/`route.section` to the page. A page that owns a selection
(Findings' detail panel) reports it through `onSelect` and the shell mirrors
it into the hash with `replace`, so the back button leaves the page rather
than stepping through selections.

## 4. Project context — `hooks/useProject.ts`, `components/project/*`

`useProject()` gives `{ projectId, project, state, select, refresh, canBrowse }`.
The chosen id is kept in `localStorage` (`vapt360.project_id`) and verified
with `GET /projects/{id}` after sign-in; a 403/404 clears it. The Topbar's
`ProjectSwitcher` lists clients → projects for every organisation role.
Since Task 4 (2026-11-25) viewers get the picker too: the backend lists only
the clients and projects they are members of. Write actions are gated by
`can(role, capability)` in `src/utils/permissions.ts`, which mirrors the
backend guards. Viewers get none, and a "Read-only access" badge
(`components/ui/ReadOnlyBadge.tsx`) is shown in the top bar.

Project-scoped pages (assets, authorizations, scan jobs) should render an
`EmptyState` asking the user to pick a project when `projectId` is null;
findings and the dashboard treat null as "all projects" and pass
`project_id` only when set. Nothing in the foundation creates a project.

## 5. UI building blocks — `components/ui/*`

| Component | Use |
| --- | --- |
| `Table` | typed columns, sortable headers (`aria-sort`), keyboard-activatable rows, `hideBelow` for small screens, horizontal scroll fallback |
| `FormField` + `Input` / `Select` / `Textarea` | label, hint, error wiring (`aria-describedby`, `aria-invalid`, `role=alert`); `FilterSelect` for toolbars |
| `Drawer` | side panel (bottom sheet on phones) on native `<dialog>`: focus trap, Escape, backdrop; `closeDisabled` while saving |
| `ConfirmDialog` | `role=alertdialog`, focus on Confirm, `tone="danger"`, `requireText` for destructive actions |
| `Toast` / `useToast` | `success / error / info`, auto-dismiss, hover to pause, `aria-live` |
| `Pagination` | footer for `total/limit/offset` |
| `LoadingState` / `EmptyState` / `ErrorState` / `ResourceState` | the non-data states, with `compact` for panels |
| existing | `Button` (now accepts `ref`), `Card`, `CardHeader`, `StatusBadge` (+ project statuses), `SeverityBadge`, `DemoNotice` |

Styling follows `index.css` tokens (`surface-*`, `border`, `text-*`,
`primary`, `critical`); controls share `controlClass` from `FormField.tsx`.

## 6. Tests

`npm test` runs `node --test "src/**/*.test.ts"` with Node's native type
stripping (no extra dependency). Only pure modules without runtime-relative
imports can be imported there (`utils/*`, `services/api.ts` helpers); React
components are covered by `tsc`, ESLint and the production build until a
DOM test runner is added.
