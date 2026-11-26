# SecureRoot VAPT360: frontend

React 19, Vite 8, TypeScript and Tailwind CSS v4 single-page app for the
VAPT360 API. Code conventions, including the service layer, auth and
pagination, are in [../docs/frontend-conventions.md](../docs/frontend-conventions.md).
The system context is in [../docs/architecture.md](../docs/architecture.md).

## Run locally

```powershell
# Backend first (from backend/, venv activated): see ../docs/development-setup.md
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Frontend (from frontend/)
npm install
npm run dev -- --host 127.0.0.1    # open http://127.0.0.1:5173
```

Open the app at `127.0.0.1`, not `localhost`. The API sets the refresh cookie
with `SameSite=Strict`, and `localhost:5173` calling `127.0.0.1:8000` counts as
cross-site. The cookie is then not sent and a page reload signs you out.

Optional configuration: copy `.env.example` to `.env` and set
`VITE_API_BASE_URL` (default `http://127.0.0.1:8000`). Never put secrets in
frontend env files: anything prefixed `VITE_` is shipped to the browser.

## Checks

```powershell
npm test                    # node --test "src/**/*.test.ts" (pure-logic unit tests)
npm run lint                # eslint .
npx tsc -b --noEmit         # type check
npm run build               # tsc -b && vite build
npm run e2e                 # Playwright smoke tests against a MOCKED API (Microsoft Edge)
npx playwright test -c playwright.live.config.ts   # LIVE tests; needs VAPT360_E2E_CREDS
```

Results and the meaning of each suite are in [../docs/testing.md](../docs/testing.md).

## Structure

```
src/
├── App.tsx            routing by role; every page except Landing and Login is lazy-loaded
├── pages/             one file per page: Dashboard, Findings, Projects, Assets,
│                      ScanJobs, Reports, Organization*, Platform*, auth pages, ...
├── components/        UI grouped by feature: dashboard (charts load on demand),
│                      findings, scans, projects, admin, auth, layout, navigation, ui, ...
├── services/          api.ts (the only fetch layer: in-memory access token,
│                      single-flight refresh, one 401 retry) plus one module per API area
├── hooks/             useAuth, useResource, useProject, useNavigation, ...
├── utils/             pure logic (roles, routes, filters, bulk triage, ...) with *.test.ts beside it
├── types/             shared domain types
├── data/demoData.ts   synthetic content for the public landing page and DemoNotice (not scanner output)
└── index.css          Tailwind import and design tokens (@theme)
e2e/                   Playwright smoke tests with a mocked API (playwright.config.ts)
e2e-live/              Playwright tests against the running API (playwright.live.config.ts)
```

## Notes

* Navigation and page access depend on the account role
  (`src/utils/roles.ts`, `src/components/navigation/navigation.ts`). Hiding a
  page is a convenience only; the API enforces every permission.
* The dashboard shows live data from `/api/v1/dashboard/*`. Charts use Recharts
  in a separate, lazily loaded chunk.
