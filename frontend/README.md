# SecureRoot VAPT360 — Frontend

React 19 + Vite + TypeScript + Tailwind CSS v4 frontend for the VAPT360 platform.

## Run locally

```powershell
# Backend (from backend/, with the venv activated)
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# Frontend (from frontend/)
npm install
npm run dev        # http://localhost:5173
```

Optional configuration: copy `.env.example` to `.env` and set `VITE_API_BASE_URL`
(defaults to `http://127.0.0.1:8000`). Never put secrets in frontend env files;
anything prefixed `VITE_` is shipped to the browser.

## Checks

```powershell
npm run build      # tsc -b && vite build
npm run lint       # eslint .
```

## Structure

```
src/
├── components/
│   ├── dashboard/   StatCard, SecurityModuleCard, RecentScansTable,
│   │                SeverityOverview, RecentFindings
│   ├── layout/      DashboardLayout (shell), Sidebar, Topbar, BackendStatus
│   ├── navigation/  navigation.ts — single source of truth for sidebar items
│   └── ui/          Card, Button, StatusBadge, SeverityBadge, DemoNotice
├── pages/           Dashboard, PlaceholderPage (stub for unimplemented modules)
├── hooks/           useBackendHealth (polls /health), useNavigation (hash pages)
├── services/api.ts  Central fetch wrapper; add auth headers here on Day 4
├── data/demoData.ts SYNTHETIC demo content only — not scanner output
├── types/           Shared domain types (ScanStatus, Severity, PageKey, ...)
├── utils/           severity.ts colour map
└── index.css        Tailwind import + design tokens (@theme)
```

## Design tokens

Defined in `src/index.css` under `@theme` and used as Tailwind utilities
(`bg-surface-card`, `text-text-muted`, `border-border`, `bg-critical`, ...).

## Status of Day 2 (30 Oct 2026)

- Application shell, sidebar (collapsible, mobile drawer), topbar.
- Dashboard with stats, six module cards, scan activity, severity overview, findings.
- Live backend health indicator in the topbar (loading / connected / error).
- All dashboard figures are demo data and are labelled as such in the UI.
- Search, notifications and user menu are disabled placeholders until auth exists.
- Page switching uses a tiny hash-based hook; React Router replaces it when the
  project screens arrive (Day 5). Only `useNavigation.ts` and `Sidebar.tsx` change.
- No scanner integrations, models or auth are implemented (Days 3+).
