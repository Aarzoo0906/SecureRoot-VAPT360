# Day 15 — Frontend foundation and public landing page

Date: 11 November 2026. Git HEAD `0b6f892` (unchanged). All Day 11–15 work
is uncommitted by policy. Nothing was staged, committed or pushed.

Evidence labels: **[executed]** run and observed; **[browser]** rendered in
headless Edge over the DevTools protocol; **[source]** read in code;
**[not verified]**.

## 1. Landing page architecture

- Route `#/` (and any empty/unknown hash) renders `pages/Landing.tsx`,
  signed in or out. `#/login` renders the sign-in form; `#/<app page>`
  renders the authenticated shell or, when signed out, the sign-in form with
  the hash preserved so the requested page opens afterwards.
- Composition: `components/landing/LandingNav.tsx` (sticky blurred bar,
  active-section tracking, animated mobile disclosure, Escape to close),
  `LandingSections.tsx` (Hero, Marquee, PlatformOverview, Intelligence,
  Modules, Workflow, Governance, Experience, FinalCta), `HeroVisual.tsx`
  (SVG core/rings/nodes), `LandingFooter.tsx`, `sections.ts` (section list
  shared by nav and footer).
- Section links are real in-page anchors that `preventDefault` and
  `scrollIntoView`, so the app hash (the route) is never rewritten by a
  section jump.
- No API calls on the landing page. Module statuses come from
  `data/demoData.ts` `securityModules`, which now mirrors the backend
  registry (Integrated: Nmap, ZAP, Nuclei; In Development: API; Planned:
  mobile, public cloud, private cloud).
- SEO: `index.html` has a descriptive title, meta description, Open Graph
  tags, theme colour, `robots: noindex` (internal platform). The landing
  page sets `document.title` on mount and restores it on unmount.

## 2. Visual design

Same tokens as the dashboard (`index.css` `@theme`): deep navy surfaces,
electric blue / cyan accents, a restrained violet used once in the headline
gradient and one background light. Added utilities: `bg-grid`,
`mask-fade-x/b`, `perspective-1200`, `preserve-3d`, `.reveal`, `.tilt`.
Cards share the dashboard `Card` radius, border and shadow; hover lifts the
card 4 px, brightens the border and adds a soft blue shadow.

Images: none. Every visual is inline SVG or CSS, so there are no asset
downloads, no licensing, no broken URLs and nothing to lazy-load. The
`<img>` count on the page is 0 **[browser]**.

## 3. Motion

All motion is CSS (`transform`, `opacity`, `stroke-dashoffset`); no
animation library was added (dependencies unchanged). Keyframes are theme
variables (`--animate-*`) used as `animate-*` utilities.

| Effect | Where | Mechanism |
| --- | --- | --- |
| Entrance | hero copy and visual | `animate-rise` with staggered delays |
| Scroll reveal | every section, staggered cards | one `IntersectionObserver` (`useRevealOnScroll`) adds `is-visible` |
| 3D tilt | overview/module cards, hero visual, dashboard preview | `useTilt` writes `--tx/--ty`; CSS `perspective()+rotate` — no React re-render per move; off for touch |
| Scanning rings / packets / orbits | hero, workflow line, governance shield | SVG `animate-ring`, `animate-dash`, `animate-spin-slow(er)` |
| Marquee | capability strip | duplicated list, `translateX(-50%)` loop, masked edges; second copy `aria-hidden` |
| Severity bars | illustrative chart | `scale-x` transition triggered by `.is-visible` |
| Mobile menu | nav | `grid-template-rows 0fr→1fr` transition |

Reduced motion: `@media (prefers-reduced-motion: reduce)` disables every
`animate-*` class, neutralises `.reveal` and `.tilt`, and turns smooth
scrolling off; the hooks also check `matchMedia` and short-circuit.
Verified **[browser]**: with the media feature emulated, all 15 `.reveal`
elements have `opacity: 1` without scrolling and the marquee/ring
`animation-name` is `none`; with `no-preference` the marquee animates.

## 4. Accessibility

Skip link; one `h1`, seven `h2` in `main` **[browser]**; `nav aria-label`;
active section exposed with `aria-current="location"`; mobile menu is a
button with `aria-expanded`/`aria-controls`, its links `tabIndex=-1` while
closed; Escape closes it; Tab order verified **[browser]**: skip link →
brand → six sections → Sign In. Decorative SVG/HTML marked `aria-hidden`;
illustrative chart is a `figure` with a visible "Illustrative values" label
and an explanatory caption. Visible focus comes from the global
`:focus-visible` outline.

## 5. Responsive behaviour

Rendered at 360, 390, 768, 1024, 1366 and 1920 px **[browser]**:
`document.documentElement.scrollWidth` equals the viewport width at every
size (no horizontal overflow). Hero stacks under `lg`; floating finding
badges are hidden below `sm` (they collided with the asset nodes at 390 px
— found in the render and fixed); grids go 3→2→1; footer stacks; the
dashboard preview mockup collapses its sidebar to icons below `sm`. Note:
Chromium headless enforces a ~500 px minimum window, so phone widths were
emulated through `Emulation.setDeviceMetricsOverride`, not window size.

## 6. Authenticated application

- Topbar sign-out now returns to `#/` (the landing page).
- `Login.tsx` gained "Back to site" and an `onSignedIn` callback; a sign-in
  from `#/login` goes to the dashboard, a sign-in from a deep link stays on
  the deep link. Login layout now shares the grid/radial background.
- `PlaceholderPage` labels corrected: the remaining stubs say "backend
  ready" where the API exists and name their roadmap day.
- `securityModules` statuses corrected (see §1); `IntegrationStatus` type
  and `StatusBadge` extended with Integrated / In Development / Planned /
  Import Support.
- Demo data still shown and labelled: the four overview statistics and the
  recent-scans table (banner "Demo data. Values shown are synthetic
  placeholders"). Live: severity overview and recent findings (findings
  API). Replacing the statistics needs a counts endpoint that does not
  exist; documented, not faked.

## 7. Navigation and history

`utils/routes.ts`: default and fallback page is now `home`; `buildHash({page:"home"})`
is `#/`; `PUBLIC_PAGES` = `home`, `login`. Verified **[browser]**: unknown
route → landing; landing → Sign In → `#/login`; Back → landing; Forward →
login; deep link while signed out → sign-in form with the hash kept; after
sign-in the dashboard; selecting/closing a finding uses `replaceState`, so
Back from the list goes to the dashboard rather than through selections.

## 8. Performance

Bundle: 342 kB JS (103 kB gzip), 57 kB CSS (10.7 kB gzip); +42 kB JS /
+20 kB CSS over Day 15 morning for the whole landing page. No new
dependencies. Per-frame work is CSS only; `useTilt` sets two custom
properties on pointer move and does not set React state; one
IntersectionObserver for reveals, one for the active section. No images,
no layout-shifting assets.

## 9. Tests and checks

| Command | Result |
| --- | --- |
| `npm test` | **33 passed, 0 failed** (routes 12, pagination 5, api 4, loadState 4, riskAcceptance 10 — 8 suites) |
| `npx tsc -b --noEmit` | OK (app, node and test projects) |
| `npm run lint` | 0 problems |
| `npm run build` | OK — `dist/assets/index-uHjifw8A.js` 342.14 kB │ gzip 103.06 kB; CSS 57.14 kB │ gzip 10.71 kB |

**Browser verification [executed]** — headless Edge (`msedge --headless=new
--remote-debugging-port`) driven by `shoot.mjs` / `journeys.mjs` /
`journeys_auth.mjs` over the DevTools protocol against `vite preview`:

- Signed-out: 22 checks passed (landing render, section scroll without
  route change, active section, Sign In → login, Back to site, deep-link
  hold, Back/Forward, unknown route, mobile hamburger/open/select/Escape,
  Tab order, menu links untabbable when closed, reduced motion ×3, motion
  on, heading hierarchy, image audit, title). Console: no errors, warnings or
  failed requests at any of the six widths.
- Signed-in (journeys 2–5): 17 checks passed. The API was run **against
  the test database only** (`DATABASE_URL` overridden with
  `TEST_DATABASE_URL`, port 8001, a temporary admin created with the
  project's own `create-admin` CLI and a random password never printed;
  user and its audit rows deleted afterwards; the preview bundle was built
  with `VITE_API_BASE_URL` pointing at 8001 and then rebuilt with the
  default). Verified: login → `#/dashboard`, Topbar user/role, dashboard
  severity overview from the API, honest module badges, Vulnerabilities
  empty state, finding deep link → detail panel ("Finding not found" for an
  unknown id), Close → list via replace, Back ×2 → list → dashboard, project
  switcher dialog with honest "No clients yet", Escape, stale persisted
  project id cleared after 404, session persists across reload, logout →
  landing, token cleared, protected page after logout → sign-in.
- Not verified in a browser: a project switch with real clients (the test
  DB has none and no records were created), a finding detail with real data,
  Safari/Firefox rendering.

Incident worth knowing: the user's own `uvicorn --reload` dev API was
listening on port 8000 throughout. My first attempt bound the test API to
8000, failed, and one browser login attempt went to the dev API with a
non-existent user (HTTP 401). The auth route writes no audit event on
failure (checked in source), so the development database was not modified;
the test API was then moved to 8001. The dev API process was left running.

## 10. Remaining limitations

1. Overview statistics and recent scans on the dashboard remain demo data
   (no backend counts endpoint); labelled.
2. The "Platform experience" section is a CSS mockup, labelled
   "Illustrative product preview — not live data"; a real screenshot can
   replace it once there is data worth showing.
3. No DOM test runner: components are covered by types, lint, build and the
   headless journeys, which are scratch scripts, not part of `npm test`.
4. Landing-page copy says "3 scanners integrated" — true of the backend
   adapters; no live scan of a real target has been run (documented in the
   backend README).
5. `robots: noindex` is set because this is an internal platform; remove it
   if the page is ever meant to be public.

## 11. Day 16 preparation

Everything the Clients page needs exists: `services/clients.ts` reads,
`Table`, `FormField`/`Input`/`Textarea`, `Drawer`, `ConfirmDialog`,
`useToast`, `useResource`, `Pagination`, `#/clients/:id` routing and the
project context's `select()`. Add `createClient/updateClient/deleteClient`
to `services/clients.ts`, build `pages/Clients.tsx`, register it in
`App.tsx`, and remove `clients` from `PlaceholderPage.plannedDay`.
