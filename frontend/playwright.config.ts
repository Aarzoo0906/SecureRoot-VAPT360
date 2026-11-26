/**
 * Playwright smoke tests (Phase 1, 2026-11-23).
 *
 * The browser talks to a mocked API (page.route in e2e/fixtures.ts), so these
 * tests need no backend, database or scanner and never send traffic anywhere.
 * They run in the locally installed Microsoft Edge (channel "msedge"), so no
 * browser download is required. The dev server is started on port 4173 so it
 * does not collide with a developer's server on 5173.
 *
 *   npm run e2e
 */
import { defineConfig } from "@playwright/test";

const PORT = 4173;

export default defineConfig({
  testDir: "./e2e",
  timeout: 30_000,
  retries: 0,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    channel: "msedge",
    headless: true,
    trace: "off",
  },
  webServer: {
    command: `npm run dev -- --host 127.0.0.1 --port ${PORT} --strictPort`,
    url: `http://127.0.0.1:${PORT}`,
    reuseExistingServer: false,
    timeout: 60_000,
    // Own pre-bundle cache: never disturb a running dev server on 5173 (2026-11-26).
    env: { VITE_API_BASE_URL: "http://127.0.0.1:8000", VITE_CACHE_DIR: "node_modules/.vite-e2e" },
  },
});
