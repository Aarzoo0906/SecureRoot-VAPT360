/**
 * LIVE Playwright run (Approval 2, 2026-11-23): the real frontend dev server
 * (127.0.0.1:5173) against the real API (127.0.0.1:8000, RLS enforced). No
 * mocks. Accounts come from a JSON file named by VAPT360_E2E_CREDS (test
 * accounts only; passwords never printed or committed).
 *
 *   $env:VAPT360_E2E_CREDS="<path>\creds.json"; npx playwright test -c playwright.live.config.ts
 */
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e-live",
  timeout: 60_000,
  retries: 0,
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: "http://127.0.0.1:5173", channel: "msedge", headless: true, trace: "off" },
});
