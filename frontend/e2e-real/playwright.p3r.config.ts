/**
 * Phase 1-3 remediation REAL browser checks (D-03, D-08, D-09). No mocked API.
 *
 * The browser talks to an isolated test API backed by a disposable database on a test-only PostgreSQL cluster, and a
 * real, isolated test worker pulls and scans images. Nothing here starts a server; the operator starts them first:
 *
 *   P3B_APP_URL   test dev server, e.g. http://127.0.0.1:5174
 *   P3B_API       test API,        e.g. http://127.0.0.1:8001
 *   P3B_SEED      seed file (ids and emails only; never committed)
 *   P3B_SECRETS   directory of the test-only password files (never committed)
 *   P3B_OUT       Playwright output directory (outside the repository)
 *
 *   npx playwright test -c e2e-real/playwright.p3.config.ts
 */
import { defineConfig } from "@playwright/test";

const app = process.env.P3B_APP_URL ?? "";
const api = process.env.P3B_API ?? "";
for (const [name, value] of [["P3B_APP_URL", app], ["P3B_API", api]] as const) {
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(value)) throw new Error(`${name} must be an http://127.0.0.1:<port> address`);
}
if (/:(8000|5173)$/.test(app) || /:(8000|5173)$/.test(api)) throw new Error("refusing the developer's servers on 8000/5173");
for (const name of ["P3B_SEED", "P3B_SECRETS", "P3B_OUT"]) if (!process.env[name]) throw new Error(`${name} is required`);

export default defineConfig({
  testDir: ".",
  testMatch: /phase3-remediation\.real\.spec\.ts$/,
  outputDir: process.env.P3B_OUT,
  timeout: 600_000,
  retries: 0,
  workers: 1,
  fullyParallel: false,
  reporter: [["list"]],
  use: { baseURL: app, channel: "msedge", headless: true, trace: "off", acceptDownloads: true },
});
