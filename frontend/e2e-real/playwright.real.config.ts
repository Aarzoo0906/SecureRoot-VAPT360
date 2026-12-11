/**
 * REAL integration tests (checkpoint 4B, 2026-11-27): no mocked API.
 *
 * The browser talks to a real FastAPI backend that uses a disposable PostgreSQL
 * database. Nothing here starts a server: the operator starts the isolated
 * backend and dev server first and passes their addresses in the environment.
 *
 *   CP4B_APP_URL      dev server, e.g. http://127.0.0.1:5180
 *   CP4B_API          backend,    e.g. http://127.0.0.1:8010 (SBOM on) or :8011 (SBOM off)
 *   CP4B_CREDENTIALS  path to the seeded test-user file (never committed)
 *   CP4B_OUT          directory for Playwright output (outside the repository)
 *
 *   npx playwright test -c e2e-real/playwright.real.config.ts enabled.real.spec.ts
 *
 * The mocked suite (e2e/, playwright.config.ts) is separate and unchanged.
 */
import { defineConfig } from "@playwright/test";

const app = process.env.CP4B_APP_URL ?? "";
const api = process.env.CP4B_API ?? "";
// Loopback only: these tests must never reach a shared or production server.
for (const [name, value] of [["CP4B_APP_URL", app], ["CP4B_API", api]] as const) {
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(value)) throw new Error(`${name} must be an http://127.0.0.1:<port> address`);
}
if (/:(8000|5173)$/.test(app) || /:(8000|5173)$/.test(api)) throw new Error("refusing the developer's servers on 8000/5173");
if (!process.env.CP4B_CREDENTIALS || !process.env.CP4B_OUT) throw new Error("CP4B_CREDENTIALS and CP4B_OUT are required");

export default defineConfig({
  testDir: ".",
  testMatch: /.*\.real\.spec\.ts$/,
  outputDir: process.env.CP4B_OUT,
  timeout: 120_000,
  retries: 0,
  workers: 1,
  fullyParallel: false,
  reporter: [["list"]],
  use: {
    baseURL: app,
    channel: "msedge",
    headless: true,
    trace: "off",
    acceptDownloads: true,
  },
});
