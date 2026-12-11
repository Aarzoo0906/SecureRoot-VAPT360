/**
 * Phase 1-3 integrated DEMONSTRATION walkthrough (real browser, real API, no mocks), recorded as video.
 * Nothing here starts a server; the operator starts the isolated demo API, preview and worker first:
 *
 *   DEMO_APP_URL  preview of the production build, http://127.0.0.1:4173
 *   DEMO_API      isolated demo API,                 http://127.0.0.1:8005
 *   DEMO_SEED     seed file (ids and emails only; outside the repository)
 *   DEMO_SECRETS  directory of the test-only password files (outside the repository)
 *   DEMO_INPUTS   directory of the demo upload files (outside the repository)
 *   DEMO_OUT      output directory for video, screenshots and results (outside the repository)
 *
 *   npx playwright test -c e2e-real/playwright.demo.config.ts
 */
import { defineConfig } from "@playwright/test";

const app = process.env.DEMO_APP_URL ?? "";
const api = process.env.DEMO_API ?? "";
for (const [name, value] of [["DEMO_APP_URL", app], ["DEMO_API", api]] as const) {
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(value)) throw new Error(`${name} must be an http://127.0.0.1:<port> address`);
}
// DEMO_STANDARD_DEV=1 (owner-approved 2026-12-09) targets the standard development pair, Vite dev 5173 + API 8000,
// once that API is the guarded demo-database process. Other existing servers stay refused.
const standardDev = process.env.DEMO_STANDARD_DEV === "1" && /:5173$/.test(app) && /:8000$/.test(api);
if (/:(8001|5174)$/.test(app) || /:(8001|5174)$/.test(api)) throw new Error("refusing the existing servers");
if (!standardDev && (/:(8000|5173)$/.test(app) || /:(8000|5173)$/.test(api))) throw new Error("refusing the existing servers");
for (const name of ["DEMO_SEED", "DEMO_SECRETS", "DEMO_INPUTS", "DEMO_OUT"]) if (!process.env[name]) throw new Error(`${name} is required`);

export default defineConfig({
  testDir: ".",
  testMatch: process.env.DEMO_SPEC === "devenv" ? /devenv-verify\.real\.spec\.ts$/ : /demo-walkthrough\.real\.spec\.ts$/,
  outputDir: `${process.env.DEMO_OUT}/test-output`,
  timeout: 1_200_000,
  retries: 0,
  workers: 1,
  fullyParallel: false,
  reporter: [["list"], ["json", { outputFile: `${process.env.DEMO_OUT}/results.json` }]],
  use: {
    baseURL: app, channel: "msedge", headless: true, trace: "off", acceptDownloads: true,
    viewport: { width: 1440, height: 900 }, actionTimeout: 30_000,
    video: process.env.DEMO_VIDEO === "off" ? "off" : { mode: "on", size: { width: 1440, height: 900 } },
    launchOptions: { slowMo: Number(process.env.DEMO_SLOWMO ?? 250) },
  },
});
