/**
 * Feature-disabled regression against the REAL backend with
 * FEATURE_SBOM_ENABLED=false (checkpoint 4B). No route is mocked.
 */
import { expect, test } from "@playwright/test";
import { API, apiAs, expectOnlyBackend, go, SEED, signIn } from "./support";

test("SBOM disabled: no SBOM navigation, direct links say not enabled, no /api/v1/sbom request, the rest works", async ({ browser }) => {
  expect(API).toMatch(/^http:\/\/127\.0\.0\.1:8011$/);
  const { context, page: p, traffic } = await signIn(browser, "admin", "#/sbom-documents");
  await expect(p.getByText("This module is not enabled")).toBeVisible();
  const nav = p.getByRole("navigation").first();
  for (const label of ["SBOM Overview", "SBOM Documents", "SBOM Components", "SBOM Dependencies"]) await expect(nav.getByText(label)).toHaveCount(0);

  for (const hash of ["#/sbom-overview", "#/sbom-components", "#/sbom-dependencies", "#/sbom-documents/00000000-0000-4000-8000-000000000000"]) {
    await go(p, hash);
    await expect(p.getByText("This module is not enabled")).toBeVisible();
  }

  // Existing navigation and API keep working against real data.
  await expect(nav.getByText("Projects")).toBeVisible();
  await go(p, "#/projects");
  await expect(p.getByRole("heading", { name: "Projects", exact: true })).toBeVisible();
  await expect(p.getByText(SEED.project_a_name).first()).toBeVisible();
  await go(p, "#/dashboard");
  await expect(p.getByText("This module is not enabled")).toHaveCount(0);

  const discovery = traffic.responses.filter((r) => new URL(r.url).pathname === "/api/v1/modules");
  expect(discovery.length).toBeGreaterThanOrEqual(1);
  expect(discovery.every((r) => r.status === 404)).toBe(true);                     // not mounted
  expect(traffic.requests.filter((r) => new URL(r.url).pathname.startsWith("/api/v1/sbom"))).toEqual([]);
  const failures = traffic.responses.filter((r) => r.status >= 400 && new URL(r.url).pathname !== "/api/v1/modules"
                                                   && new URL(r.url).pathname !== "/api/v1/auth/refresh");
  expect(failures).toEqual([]);
  expectOnlyBackend(traffic);
  await context.close();

  // The API itself: SBOM routes are absent, existing routes answer.
  const api = await apiAs("admin");
  expect((await api.get(`/api/v1/sbom/documents?project_id=${SEED.project_a}`)).status()).toBe(404);
  expect((await api.get(`/api/v1/projects/${SEED.project_a}`)).status()).toBe(200);
  expect((await api.get(`/api/v1/projects/${SEED.project_a}/assets`)).status()).toBe(200);
  await api.dispose();
});
