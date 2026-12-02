/**
 * SBOM module DISABLED against the REAL backend (checkpoint 5D), including the
 * Component Inventory and component-detail routes added in 5C. The same isolated
 * API process (127.0.0.1:8010) is restarted with FEATURE_SBOM_ENABLED=false; the
 * SBOM rows from the enabled run are still in the disposable database. No route
 * is mocked. (disabled.real.spec.ts is the 4B variant pinned to port 8011.)
 */
import { expect, test } from "@playwright/test";
import { API, apiAs, expectOnlyBackend, go, SEED, signIn } from "./support";

const KEY = "0123456789abcdef".repeat(4);

test("SBOM disabled: no SBOM navigation, inventory and detail links say not enabled, no /api/v1/sbom request", async ({ browser }) => {
  const { context, page: p, traffic } = await signIn(browser, "admin", "#/sbom-inventory");
  await expect(p.getByText("This module is not enabled")).toBeVisible();
  const nav = p.getByRole("navigation").first();
  for (const label of ["SBOM Overview", "SBOM Documents", "Component Inventory", "SBOM Components", "SBOM Dependencies"]) {
    await expect(nav.getByText(label)).toHaveCount(0);
  }
  for (const hash of ["#/sbom-inventory?q=lib&type=library", `#/sbom-inventory/${KEY}`, `#/sbom-inventory/${KEY}/dependencies`,
                      `#/sbom-inventory/${KEY}/dependents`, "#/sbom-documents"]) {
    await go(p, hash);
    await expect(p.getByText("This module is not enabled")).toBeVisible();
  }
  await go(p, "#/projects");
  await expect(p.getByRole("heading", { name: "Projects", exact: true })).toBeVisible();

  const discovery = traffic.responses.filter((r) => new URL(r.url).pathname === "/api/v1/modules");
  expect(discovery.length).toBeGreaterThanOrEqual(1);
  expect(discovery.every((r) => r.status === 404)).toBe(true);                     // not mounted
  expect(traffic.requests.filter((r) => new URL(r.url).pathname.startsWith("/api/v1/sbom"))).toEqual([]);
  expectOnlyBackend(traffic);
  await context.close();

  const api = await apiAs("admin");
  for (const path of [`/api/v1/sbom/components?project_id=${SEED.project_a}`, `/api/v1/sbom/components/${KEY}?project_id=${SEED.project_a}`,
                      `/api/v1/sbom/components/${KEY}/relationships?project_id=${SEED.project_a}`]) {
    expect((await api.get(path)).status(), path).toBe(404);
  }
  expect((await api.get(`/api/v1/projects/${SEED.project_a}`)).status()).toBe(200);
  await api.dispose();
  expect(API).toMatch(/^http:\/\/127\.0\.0\.1:8010$/);
});
