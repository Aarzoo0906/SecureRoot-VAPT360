import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { securityModules } from "../../data/demoData.ts";

// navigation.ts imports icon components, so it is checked as source text (like
// registration.test.ts does for App.tsx) rather than imported under node --test.
const source = readFileSync(new URL("./navigation.ts", import.meta.url), "utf8");
const navKeys = [...source.matchAll(/\{\s*key:\s*"([^"]+)"/g)].map((m) => m[1]);
const assessmentGroup = source.slice(source.indexOf('title: "Security Assessment"'), source.indexOf('title: "Vulnerability Management"'));
const assessmentKeys = [...assessmentGroup.matchAll(/\{\s*key:\s*"([^"]+)"/g)].map((m) => m[1]);

describe("four assessment categories", () => {
  it("navigation offers exactly web, API, mobile and network security pages", () => {
    assert.deepEqual(assessmentKeys.filter((k) => k.endsWith("-security")), ["web-security", "api-security", "mobile-security", "network-security"]);
  });

  it("navigation contains no cloud items", () => {
    for (const key of navKeys) assert.doesNotMatch(key, /cloud/i, key);
    assert.doesNotMatch(source, /Public Cloud|Private Cloud|CloudCog/);
  });

  it("the module catalogue lists the four categories, all integrated", () => {
    assert.deepEqual(securityModules.map((m) => m.key), ["web", "api", "mobile", "network"]);
    for (const m of securityModules) assert.equal(m.status, "Integrated", m.key);
    assert.doesNotMatch(JSON.stringify(securityModules), /prowler|kubescape|vmware|cloud/i);
  });
});
