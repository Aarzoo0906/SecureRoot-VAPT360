import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildAttackPath, impactLines, parseCvssVector, parseLocation, preconditionsFromVector, type PathFinding } from "./attackPath.ts";

const finding = (over: Partial<PathFinding> = {}): PathFinding => ({
  title: "TLS weak cipher", severity: "high", location: "10.20.0.5:443/tcp", cwe_id: "CWE-326", cve_ids: ["CVE-2013-2566"],
  cvss_score: "7.5", cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  asset: { name: "Edge gateway", asset_type: "ip_address", target: "10.20.0.5" },
  ...over,
});

describe("parseCvssVector", () => {
  it("reads v3 and bare v2 vectors", () => {
    assert.deepEqual(parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
      { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "N", A: "N" });
    assert.deepEqual(parseCvssVector("AV:N/AC:L/Au:N/C:P/I:P/A:C"), { AV: "N", AC: "L", AU: "N", C: "P", I: "P", A: "C" });
  });
  it("returns null for missing or unparseable input", () => {
    for (const raw of [null, undefined, "", "   ", "not a vector", "CVSS:3.1"]) assert.equal(parseCvssVector(raw), null);
  });
});

describe("preconditions and impact", () => {
  it("describes what the attacker needs, skipping unknown codes", () => {
    assert.deepEqual(preconditionsFromVector(parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:N/A:N")),
      ["Network access to the service", "A low-privilege account", "A user must take an action", "Low attack complexity"]);
    assert.deepEqual(preconditionsFromVector({ AV: "Z" }), []);
    assert.deepEqual(preconditionsFromVector(null), []);
  });
  it("uses the v2 authentication metric", () => {
    assert.ok(preconditionsFromVector(parseCvssVector("AV:N/AC:L/Au:S/C:P/I:P/A:P")).includes("One authentication step"));
  });
  it("reports C/I/A for v2, v3 and v4", () => {
    assert.deepEqual(impactLines(parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N")),
      ["Confidentiality: High", "Integrity: Low", "Availability: None"]);
    assert.deepEqual(impactLines(parseCvssVector("AV:N/AC:L/Au:N/C:P/I:N/A:C")),
      ["Confidentiality: Partial", "Integrity: None", "Availability: Complete"]);
    assert.deepEqual(impactLines(parseCvssVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N")),
      ["Confidentiality: High", "Integrity: High", "Availability: None"]);
    assert.deepEqual(impactLines(null), []);
  });
});

describe("parseLocation", () => {
  it("splits host:port/protocol", () => {
    assert.deepEqual(parseLocation("10.20.0.5:443/tcp"), { title: "Port 443/tcp", details: ["Host 10.20.0.5"] });
  });
  it("reads URLs and keeps free text as recorded", () => {
    assert.deepEqual(parseLocation("https://app.example.org/login"), { title: "HTTPS app.example.org", details: ["Path /login"] });
    assert.deepEqual(parseLocation("https://app.example.org/"), { title: "HTTPS app.example.org", details: [] });
    assert.deepEqual(parseLocation("AndroidManifest.xml"), { title: "AndroidManifest.xml", details: [] });
  });
  it("returns null when nothing is recorded", () => {
    for (const raw of [null, undefined, "", "  "]) assert.equal(parseLocation(raw), null);
  });
});

describe("buildAttackPath", () => {
  it("builds five known steps from a complete finding", () => {
    const path = buildAttackPath(finding(), { exposure: "internet_facing", criticality: "high" });
    assert.deepEqual(path.steps.map((s) => s.id), ["entry", "asset", "service", "weakness", "impact"]);
    assert.equal(path.unknownCount, 0);
    assert.equal(path.steps[0].title, "Internet");
    assert.ok(path.steps[1].details.includes("Criticality: High"));
    assert.equal(path.steps[2].title, "Port 443/tcp");
    assert.deepEqual(path.steps[3].details, ["CWE-326", "CVE-2013-2566"]);
    assert.deepEqual(path.steps[4].details, ["CVSS 7.5", "Confidentiality: High", "Integrity: None", "Availability: None"]);
    assert.equal(path.preconditions[0], "Network access to the service");
  });
  it("never assumes an exposure: unset and unreadable context are both unknown", () => {
    const unset = buildAttackPath(finding(), { exposure: null, criticality: null });
    assert.equal(unset.steps[0].known, false);
    assert.match(unset.steps[0].details[0], /Set the asset's exposure/);
    assert.ok(unset.steps[1].details.includes("Criticality not recorded"));
    const unreadable = buildAttackPath(finding(), null);
    assert.equal(unreadable.steps[0].known, false);
    assert.match(unreadable.steps[0].details[0], /could not be read/);
    assert.equal(buildAttackPath(finding(), { exposure: "somewhere_new" }).steps[0].known, false);
  });
  it("marks missing location and vector as unknown instead of inventing them", () => {
    const path = buildAttackPath(finding({ location: null, cvss_vector: null, cvss_score: null, cwe_id: null, cve_ids: [] }), { exposure: "internal" });
    assert.equal(path.steps[2].known, false);
    assert.equal(path.steps[4].known, false);
    assert.equal(path.steps[4].title, "High severity");
    assert.deepEqual(path.steps[3].details, ["No CWE or CVE recorded"]);
    assert.deepEqual(path.preconditions, []);
    assert.equal(path.unknownCount, 2);
  });
});
