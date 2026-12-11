import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  analysisErrorMessage, DEFAULT_FILTERS, displaySeverity, freshnessMessages, isRoutableVulnerabilityId, isSafeExternalUrl,
  isVulnerabilityId, MATCH_CLASS_VIEW, parseVulnerabilityQuery, reasonLabel, scoreLabel, serialiseVulnerabilityQuery,
  updateFilters,
} from "./sbomVulnerabilities.ts";

const PROJECT = "44444444-0000-4000-8000-000000000001";

describe("vulnerability ids", () => {
  it("accepts source identifiers and refuses everything else", () => {
    for (const ok of ["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", "PYSEC-2021-19", "GO-2022-0001", "RHSA-2024:1234"]) assert.ok(isVulnerabilityId(ok), ok);
    for (const bad of ["", "CVE", "../x", "CVE 2021", "<script>", "x".repeat(101), null, 7]) assert.ok(!isVulnerabilityId(bad), String(bad));
  });

  it("only router-safe ids get a detail link", () => {
    assert.ok(isRoutableVulnerabilityId("CVE-2021-44228"));
    assert.ok(!isRoutableVulnerabilityId("RHSA-2024:1234"));
  });
});

describe("URL filters", () => {
  it("round-trips every filter and the project", () => {
    const filters = { q: "lodash", matchClass: "probable", ecosystem: "npm", severity: "high", source: "nvd", risk: "", exploited: "",
                      vex: "", sort: "components", offset: 50 } as const;
    const query = serialiseVulnerabilityQuery(filters, PROJECT);
    assert.equal(query, `project_id=${PROJECT}&q=lodash&class=probable&ecosystem=npm&severity=high&source=nvd&sort=components&offset=50`);
    assert.deepEqual(parseVulnerabilityQuery(query), { filters, projectId: PROJECT });
  });

  it("round-trips the Phase 2 completion filters (risk, exploitation, VEX state) and the risk sort", () => {
    const filters = { ...DEFAULT_FILTERS, risk: "critical", exploited: "kev", vex: "stale", sort: "risk" } as const;
    const query = serialiseVulnerabilityQuery(filters, PROJECT);
    assert.equal(query, `project_id=${PROJECT}&risk=critical&exploited=kev&vex=stale&sort=risk`);
    assert.deepEqual(parseVulnerabilityQuery(query), { filters, projectId: PROJECT });
    const bad = parseVulnerabilityQuery("risk=extreme&exploited=maybe&vex=accepted&sort=random").filters;
    assert.deepEqual([bad.risk, bad.exploited, bad.vex, bad.sort], ["", "", "", "severity"]);
  });

  it("drops invalid values instead of sending them", () => {
    const { filters, projectId } = parseVulnerabilityQuery(
      "project_id=nope&class=no_match&severity=urgent&source=github&sort=random&offset=-5&ecosystem=<b>&q=%20%20");
    assert.deepEqual(filters, DEFAULT_FILTERS);
    assert.equal(projectId, null);
    assert.equal(serialiseVulnerabilityQuery(DEFAULT_FILTERS), "");
  });

  it("any change except the page goes back to the first page", () => {
    const at = { ...DEFAULT_FILTERS, offset: 100 };
    assert.equal(updateFilters(at, { q: "x" }).offset, 0);
    assert.equal(updateFilters(at, { offset: 150 }).offset, 150);
  });
});

describe("presentation", () => {
  it("never presents a probable or insufficient match as confirmed", () => {
    assert.match(MATCH_CLASS_VIEW.probable.label, /needs review/);
    assert.match(MATCH_CLASS_VIEW.probable.description, /Not confirmed/);
    assert.notEqual(MATCH_CLASS_VIEW.probable.tone, MATCH_CLASS_VIEW.confirmed.tone);
    assert.notEqual(MATCH_CLASS_VIEW.insufficient_information.tone, MATCH_CLASS_VIEW.probable.tone);
  });

  it("severity only from source scores", () => {
    assert.equal(displaySeverity("critical"), "Critical");
    assert.equal(displaySeverity("unscored"), null);
    assert.equal(scoreLabel(null), "Not scored by source");
    assert.equal(scoreLabel(7.25), "7.3");
  });

  it("reason codes have readable labels and unknown codes stay visible", () => {
    assert.equal(reasonLabel("cpe_source_unverified"), "CPE from the SBOM (unverified)");
    assert.equal(reasonLabel("source_metadata_invalid"), "Source package metadata not usable (source version not evaluated)");
    assert.equal(reasonLabel("source_epoch_unreliable"), "Advisory epoch unreliable (Rocky Linux feed truncates epochs of 10 and above); not confirmed");
    assert.equal(reasonLabel("something_new"), "something_new");
  });

  it("freshness messages", () => {
    assert.deepEqual(freshnessMessages(null), []);
    assert.equal(freshnessMessages({ stale: true, newer_intelligence: true, abandoned: false }).length, 2);
    assert.match(freshnessMessages({ stale: false, newer_intelligence: true, abandoned: false })[0], /intelligence/);
  });

  it("errors are fixed messages, never the server text", () => {
    assert.match(analysisErrorMessage("analysis_already_running"), /already queued or running/);
    assert.match(analysisErrorMessage(429), /Too many/);
    assert.match(analysisErrorMessage("Traceback (most recent call last)"), /analysis failed/);
    assert.match(analysisErrorMessage(500), /analysis failed/);
  });

  it("only http(s) references are links", () => {
    assert.ok(isSafeExternalUrl("https://example.com/a"));
    for (const bad of ["javascript:alert(1)", "data:text/html,x", "ftp://x", "https://exa mple.com", null]) assert.ok(!isSafeExternalUrl(bad), String(bad));
  });
});

describe("roles and evidence", () => {
  it("only admins and analysts are offered Run analysis", async () => {
    const { canRunAnalysis } = await import("./sbomVulnerabilities.ts");
    assert.ok(canRunAnalysis("admin"));
    assert.ok(canRunAnalysis("analyst"));
    for (const role of ["viewer", "super_admin", null, undefined, "owner"]) assert.ok(!canRunAnalysis(role), String(role));
  });

  it("evidence is shown as bounded text pairs", async () => {
    const { evidenceEntries } = await import("./sbomVulnerabilities.ts");
    assert.deepEqual(evidenceEntries({ a: "x", b: { c: 1 } }), [["a", "x"], ["b", '{"c":1}']]);
    assert.equal(evidenceEntries(Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`k${i}`, i]))).length, 12);
    assert.deepEqual(evidenceEntries(null), []);
  });
});

describe("Phase 2 completion presentation", () => {
  it("shows a risk score only when the backend gave one; otherwise provisional, never a number", async () => {
    const { riskLabel, RISK_LEVEL_VIEW } = await import("./sbomVulnerabilities.ts");
    assert.equal(riskLabel({ level: "high", score: 72, provisional: false }), "High · 72");
    assert.equal(riskLabel({ level: "high", score: null, provisional: true }), "High (provisional)");
    assert.equal(riskLabel({ level: "not_affected", score: null, provisional: false }), "Not affected");
    assert.equal(riskLabel(null), "—");
    assert.match(RISK_LEVEL_VIEW.undetermined.description, /not treated as low/);
  });

  it("labels calculated scores as calculated, never as source scores", async () => {
    const { severityScoreLabel } = await import("./sbomVulnerabilities.ts");
    assert.equal(severityScoreLabel(9.8, "calculated"), "9.8 (calculated from vector)");
    assert.equal(severityScoreLabel(7.5, "source"), "7.5 (source)");
    assert.equal(severityScoreLabel(null, null), "No CVSS score (unscored)");
  });

  it("VEX list status is analyst-only and spells out stale/conflicting/awaiting states", async () => {
    const { vexListLabel } = await import("./sbomVulnerabilities.ts");
    assert.equal(vexListLabel({ effective: "none", stale: 0, conflicting: 0, awaiting_review: 2, reopened: 0 }), "No analyst decision · 2 awaiting review");
    assert.equal(vexListLabel({ effective: "not_affected", stale: 1, conflicting: 1, awaiting_review: 0, reopened: 0 }),
                 "Not affected (analyst) · 1 stale · 1 conflicting");
    assert.equal(vexListLabel(null), "—");
  });

  it("exploitation labels", async () => {
    const { exploitLabel } = await import("./sbomVulnerabilities.ts");
    assert.equal(exploitLabel({ kev: true, epss: 0.9 }), "Known exploited (KEV)");
    assert.equal(exploitLabel({ kev: false, epss: 0.25 }), "EPSS 25.0%");
    assert.equal(exploitLabel({ kev: false, epss: 0.01 }), "EPSS 1.0% (low)");
    assert.equal(exploitLabel({ kev: false, epss: null }), "No exploitation data");
  });

  it("promotion refusals map to fixed text, never server text", async () => {
    const { promotionErrorMessage, canPromote } = await import("./sbomVulnerabilities.ts");
    assert.match(promotionErrorMessage({ code: "match_not_confirmed", match_class: "probable" }), /not confirmed/);
    assert.match(promotionErrorMessage("vex_decision_not_affected"), /not affected/);
    assert.match(promotionErrorMessage({ code: "related_finding_exists", findings: ["x"] }), /already names/);
    assert.match(promotionErrorMessage("<script>alert(1)</script>"), /could not be completed/);
    assert.match(promotionErrorMessage(null, 403), /cannot change findings/);
    assert.ok(canPromote("analyst") && canPromote("admin") && !canPromote("viewer") && !canPromote(undefined));
  });
});

describe("promotion for a further asset (D-05)", () => {
  it("offers only the assets that have no link yet", async () => {
    const { unlinkedAssetOptions } = await import("./sbomVulnerabilities.ts");
    const options = [{ value: "a1", label: "A" }, { value: "a2", label: "B" }, { value: "a3", label: "C" }];
    assert.deepEqual(unlinkedAssetOptions(options, []).map((o) => o.value), ["a1", "a2", "a3"]);
    assert.deepEqual(unlinkedAssetOptions(options, [{ asset_id: "a2" }]).map((o) => o.value), ["a1", "a3"]);
    assert.deepEqual(unlinkedAssetOptions(options, [{ asset_id: "a1" }, { asset_id: "a2" }, { asset_id: "a3" }]), []);
  });
});
