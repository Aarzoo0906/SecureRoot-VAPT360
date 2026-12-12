import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  buildAttackGraph, edgePath, objectivesFor, startFor, statusKind, wrapLabel, type GraphFinding,
} from "./attackGraph.ts";

const V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L";

function finding(over: Partial<GraphFinding> & { id: string }): GraphFinding {
  return {
    title: `Finding ${over.id}`, severity: "high", status: "open", cvss_vector: V3, asset_id: "a1",
    asset: { name: "web-01", asset_type: "web_application" }, ...over,
  };
}

describe("startFor", () => {
  it("combines a network vector with the recorded exposure", () => {
    assert.equal(startFor(V3, { exposure: "internet_facing" }).label, "External attacker");
    assert.equal(startFor(V3, { exposure: "internal" }).id, "start:internal");
  });
  it("does not assume the internet when exposure is not recorded", () => {
    const start = startFor(V3, null);
    assert.equal(start.id, "start:network");
    assert.equal(start.sub, "asset exposure not recorded");
  });
  it("uses the vector for local, adjacent and physical access", () => {
    assert.equal(startFor("CVSS:3.1/AV:L/AC:L", { exposure: "internet_facing" }).id, "start:local");
    assert.equal(startFor("CVSS:3.1/AV:A/AC:L", null).id, "start:adjacent");
    assert.equal(startFor("CVSS:3.1/AV:P/AC:L", null).id, "start:physical");
  });
  it("marks the entry as unknown when neither vector nor exposure is recorded", () => {
    const start = startFor(null, null);
    assert.equal(start.known, false);
    assert.equal(start.vectorKnown, false);
  });
  it("keeps the exposure-based start but flags the missing vector", () => {
    const start = startFor(null, { exposure: "internet_facing" });
    assert.equal(start.id, "start:internet");
    assert.equal(start.vectorKnown, false);
  });
});

describe("objectivesFor", () => {
  it("lists only impacted properties", () => {
    assert.deepEqual(objectivesFor(V3), ["objective:confidentiality", "objective:availability"]);
  });
  it("reads CVSS v4 and v2 metric names", () => {
    assert.deepEqual(objectivesFor("CVSS:4.0/AV:N/VC:N/VI:H/VA:N"), ["objective:integrity"]);
    assert.deepEqual(objectivesFor("AV:N/AC:L/Au:N/C:P/I:P/A:N"), ["objective:confidentiality", "objective:integrity"]);
  });
  it("returns null (unknown) without a vector or without impact metrics, and [] for an explicit no-impact vector", () => {
    assert.equal(objectivesFor(null), null);
    assert.equal(objectivesFor("CVSS:3.1/AV:N/AC:L"), null);
    assert.deepEqual(objectivesFor("CVSS:3.1/AV:N/C:N/I:N/A:N"), []);
  });
});

describe("statusKind", () => {
  it("maps statuses to line styles", () => {
    assert.equal(statusKind("confirmed"), "confirmed");
    assert.equal(statusKind("open"), "detected");
    assert.equal(statusKind("in_progress"), "detected");
    assert.equal(statusKind("accepted_risk"), "detected");
    assert.equal(statusKind("resolved"), "blocked");
  });
});

describe("buildAttackGraph", () => {
  it("draws start, weakness, asset and objectives for one finding", () => {
    const g = buildAttackGraph([finding({ id: "f1", status: "confirmed" })], { a1: { exposure: "internet_facing", criticality: "high" } });
    const kinds = g.nodes.map((n) => n.kind).sort();
    assert.deepEqual(kinds, ["asset", "objective", "objective", "start", "weakness"]);
    assert.equal(g.edges.length, 4);
    assert.ok(g.edges.every((e) => e.kind === "confirmed"));
    assert.equal(g.nodes.find((n) => n.kind === "asset")?.sub, "web application · high criticality");
    assert.deepEqual(g.counts, { confirmed: 1, detected: 0, theoretical: 0, blocked: 0 });
  });

  it("never links one finding to another", () => {
    const g = buildAttackGraph([finding({ id: "f1" }), finding({ id: "f2" })], {});
    assert.ok(g.edges.every((e) => !(e.from.startsWith("weakness:") && e.to.startsWith("weakness:"))));
  });

  it("shares start, asset and objective nodes and keeps the strongest line", () => {
    const g = buildAttackGraph([finding({ id: "f1", status: "open" }), finding({ id: "f2", status: "confirmed" })], { a1: { exposure: "internal" } });
    assert.equal(g.nodes.filter((n) => n.kind === "start").length, 1);
    assert.equal(g.nodes.filter((n) => n.kind === "asset").length, 1);
    assert.equal(g.edges.find((e) => e.id === "asset:a1>objective:confidentiality")?.kind, "confirmed");
    assert.equal(g.edges.find((e) => e.id === "start:internal>weakness:f1")?.kind, "detected");
  });

  it("uses theoretical lines and unknown nodes when the vector is missing", () => {
    const g = buildAttackGraph([finding({ id: "f1", status: "confirmed", cvss_vector: null })], {});
    const start = g.nodes.find((n) => n.kind === "start");
    const objective = g.nodes.find((n) => n.kind === "objective");
    assert.equal(start?.known, false);
    assert.equal(objective?.label, "Impact not recorded");
    assert.equal(g.edges.find((e) => e.to === "weakness:f1")?.kind, "theoretical");
    assert.equal(g.edges.find((e) => e.from === "weakness:f1")?.kind, "confirmed");
    assert.equal(g.edges.find((e) => e.to === "objective:unknown")?.kind, "theoretical");
    assert.equal(g.counts.theoretical, 1);
  });

  it("marks resolved findings as blocked and leaves false positives out", () => {
    const g = buildAttackGraph([finding({ id: "f1", status: "resolved" }), finding({ id: "f2", status: "false_positive" })], {});
    assert.equal(g.drawn, 1);
    assert.ok(g.edges.every((e) => e.kind === "blocked"));
    assert.ok(!g.nodes.some((n) => n.findingId === "f2"));
  });

  it("limits the drawing to the most severe active findings and reports the rest", () => {
    const list = [
      finding({ id: "low", severity: "low" }), finding({ id: "crit", severity: "critical" }),
      finding({ id: "done", severity: "critical", status: "resolved" }), finding({ id: "med", severity: "medium" }),
    ];
    const g = buildAttackGraph(list, {}, 2);
    assert.deepEqual(g.nodes.filter((n) => n.kind === "weakness").map((n) => n.findingId).sort(), ["crit", "med"]);
    assert.equal(g.omitted, 2);
  });

  it("keeps nodes of one column apart and inside the canvas", () => {
    const list = Array.from({ length: 6 }, (_, i) => finding({
      id: `f${i}`, asset_id: `a${i % 3}`, asset: { name: `host-${i % 3}`, asset_type: "host" }, cvss_vector: i % 2 ? V3 : "CVSS:3.1/AV:L/C:N/I:H/A:N",
    }));
    const g = buildAttackGraph(list, {});
    for (const kind of ["start", "weakness", "asset", "objective"] as const) {
      const ys = g.nodes.filter((n) => n.kind === kind).map((n) => n.y).sort((a, b) => a - b);
      for (let i = 1; i < ys.length; i += 1) assert.ok(ys[i] - ys[i - 1] >= 54, `${kind} nodes overlap`);
      assert.ok(ys.every((y) => y > 0 && y < g.height));
    }
  });

  it("returns an empty graph for no findings", () => {
    const g = buildAttackGraph([], {});
    assert.equal(g.nodes.length, 0);
    assert.equal(g.drawn, 0);
  });
});

describe("wrapLabel and edgePath", () => {
  it("wraps to two lines and ends overflow with an ellipsis", () => {
    assert.deepEqual(wrapLabel("Missing header"), ["Missing header"]);
    const lines = wrapLabel("Cross Site Scripting (Reflected) in the search parameter of the customer portal", 24, 2);
    assert.equal(lines.length, 2);
    assert.ok(lines[1].endsWith("…"));
    assert.ok(lines.every((line) => line.length <= 24));
  });
  it("cuts a single very long word", () => {
    assert.ok(wrapLabel("x".repeat(60), 24, 2)[0].length <= 24);
  });
  it("draws a horizontal-ended curve", () => {
    assert.equal(edgePath({ x: 0, y: 10 }, { x: 100, y: 50 }), "M 0 10 C 50 10, 50 50, 100 50");
  });
});
