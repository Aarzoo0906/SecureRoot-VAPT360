import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  DEFAULT_FINDING_FILTERS, checkCwe, findingListParams, findingsHash, hasActiveFilters, parseFindingFilters, serialiseFindingFilters,
} from "./findingFilters.ts";

describe("checkCwe", () => {
  it("accepts and normalises CWE ids", () => {
    assert.deepEqual(checkCwe("CWE-79"), { ok: true, value: "CWE-79" });
    assert.deepEqual(checkCwe(" cwe-89 "), { ok: true, value: "CWE-89" });
    assert.deepEqual(checkCwe("79"), { ok: true, value: "CWE-79" });
    assert.deepEqual(checkCwe("CWE-079"), { ok: true, value: "CWE-79" });
    assert.deepEqual(checkCwe(""), { ok: true, value: "" });
    assert.deepEqual(checkCwe("   "), { ok: true, value: "" });
  });

  it("rejects anything the backend would refuse with 422", () => {
    for (const bad of ["CWE-", "CWE79", "CWE-7a", "CWE-1234567", "XSS", "CWE-79;drop", "CVE-2021-44228", "-79"]) {
      const result = checkCwe(bad);
      assert.equal(result.ok, false, bad);
      if (!result.ok) assert.match(result.message, /CWE-79/);
    }
  });
});

describe("parseFindingFilters", () => {
  it("returns defaults for an empty or missing query", () => {
    assert.deepEqual(parseFindingFilters(""), DEFAULT_FINDING_FILTERS);
    assert.deepEqual(parseFindingFilters(undefined), DEFAULT_FINDING_FILTERS);
    assert.deepEqual(parseFindingFilters(null), DEFAULT_FINDING_FILTERS);
  });

  it("reads every supported key, with or without a leading ?", () => {
    const q = "severity=high&status=open&module=web&cwe_id=CWE-79&scanner=zap-baseline&search=sql%20injection&sort=severity&order=asc";
    const expected = { severity: "high", status: "open", module: "web", cwe_id: "CWE-79", scanner: "zap-baseline",
      search: "sql injection", sort: "severity", order: "asc" };
    assert.deepEqual(parseFindingFilters(q), expected);
    assert.deepEqual(parseFindingFilters(`?${q}`), expected);
  });

  it("drops unknown or malformed values instead of sending them", () => {
    const f = parseFindingFilters("severity=urgent&status=OPEN&module=public_cloud&cwe_id=79x&scanner=burp&sort=id&order=up&evil=%3Cscript%3E");
    assert.deepEqual(f, DEFAULT_FINDING_FILTERS);
  });

  it("normalises a lower-case CWE and caps the search length", () => {
    const f = parseFindingFilters(`cwe_id=cwe-22&search=${"a".repeat(150)}`);
    assert.equal(f.cwe_id, "CWE-22");
    assert.equal(f.search.length, 100);
  });
});

describe("serialiseFindingFilters", () => {
  it("omits defaults and keeps a stable key order", () => {
    assert.equal(serialiseFindingFilters(DEFAULT_FINDING_FILTERS), "");
    assert.equal(serialiseFindingFilters({ ...DEFAULT_FINDING_FILTERS, cwe_id: "CWE-79", severity: "critical" }), "severity=critical&cwe_id=CWE-79");
    assert.equal(serialiseFindingFilters({ ...DEFAULT_FINDING_FILTERS, sort: "title", order: "asc" }), "sort=title&order=asc");
  });

  it("round-trips through parse", () => {
    const f = { ...DEFAULT_FINDING_FILTERS, status: "false_positive" as const, module: "network" as const, search: "a&b=c d" };
    assert.deepEqual(parseFindingFilters(serialiseFindingFilters(f)), f);
  });
});

describe("findingsHash", () => {
  it("builds dashboard deep links", () => {
    assert.equal(findingsHash({}), "#/vulnerabilities");
    assert.equal(findingsHash({ severity: "critical", status: "open" }), "#/vulnerabilities?severity=critical&status=open");
  });

  it("never emits invalid values", () => {
    assert.equal(findingsHash({ cwe_id: "not-a-cwe" }), "#/vulnerabilities");
  });
});

describe("findingListParams / hasActiveFilters", () => {
  it("maps filters to GET /findings parameters", () => {
    assert.deepEqual(findingListParams({ ...DEFAULT_FINDING_FILTERS, severity: "low", module: "api", cwe_id: "CWE-1" }, 25, 50), {
      severity: ["low"], status: undefined, module: "api", cwe_id: "CWE-1", scanner: undefined, search: undefined,
      sort: "last_seen_at", order: "desc", limit: 25, offset: 50,
    });
  });

  it("treats sort and order as non-filters", () => {
    assert.equal(hasActiveFilters(DEFAULT_FINDING_FILTERS), false);
    assert.equal(hasActiveFilters({ ...DEFAULT_FINDING_FILTERS, sort: "title" }), false);
    assert.equal(hasActiveFilters({ ...DEFAULT_FINDING_FILTERS, module: "mobile" }), true);
    assert.equal(hasActiveFilters({ ...DEFAULT_FINDING_FILTERS, cwe_id: "CWE-79" }), true);
  });
});
