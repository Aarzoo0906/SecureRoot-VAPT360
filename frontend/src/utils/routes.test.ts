import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildHash, parseHash, sameRoute } from "./routes.ts";

const PAGES = new Set(["home", "login", "dashboard", "clients", "projects", "assets", "vulnerabilities", "scan-center"]);
const isPage = (v: string) => PAGES.has(v);
const ID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";

describe("parseHash", () => {
  it("defaults to the public landing page", () => {
    for (const hash of ["", "#", "#/", "#//", "#/nope", "#/nope/123"]) {
      assert.deepEqual(parseHash(hash, isPage), { page: "home" }, hash);
    }
  });

  it("parses list, detail and section routes", () => {
    assert.deepEqual(parseHash("#/clients", isPage), { page: "clients" });
    assert.deepEqual(parseHash("#/clients/", isPage), { page: "clients" });
    assert.deepEqual(parseHash(`#/clients/${ID}`, isPage), { page: "clients", id: ID });
    assert.deepEqual(parseHash(`#/projects/${ID}/assets`, isPage), { page: "projects", id: ID, section: "assets" });
    assert.deepEqual(parseHash(`#/vulnerabilities/${ID}`, isPage), { page: "vulnerabilities", id: ID });
  });

  it("keeps the Day 2 forms working", () => {
    assert.deepEqual(parseHash("#/dashboard", isPage), { page: "dashboard" });
    assert.deepEqual(parseHash("#/login", isPage), { page: "login" });
    assert.deepEqual(parseHash("#scan-center", isPage), { page: "scan-center" });
    assert.deepEqual(parseHash("#/vulnerabilities", isPage), { page: "vulnerabilities" });
  });

  it("rejects unsafe or oversized ids but keeps the page", () => {
    assert.deepEqual(parseHash("#/clients/<script>", isPage), { page: "clients" });
    assert.deepEqual(parseHash("#/clients/..%2F..", isPage), { page: "clients" });
    assert.deepEqual(parseHash("#/clients/a b", isPage), { page: "clients" });
    assert.deepEqual(parseHash(`#/clients/${"x".repeat(101)}`, isPage), { page: "clients" });
    assert.deepEqual(parseHash("#/clients/%E0%A4%A", isPage), { page: "clients" }); // malformed escape
  });

  it("ignores an unsafe section and extra segments", () => {
    assert.deepEqual(parseHash(`#/projects/${ID}/a%20b`, isPage), { page: "projects", id: ID });
    assert.deepEqual(parseHash(`#/projects/${ID}/assets/extra/more`, isPage), { page: "projects", id: ID, section: "assets" });
  });
});

describe("buildHash", () => {
  it("round-trips with parseHash", () => {
    for (const route of [
      { page: "dashboard" as const },
      { page: "clients" as const, id: ID },
      { page: "projects" as const, id: ID, section: "assets" },
    ]) {
      assert.deepEqual(parseHash(buildHash(route), isPage), route);
    }
  });

  it("emits the bare #/ for the landing page", () => {
    assert.equal(buildHash({ page: "home" }), "#/");
    assert.deepEqual(parseHash(buildHash({ page: "home" }), isPage), { page: "home" });
  });

  it("never emits a section without an id", () => {
    assert.equal(buildHash({ page: "projects", section: "assets" }), "#/projects");
  });

  it("encodes segments", () => {
    assert.equal(buildHash({ page: "clients", id: "a/b" }), "#/clients/a%2Fb");
  });
});

describe("sameRoute", () => {
  it("compares page, id and section", () => {
    assert.ok(sameRoute({ page: "clients" }, { page: "clients" }));
    assert.ok(sameRoute({ page: "clients", id: ID }, { page: "clients", id: ID }));
    assert.ok(!sameRoute({ page: "clients", id: ID }, { page: "clients" }));
    assert.ok(!sameRoute({ page: "projects", id: ID, section: "assets" }, { page: "projects", id: ID }));
  });
});

describe("filter queries (QUERY_PAGES)", () => {
  it("keeps the raw query on the findings page, with or without an id", () => {
    assert.deepEqual(parseHash("#/vulnerabilities?severity=high&cwe_id=CWE-79", isPage),
      { page: "vulnerabilities", query: "severity=high&cwe_id=CWE-79" });
    assert.deepEqual(parseHash(`#/vulnerabilities/${ID}?status=open`, isPage), { page: "vulnerabilities", id: ID, query: "status=open" });
    assert.deepEqual(parseHash("#/vulnerabilities/bad%20id?status=open", isPage), { page: "vulnerabilities", query: "status=open" });
    assert.deepEqual(parseHash("#/vulnerabilities?", isPage), { page: "vulnerabilities" });
  });

  it("ignores queries on other pages and over-long queries", () => {
    assert.deepEqual(parseHash("#/clients?severity=high", isPage), { page: "clients" });
    assert.deepEqual(parseHash(`#/vulnerabilities?search=${"a".repeat(1200)}`, isPage), { page: "vulnerabilities" });
  });

  it("builds and round-trips the query, and compares it in sameRoute", () => {
    const route = { page: "vulnerabilities" as const, id: ID, query: "module=web" };
    assert.equal(buildHash(route), `#/vulnerabilities/${ID}?module=web`);
    assert.deepEqual(parseHash(buildHash(route), isPage), route);
    assert.equal(buildHash({ page: "clients", query: "x=1" }), "#/clients");
    assert.ok(!sameRoute({ page: "vulnerabilities", query: "a=1" }, { page: "vulnerabilities" }));
    assert.ok(sameRoute({ page: "vulnerabilities", query: "a=1" }, { page: "vulnerabilities", query: "a=1" }));
  });
});

describe("platform console routes (2026-11-26)", () => {
  const platform = new Set(["home", "platform-overview", "platform-organizations", "platform-audit"]);
  const isPlatformPage = (v: string) => platform.has(v);
  it("routes the platform audit page and an organisation's detail", () => {
    assert.deepEqual(parseHash("#/platform-audit", isPlatformPage), { page: "platform-audit" });
    assert.deepEqual(parseHash(`#/platform-organizations/${ID}`, isPlatformPage), { page: "platform-organizations", id: ID });
    assert.equal(buildHash({ page: "platform-organizations", id: ID }), `#/platform-organizations/${ID}`);
    assert.equal(buildHash({ page: "platform-audit" }), "#/platform-audit");
  });
  it("drops an unsafe organisation id but keeps the page", () => {
    assert.deepEqual(parseHash("#/platform-organizations/<x>", isPlatformPage), { page: "platform-organizations" });
  });
});
