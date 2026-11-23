import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildHash, parseHash, PUBLIC_PAGES, sameRoute, TOKEN_PAGES, tokenFromHash } from "./routes.ts";

const isPage = (v: string) => PUBLIC_PAGES.has(v) || v === "dashboard" || v === "clients";
const TOKEN = "Zx9_-abcDEF0123456789ghijkLMNOP"; // URL-safe, 31 chars

describe("public account routes", () => {
  it("are public pages", () => {
    for (const p of ["forgot-password", "reset-password", "accept-invitation"]) {
      assert.ok(PUBLIC_PAGES.has(p), p);
      assert.deepEqual(parseHash(`#/${p}`, isPage), { page: p });
    }
    assert.ok(TOKEN_PAGES.has("reset-password") && TOKEN_PAGES.has("accept-invitation") && !TOKEN_PAGES.has("forgot-password"));
  });

  it("extract the token from the hash query", () => {
    assert.deepEqual(parseHash(`#/reset-password?token=${TOKEN}`, isPage), { page: "reset-password", token: TOKEN });
    assert.deepEqual(parseHash(`#/accept-invitation?token=${TOKEN}`, isPage), { page: "accept-invitation", token: TOKEN });
    assert.deepEqual(parseHash(`#/accept-invitation/?token=${TOKEN}&x=1`, isPage), { page: "accept-invitation", token: TOKEN });
    assert.equal(tokenFromHash(`#/reset-password?other=1&token=${TOKEN}`), TOKEN);
  });

  it("ignore missing, short, oversized or unsafe tokens", () => {
    for (const bad of ["", "short", "x".repeat(201), "<script>alert(1)</script>aaaaaaaaaaaaaa", "has space aaaaaaaaaaaaaaaaaa", "%E0%A4%A"]) {
      assert.deepEqual(parseHash(`#/reset-password?token=${bad}`, isPage), { page: "reset-password" }, bad);
    }
    assert.equal(tokenFromHash("#/reset-password"), null);
    assert.equal(tokenFromHash("#/reset-password?token="), null);
  });

  it("never attach a token to other pages, and ignore ids on token pages", () => {
    assert.deepEqual(parseHash(`#/login?token=${TOKEN}`, isPage), { page: "login" });
    assert.deepEqual(parseHash(`#/clients?token=${TOKEN}`, isPage), { page: "clients" });
    assert.deepEqual(parseHash(`#/reset-password/abc?token=${TOKEN}`, isPage), { page: "reset-password", token: TOKEN });
  });

  it("keep ordinary routes unaffected by a query", () => {
    assert.deepEqual(parseHash("#/clients/abc?x=1", isPage), { page: "clients", id: "abc" });
  });

  it("build hashes with and without the token (dropping it is a plain page hash)", () => {
    assert.equal(buildHash({ page: "reset-password", token: TOKEN }), `#/reset-password?token=${TOKEN}`);
    assert.equal(buildHash({ page: "reset-password" }), "#/reset-password");
    assert.equal(buildHash({ page: "accept-invitation", token: "bad token" }), "#/accept-invitation");
    assert.equal(buildHash({ page: "forgot-password" }), "#/forgot-password");
    assert.deepEqual(parseHash(buildHash({ page: "accept-invitation", token: TOKEN }), isPage), { page: "accept-invitation", token: TOKEN });
  });

  it("treat a dropped token as a route change", () => {
    assert.ok(!sameRoute({ page: "reset-password", token: TOKEN }, { page: "reset-password" }));
    assert.ok(sameRoute({ page: "reset-password", token: TOKEN }, { page: "reset-password", token: TOKEN }));
  });
});
