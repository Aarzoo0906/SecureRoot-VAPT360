import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ApiError } from "../services/api.ts";
import {
  adminErrorMessage, canRevokeInvitation, cleanEventType, emailError, INVITATION_BADGE, invitationBadge, metadataRows, slugError, suggestSlug,
} from "./organization.ts";

describe("invitation status badges", () => {
  it("maps every server status to a text badge", () => {
    assert.deepEqual(INVITATION_BADGE, { open: "Pending", accepted: "Accepted", revoked: "Revoked", expired: "Expired" });
    assert.equal(invitationBadge("open"), "Pending");
    assert.equal(invitationBadge("accepted"), "Accepted");
  });
  it("shows an unknown status as not usable rather than pending", () => {
    assert.equal(invitationBadge("weird"), "Expired");
  });
  it("only open invitations can be revoked", () => {
    assert.ok(canRevokeInvitation("open"));
    for (const s of ["accepted", "revoked", "expired"]) assert.ok(!canRevokeInvitation(s), s);
  });
});

describe("admin form rules", () => {
  it("validates e-mail addresses loosely (the server decides)", () => {
    assert.equal(emailError("a@example.com"), null);
    assert.ok(emailError(""));
    assert.ok(emailError("no-at-sign"));
    assert.ok(emailError(`${"x".repeat(250)}@example.com`));
  });
  it("mirrors the organisation slug rule", () => {
    assert.equal(slugError("acme-security"), null);
    assert.equal(slugError("a"), null);
    for (const bad of ["", "-acme", "acme-", "Acme", "acme_sec", "x".repeat(64)]) assert.ok(slugError(bad), bad);
  });
  it("suggests a valid slug from a name", () => {
    assert.equal(suggestSlug("Acme Security Ltd."), "acme-security-ltd");
    assert.equal(suggestSlug("  --Ünïcode & Co--  "), "unicode-co");
    assert.equal(slugError(suggestSlug("x".repeat(100) + " y")), null);
  });
  it("explains conflicts and permission errors", () => {
    assert.equal(adminErrorMessage(new ApiError("x", 409, "You cannot change your own role")), "You cannot change your own role");
    assert.match(adminErrorMessage(new ApiError("x", 403, "Forbidden")), /role cannot/);
    assert.match(adminErrorMessage(new ApiError("x", 404, null)), /no longer exists/);
  });
});

describe("audit metadata display", () => {
  it("flattens nested values into key/value rows", () => {
    assert.deepEqual(metadataRows({ role: "analyst", change: { from: "viewer", to: "analyst" }, count: 3 }), [
      { key: "role", value: "analyst" },
      { key: "change.from", value: "viewer" },
      { key: "change.to", value: "analyst" },
      { key: "count", value: "3" },
    ]);
  });
  it("masks values under secret-looking keys at any depth", () => {
    const rows = metadataRows({ password: "hunter2", nested: { api_key: "k", refresh_token: "t", ok: true }, Authorization: "Bearer x" });
    assert.deepEqual(rows, [
      { key: "password", value: "[hidden]" },
      { key: "nested.api_key", value: "[hidden]" },
      { key: "nested.refresh_token", value: "[hidden]" },
      { key: "nested.ok", value: "true" },
      { key: "Authorization", value: "[hidden]" },
    ]);
    assert.ok(!JSON.stringify(rows).includes("hunter2"));
  });
  it("never dumps raw JSON and shortens long values", () => {
    const rows = metadataRows({ list: [1, "a", { deep: 1 }], long: "y".repeat(500), empty: {}, none: null });
    assert.equal(rows.find((r) => r.key === "list")?.value, "1, a, [object]");
    assert.equal(rows.find((r) => r.key === "long")?.value.length, 200);
    assert.equal(rows.find((r) => r.key === "empty")?.value, "—");
    assert.equal(rows.find((r) => r.key === "none")?.value, "—");
    assert.deepEqual(metadataRows(null), []);
  });
  it("caps the number of rows", () => {
    const big = Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`k${i}`, i]));
    assert.equal(metadataRows(big).length, 30);
  });
  it("accepts only event-type-shaped filters", () => {
    assert.equal(cleanEventType(" user.login "), "user.login");
    assert.equal(cleanEventType("a b"), "");
    assert.equal(cleanEventType("<x>"), "");
  });
});
