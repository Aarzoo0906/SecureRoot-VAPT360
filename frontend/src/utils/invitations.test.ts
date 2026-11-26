import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ApiError } from "../services/api.ts";
import type { Invitation } from "../services/organization.ts";
import {
  ACCEPTED_REASON, buildPlatformInvitationQuery, EMPTY_INVITATION_FILTERS, expiryText, invitationActions, invitationErrorMessage,
  invitationStatusDisplay, mergeInvitation, platformInvitationsKey, resendConfirmation, resendSuccessMessage, REVOKED_REASON,
  revokeConfirmation, revokeSuccessMessage, sortInvitations, STATUS_FILTER_OPTIONS, SUPERSEDED_REASON, TOO_MANY_RESENDS,
} from "./invitations.ts";

const NOW = Date.parse("2026-11-25T12:00:00Z");
const inv = (over: Partial<Invitation> = {}): Invitation => ({
  id: "11111111-1111-4111-8111-111111111111", organization_id: "22222222-2222-4222-8222-222222222222",
  email: "new@acme.test", role: "analyst", created_at: "2026-11-24T12:00:00Z", expires_at: "2026-11-27T12:00:00Z",
  accepted_at: null, revoked_at: null, status: "open", ...over,
});

describe("invitation status display", () => {
  it("labels open as Pending and keeps the other server states", () => {
    assert.deepEqual(invitationStatusDisplay("open"), { label: "Pending", tone: "primary", expired: false });
    assert.deepEqual(invitationStatusDisplay("accepted"), { label: "Accepted", tone: "success", expired: false });
    assert.deepEqual(invitationStatusDisplay("revoked"), { label: "Revoked", tone: "danger", expired: false });
    assert.deepEqual(invitationStatusDisplay("expired"), { label: "Expired", tone: "warning", expired: true });
  });
  it("gives expired a tone distinct from pending", () => {
    assert.notEqual(invitationStatusDisplay("expired").tone, invitationStatusDisplay("open").tone);
  });
  it("treats an unknown status as not usable", () => {
    assert.equal(invitationStatusDisplay("weird").label, "Expired");
  });
});

describe("invitationActions", () => {
  it("offers resend and revoke for open and expired invitations to the right role", () => {
    for (const status of ["open", "expired"] as const) {
      assert.deepEqual(invitationActions(inv({ status }), "admin", "organization"), { resend: true, revoke: true }, status);
      assert.deepEqual(invitationActions(inv({ status }), "super_admin", "platform"), { resend: true, revoke: true }, status);
    }
  });
  it("offers nothing for accepted or revoked invitations, with a reason", () => {
    assert.deepEqual(invitationActions(inv({ status: "accepted", accepted_at: "2026-11-25T00:00:00Z" }), "admin", "organization"),
      { resend: false, revoke: false, resendBlockedReason: ACCEPTED_REASON });
    assert.deepEqual(invitationActions(inv({ status: "revoked", revoked_at: "2026-11-25T00:00:00Z" }), "super_admin", "platform"),
      { resend: false, revoke: false, resendBlockedReason: REVOKED_REASON });
  });
  it("offers nothing for an expired row that was closed (superseded)", () => {
    const closed = inv({ status: "expired", expires_at: "2026-11-20T00:00:00Z", revoked_at: "2026-11-21T00:00:00Z" });
    assert.deepEqual(invitationActions(closed, "admin", "organization"), { resend: false, revoke: false, resendBlockedReason: SUPERSEDED_REASON });
  });
  it("offers nothing to other roles or the wrong scope", () => {
    const open = inv();
    for (const role of ["analyst", "viewer", "super_admin", null, undefined, "weird"]) {
      assert.deepEqual(invitationActions(open, role, "organization"), { resend: false, revoke: false }, String(role));
    }
    for (const role of ["admin", "analyst", "viewer", null]) {
      assert.deepEqual(invitationActions(open, role, "platform"), { resend: false, revoke: false }, String(role));
    }
    // No reason is leaked to a role that cannot act either.
    assert.equal(invitationActions(inv({ status: "accepted" }), "viewer", "organization").resendBlockedReason, undefined);
  });
});

describe("confirmation and result wording", () => {
  it("resend explains that a new link is sent and the previous one stops working", () => {
    const c = resendConfirmation(inv({ status: "expired" }));
    assert.equal(c.confirmLabel, "Resend");
    assert.match(c.body, /new invitation link/);
    assert.match(c.body, /previous link stops working/);
    assert.match(c.body, /has expired/);
    assert.match(resendConfirmation({ ...inv(), organization_name: "Acme" }).body, /new@acme\.test \(Acme\)/);
  });
  it("revoke is a danger confirmation naming the recipient", () => {
    const c = revokeConfirmation(inv());
    assert.equal(c.tone, "danger");
    assert.match(c.body, /new@acme\.test/);
    assert.match(c.body, /stop working/);
  });
  it("success message distinguishes e-mailed from a development link", () => {
    const emailed = resendSuccessMessage({ invitation: inv(), emailed: true, dev_invite_url: null });
    assert.equal(emailed.kind, "success");
    assert.match(emailed.detail, /e-mailed to new@acme\.test/);
    const dev = resendSuccessMessage({ invitation: inv(), emailed: false, dev_invite_url: "http://x/#/accept-invitation?token=t" });
    assert.match(dev.detail, /Development only/);
    assert.match(dev.detail, /^No e-mail was sent/);
    assert.doesNotMatch(dev.detail, /token/);
    assert.equal(resendSuccessMessage({ invitation: inv(), emailed: false, dev_invite_url: null }).kind, "info");
    assert.equal(revokeSuccessMessage(inv()).title, "Invitation revoked");
  });
});

describe("invitationErrorMessage", () => {
  it("shows the server's 409 detail", () => {
    const err = new ApiError("Conflict", 409, "The invitation was revoked or superseded; send a new invitation instead");
    assert.equal(invitationErrorMessage(err, "resend"), "The invitation was revoked or superseded; send a new invitation instead");
  });
  it("makes clear a failed delivery sent nothing and the previous link still works", () => {
    for (const detail of ["The email could not be delivered; the action was not completed",
                          "Email delivery is not configured (SMTP_HOST); the action was not completed"]) {
      const text = invitationErrorMessage(new ApiError("Conflict", 409, detail), "resend");
      assert.ok(text.startsWith(detail), text);
      assert.match(text, /No invitation was sent/);
      assert.match(text, /previous link still works/);
    }
  });
  it("maps 404, 429 and 403", () => {
    assert.match(invitationErrorMessage(new ApiError("Not found", 404), "resend"), /no longer exists/);
    assert.equal(invitationErrorMessage(new ApiError("Too many", 429, "Too many requests; try again later."), "resend"), TOO_MANY_RESENDS);
    assert.match(invitationErrorMessage(new ApiError("Forbidden", 403), "revoke"), /role cannot/);
  });
  it("falls back to a generic message", () => {
    assert.equal(invitationErrorMessage(new ApiError("", null), "revoke"), "The invitation was not revoked.");
    assert.equal(invitationErrorMessage(new ApiError("Conflict", 409), "resend"), "This invitation can no longer be resent. Send a new invitation instead.");
  });
});

describe("expiryText", () => {
  it("counts down for pending invitations", () => {
    assert.equal(expiryText(inv({ expires_at: "2026-11-27T12:00:00Z" }), NOW), "expires in 2 days");
    assert.equal(expiryText(inv({ expires_at: "2026-11-25T15:00:00Z" }), NOW), "expires in 3 hours");
    assert.equal(expiryText(inv({ expires_at: "2026-11-25T12:01:00Z" }), NOW), "expires in 1 minute");
  });
  it("says how long ago an invitation expired", () => {
    assert.equal(expiryText(inv({ status: "expired", expires_at: "2026-11-24T12:00:00Z" }), NOW), "expired 1 day ago");
    assert.equal(expiryText(inv({ status: "expired", expires_at: "2026-11-25T11:59:40Z" }), NOW), "expired less than a minute ago");
  });
  it("is null for accepted, revoked or unreadable dates", () => {
    assert.equal(expiryText(inv({ status: "accepted" }), NOW), null);
    assert.equal(expiryText(inv({ status: "revoked" }), NOW), null);
    assert.equal(expiryText(inv({ expires_at: "nope" }), NOW), null);
  });
});

describe("list helpers", () => {
  it("sorts newest first without mutating", () => {
    const rows = [inv({ id: "a", created_at: "2026-11-20T00:00:00Z" }), inv({ id: "b", created_at: "2026-11-24T00:00:00Z" })];
    assert.deepEqual(sortInvitations(rows).map((r) => r.id), ["b", "a"]);
    assert.equal(rows[0].id, "a");
  });
  it("merges the server's record and keeps platform-only fields", () => {
    const rows = [{ ...inv({ status: "expired" }), organization_name: "Acme", organization_slug: "acme", invited_by_email: "op@x.test" }];
    const merged = mergeInvitation(rows, inv({ status: "open", expires_at: "2026-11-28T12:00:00Z" }));
    assert.equal(merged[0].status, "open");
    assert.equal(merged[0].organization_name, "Acme");
    assert.equal(merged[0].expires_at, "2026-11-28T12:00:00Z");
  });
  it("builds the platform query and drops unknown values", () => {
    assert.deepEqual(buildPlatformInvitationQuery(EMPTY_INVITATION_FILTERS), {});
    const org = "22222222-2222-4222-8222-222222222222";
    assert.deepEqual(buildPlatformInvitationQuery({ organizationId: org, status: "expired" }), { organization_id: org, status: "expired" });
    assert.deepEqual(buildPlatformInvitationQuery({ organizationId: "../x", status: "weird" as never }), {});
    assert.notEqual(platformInvitationsKey({}), platformInvitationsKey({ status: "open" }));
  });
  it("offers every status as a filter, labelled as displayed", () => {
    assert.deepEqual(STATUS_FILTER_OPTIONS.map((o) => o.label), ["Pending", "Expired", "Accepted", "Revoked"]);
  });
});
