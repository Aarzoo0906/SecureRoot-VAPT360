import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ApiError } from "../services/api.ts";
import {
  DUPLICATE_NAME, DUPLICATE_SLUG, EMPTY_ORGANIZATION_FILTERS, filterOrganizations, hasOrganizationFilters, inviteErrorFields,
  inviteResultView, NO_EMAIL_SENT, organizationActivity, organizationCountSummary, organizationCreateBody, organizationCreateFieldErrors,
  sortOrgInvitations, statusChangeCopy, suggestSlug, validateInviteDraft, validateOrganizationDraft,
} from "./platformOrganizations.ts";

const ORGS = [
  { name: "Beta Labs", slug: "beta", status: "suspended", contact_email: "ops@beta.test" },
  { name: "Acme Security", slug: "acme", status: "active", contact_email: null },
  { name: "Gamma", slug: "gamma-co", status: "active", contact_email: "hello@gamma.test" },
];

describe("search and status filter", () => {
  it("sorts by name and matches name, slug or contact e-mail case-insensitively", () => {
    assert.deepEqual(filterOrganizations(ORGS, EMPTY_ORGANIZATION_FILTERS).map((o) => o.slug), ["acme", "beta", "gamma-co"]);
    assert.deepEqual(filterOrganizations(ORGS, { search: "ACME", status: "" }).map((o) => o.slug), ["acme"]);
    assert.deepEqual(filterOrganizations(ORGS, { search: "gamma-", status: "" }).map((o) => o.slug), ["gamma-co"]);
    assert.deepEqual(filterOrganizations(ORGS, { search: "ops@", status: "" }).map((o) => o.slug), ["beta"]);
    assert.deepEqual(filterOrganizations(ORGS, { search: "  ", status: "" }).length, 3);
  });
  it("filters by status", () => {
    assert.deepEqual(filterOrganizations(ORGS, { search: "", status: "suspended" }).map((o) => o.slug), ["beta"]);
    assert.deepEqual(filterOrganizations(ORGS, { search: "a", status: "active" }).map((o) => o.slug), ["acme", "gamma-co"]);
  });
  it("summarises counts", () => {
    assert.equal(hasOrganizationFilters(EMPTY_ORGANIZATION_FILTERS), false);
    assert.equal(hasOrganizationFilters({ search: "x", status: "" }), true);
    assert.equal(organizationCountSummary(3, 3, false), "3 organisations");
    assert.equal(organizationCountSummary(1, 1, false), "1 organisation");
    assert.equal(organizationCountSummary(1, 3, true), "1 of 3 organisations match");
  });
});

describe("create form", () => {
  const ok = { name: "Delta Corp", slug: "delta-corp", contactEmail: "" };
  it("suggests an identifier from the name", () => {
    assert.equal(suggestSlug("Acme Security Ltd."), "acme-security-ltd");
    assert.equal(suggestSlug("  Été Café  "), "ete-cafe");
  });
  it("accepts a valid draft", () => {
    assert.deepEqual(validateOrganizationDraft(ok, ORGS), {});
  });
  it("requires name and identifier and mirrors the backend slug pattern", () => {
    const e = validateOrganizationDraft({ name: " ", slug: "", contactEmail: "" });
    assert.equal(e.name, "Enter the organisation name.");
    assert.equal(e.slug, "Enter an identifier.");
    for (const bad of ["-acme", "acme-", "Acme_1", "a".repeat(64)]) {
      assert.ok(validateOrganizationDraft({ ...ok, slug: bad }).slug, bad);
    }
    for (const good of ["a", "a1", "acme-2", "a".repeat(63)]) {
      assert.equal(validateOrganizationDraft({ ...ok, slug: good }).slug, undefined, good);
    }
    assert.ok(validateOrganizationDraft({ ...ok, name: "x".repeat(201) }).name);
  });
  it("validates the optional contact e-mail", () => {
    assert.equal(validateOrganizationDraft({ ...ok, contactEmail: "nope" }).contact_email, "Enter a valid e-mail address.");
    assert.equal(validateOrganizationDraft({ ...ok, contactEmail: "a@b.co" }).contact_email, undefined);
  });
  it("flags duplicates already in the list", () => {
    assert.equal(validateOrganizationDraft({ ...ok, slug: "acme" }, ORGS).slug, DUPLICATE_SLUG);
    assert.equal(validateOrganizationDraft({ ...ok, name: "acme security" }, ORGS).name, DUPLICATE_NAME);
  });
  it("builds the request body without an empty contact e-mail", () => {
    assert.deepEqual(organizationCreateBody({ name: " Delta ", slug: "Delta", contactEmail: " " }), { name: "Delta", slug: "delta" });
    assert.deepEqual(organizationCreateBody({ ...ok, contactEmail: "x@y.test" }), { name: "Delta Corp", slug: "delta-corp", contact_email: "x@y.test" });
  });
  it("maps server errors to fields", () => {
    assert.deepEqual(organizationCreateFieldErrors(new ApiError("dup", 409, "An organisation with this slug already exists")), { slug: DUPLICATE_SLUG });
    assert.deepEqual(organizationCreateFieldErrors(new ApiError("bad", 422, null, { slug: "invalid" })), { slug: "invalid" });
    assert.equal(organizationCreateFieldErrors(new ApiError("down", 500)), null);
    assert.equal(organizationCreateFieldErrors(new Error("x")), null);
  });
});

describe("Organisation Admin invitation", () => {
  it("requires an e-mail and limits the optional name", () => {
    assert.equal(validateInviteDraft({ email: "", fullName: "" }).email, "Enter an e-mail address.");
    assert.deepEqual(validateInviteDraft({ email: "a@b.test", fullName: "" }), {});
    assert.ok(validateInviteDraft({ email: "a@b.test", fullName: "x".repeat(151) }).full_name);
  });
  it("puts account/invitation conflicts on the e-mail field and a suspension in a message", () => {
    assert.deepEqual(inviteErrorFields(new ApiError("c", 409, "An account with this email already exists")),
      { fields: { email: "An account with this email already exists" }, message: null });
    assert.deepEqual(inviteErrorFields(new ApiError("c", 409, "An open invitation for this email already exists")).fields,
      { email: "An open invitation for this email already exists" });
    const suspended = inviteErrorFields(new ApiError("c", 409, "The organisation is suspended"));
    assert.deepEqual(suspended.fields, {});
    assert.match(suspended.message ?? "", /suspended/);
    assert.deepEqual(inviteErrorFields(new ApiError("v", 422, null, { email: "bad" })), { fields: { email: "bad" }, message: null });
  });
  it("never claims an e-mail was sent when emailed is false", () => {
    const invitation = { email: "boss@acme.test" };
    const sent = inviteResultView({ emailed: true, dev_invite_url: null, invitation });
    assert.equal(sent.emailed, true);
    assert.match(sent.message, /was sent to boss@acme\.test/);
    const dev = inviteResultView({ emailed: false, dev_invite_url: "http://127.0.0.1:5173/#/accept-invitation?token=x", invitation });
    assert.equal(dev.message, NO_EMAIL_SENT);
    assert.equal(dev.devUrl, "http://127.0.0.1:5173/#/accept-invitation?token=x");
    assert.doesNotMatch(dev.toast.title, /e-?mailed/i);
    const none = inviteResultView({ emailed: false, dev_invite_url: null, invitation });
    assert.equal(none.devUrl, null);
    assert.match(none.message, /no email was sent/);
    for (const v of [dev, none]) assert.doesNotMatch(v.message, /was sent to/);
  });
});

describe("status change", () => {
  it("explains that suspension blocks sign-in", () => {
    const c = statusChangeCopy({ name: "Acme", status: "active" });
    assert.equal(c.next, "suspended");
    assert.equal(c.tone, "danger");
    assert.match(c.body, /block sign-in/);
    const a = statusChangeCopy({ name: "Acme", status: "suspended" });
    assert.equal(a.next, "active");
    assert.equal(a.confirmLabel, "Activate");
  });
});

describe("per-organisation activity and invitations", () => {
  const ORG = "11111111-1111-4111-8111-111111111111";
  const ev = (id: string, at: string, metadata: Record<string, unknown>) => ({ id, occurred_at: at, metadata });
  it("keeps only events whose metadata names the organisation, newest first", () => {
    const rows = organizationActivity([
      ev("1", "2026-11-20T10:00:00Z", { organization_id: ORG }),
      ev("2", "2026-11-21T10:00:00Z", { organization_id: "other" }),
      ev("3", "2026-11-22T10:00:00Z", { target_organization_id: ORG }),
      ev("4", "2026-11-23T10:00:00Z", {}),
    ], ORG);
    assert.deepEqual(rows.map((r) => r.id), ["3", "1"]);
    assert.deepEqual(organizationActivity([ev("1", "2026-11-20T10:00:00Z", { organization_id: "" })], ""), []);
  });
  it("lists open invitations first, then newest", () => {
    const rows = sortOrgInvitations([
      { id: "a", status: "expired", created_at: "2026-11-25T00:00:00Z" },
      { id: "b", status: "open", created_at: "2026-11-20T00:00:00Z" },
      { id: "c", status: "open", created_at: "2026-11-24T00:00:00Z" },
    ]);
    assert.deepEqual(rows.map((r) => r.id), ["c", "b", "a"]);
  });
});
