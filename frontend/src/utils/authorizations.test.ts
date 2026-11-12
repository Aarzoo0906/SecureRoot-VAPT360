import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  EMPTY_AUTHORIZATION_FORM, approveBlockers, authorizationErrorMessage, effectiveStatusLabel, formFromAuthorization, isoToLocalDateTime,
  localDateTimeToIso, parseLocalDateTime, snapshotDiff, toAuthorizationCreateBody, toAuthorizationUpdateBody, validateAuthorizationForm,
} from "./authorizations.ts";

const base = { id: "a", project_id: "p", reference: "SOW-1", authorized_party: "Acme", authorized_by_name: "J. Doe", valid_from: "2026-11-01T04:30:00Z",
  valid_until: "2026-12-01T04:30:00Z", document_reference: null, status: "active" as const, effective_status: "active" as const, created_by_id: null,
  revoked_at: null, revoked_by_id: null, revoke_reason: null, current_approval_id: null, current_approval_version: null, created_at: "", updated_at: "" };

describe("status labels", () => {
  it("covers all five effective statuses", () => {
    assert.deepEqual(Object.keys(effectiveStatusLabel), ["draft", "pending", "active", "expired", "revoked"]);
  });
});

describe("datetime conversion", () => {
  it("interprets datetime-local as local wall-clock time and emits a Z instant", () => {
    const iso = localDateTimeToIso("2026-11-12T09:30");
    assert.ok(iso && iso.endsWith("Z"));
    const local = new Date(2026, 10, 12, 9, 30);
    assert.equal(new Date(iso!).getTime(), local.getTime());        // same instant as the local time the user meant
    const offsetMin = local.getTimezoneOffset();
    const expectedUtcHour = (9 * 60 + 30 + offsetMin) / 60;
    assert.equal(new Date(iso!).getUTCHours() + new Date(iso!).getUTCMinutes() / 60, ((expectedUtcHour % 24) + 24) % 24);
  });
  it("round-trips API instants back to the same local wall-clock value", () => {
    for (const v of ["2026-11-12T09:30", "2026-01-01T00:00", "2026-06-30T23:59"]) {
      assert.equal(isoToLocalDateTime(localDateTimeToIso(v)!), v);
    }
    assert.equal(isoToLocalDateTime(null), ""); assert.equal(isoToLocalDateTime("garbage"), "");
  });
  it("rejects malformed and impossible values", () => {
    for (const bad of ["", "2026-11-12", "2026-13-01T10:00", "2026-02-30T10:00", "2026-11-12T25:00", "12/11/2026 10:00", "2026-11-12T10:00Z"]) {
      assert.equal(parseLocalDateTime(bad), null, bad); assert.equal(localDateTimeToIso(bad), null, bad);
    }
    assert.ok(parseLocalDateTime("2026-11-12T10:00:30"));
  });
});

describe("validation", () => {
  it("requires the text fields and both datetimes", () => {
    const e = validateAuthorizationForm(EMPTY_AUTHORIZATION_FORM);
    assert.ok(e.reference && e.authorized_party && e.authorized_by_name && e.valid_from && e.valid_until);
  });
  it("rejects an end before the start, accepts equal and later", () => {
    const ok = { ...EMPTY_AUTHORIZATION_FORM, reference: "r", authorized_party: "p", authorized_by_name: "n" };
    assert.equal(validateAuthorizationForm({ ...ok, valid_from: "2026-11-12T10:00", valid_until: "2026-11-12T09:59" }).valid_until, "Validity end must be on or after the validity start.");
    assert.deepEqual(validateAuthorizationForm({ ...ok, valid_from: "2026-11-12T10:00", valid_until: "2026-11-12T10:00" }), {});
    assert.deepEqual(validateAuthorizationForm({ ...ok, valid_from: "2026-11-12T10:00", valid_until: "2027-01-01T00:00" }), {});
    assert.ok(validateAuthorizationForm({ ...ok, valid_from: "nope", valid_until: "2027-01-01T00:00" }).valid_from);
  });
  it("enforces lengths", () => {
    const e = validateAuthorizationForm({ ...EMPTY_AUTHORIZATION_FORM, reference: "x".repeat(101), authorized_party: "p", authorized_by_name: "n", document_reference: "d".repeat(501), valid_from: "2026-11-12T10:00", valid_until: "2026-11-13T10:00" });
    assert.ok(e.reference && e.document_reference);
  });
});

describe("bodies", () => {
  it("create body carries aware ISO datetimes and omits an empty document reference", () => {
    const b = toAuthorizationCreateBody({ ...EMPTY_AUTHORIZATION_FORM, reference: " SOW-1 ", authorized_party: "Acme", authorized_by_name: "J. Doe", valid_from: "2026-11-12T10:00", valid_until: "2026-12-12T10:00", status: "active" });
    assert.equal(b.reference, "SOW-1"); assert.ok(b.valid_from.endsWith("Z") && b.valid_until.endsWith("Z")); assert.equal(b.status, "active");
    assert.ok(!("document_reference" in b));
  });
  it("formFromAuthorization shows local times; update body is an instant-aware diff", () => {
    const form = formFromAuthorization(base);
    assert.equal(form.valid_from, isoToLocalDateTime(base.valid_from));
    assert.deepEqual(toAuthorizationUpdateBody(base, form), {});                       // nothing changed, nothing sent
    const changed = toAuthorizationUpdateBody(base, { ...form, authorized_party: "Acme Ltd", document_reference: "contracts/1.pdf", valid_until: "2027-01-01T00:00", status: "draft" });
    assert.equal(changed.authorized_party, "Acme Ltd"); assert.equal(changed.document_reference, "contracts/1.pdf");
    assert.equal(new Date(changed.valid_until!).getTime(), new Date(2027, 0, 1).getTime()); assert.equal(changed.status, "draft");
    assert.ok(!("reference" in changed) && !("valid_from" in changed));
  });
});

describe("presentation helpers", () => {
  it("approveBlockers mirrors the backend's refusals", () => {
    assert.deepEqual(approveBlockers(base, 0), ["The scope has no entries."]);
    assert.deepEqual(approveBlockers({ ...base, status: "draft", effective_status: "draft" }, 1), ["The authorization is a draft; set it to active first."]);
    assert.deepEqual(approveBlockers({ ...base, effective_status: "expired" }, 1), ["The validity window has ended."]);
    assert.ok(approveBlockers({ ...base, current_approval_id: "x", current_approval_version: 2 }, 1)[0].includes("v2"));
    assert.deepEqual(approveBlockers({ ...base, status: "revoked", effective_status: "revoked" }, 1), ["The authorization is revoked."]);
    assert.deepEqual(approveBlockers(base, 2), []);
  });
  it("snapshotDiff reports added/removed/changed assets", () => {
    const approval = { entries_snapshot: [{ asset_id: "1", decision: "included" }, { asset_id: "2", decision: "excluded" }] } as never;
    const d = snapshotDiff(approval, [{ asset_id: "1", decision: "excluded" }, { asset_id: "3", decision: "included" }]);
    assert.deepEqual(d, { added: ["3"], removed: ["2"], changed: ["1"], unchanged: false });
    assert.equal(snapshotDiff(null, []).unchanged, true);
  });
  it("maps the backend's 409 texts and hides 5xx details", () => {
    assert.match(authorizationErrorMessage(409, "An authorization with this reference already exists in this project", "create"), /reference already exists/);
    assert.match(authorizationErrorMessage(409, "Scope has no entries; add at least one before approving", "approve"), /at least one scope entry/);
    assert.match(authorizationErrorMessage(409, "Authorization is revoked and can no longer be modified", "scope"), /revoked/);
    assert.match(authorizationErrorMessage(409, "A concurrent approval was recorded; reload and retry", "approve"), /Another approval/);
    assert.ok(!authorizationErrorMessage(500, "psycopg.OperationalError", "update").includes("psycopg"));
    for (const s of [400, 401, 403, 404, 422, null]) assert.ok(authorizationErrorMessage(s, null, "create").length > 10, String(s));
  });
});
