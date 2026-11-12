import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  EMPTY_CLIENT_FORM, clientErrorMessage, filterClients, formFromClient, toCreateBody, toUpdateBody, validateClientForm,
} from "./clients.ts";

const base = {
  id: "1", industry: null, contact_name: null, contact_email: null, notes: null, created_by_id: null,
  created_at: "2026-11-11T10:00:00Z", updated_at: "2026-11-11T10:00:00Z",
};
const acme = { ...base, id: "a", name: "Acme Retail", industry: "Retail", contact_name: "Priya Nair", contact_email: "priya@acme.example" };
const contoso = { ...base, id: "b", name: "Contoso", industry: "Banking", contact_name: "Lee Chan", contact_email: "lee@contoso.example" };

describe("filterClients", () => {
  it("returns everything for an empty query", () => {
    assert.equal(filterClients([acme, contoso], "  ").length, 2);
  });
  it("matches case-insensitively on name, industry, contact and e-mail", () => {
    assert.deepEqual(filterClients([acme, contoso], "ACME").map((c) => c.id), ["a"]);
    assert.deepEqual(filterClients([acme, contoso], "bank").map((c) => c.id), ["b"]);
    assert.deepEqual(filterClients([acme, contoso], "nair").map((c) => c.id), ["a"]);
    assert.deepEqual(filterClients([acme, contoso], "@contoso").map((c) => c.id), ["b"]);
    assert.deepEqual(filterClients([acme, contoso], "zzz"), []);
  });
  it("ignores null fields safely", () => {
    assert.deepEqual(filterClients([{ ...base, name: "Bare" }], "bare").length, 1);
  });
});

describe("validateClientForm", () => {
  it("requires a non-blank name", () => {
    assert.equal(validateClientForm(EMPTY_CLIENT_FORM).name, "Client name is required.");
    assert.equal(validateClientForm({ ...EMPTY_CLIENT_FORM, name: "   " }).name, "Client name is required.");
    assert.deepEqual(validateClientForm({ ...EMPTY_CLIENT_FORM, name: "Acme" }), {});
  });
  it("enforces the backend lengths", () => {
    assert.ok(validateClientForm({ ...EMPTY_CLIENT_FORM, name: "x".repeat(201) }).name?.includes("200"));
    assert.ok(validateClientForm({ ...EMPTY_CLIENT_FORM, name: "a", industry: "x".repeat(101) }).industry);
    assert.ok(validateClientForm({ ...EMPTY_CLIENT_FORM, name: "a", contact_name: "x".repeat(151) }).contact_name);
    assert.ok(validateClientForm({ ...EMPTY_CLIENT_FORM, name: "a", notes: "x".repeat(10_001) }).notes);
  });
  it("checks the e-mail shape but allows it to be empty", () => {
    assert.equal(validateClientForm({ ...EMPTY_CLIENT_FORM, name: "a", contact_email: "nope" }).contact_email, "Enter a valid e-mail address.");
    assert.deepEqual(validateClientForm({ ...EMPTY_CLIENT_FORM, name: "a", contact_email: "ok@example.com" }), {});
    assert.deepEqual(validateClientForm({ ...EMPTY_CLIENT_FORM, name: "a", contact_email: "" }), {});
  });
});

describe("request bodies", () => {
  it("toCreateBody trims and omits empty optional fields", () => {
    assert.deepEqual(toCreateBody({ name: "  Acme ", industry: "", contact_name: " Priya ", contact_email: "", notes: "" }),
      { name: "Acme", contact_name: "Priya" });
  });
  it("formFromClient round-trips nulls as empty strings", () => {
    assert.deepEqual(formFromClient({ ...base, name: "Bare" }), { name: "Bare", industry: "", contact_name: "", contact_email: "", notes: "" });
    assert.equal(formFromClient(acme).contact_email, "priya@acme.example");
  });
  it("toUpdateBody sends only changed fields and null for cleared ones", () => {
    const unchanged = toUpdateBody(acme, formFromClient(acme));
    assert.deepEqual(unchanged, {});
    const changed = toUpdateBody(acme, { ...formFromClient(acme), industry: "", notes: "VIP", name: "Acme Retail " });
    assert.deepEqual(changed, { industry: null, notes: "VIP" });   // name trimmed equals original → not sent
  });
});

describe("clientErrorMessage", () => {
  it("explains a deletion conflict without hiding the server detail", () => {
    const m = clientErrorMessage(409, "Client has 2 project(s); delete or archive them first", "delete");
    assert.ok(m.includes("cannot be deleted") && m.includes("2 project(s)"));
  });
  it("explains a duplicate name on create/update", () => {
    assert.ok(clientErrorMessage(409, "A client with this name already exists", "create").includes("already exists"));
  });
  it("never echoes server text for 5xx or network failures", () => {
    assert.ok(!clientErrorMessage(500, "psycopg.OperationalError: ...", "create").includes("psycopg"));
    assert.ok(clientErrorMessage(null, null, "update").includes("Could not reach"));
  });
  it("covers the documented statuses", () => {
    for (const s of [400, 401, 403, 404, 422]) assert.ok(clientErrorMessage(s, null, "create").length > 10, String(s));
  });
});
