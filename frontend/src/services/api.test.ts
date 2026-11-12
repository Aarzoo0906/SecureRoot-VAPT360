/**
 * `api.ts` touches `window`/`fetch` only inside functions, so the pure error
 * parser can be imported under Node. `import.meta.env` is read at module
 * load; provide a stand-in so the module evaluates.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

const { parseErrorDetail } = await import("./api.ts");

describe("parseErrorDetail", () => {
  it("passes a plain string through", () => {
    assert.deepEqual(parseErrorDetail("Finding not found"), { message: "Finding not found", fieldErrors: {} });
  });

  it("maps FastAPI validation errors to fields", () => {
    const detail = [
      { loc: ["body", "name"], msg: "String should have at least 1 character", type: "string_too_short" },
      { loc: ["body", "contact", "email"], msg: "value is not a valid email address", type: "value_error" },
      { loc: ["body", "name"], msg: "second message is ignored for the map", type: "x" },
      { loc: ["query", "limit"], msg: "Input should be less than or equal to 200", type: "less_than_equal" },
    ];
    const parsed = parseErrorDetail(detail);
    assert.deepEqual(parsed.fieldErrors, {
      name: "String should have at least 1 character",
      "contact.email": "value is not a valid email address",
      limit: "Input should be less than or equal to 200",
    });
    assert.ok(parsed.message?.startsWith("name: String should have at least 1 character; contact.email:"));
  });

  it("strips the pydantic 'Value error, ' prefix", () => {
    const parsed = parseErrorDetail([{ loc: ["body", "target"], msg: "Value error, target is not a public host" }]);
    assert.equal(parsed.fieldErrors.target, "target is not a public host");
  });

  it("copes with unexpected shapes", () => {
    assert.deepEqual(parseErrorDetail(undefined), { message: null, fieldErrors: {} });
    assert.deepEqual(parseErrorDetail(42), { message: null, fieldErrors: {} });
    assert.deepEqual(parseErrorDetail([null, "x", { nope: 1 }]), { message: null, fieldErrors: {} });
    assert.deepEqual(parseErrorDetail([{ msg: "root level" }]), { message: "root level", fieldErrors: {} });
  });
});
