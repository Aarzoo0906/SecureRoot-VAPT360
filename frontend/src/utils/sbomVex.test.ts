import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  canWriteVex, CORRELATION_STATUSES, decisionBody, DEFAULT_VEX_FILTERS, describeVexUploadError, EMPTY_DECISION_FORM, evidenceLines,
  isDecisionTarget, JUSTIFICATION_LABELS, JUSTIFICATIONS, justificationLabel, parseVexQuery, reasonText, refusalCode, REASON_LABELS,
  serialiseVexQuery, STATUS_VIEW, updateVexFilters, validateDecision, VEX_STATUSES, vexErrorMessage,
} from "./sbomVex.ts";

const PROJECT = "44444444-0000-4000-8000-000000000001";
const DOC = "55555555-0000-4000-8000-000000000002";
const KEY = "a".repeat(64);

describe("VEX vocabulary", () => {
  it("has the four VEX statuses and never calls affected exploitable", () => {
    assert.deepEqual([...VEX_STATUSES], ["affected", "not_affected", "fixed", "under_investigation"]);
    assert.match(STATUS_VIEW.affected.description, /not a statement of exploitability/);
    for (const s of VEX_STATUSES) assert.ok(!/exploitable\b/i.test(STATUS_VIEW[s].label), s);
  });

  it("labels every backend justification, and shows unknown codes verbatim as text", () => {
    assert.equal(JUSTIFICATIONS.length, 12);
    for (const j of JUSTIFICATIONS) assert.ok(JUSTIFICATION_LABELS[j], j);
    assert.equal(justificationLabel("something_new"), "something_new");
    assert.equal(justificationLabel(null), "—");
  });

  it("explains every correlation reason the backend can store", () => {
    for (const code of ["product_version_unspecified", "multiple_component_identities", "component_not_in_project", "cpe_not_specific",
                        "no_product_identifier", "bom_link_not_supported", "unresolved_reference", "version_ranges_not_supported"]) {
      assert.ok(REASON_LABELS[code], code);
    }
    assert.match(reasonText("no_product_identifier"), /names are never matched/);
    assert.equal(reasonText("<b>x</b>"), "<b>x</b>");             // unknown: plain text, rendered by React as text
    assert.deepEqual([...CORRELATION_STATUSES], ["resolved", "unresolved", "ambiguous", "not_in_project"]);
  });

  it("only admins and analysts write", () => {
    assert.ok(canWriteVex("admin") && canWriteVex("analyst"));
    for (const role of ["viewer", "super_admin", null, undefined, "ADMIN"]) assert.ok(!canWriteVex(role), String(role));
  });
});

describe("URL state", () => {
  it("round-trips every filter and the project", () => {
    const filters = { tab: "review", q: "CVE-2099-0001", status: "affected", source: "analyst", review: "required", reviewState: "stale",
                      correlation: "", document: DOC, offset: 50 } as const;
    const query = serialiseVexQuery(filters, PROJECT);
    assert.deepEqual(parseVexQuery(query), { filters, projectId: PROJECT });
  });

  it("drops anything invalid (fail closed)", () => {
    const parsed = parseVexQuery("project_id=../x&tab=admin&status=exploitable&source=vex&state=trusted&review=yes&correlation=x&document=1&offset=-5&q="
                                 + "x".repeat(201));
    assert.deepEqual(parsed, { filters: DEFAULT_VEX_FILTERS, projectId: null });
    assert.equal(parseVexQuery("offset=100001").filters.offset, 0);
  });

  it("filter changes reset the page; tab changes clear tab filters", () => {
    const f = { ...DEFAULT_VEX_FILTERS, tab: "statements" as const, correlation: "resolved" as const, offset: 100 };
    assert.equal(updateVexFilters(f, { q: "x" }).offset, 0);
    assert.equal(updateVexFilters(f, { offset: 150 }).offset, 150);
    assert.deepEqual(updateVexFilters(f, { tab: "review" }), { ...DEFAULT_VEX_FILTERS, tab: "review" });
    assert.equal(serialiseVexQuery(DEFAULT_VEX_FILTERS, null), "");
  });
});

describe("trust policy (M1)", () => {
  it("never offers VEX as an effective source and labels every review state", async () => {
    const m = await import("./sbomVex.ts");
    assert.deepEqual([...m.EFFECTIVE_SOURCES], ["analyst", "none"]);
    for (const s of m.REVIEW_STATES) assert.ok(m.REVIEW_STATE_VIEW[s].label, s);
    assert.equal(m.REVIEW_STATE_VIEW.awaiting_review.label, "Awaiting analyst review");
    assert.equal(m.STATEMENT_REVIEW_LABELS.unreviewed, "Imported / unverified");
    assert.match(m.vexErrorMessage("accepted_status_mismatch"), /reject the statement/);
    assert.ok(m.isReviewState("reopened") && !m.isReviewState("trusted"));
  });
});

describe("decision form", () => {
  const base = { ...EMPTY_DECISION_FORM, status: "affected" as const };

  it("mirrors the backend rules", () => {
    assert.deepEqual(validateDecision(base), {});
    assert.ok(validateDecision(EMPTY_DECISION_FORM).status);
    assert.ok(validateDecision({ ...base, status: "not_affected" }).justification);
    assert.deepEqual(validateDecision({ ...base, status: "not_affected", comment: "removed from the build" }), {});
    assert.deepEqual(validateDecision({ ...base, status: "not_affected", justification: "component_not_present" }), {});
    assert.ok(validateDecision({ ...base, comment: "x".repeat(4001) }).comment);
    assert.ok(validateDecision({ ...base, evidence: "javascript://alert(1)" }).evidence);
    assert.ok(validateDecision({ ...base, evidence: Array.from({ length: 21 }, (_, i) => `ref ${i}`).join("\n") }).evidence);
    assert.ok(validateDecision({ ...base, evidence: "x".repeat(501) }).evidence);
    assert.deepEqual(validateDecision({ ...base, evidence: "https://example.com/a\nTICKET-12\n\n" }), {});
    assert.ok(validateDecision({ ...base, statementId: DOC }).verdict);
    assert.ok(validateDecision({ ...base, verdict: "accepted" }).verdict);
    assert.ok(validateDecision({ ...base, statementId: "nope", verdict: "accepted" }).verdict);
  });

  it("builds the request body without empty values", () => {
    assert.deepEqual(evidenceLines(" a \n\n b\r\n"), ["a", "b"]);
    assert.deepEqual(decisionBody({ ...base, comment: "  ", evidence: "TICKET-1", statementId: DOC, verdict: "rejected" }), {
      status: "affected", justification: null, comment: null, evidence_refs: ["TICKET-1"], remediation: null,
      statement_id: DOC, statement_verdict: "rejected",
    });
  });

  it("targets are a vulnerability id and a component identity key", () => {
    assert.ok(isDecisionTarget("CVE-2099-0001", KEY));
    assert.ok(!isDecisionTarget("<b>", KEY) && !isDecisionTarget("CVE-2099-0001", "x"));
  });
});

describe("refusals", () => {
  it("uses fixed messages, never server text", () => {
    assert.match(vexErrorMessage("decision_changed"), /changed this decision meanwhile/);
    assert.match(vexErrorMessage(413), /5 MiB/);
    assert.equal(vexErrorMessage("<script>"), vexErrorMessage(null));
    assert.equal(refusalCode({ code: "decision_exists" }), "decision_exists");
    assert.equal(refusalCode("decision_changed"), "decision_changed");
    assert.equal(refusalCode(7), null);
  });

  it("describes upload refusals", () => {
    const rejected = describeVexUploadError({ status: 422, raw: {
      code: "invalid_vulnerability_id", document_id: DOC, errors: [{ code: "invalid_vulnerability_id", message: "bad", path: "statements[0]" }, 5] } });
    assert.deepEqual(rejected, { kind: "rejected", message: "The document was rejected; nothing from it was applied.", documentId: DOC,
                                 errors: [{ code: "invalid_vulnerability_id", message: "bad", path: "statements[0]" }] });
    assert.equal(describeVexUploadError({ status: 422, raw: { code: "unsupported_format", document_id: DOC } }).message,
                 vexErrorMessage("unsupported_format"));
    assert.deepEqual(describeVexUploadError({ status: 409, raw: { code: "duplicate_document", existing_document_id: DOC } }),
                     { kind: "duplicate", message: vexErrorMessage("duplicate_document"), existingDocumentId: DOC });
    assert.equal(describeVexUploadError({ status: 409, raw: { code: "document_version_exists" } }).message, vexErrorMessage("document_version_exists"));
    assert.equal(describeVexUploadError({ status: 503, raw: "parser_busy" }).message, vexErrorMessage("parser_busy"));
    assert.equal(describeVexUploadError({ status: 413, raw: "the file is larger…" }).message, vexErrorMessage(413));
    assert.equal(describeVexUploadError(null).kind, "other");
  });
});

describe("asynchronous import and re-import (Phase 2 completion)", () => {
  it("pending states and failed imports are read from the document", async () => {
    const { isPendingImport, describeFailedImport } = await import("./sbomVex.ts");
    assert.ok(isPendingImport("queued") && isPendingImport("processing") && !isPendingImport("completed") && !isPendingImport("failed"));
    const failed = describeFailedImport({ id: "44444444-0000-4000-8000-000000000009", error_code: "document_version_exists",
                                          validation_errors: [{ code: "document_version_exists", message: "x" }, "junk"] });
    assert.equal(failed.kind, "rejected");
    assert.match(failed.message, /same identifier and version/);
    if (failed.kind === "rejected") assert.deepEqual(failed.errors.map((e) => e.code), ["document_version_exists"]);
    assert.match(describeFailedImport({ id: "x", error_code: "<script>" }).message, /rejected; nothing from it was applied/);
  });

  it("a withdrawn duplicate offers an explicit re-import; capacity busy is a fixed message", async () => {
    const { describeVexUploadError: describe409 } = await import("./sbomVex.ts");
    const id = "44444444-0000-4000-8000-00000000000a";
    const w = describe409({ status: 409, raw: { code: "withdrawn_document", existing_document_id: id } });
    assert.equal(w.kind, "withdrawn");
    assert.equal(w.kind === "withdrawn" ? w.existingDocumentId : null, id);
    assert.match(describe409({ status: 503, raw: "import_capacity_busy" }).message, /queue is full/);
  });
});
