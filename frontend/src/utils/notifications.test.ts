import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  channelBody, channelTarget, EMPTY_CHANNEL_FORM, formFromChannel, notificationErrorMessage, parseRecipients, validateChannelForm,
  type ChannelForm,
} from "./notifications.ts";

const form = (over: Partial<ChannelForm>): ChannelForm => ({ ...EMPTY_CHANNEL_FORM, name: "Sec alerts", ...over });

describe("notification channel form", () => {
  it("parses, de-duplicates and sorts recipients", () => {
    assert.deepEqual(parseRecipients(" B@Example.org, a@example.org;\na@example.org "), ["a@example.org", "b@example.org"]);
  });

  it("validates an email channel", () => {
    assert.deepEqual(validateChannelForm(form({ recipients: "soc@example.org" })), {});
    assert.ok(validateChannelForm(form({ recipients: "" })).recipients);
    assert.ok(validateChannelForm(form({ recipients: "nope" })).recipients);
    assert.ok(validateChannelForm(form({ recipients: Array.from({ length: 11 }, (_, i) => `u${i}@example.org`).join(",") })).recipients);
    assert.ok(validateChannelForm(form({ name: " ", recipients: "soc@example.org" })).name);
    assert.ok(validateChannelForm(form({ recipients: "soc@example.org", events: [] })).events);
  });

  it("refuses a webhook URL where a secret name belongs", () => {
    const errors = validateChannelForm(form({ kind: "slack", secret_ref: "https://hooks.slack.com/services/T/B/X" }));
    assert.match(errors.secret_ref, /not the webhook URL/);
    assert.ok(validateChannelForm(form({ kind: "teams", secret_ref: "UPPER" })).secret_ref);
    assert.deepEqual(validateChannelForm(form({ kind: "zoho_cliq", secret_ref: "cliq-sec_1" })), {});
  });

  it("validates Jira settings", () => {
    assert.deepEqual(validateChannelForm(form({ kind: "jira", secret_ref: "jira", project_key: "SEC" })), {});
    assert.ok(validateChannelForm(form({ kind: "jira", secret_ref: "jira", project_key: "sec" })).project_key);
    assert.ok(validateChannelForm(form({ kind: "jira", secret_ref: "jira", project_key: "SEC", issue_type: "<b>" })).issue_type);
  });

  it("builds a body that never carries a secret and round-trips", () => {
    const email = channelBody(form({ name: "  Mail   list ", recipients: "b@example.org a@example.org", events: ["scan.failed", "findings.new"] }));
    assert.deepEqual(email, { name: "Mail list", kind: "email", secret_ref: null, config: { recipients: ["a@example.org", "b@example.org"] },
                              events: ["findings.new", "scan.failed"], min_severity: "high", is_enabled: true });
    const jira = channelBody(form({ kind: "jira", secret_ref: "jira", project_key: "SEC", issue_type: "", recipients: "x@example.org" }));
    assert.deepEqual(jira.config, { project_key: "SEC", issue_type: "Task" });
    assert.deepEqual(channelBody(form({ kind: "slack", secret_ref: "sec", recipients: "x@example.org" })).config, {});
    assert.deepEqual(channelBody(formFromChannel(jira)), jira);
  });

  it("describes the target without a secret value", () => {
    assert.equal(channelTarget({ kind: "slack", secret_ref: "sec", config: {} }), "Secret sec");
    assert.equal(channelTarget({ kind: "jira", secret_ref: "jira", config: { project_key: "SEC" } }), "Project SEC · secret jira");
    assert.equal(channelTarget({ kind: "email", secret_ref: null, config: { recipients: ["a@x.org", "b@x.org", "c@x.org"] } }), "a@x.org and 2 more");
  });

  it("turns fixed error codes into sentences", () => {
    assert.match(notificationErrorMessage("destination_not_allowed"), /allowlist/);
    assert.equal(notificationErrorMessage("http_404"), "The destination answered with HTTP 404.");
    assert.equal(notificationErrorMessage("something_new", "fallback"), "fallback");
    assert.equal(notificationErrorMessage(null, "fallback"), "fallback");
  });
});
