/**
 * Outbound notification channels (optional module "notifications"). Pure logic so it runs under `node --test`.
 * Mirrors backend/app/modules/notifications/schemas.py: a channel never holds a webhook URL or a token, only the
 * NAME of a secret file the platform operator mounts.
 */

export const CHANNEL_KINDS = ["email", "slack", "teams", "zoho_cliq", "jira"] as const;
export type ChannelKind = (typeof CHANNEL_KINDS)[number];
export const CHANNEL_SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;
export type ChannelSeverity = (typeof CHANNEL_SEVERITIES)[number];

export const KIND_LABEL: Record<ChannelKind, string> = {
  email: "Email", slack: "Slack", teams: "Microsoft Teams", zoho_cliq: "Zoho Cliq", jira: "Jira",
};

/** Mirrors secrets.py SECRET_REF. */
export const SECRET_REF = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const EMAIL = /^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/;
const PROJECT_KEY = /^[A-Z][A-Z0-9_]{1,9}$/;
const ISSUE_TYPE = /^[A-Za-z][A-Za-z0-9 -]{0,39}$/;
export const MAX_RECIPIENTS = 10;

export interface ChannelForm {
  name: string;
  kind: ChannelKind;
  secret_ref: string;
  recipients: string;
  project_key: string;
  issue_type: string;
  events: string[];
  min_severity: ChannelSeverity;
  is_enabled: boolean;
}

export const EMPTY_CHANNEL_FORM: ChannelForm = {
  name: "", kind: "email", secret_ref: "", recipients: "", project_key: "", issue_type: "Task",
  events: ["findings.new"], min_severity: "high", is_enabled: true,
};

export const parseRecipients = (text: string): string[] =>
  [...new Set(text.split(/[\s,;]+/).map((part) => part.trim().toLowerCase()).filter(Boolean))].sort();

export function validateChannelForm(form: ChannelForm): Record<string, string> {
  const errors: Record<string, string> = {};
  const name = form.name.trim();
  if (!name) errors.name = "Enter a name.";
  else if (name.length > 100) errors.name = "Use 100 characters or fewer.";
  if (form.events.length === 0) errors.events = "Choose at least one event.";
  if (form.kind === "email") {
    const recipients = parseRecipients(form.recipients);
    if (recipients.length === 0) errors.recipients = "Enter at least one email address.";
    else if (recipients.length > MAX_RECIPIENTS) errors.recipients = `Use ${MAX_RECIPIENTS} addresses or fewer.`;
    else if (recipients.some((address) => !EMAIL.test(address))) errors.recipients = "One of the addresses is not a valid email address.";
    return errors;
  }
  if (!SECRET_REF.test(form.secret_ref)) {
    errors.secret_ref = /[:/]/.test(form.secret_ref)
      ? "Enter the secret's name, not the webhook URL or token. The operator keeps the URL in a mounted file."
      : "Use 1-64 lowercase letters, digits, '-' or '_', starting with a letter or digit.";
  }
  if (form.kind === "jira") {
    if (!PROJECT_KEY.test(form.project_key)) errors.project_key = "Enter the Jira project key, for example SEC.";
    if (!ISSUE_TYPE.test(form.issue_type || "Task")) errors.issue_type = "Enter an issue type name, for example Task.";
  }
  return errors;
}

export interface ChannelBody {
  name: string;
  kind: ChannelKind;
  secret_ref: string | null;
  config: Record<string, unknown>;
  events: string[];
  min_severity: ChannelSeverity;
  is_enabled: boolean;
}

/** The request body for a validated form. */
export function channelBody(form: ChannelForm): ChannelBody {
  const config: Record<string, unknown> = form.kind === "email" ? { recipients: parseRecipients(form.recipients) }
    : form.kind === "jira" ? { project_key: form.project_key, issue_type: form.issue_type.trim() || "Task" } : {};
  return {
    name: form.name.trim().replace(/\s+/g, " "), kind: form.kind, secret_ref: form.kind === "email" ? null : form.secret_ref,
    config, events: [...form.events].sort(), min_severity: form.min_severity, is_enabled: form.is_enabled,
  };
}

const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((r): r is string => typeof r === "string") : []);

export function formFromChannel(channel: ChannelBody): ChannelForm {
  const text = (value: unknown): string => (typeof value === "string" ? value : "");
  return {
    name: channel.name, kind: channel.kind, secret_ref: channel.secret_ref ?? "", recipients: strings(channel.config.recipients).join(", "),
    project_key: text(channel.config.project_key), issue_type: text(channel.config.issue_type) || "Task",
    events: [...channel.events], min_severity: channel.min_severity, is_enabled: channel.is_enabled,
  };
}

/** Where a channel delivers, without any secret: recipients, the Jira project, or the secret's name. */
export function channelTarget(channel: { kind: ChannelKind; secret_ref: string | null; config: Record<string, unknown> }): string {
  if (channel.kind === "email") {
    const recipients = strings(channel.config.recipients);
    return recipients.length <= 2 ? recipients.join(", ") : `${recipients[0]} and ${recipients.length - 1} more`;
  }
  if (channel.kind === "jira") return `Project ${String(channel.config.project_key ?? "?")} · secret ${channel.secret_ref ?? "?"}`;
  return `Secret ${channel.secret_ref ?? "?"}`;
}

const ERRORS: Record<string, string> = {
  channel_not_found: "This channel no longer exists.",
  channel_name_taken: "Another channel already has this name.",
  channel_invalid: "The channel settings are not valid.",
  project_not_found: "That project was not found.",
  secret_not_found: "The operator has not mounted a secret file with this name for your organisation.",
  secret_unreadable: "The secret file exists but cannot be read by the platform.",
  secret_malformed: "The secret file is not in the expected format.",
  secret_kind_mismatch: "The secret file was issued for a different kind of channel.",
  invalid_secret_ref: "The secret name is not valid.",
  notification_secrets_not_configured: "The platform operator has not configured a secrets directory for notifications.",
  destination_not_allowed: "The destination host is not on the platform operator's allowlist.",
  destination_invalid: "The destination in the secret file is not an https URL on the default port.",
  destination_address_refused: "The destination resolves to an internal address and was refused.",
  dns_failed: "The destination host could not be resolved.",
  timeout: "The destination did not answer in time.",
  connection_failed: "The destination could not be reached.",
  email_not_configured: "Outgoing email (SMTP) is not configured on this platform.",
  email_delivery_failed: "The mail server refused or failed the message.",
  no_recipients: "The channel has no recipients.",
  below_min_severity: "Nothing at or above the channel's minimum severity.",
  nothing_to_report: "Nothing to report for this event.",
};

/** A sentence for a fixed error code from the API; `http_<status>` codes name the status. */
export function notificationErrorMessage(code: string | null | undefined, fallback = "The request failed."): string {
  if (!code) return fallback;
  const http = /^http_(\d{3})$/.exec(code);
  if (http) return `The destination answered with HTTP ${http[1]}.`;
  return ERRORS[code] ?? fallback;
}
