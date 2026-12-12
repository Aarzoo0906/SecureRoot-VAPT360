# Outbound notifications

Optional module `notifications` (`backend/app/modules/notifications`, migration `f2c4e6a8b0d3`). It tells an
organisation about events in AutoInspect by SecureRoot through email, Slack, Microsoft Teams, Zoho Cliq or Jira. It is off by default;
while it is off no route is mounted and nothing is sent.

> Verification status (2026-12-12): the request each adapter builds is covered by unit tests. **No message has been
> sent to a real Slack, Teams, Zoho Cliq or Jira account**, so those payload formats are *not verified against the
> live services*. Send a test from the Notifications page after configuring a channel before relying on it.

## How it works

1. An Organisation Admin adds a *channel* (Organisation → Notifications): where to send, which events, and the
   minimum severity for new findings.
2. Notifications are derived from the append-only audit log. Core code has no notification hooks.
3. The operator runs the dispatcher. It finds audit events that are newer than the channel's `active_since`
   (set when the channel is created or re-enabled), not older than 24 hours, and not yet delivered to that channel,
   sends one message per event and records one row in `notification_deliveries` (`sent`, `failed` or `skipped`).

A failed delivery is recorded with a fixed error code and is **not retried**. Every send and every channel change is
written to the audit log (`notification.sent`, `notification.failed`, `notification.test_sent`,
`notification.channel_created|updated|deleted`).

Messages carry a subject, counts, finding titles with severity (at most 10), project and asset names, the audit
detail line and a link back to the web app (`PUBLIC_APP_URL`). They never carry evidence.

| Notification event | Raised by audit event(s) |
|---|---|
| `findings.new` | `findings.ingested` with new findings at or above the channel's minimum severity |
| `findings.reopened` | `findings.ingested` with reopened findings |
| `scan.failed` | `scan_job.failed`, `execution.failed`, `execution.timed_out`, `execution.interrupted` |
| `report.ready` | `report.generated` |
| `authorization.changed` | `authorization.approved`, `authorization.revoked`, `authorization.approval_invalidated` |
| `finding.status_changed` | `finding.status_changed` |

## Settings (`backend/.env`)

| Variable | Default | Meaning |
|---|---|---|
| `FEATURE_NOTIFICATIONS_ENABLED` | `false` | Mounts `/api/v1/notification-channels` and allows the dispatcher to run. |
| `NOTIFICATION_SECRETS_DIR` | unset | Absolute directory of channel secret files. Unset: only email channels can deliver. |
| `NOTIFICATION_ALLOWED_HOSTS` | empty | Hosts webhook and Jira channels may call, comma-separated: an exact host (`hooks.slack.com`) or a suffix with a leading dot (`.atlassian.net`). Empty: nothing is called (fail closed). |
| `NOTIFICATION_HTTP_TIMEOUT_SECONDS` | `10` | Timeout of one outbound call (1-60). |

Email channels use the existing SMTP settings (`SMTP_HOST` and related). The API process must be restarted after
changing any of these.

Outbound calls are https only, on port 443, without credentials in the URL, without following redirects, and only to
allowlisted hosts whose every resolved address is public (`app/core/netpolicy.py`).

## Secret files

Webhook URLs and Jira tokens never enter the database, the API, the UI or a log. A channel stores only a *secret
name*. The operator mounts the secret as a file in the owning organisation's directory:

```
<NOTIFICATION_SECRETS_DIR>/<organization UUID>/<secret name>.json
```

The secret name is 1-64 characters of `a-z`, `0-9`, `-`, `_`, starting with a letter or digit. The file is at most
8 KiB and its `kind` must equal the channel's kind.

```json
{"kind": "slack", "url": "https://hooks.slack.com/services/..."}
{"kind": "teams", "url": "https://<your Workflows webhook URL>"}
{"kind": "zoho_cliq", "url": "https://cliq.zoho.com/api/v2/channelsbyname/<channel>/message?zapikey=<key>"}
{"kind": "jira", "site": "example.atlassian.net", "email": "bot@example.com", "api_token": "<token>"}
```

The host of each URL (and the Jira `site`) must be on `NOTIFICATION_ALLOWED_HOSTS`. The Notifications page shows
only whether the named file exists ("Secret mounted" / "Secret not mounted").

What each adapter sends:

* Slack and Zoho Cliq: `POST <url>` with `{"text": "<message>"}`.
* Microsoft Teams: `POST <url>` with a `message` carrying one Adaptive Card attachment (Workflows webhook format).
* Jira Cloud: `POST https://<site>/rest/api/2/issue` with basic authentication; one issue per event in the channel's
  project key and issue type (default `Task`).
* Email: one plain-text message per recipient (1-10 recipients, stored in the channel).

## Dispatcher

```
cd backend
python -m app.cli notify-dispatch              # one pass, prints "sent N, failed N, skipped N"
python -m app.cli notify-dispatch --loop 60    # one pass every 60 seconds (10-3600) until stopped
```

It connects with `DATABASE_URL` as the table owner, like the other operator commands, because it works across
organisations; each channel only ever receives its own organisation's events. It refuses to run while
`FEATURE_NOTIFICATIONS_ENABLED` is false. Run it from a scheduler or as a long-running service with `--loop`.
Nothing is sent unless it runs.

## API (Organisation Admins; another organisation's channel is 404)

```
GET    /api/v1/notification-channels/meta
GET    /api/v1/notification-channels
POST   /api/v1/notification-channels
PATCH  /api/v1/notification-channels/{id}          (kind cannot change)
DELETE /api/v1/notification-channels/{id}
POST   /api/v1/notification-channels/{id}/test     (one test message, sent immediately, rate limited)
GET    /api/v1/notification-channels/{id}/deliveries
```

Database: `notification_channels` and `notification_deliveries` are under row-level security (`tenant_isolation`).
`vapt360_app` may read and write channels and read deliveries; `vapt360_worker` has no access.

## Not included

* Jira two-way status sync and one issue per finding.
* Time-based alerts (for example "authorisation expires in 7 days").
* Automatic retries of failed deliveries.
* Choosing a single project for a channel in the UI (the API accepts `project_id`).
