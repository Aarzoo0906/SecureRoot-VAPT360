# User administration guide

Status as of 2026-11-25. For platform operators (Super Admin) and
Organisation Admins. Page names below are the labels in the left-hand
navigation (`frontend/src/components/navigation/navigation.ts`). API paths
are relative to `/api/v1`. The full permission matrix is in
[multi-tenancy.md §2](multi-tenancy.md#2-roles); open items are in
[known-limitations.md](known-limitations.md).

## 1. Roles

### 1.1 Account roles

Every account has exactly one account role.

| Role | What it is | Navigation shown |
| --- | --- | --- |
| **Super Admin** | The platform operator. Belongs to no organisation and has **no access to tenant data** (no projects, assets, scans, findings or reports). Manages organisations and invites each organisation's first Organisation Admin. Sees counts, and for user administration a user's project memberships without project names or codes. | Platform: Platform Overview, Organisations, System Health |
| **Organisation Admin** | Manages one organisation: its users, invitations, profile, audit log, clients and projects. Sees every project of the organisation without being a member. | Main, Security Assessment, Vulnerability Management, Organisation, Administration |
| **Security Analyst** | Works on the projects of their organisation they are a member of. | Main, Security Assessment, Vulnerability Management, Administration |
| **Viewer** | Read-only on the projects they are a member of: project details, assets, authorizations and scope, scan profiles and scan history, findings with history and comments, dashboard, search, notifications and reports. No create, edit, delete, scan, upload, triage, comment or report-generation actions. | Same groups as an analyst; write actions are hidden |

**Viewer access (2026-11-25).** Viewers read everything in the projects they
are assigned to, and nothing else. Projects they are not assigned to,
including others in the same organisation, behave as if they do not exist.
Every write action is refused by the API (403) and hidden in the interface.
Organisation and platform administration are not available to them.

### 1.2 Project roles

Analysts and viewers reach a project only through a **project membership**,
which has its own role: `analyst` or `viewer`.

* Effective permission = the **lower** of the account role and the project
  role. A membership never raises anyone above their account role.
* A Security Analyst account can be a project analyst or project viewer. A
  Viewer account can only be a project viewer.
* Organisation Admins are never project members; they already see all
  projects of their organisation.
* Without any membership, an analyst or viewer sees no project data.

### 1.3 One organisation per user

`users.email` is unique across the whole platform. One e-mail address can
belong to only one organisation. Invitations to an address that already has an
account are refused (409).

## 2. Before you start: e-mail delivery

Invitations and password-reset links are e-mailed when SMTP is configured
(`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD_FILE`, `SMTP_FROM`,
`SMTP_STARTTLS`; links point at `PUBLIC_APP_URL`). SMTP is **not configured**
yet. Behaviour without it (`app/services/identity_service.py`):

| `APP_ENV` | Invitation | Password reset request |
| --- | --- | --- |
| `development` | Created. The drawer shows the link in a box titled "Development only — copy and send manually". Send it over a trusted channel; it works once. | The Forgot password page shows the link in a "Development only" box. |
| `staging` / `production` | **Refused with HTTP 409** ("Email delivery is not configured (SMTP_HOST)…"); nothing is stored. | The page shows the usual generic answer (202), but **no e-mail is sent and no link is shown**. The user cannot reset their password until SMTP is configured. |

A failed SMTP delivery behaves the same way: the invitation is refused with
409, and a reset silently sends nothing.

## 3. First-time platform bootstrap (server terminal)

This is the **only** step that needs a terminal. Run it on the server, from
`backend/`, with the backend virtual environment:

```powershell
cd D:\SecureRoot-VAPT360\backend
.\venv\Scripts\python.exe -m app.cli create-super-admin --email <email> --full-name "<name>"
```

* The password is prompted twice and never shown. It must meet the password
  policy (12 to 128 characters, no leading or trailing spaces, not only
  lowercase letters).
* `--password-stdin` reads the password from the first line of standard input
  instead, for automation.
* The CLI connects as the database owner regardless of `DB_SESSION_ROLE`.
* Further Super Admins can only be added the same way; there is no web page
  for it.

The CLI also has `create-admin --email … --full-name … --organization <slug>` (the organisation is required since 2026-11-26)
(creates an Organisation Admin directly, default organisation if no slug) and
`purge-retention [--apply]`. The normal route for Organisation Admins is the
invitation in section 5.

## 4. Super Admin tasks

Sign in at the Login page. A Super Admin lands on **Platform Overview**
(`GET /platform/overview`): organisation, user, project, scan-job and
open-finding totals, and healthy workers. Counts only.

### 4.0 Onboarding a client, end to end (2026-11-26)

1. **Super Admin → Organisations → Create Organisation.** Enter the name; the
   identifier (slug) is suggested from it and checked; a contact e-mail is
   optional.
2. **Invite the first Organisation Admin** in the second step of the same
   drawer (or later from the organisation's details). Without SMTP the page
   says clearly that no e-mail was sent and shows a development/testing link
   to pass on manually; it never claims an e-mail was sent.
3. The administrator **opens the link, chooses a password and signs in**; they
   land on their organisation's dashboard. The Super Admin never becomes a
   member of the organisation.
4. The Organisation Admin opens **Team Members → Invite Employee**: name,
   e-mail, role (Analyst by default, or Viewer; Organisation Admin only after
   an explicit confirmation) and optional project access per project
   ("Can work on" or "View only").
5. Employees **accept their invitations**; project access starts at that
   moment, never before.
6. The Organisation Admin **manages employees** on Team Members: change role,
   deactivate or reactivate, resend or revoke invitations, view project access
   and recent activity.

Public self-registration is closed: every account starts with an invitation
(or the operator CLI).

### 4.1 Create an organisation

1. Open **Organisations** (`GET /platform/organizations`).
2. Click **New organisation**.
3. Enter **Name**, **Slug** (lowercase letters, digits and hyphens; it cannot
   be changed later) and optionally **Contact e-mail**.
4. Click **Create** (`POST /platform/organizations`). A duplicate slug is
   refused (409).

To change the name or contact e-mail later: **Edit** on the organisation's row
(`PATCH /platform/organizations/{id}`).

### 4.2 Invite the Organisation Admin

1. On **Organisations**, click **Invite admin** on the organisation's row.
2. Enter the person's **E-mail** and click **Send invitation**
   (`POST /platform/organizations/{id}/invitations`, role `admin`).
3. With SMTP, the person receives the link by e-mail. In development without
   SMTP, copy the link from the "Development only" box and send it yourself.

A Super Admin can invite only Organisation Admins (other roles: 403), and only
into an active organisation.

### 4.3 See an organisation's users

**Users** on the organisation's row opens that organisation's users. The **All
organisation users** section on the same page lists users across organisations
with an Organisation column. You can filter it by organisation, role, status
and search (`GET /platform/users`). Organisation Admins are marked with a
badge. **Details** shows:

* organisation, role and status;
* created, updated and password-changed dates;
* who invited the user, and when the invitation was accepted
  (`GET /platform/users/{id}`).

**Project access** in the user's **Details** shows that user's projects and
organisation (`GET /platform/users/{id}/projects`), as described in section
5.5a, with one difference: **project names and codes are not shown** at
platform level, because they are tenant data. Each project is labelled by
its ID ("Project ID 1a2b3c4d", with the full UUID beneath); status,
membership role, effective role, origin and assigned date are shown. It is
read through the narrow function `platform_user_projects()`, which answers
only in the Super Admin's platform scope. It needs migrations
`c2e4a6b8d0f1` and `d5f7a9c1e3b2` on the database.

### 4.3a Activate or deactivate an Organisation Admin (2026-11-25)

**Deactivate** / **Activate** on an Organisation Admin row
(`PATCH /platform/users/{id}` with `{"is_active": …}`):

* **Deactivation:** asks for confirmation first, then ends access immediately
  and closes all of that user's sessions.
* **Only Organisation Admin accounts.** Analysts and Viewers are managed by
  their Organisation Admin (the API returns 403). Super Admin accounts,
  including your own, are managed with the operator CLI (403, or 409 for
  your own account).
* **The last active Organisation Admin** of an active organisation cannot be
  deactivated (409). Invite or reactivate another admin first, or suspend the
  organisation.
* **Audit:** each change is recorded twice:
  * in the platform audit trail as `platform.user_status_changed`, with target
    user, organisation, role, status before and after, and client IP;
  * in the organisation's own audit log as `user.updated`.

### 4.3b Manage Organisation Admin invitations (2026-11-25)

The **Organisation Admin invitations** section on **Platform → Organisations**
lists Organisation Admin invitations across organisations
(`GET /platform/invitations`, filters `organization_id` and `status`). Each row
shows the recipient, organisation, status, created and expiry dates, and who
sent it.

**Resend** (`POST /platform/invitations/{id}/resend`) and **Revoke**
(`POST /platform/invitations/{id}/revoke`) follow the same rules as in
section 5.3. Invitations for other roles are not visible here (404). Each
action is also recorded in the platform audit trail
(`platform.invitation_created`, `platform.invitation_resent`,
`platform.invitation_revoked`).

### 4.4 Suspend or reactivate an organisation

1. On **Organisations**, click **Suspend** (or **Reactivate**) on the row.
2. Type the organisation's slug to confirm.
3. Confirm (`PATCH /platform/organizations/{id}` with `status`).

Suspension blocks sign-in for all of the organisation's users, ends their
sessions, and returns 403 on any request they still make. Data is kept and is
available again after reactivation. Only a Super Admin can change status.

### 4.5 Platform audit and health

* Platform-level audit events (organisation lifecycle, worker lifecycle):
  `GET /platform/audit-events`, API only. The frontend has a client function
  for it (`services/platform.ts`), but no page uses it.
* **System Health** shows the scan worker status.

## 5. Organisation Admin tasks

### 5.0 The Team Members page (2026-11-26)

**Team Members** (formerly "Users & Invitations") lists employees and their
invitations together. Statuses: **Active**, **Pending** (invitation sent),
**Expired** (invitation expired; resend it) and **Deactivated** (hidden unless
you choose it in the Status filter). Search by name or e-mail; filter by role,
status and project access. Each row shows the role and what it means,
project access ("All projects" for Organisation Admins, otherwise the number
of projects), who invited the person, when they joined or were invited, and
their last sign-in.

Role descriptions used on the page:

* **Organisation Admin:** manages the organisation, employees and settings.
* **Analyst:** can work on assigned security projects.
* **Viewer:** can view assigned projects and reports.

Rules: promoting someone to Organisation Admin asks for confirmation; the
last active Organisation Admin cannot be demoted or deactivated; you cannot
demote or deactivate yourself.

### 5.1 Invite analysts, viewers and further admins

1. Open **Users & Invitations** (Organisation group).
2. Click **Invite user**.
3. Enter **E-mail**, choose **Role** (Organisation Admin, Security Analyst or
   Viewer) and click **Send invitation** (`POST /organization/invitations`).
4. With SMTP the link is e-mailed. In development without SMTP, copy the link
   from the "Development only" box.

The Invitations table shows each invitation as Pending, Accepted, Revoked or
Expired, with sent and expiry times. Links expire after
`INVITATION_TTL_HOURS` (default 72) and work once. Only one **valid** invitation
per e-mail and organisation can exist, so a second one returns 409.

**Lifecycle (2026-11-25).** An invitation is in one of four states:

| State | Meaning |
| --- | --- |
| Pending | API `open`: not yet used, not expired |
| Accepted | the account was created |
| Revoked | an administrator revoked it |
| Expired | past its expiry time |

Inviting an address whose earlier invitation has **expired** is allowed. The
expired row is closed and kept as history (it still shows as Expired), and a
new invitation is created. Inviting an address that already has a *valid*
invitation is refused with 409; resend it instead. The status is derived from timestamps, not
stored: an invitation revoked *after* it had already expired keeps showing as
Expired.

### 5.2 Revoke an invitation

On **Users & Invitations**, click **Revoke** on a Pending invitation and
confirm (`POST /organization/invitations/{id}/revoke`). The link stops working.
Pending and Expired invitations can be revoked. Accepted and revoked ones
cannot (409), nor can an expired invitation that was already superseded by a
newer one; the page shows no actions on such rows.

### 5.3 Resend an invitation (2026-11-25)

On **Users & Invitations**, click **Resend** on a Pending or Expired
invitation and confirm (`POST /organization/invitations/{id}/resend`).

What a resend does:

* **New link.** It issues a new link and a fresh expiry from
  `INVITATION_TTL_HOURS`. The invitation itself stays the same (same id); only
  its link changes.
* **Old link stops working.** The previous link stops working as soon as the
  resend succeeds. Only the newest link is ever valid. Concurrent resends are
  serialised by a database row lock, so they can't produce two valid links.
* **Limits.** Accepted and revoked invitations cannot be resent (409). For a
  revoked invitation, send a new invitation. Resends are limited to 5 per
  invitation and 20 per administrator per hour (429).
* **If delivery fails.** If the e-mail cannot be delivered, or SMTP is not
  configured outside development, the resend is refused (409). **Nothing
  changes**: the previous link and expiry stay in force, and nothing is
  reported as sent. In development without SMTP, the new link is shown once,
  as for a new invitation.
* **Audit.** Each resend is recorded as `invitation.resent` with the actor,
  invitation id, recipient e-mail, organisation, previous state, previous and
  new expiry, and whether it was e-mailed. Tokens are never recorded.

### 5.4 Change a user's role

1. On **Users & Invitations**, pick the new role in the user's **Role**
   selector.
2. Confirm **Change role** (`PATCH /organization/users/{id}` with `role`).

Effects:

* Takes effect on the user's next request.
* Promoting someone to Organisation Admin **removes all their project
  memberships** (admins see every project anyway).
* Demoting an Organisation Admin to analyst or viewer leaves them with **no
  project access** until you add them to projects (section 5.7).
* Demoting an analyst to viewer keeps their memberships, but they act as a
  viewer; the project team list marks them "Limited to viewer by the platform
  role".
* You cannot change your own role, and nobody can be given the Super Admin
  role here (422).

### 5.5 Deactivate or reactivate a user

1. On **Users & Invitations**, click **Deactivate** (or **Activate**) on the
   user's row.
2. Confirm (`PATCH /organization/users/{id}` with `is_active`).

Deactivation signs the user out everywhere (refresh sessions revoked; access
tokens refused at the next request) and blocks sign-in. Their memberships,
work and audit history stay. You cannot deactivate yourself (409). Accounts
are never deleted: the audit log references them.

### 5.5a See which projects a user can access (Task 5, 2026-11-25)

On **Users & Invitations**, click **Details** on a user
(`GET /organization/users/{id}/projects`). The **Project access** section
shows how that user reaches projects:

* **Organisation Admin:** every project of the organisation, through the
  **account role**. This is organisation-level access. No membership rows
  exist for it, and none are listed; the section shows the number of projects
  instead.
* **Security Analyst or Viewer:** only the projects listed as **explicit
  memberships**. Each row shows the project (name and code), its status, the
  membership role, the effective role, how the membership was created
  (`manual` or `backfill`) and when.
  * The effective role is what the user can actually do: never more than the
    account role. A Viewer account with an `analyst` membership is
    effectively a Viewer.
  * A user without memberships shows **No project assignments.**

Inactive users and archived or completed projects are listed with their
status. The overview is read-only; manage memberships on the project
(section 5.7). Only Organisation Admins (own organisation) and the Super
Admin (any organisation, without project names or codes; section 4.3) can
open it. Analysts and Viewers cannot (403).

### 5.6 Organisation profile and audit

* **Organisation Profile**: name, slug, status, contact e-mail. **Edit**
  changes name and contact e-mail (`PATCH /organization`). Status cannot be
  changed here (403).
* **Audit Activity**: the organisation's audit events with an **Event type**
  filter (exact type, e.g. `user.login`, `report.generated`) and a detail view
  showing outcome, actor, project, scan job and asset
  (`GET /audit-events`).

### 5.7 Assign users to projects

1. Open **Projects** and click a project to open its detail drawer.
2. In the **Project team** section, choose the **Person to add** (active
   analysts and viewers of your organisation who are not yet members) and the
   **Project role**.
3. Click **Add member** (`POST /projects/{id}/members` with `user_id` and
   `role`). The person can open the project immediately.

To change a member's project role, use the selector next to their name
(`PATCH /projects/{id}/members/{user_id}`). Inactive accounts cannot be added.
Every change is audited.

### 5.8 Remove a user from a project

In **Project team**, click **Remove** next to the member and confirm **Remove
member** (`DELETE /projects/{id}/members/{user_id}`). They lose access to the
project's assets, scans, findings, comments and reports immediately. Scan jobs
they already queued still run under the project's authorization; cancel them
separately if needed.

## 6. Tasks for every user

### 6.1 Accept an invitation

1. Open the link from the e-mail (or the one the administrator sent). It opens
   the **Accept invitation** page (`#/accept-invitation`). The token is
   removed from the address bar and sent only in request bodies.
2. Check the organisation, e-mail, role and expiry shown
   (`POST /auth/invitations/preview`).
3. Enter your full name and a password that meets the policy, then click
   **Create account** (`POST /auth/invitations/accept`).
4. Sign in on the Login page.

If the page is reloaded, the token is gone; open the original link again.
Expired, revoked or used links show an error; ask the administrator for a new
invitation.

### 6.2 Forgotten password

1. On the Login page click **Forgot password?**.
2. Enter your e-mail and click **Send reset link**
   (`POST /auth/password-reset/request`). The answer is the same whether or not
   the account exists.
3. Open the link from the e-mail. On **Choose a new password**
   (`#/reset-password`), enter the new password and click **Set new password**
   (`POST /auth/password-reset/confirm`).
4. All your existing sessions end. Sign in with the new password.

The link expires after `PASSWORD_RESET_TTL_MINUTES` (default 30) and works
once. See section 2 for behaviour without SMTP. Administrators cannot set or
reset another user's password.

### 6.3 Change your password

**Settings → Change password** (`POST /auth/change-password`): enter the
current and new password. Other devices are signed out; this one gets a fresh
session. Five attempts per 15 minutes.

### 6.4 Sign out

**Sign out** in the top bar, or **Settings → Session → Sign out**
(`POST /auth/logout`). The access token is revoked on the server and the
session cookie is cleared.

## 7. Not yet available

* A Super Admin cannot change roles, and cannot activate or deactivate
  Analysts or Viewers; that stays with the Organisation Admin. Activating and
  deactivating Organisation Admins is available (section 4.3a).
* A Super Admin manages **Organisation Admin** invitations only (list,
  resend, revoke under **Platform → Organisations**). Invitations for
  analysts and viewers are managed by the organisation's admin.
* User full name and e-mail cannot be edited by anyone after the account is
  created.
* No web page to add further Super Admins; use the CLI (section 3).
* No administrator-initiated password reset; users use Forgot password.
* No page for the platform audit log (`GET /platform/audit-events` is API
  only).
