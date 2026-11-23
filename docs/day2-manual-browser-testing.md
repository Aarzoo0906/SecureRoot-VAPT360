# Day 2 manual browser testing

# Part 1: safe UI verification (status 2026-11-19)

**Scope of this round: UI and CRUD verification only. Do not submit scans.**
The scanner infrastructure is not fully recovered (see
`infrastructure-recovery-20261119.md`), and the existing authorization needs a
deliberate scope review first (below). Part 2 further down, and
`day2-browser-walkthrough.md`, cover the scan walkthrough for after recovery.

App: http://127.0.0.1:5173. Sign in with your existing **admin** account.

## Existing browser progress (already done, do not repeat)
* Admin login succeeded; the Dashboard loaded.
* Client **NexaTech Solutions Pvt. Ltd.** created.
* Project **NexaTech Security Assessment 2026** created.
* Project team tested: existing analyst **QA Journey** added with the Analyst project role.
* Five synthetic lab assets registered.
* Synthetic draft authorization **SYNTHETIC-LAB-AUTH-2026-001**: 4 included scope entries, 1 excluded (`10.250.250.0/24`). **Never approved.**
* No scan jobs created.

## ⚠ The authorization needs a deliberate scope review before any scan testing
The excluded range `10.250.250.0/24` contains every synthetic lab target
(`10.250.250.10` web/API, `10.250.250.20` host). Under the address-based
exclusion rule now enforced, approving this authorization as it stands would
make those assets **not assessable**: their status would show "Address
overlaps an excluded IP or range". Only the Android app has no network address
and would stay eligible. **Do not approve it, and do not change the exclusion
silently.** Decide the intended scope first, for example exclude only an
unused address such as `10.250.250.99/32` if you want an exclusion test.

## Legend
| Mark | Meaning |
|---|---|
| ✅ Verified in browser | Done by you in an earlier session |
| 🧪 Automated only | Covered by tests, not yet checked in the browser |
| ⏳ Pending | Not yet tested |
| ⛔ Not safe now | Do not test in this round |

| # | Module | Open | Verify | Safe now? | Status |
|---|---|---|---|---|---|
| 1 | Dashboard | Dashboard | Statistics match the real data (1 project, 5 assets, 0 scans, 0 findings); worker banner shows; no error toasts | Yes | ✅ loaded; accuracy ⏳ |
| 2 | Client Management | Clients → NexaTech | Detail shows website, phone, city, country, description, status; edit the description and save; search by city; an invalid website shows a field error | Yes (no delete) | ✅ create; rest ⏳ (🧪) |
| 3 | Project Management | Projects → NexaTech Security Assessment 2026 | Code, type, priority, status shown; edit priority; a duplicate code is refused; **Set as current project**, then **Go to project assets** | Yes (no delete) | ✅ create; rest ⏳ (🧪) |
| 4 | Project Team | Project drawer → Project team | QA Journey listed with name, email, Analyst role, Active badge; change role to Viewer and back | Yes | ✅ added; role change ⏳ (🧪) |
| 5 | Asset Management | Assets | 5 assets listed; detail drawer; per-asset authorization status shows not approved; a duplicate target is refused | Yes (don't edit or delete lab targets) | ✅ registered; status view ⏳ |
| 6 | Authorization Management | Authorizations → SYNTHETIC-LAB-AUTH-2026-001 | Reference, validity, Draft, 4 included and 1 excluded entries, "Never approved" | **View only** ⛔ no approve, no scope edits | ✅ created; view ⏳ |
| 7 | Scan Center | Web, API, Network and Mobile Security pages; Scan History | Pages load; asset lists show; the authorization review explains why a scan isn't allowed; History shows an empty state; optional APK *upload* with the synthetic APK only | Page views only ⛔ **no "Review and queue" or "Start static analysis"** | Scanners live-tested at adapter level 17 Nov; UI ⏳; scans ⛔ |
| 8 | Findings | Vulnerabilities | Empty state (0 findings); filters render | Yes | ⏳ (🧪 lifecycle) |
| 9 | Reports | Reports | Page loads and explains there are no findings | Yes | ⏳ |
| 10 | Notifications | Bell icon | Opens; unread count (probably 0); empty state | Yes | ⏳ (🧪) |
| 11 | User and session | Settings; logout | Profile; logout and login; a protected URL after logout redirects to login; change password **only on a test account**: other sessions are signed out | Yes (don't change the admin password) | ✅ login; rest ⏳ (🧪 at the API) |

**Record for each module:** pass or fail, a screenshot of any error, and the browser-console errors (F12 → Console) if anything fails to load.

---

# Part 2: scan walkthrough (only after infrastructure recovery AND the scope review)

> Not to be started yet. Its setup steps describe a fresh lab client and project. If you use the
> existing NexaTech records instead, first complete the scope review in Part 1. As it stands, the
> `10.250.250.0/24` exclusion blocks every lab network target.

Prerequisites:
* backend, frontend, worker, egress proxy, lab and MobSF running (see `day2-security-assessment-modules.md` §6);
* signed in as an **admin** at http://127.0.0.1:5173.

The scanners themselves were live-tested at adapter level on 17 Nov (results quoted below). This
walkthrough proves the full path: UI → API → queue → worker → findings.

Targets are **only** the local lab (`10.250.250.0/24`) and a self-built test APK. Never enter a
public or customer address.

## 0. Common setup (once)
1. **Clients**: create *VAPT360 Lab* (status Active).
2. **Projects**: create *Day 2 Lab Assessment* under it, code `LAB-D2-001`, type Other, priority Medium, status Active. Then **Set as current project**.
3. **Assets** (Register asset), one per row:

| Name | Type | Target | Extra |
|---|---|---|---|
| Lab web | Web application | `http://10.250.250.10/` | |
| Lab API | API | `http://10.250.250.10/api/` | |
| Lab host | IP address | `10.250.250.20` | |
| Lab Android app | Mobile application | `com.vapt360.labapp` | Platform: Android |

4. **Authorizations**: record *LAB-AUTH-001*:
   * party "VAPT360 internal lab";
   * valid from today for 30 days;
   * status Active.

   Add all four assets as **Included**, then **Approve scope**.

**Success:** each asset shows "approved" for its module on the assessment pages.

## 1. Web Security (ZAP baseline + Nuclei)
* **Purpose:** passive check of a web application. ZAP spiders and observes responses without attacking.
* **Steps:** go to Web Security, choose *Lab web*, choose the *web-passive* (ZAP baseline) profile, review, then queue.
* **Expected:**
  * The job goes queued → running → completed. Outcome **Succeeded**, or **Partial** if a cap was hit.
  * The live adapter run on 17 Nov found 7 URLs and raised 34 findings, including:
    * missing CSP and anti-clickjacking headers;
    * missing `X-Content-Type-Options`;
    * a cookie without HttpOnly or SameSite;
    * `Server` and `X-Powered-By` version leaks;
    * no anti-CSRF tokens.
  * ZAP does **not** submit the login form: form POSTs are disabled per job.
* **Nuclei:** on API Security, choose *Lab API* and the *api-passive* (Nuclei) profile. Expect 11 informational findings: 10 "HTTP Missing Security Headers (…)" plus technology detection, all from the `baseline-headers` templates.
* **Common errors:**

  | Error | Cause |
  |---|---|
  | `unsupported_target: private, loopback or reserved` | `SCANNER_LAB_NETWORKS` is not set on the worker |
  | `adapter_unavailable` | `ZAP_API_KEY` is unset or ZAP isn't running |
  | "ZAP is busy" | Another ZAP job holds the lock; it runs next |
  | Nuclei failing closed | The egress proxy isn't running |
* **Verify findings:** open Vulnerabilities and filter scanner `zap-baseline` / `nuclei-api`. Each finding opens with location, evidence excerpt and remediation.
* **Verify history:** Scan History lists the job with status, outcome, duration and finding count. Rerun it: findings are **not duplicated**, and the occurrence count goes up.

## 2. API Security (OpenAPI import + offline checks)
* **Purpose:** review an API specification without sending traffic to the API.
* **Steps:**
  1. On API Security, choose *Lab API*.
  2. **Import specification** and paste the lab document. Copy it from `infra/lab/lab_web.py` (`OPENAPI`) or from `http://10.250.250.10/openapi.json`, viewed through the lab only.
  3. Check that the endpoints listed are `GET /health`, `GET /orders/{id}` and `DELETE /admin/users`.
  4. Queue the *api-openapi-checks* profile.
* **Expected findings:**
  * `OAS-SERVER-HTTP` (plaintext server);
  * `OAS-NO-SECURITY-SCHEMES`;
  * the operation-level "no declared authentication" findings.
* **Validation errors to try** (nothing is stored, and the message shows the path):
  * paste YAML containing `!!python/object` — refused as unsafe YAML;
  * paste a document with `$ref: "https://example.com/x.yaml"` — refused as an external reference;
  * paste a document over 2 MiB — refused.
* **Verify:** findings for scanner `openapi-checks`; history shows the job; Reports → generate the project PDF and check the API findings appear.

## 3. Network Security (Nmap)
* **Purpose:** controlled discovery of open TCP ports and services.
* **Steps:** on Network Security, choose *Lab host*, profile *network-discovery*, check the fixed restrictions list, then queue.
* **Expected:**
  * The job completes with host 10.250.250.20 up.
  * Open ports 21, 23 and 8080.
  * Findings **"Plaintext FTP service exposed"** (low) and **"Telnet service exposed"** (medium).
  * The admin execution summary shows host and port counts.
* **Unreachable test:** register `10.250.250.99` (nothing there), approve it and scan. Expect outcome **Target unreachable**, never "clean".
* **Common errors:**
  * a private-address refusal means the lab network setting is missing;
  * a range wider than /24 is refused at creation.
* **Verify:** Vulnerabilities filtered by `nmap-discovery`; Scan History.

## 4. Mobile Security (MobSF static APK)
* **Purpose:** static review of an Android app's manifest, permissions, code patterns, network configuration and signing certificate.
* **Sample input:** the **synthetic lab APK**. Rebuild it offline with the command in `day2-security-assessment-modules.md` §6; it lands in `infra/lab/synthetic-apk/out/vapt360-lab.apk`, 8,585 bytes. **Never use a customer app**, and do not download APKs from the internet for this test.
* **Steps:**
  1. On Mobile Security, choose *Lab Android app*.
  2. **Upload APK**. The file must be `.apk` and at most 100 MiB.
  3. Select it in the list.
  4. Check the authorization box says *Approved*.
  5. **Start static analysis**.
* **Expected:**
  * The job completes (this can take minutes for real apps).
  * In the job drawer:
    * **Security summary** (admin): app "VAPT360 Lab (synthetic)", package `com.example.vapt360.lab`, min SDK 24, target SDK 34, score about 60, "3 requested · 2 dangerous", "All analysis steps completed", and "MobSF scan deleted: Yes";
    * **Dangerous permissions** chips: `android.permission.CAMERA`, `android.permission.READ_SMS`;
    * **10 MobSF findings**, matching the live adapter run on 17 Nov:
      * debug enabled, cleartext traffic, unprotected exported activity (high/medium);
      * allowBackup, minSdk 24 (medium);
      * two dangerous permissions (low);
      * "The App logs information" and "The App uses an insecure Random Number Generator";
      * the signing certificate (info).
* **Validation errors to try:**

  | Upload | Expected message |
  |---|---|
  | a `.ipa` | "IPA files are not supported" |
  | a renamed PDF | "not an APK (it does not start with the ZIP signature)" |
  | a ZIP without `AndroidManifest.xml` | "not an Android APK" |
  | the same APK again | "already been uploaded" |
* **Common errors:**

  | Error | Cause |
  |---|---|
  | `adapter_unavailable` | MobSF isn't running or the key doesn't match |
  | Outcome **Partial** with INCOMPLETE | A MobSF step (often JADX) failed; the results are incomplete by design |
* **Verify findings:** Vulnerabilities filtered by scanner `mobsf-static`.
* **Verify history:** the Mobile analysis history table. Rerun gives the same findings with a higher occurrence count.

## 5. Cross-checks for every module
* As an **analyst who isn't a member** of the project, the pages show no project, and opening a job URL returns "not found".
* As a **viewer member**: results are visible but there are no queue, upload or delete buttons.
* **Cancel** a running job from its drawer. Expect outcome *Cancelled*, the scanner stopped, and no findings recorded from that run.
* **Notifications** (bell): completed, failed and partial outcomes, and new critical/high findings, appear.
