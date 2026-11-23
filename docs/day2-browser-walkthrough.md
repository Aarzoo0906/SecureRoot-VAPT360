# Day 2 browser walkthrough (acceptance: UI → API → queue → worker → findings)

Use only the isolated local lab. All target values below come from
`docker-compose.yml` (`vapt360_scanner_lab`, internal, `10.250.250.0/24`) and
`infra/lab/lab_web.py` / `lab_net.py`.

| Lab value | Where it comes from |
|---|---|
| `http://10.250.250.10/` | `lab-web` (static IP), web app on port 80 |
| `http://10.250.250.10/api/` | `lab-web` API paths (`/api/health`, OpenAPI document) |
| `10.250.250.20` | `lab-net`: banners on 21/tcp, 23/tcp, 8080/tcp |
| `10.250.250.99` | unused lab address (for the "unreachable" outcome only) |
| `com.example.vapt360.lab` | package id of the synthetic APK (`infra/lab/synthetic-apk/src/AndroidManifest.xml`) |

The browser itself can't reach these addresses (the lab is internal); only
the scanners can, which is intended.

## Before you start (checklist)
1. **Containers are healthy.** From `D:\SecureRoot-VAPT360`:
   `docker compose --profile worker --profile zap --profile egress --profile mobsf --profile lab ps`
   should show postgres, worker, zap, egress-proxy and mobsf healthy, and lab-web and lab-net up.
2. **API and frontend are running**, the API on 127.0.0.1:8000 and the frontend on 127.0.0.1:5173 (see "Taking over the processes" in the report).
3. **The synthetic APK is built** at `infra\lab\synthetic-apk\out\vapt360-lab.apk`. Build it offline with:
   `docker run --rm --network none -v "${PWD}\infra\lab\synthetic-apk:/work" --entrypoint sh opensecurity/mobile-security-framework-mobsf@sha256:cf1465a3cc0c95488b9a6cdb1c7799d4b576d391ee28232c221f6a196bf2f74c /work/build.sh`
4. **Record evidence as you go.** Keep a screenshot per step, the job id (first 8 characters), status and outcome, the finding count and one finding id.

## 1. Administrator login
* **Page:** http://127.0.0.1:5173 → Sign in.
* **Enter:** your administrator e-mail and password.
* **Expected:** the dashboard; the top bar shows your name and the Administrator role; the Clients and Projects menus are visible.
* **Failure:** "Invalid credentials". Check the CAPS LOCK key and that the API is on 8000. A CORS or "Unable to reach the backend API" message means you're not on `127.0.0.1:5173` or `localhost:5173`.
* **Evidence:** a screenshot of the dashboard with the user menu.

## 2. Lab client
* **Page:** Clients → **Create Client**.
* **Enter:**
  * Client name: `VAPT360 Day2 Lab (synthetic)`
  * Status: Active
  * Description: `Isolated local lab for Day 2 acceptance`
  * Leave the other fields empty.
* **Expected:** the toast "Client … created." and a new row with an Active badge.
* **Failure:** a red field message. A 409 means the name already exists, so use a new name.
* **Evidence:** a screenshot of the list row.

## 3. Project
* **Page:** Projects → **Create Project**.
* **Enter:**
  * Client: the lab client
  * Project name: `Day 2 Lab Acceptance`
  * Project code: `LAB-D2-001`
  * Project type: Other
  * Priority: Medium
  * Status: Active
* **Expected:** the project is listed with code LAB-D2-001. Open it, then **Set as current project**. The top bar shows the project, and the button turns into "Go to project assets".
* **Failure:** "Another project already uses this project code" — choose a new code.
* **Evidence:** a screenshot of the project drawer showing it as the current project.

## 4. Four lab assets
* **Page:** Assets (current project) → **Register asset**. Repeat four times:

| Asset name | Asset type | Target field | Extra |
|---|---|---|---|
| Lab web | Web application | Application URL `http://10.250.250.10/` | |
| Lab API | API | API base URL `http://10.250.250.10/api/` | |
| Lab host | IP address | `10.250.250.20` | |
| Lab Android app | Mobile application | Application id `com.example.vapt360.lab` | Platform: Android |

* **Expected:** four rows, each with the scope badge "Not in scope" until step 5.
* **Failure:** "An asset with this target already exists in this project" means it's a duplicate; don't register it twice.
* **Evidence:** a screenshot of the asset list.

## 5. Written authorization and scope approval
* **Page:** Authorizations → **Record authorization**.
* **Enter:**
  * Reference: `LAB-AUTH-D2-001`
  * Authorized party: `VAPT360 internal lab`
  * Authorized by: your name
  * Valid from: today
  * Valid until: today + 30 days
  * Status: Active
  * Document reference: `internal-lab-approval-day2`
* **Then:** open it, **Add to scope** for each of the four assets (decision Included), then **Approve scope…** and confirm.
* **Expected:** the authorization shows a current approval (v1). On Assets, all four show **In scope / approved**.
* **Failure:** "Only an active authorization can have its scope approved" means the status isn't Active. A missing asset means it wasn't added before approval; add it and approve again (this becomes v2).
* **Evidence:** a screenshot of the authorization with approval v1 and its 4 scope entries.

## 6. Web scan: ZAP baseline
* **Page:** Web Security.
* **Steps:**
  1. Scanner: OWASP ZAP baseline.
  2. Asset: Lab web.
  3. Check the profile (`web-passive`).
  4. Check that the Authorization review says approved.
  5. **Review and queue assessment**, then confirm.
* **Expected:**
  * The job appears as **Queued**, then **Running** (the worker picks it up within ~5 s), then **Completed** with outcome **Succeeded**.
  * About 34 findings. The live adapter run found 7 URLs and raised 9 medium, 23 low and 2 informational. Examples: CSP header not set, missing anti-clickjacking header, X-Content-Type-Options missing, cookie without HttpOnly/SameSite, Server and X-Powered-By leaks, absence of anti-CSRF tokens.
* **Failure:**

  | Message | Meaning |
  |---|---|
  | `unsupported_target: private…` | The worker's lab network setting is missing |
  | `adapter_unavailable` | The ZAP key isn't set |
  | Stays Queued | The worker is down |
  | Failed with an error | Read the error text; never treat it as clean |
* **Evidence:** the job id, outcome and duration; the job drawer's execution summary (admin): URLs found, alerts kept, dropped off-origin = 0.

## 7. Nuclei (API Security page)
In this build Nuclei runs from **API Security** against an **API** asset.

* **Page:** API Security.
* **Steps:**
  1. Scanner: Nuclei allowlisted templates.
  2. Asset: Lab API.
  3. Profile: `api-passive`.
  4. **Review and queue assessment**.
* **Expected:** Completed / Succeeded with about 11 informational findings: 10 "HTTP Missing Security Headers (…)" and "Wappalyzer Technology Detection (python)".
* **Failure:** "fails closed without proxy" means the egress proxy is down. `unsupported_target` means the lab setting is missing.
* **Evidence:** the job id, the finding count and one finding's detail.

## 8. API: OpenAPI import and offline checks
* **Import page:** Assets → open **Lab API** → Specification section → **Import specification**. Load or paste this document (it's identical to what lab-web serves; the browser can't fetch it from the lab):
  ```json
  {"openapi":"3.0.3","info":{"title":"VAPT360 Lab API","version":"1.0.0"},"servers":[{"url":"http://10.250.250.10/api"}],"paths":{"/health":{"get":{"responses":{"200":{"description":"ok"}}}},"/orders/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"an order"}}}},"/admin/users":{"delete":{"responses":{"204":{"description":"deleted"}}}}}}
  ```
* **Expected after import:** version 1 with 3 operations: `GET /health`, `GET /orders/{id}`, `DELETE /admin/users`.
* **Negative checks** (nothing is stored; each shows an error and a path):

  | Input | Expected result |
  |---|---|
  | A `$ref` to `https://example.com/x.yaml` | External reference refused |
  | YAML containing `!!python/object/apply:os.system` | Refused as unsafe YAML |
* **Run the checks:** API Security → Scanner: OpenAPI specification checks (offline) → Lab API → queue.
* **Expected:** Completed / Succeeded with 8 findings:
  * "API server declared over plaintext HTTP" (medium);
  * "No security schemes declared" (medium);
  * 3 × "Operation has no declared authentication requirement" (low);
  * 3 × "Operation without operationId" (informational).
* **Note:** this module never sends requests to the endpoints.
* **Evidence:** the specification version and operation count, the job id and the finding list.

## 9. Network: Nmap
* **Page:** Network Security.
* **Steps:**
  1. Asset: Lab host.
  2. Profile: `network-discovery`.
  3. Check the fixed-restrictions list.
  4. **Review and queue assessment**.
* **Expected:** Completed / Succeeded (about 40 s) with 2 findings: "Telnet service exposed" (medium) and "Plaintext FTP service exposed" (low). The admin summary shows 1 host up and 3 open ports.
* **Unreachable check** (optional): register IP address `10.250.250.99`, add it to scope, approve the new version, scan it. Expected outcome **Target unreachable**, which is never reported as clean.
* **Evidence:** the job id, the summary counters and the two findings.

## 10. Mobile: APK upload and MobSF analysis
* **Page:** Mobile Security.
* **Steps:**
  1. App: Lab Android app.
  2. **Upload APK** → `vapt360-lab.apk`.
  3. Select it.
  4. Check that the authorization says Approved.
  5. **Start static analysis**.
* **Expected upload:** the toast "Uploaded vapt360-lab.apk (8.4 KiB)" and a row showing 6 entries and the SHA-256 prefix.
* **Expected analysis:** Completed / Succeeded (about 20–40 s), with:
  * **Summary** (admin): "VAPT360 Lab (synthetic)", `com.example.vapt360.lab`, min SDK 24 / target 34, score about 60, "3 requested · 2 dangerous", "All analysis steps completed", "MobSF scan deleted: Yes";
  * **Dangerous permissions:** CAMERA, READ_SMS;
  * **10 findings,** including debug enabled, cleartext traffic, exported activity, allowBackup, logging and insecure random.
* **Negative checks:** upload a `.ipa` (IPA not supported), a renamed `.pdf` (not an APK) and the same APK again (already uploaded).
* **Failure:** `adapter_unavailable` means MobSF isn't healthy or the key doesn't match. **Partial** + INCOMPLETE means a MobSF step failed.
* **Evidence:** the artifact row, the job id and the summary panel.

## 11. Scan history
* **Page:** Scan History.
* **Expected:** all jobs from steps 6–10 with module, status, outcome, duration and finding count.
* **Rerun:** rerun one finished job (for example Nmap). It completes, and in the comparison its findings show as **persisting/unchanged**, not as new duplicates.
* **Evidence:** a screenshot of the history list and the comparison.

## 12. Centralized findings
* **Page:** Vulnerabilities.
* **Steps:** filter by project, then by scanner: `zap-baseline`, `nuclei-api`, `openapi-checks`, `nmap-discovery` and `mobsf-static`.
* **Expected:** every scanner's findings appear in the one list, with severity, asset and status New. After the rerun, the Nmap findings' **occurrence count is 2** and there are no duplicates.
* **Evidence:** the totals per scanner.

## 13. Finding detail and evidence
* **Steps:** open one finding from each scanner.
* **Expected:** title, description, severity, scanner reference, location, evidence excerpt (redacted), first and last seen, occurrences and remediation where the scanner provides it.
* **Lifecycle:** change one status (for example to Confirmed, with a reason); history shows the change. Add a comment.
* **Evidence:** screenshots of one ZAP and one MobSF finding detail.

## 14. Job outcomes and cancellation
* **Cancel:**
  1. Queue a new Nmap job on Lab host.
  2. As soon as it shows **Running**, open its drawer and choose **Cancel job**, then confirm.
  3. Expected: outcome **Cancelled**, no findings recorded from that run, and the worker stays healthy.

  If it finishes before you can cancel, that's a valid result; note it.
* **Outcomes seen:** Succeeded (steps 6–10), Target unreachable (step 9 optional), Cancelled (here). Partial appears only if a cap is hit or MobSF reports an incomplete step.
* **Notifications** (bell): completed and failed outcomes and new high findings appear.
* **Evidence:** the cancelled job's drawer.

## Acceptance record (fill in)

| Step | Job id | Status / outcome | Findings | Pass/Fail | Notes |
|---|---|---|---|---|---|
| 6 ZAP | | | | | |
| 7 Nuclei | | | | | |
| 8 OpenAPI | | | | | |
| 9 Nmap | | | | | |
| 10 MobSF | | | | | |
| 11 Rerun | | | | | |
| 14 Cancel | | | | | |
