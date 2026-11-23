# Per-job egress destination allowlist: design review and implementation plan

**Status (2026-11-19): plan only. Nothing in this document is implemented.** It reviews `design-per-job-proxy-allowlist.md` and proposes a phased plan. Each phase needs approval before it starts.

## 1. Design review

| # | Finding | Severity | Consequence for the design |
|---|---|---|---|
| R1 | The design checks Squid's *server address* (`%<a`) in an `external_acl_type` helper at `http_access` time. In Squid that value describes the connection to the origin server. It is generally **not known when `http_access` is evaluated**, before Squid has picked and connected to an address. *To be confirmed in the Phase 0 spike, but the design must not depend on it.* | **High** | The core anti-rebinding check may never see the address Squid actually uses. |
| R2 | The fallback, "the helper resolves the name itself and requires every answer to be allowed", performs **a second, independent DNS lookup**. Squid then resolves again for the connection. | **High** | This is the same time-of-check/time-of-use gap the design is meant to close: a rebinding server can answer the helper with the pinned address and Squid with another. |
| R3 | The worker has **no public DNS** today, so it can't pin public host names. Hostname targets in projects with exclusions fail closed. | Medium | Pinning needs a deliberate, controlled DNS path for the worker's validation lookups. |
| R4 | Concurrent jobs in different projects can pin the same host name to different addresses, and one project's pin can fall inside another project's exclusions. | Medium | A shared resolver must never hand job B an address that only job A validated. |
| R5 | ZAP is one shared daemon with one global upstream-proxy setting. | Medium | Per-job credentials for ZAP need per-job reconfiguration through its API, with ZAP jobs serialised. Today's single worker already runs one job at a time. |
| R6 | Proxy credentials would have to pass through `HTTPS_PROXY` for the cloud adapters. `validate_extra_env` refuses credentials in proxy URLs, by design. | Low | A narrow, reviewed exception is needed: a job token only, and only for that variable. |
| R7 | The design keeps the existing global `denied_dst` and port rules as defence in depth. | — | Correct. The plan keeps them, so the allowlist can only *narrow* access. |

**Revised mechanism.** Close rebinding by controlling **what Squid resolves**, not by re-checking afterwards.

* Squid uses **only a local hosts-only resolver**. That resolver answers exclusively from the active jobs' pinned records and returns `NXDOMAIN` for everything else, with no upstream forwarding.
* Every address Squid can ever connect to was therefore validated by the worker against the scope exclusions before the job started. An attacker-controlled DNS server is never consulted by Squid.
* A per-job **authentication helper** (basic auth: job id + one-time token) and a **destination-name ACL helper** (job → allowed host names and ports, using `%un`, `%DST` and `%PORT`, which *are* request-time values) restrict each job to its own targets.
* Squid's existing `dst`-based private-range and port rules still apply to the resolved address.
* **R4 rule:** before a job publishes a pin for a host name, the worker checks it against the pins already active for that name. Any active address for the name must be outside **this** job's exclusions as well, or the job fails closed with `pin_conflict`. The union the resolver serves is then valid for every job allowed that name.

## 2. Implementation plan

### Phase 0: spike in the isolated lab (no production change)
* **Goal:** confirm the Squid 6 behaviour the plan relies on before writing product code.
* Build a throw-away proxy image (Debian squid plus dnsmasq) and verify:
  1. `auth_param basic` with a helper, and `%un` in an `external_acl_type`;
  2. `%DST` / `%PORT` availability at `http_access`;
  3. `dns_nameservers 127.0.0.1` with a dnsmasq `--no-resolv --hostsdir=<dir>`, where new or changed files are picked up automatically by inotify;
  4. Squid's ipcache behaviour (`positive_dns_ttl`, `negative_dns_ttl`) when a pin is removed;
  5. CONNECT (HTTPS) and plain HTTP both resolve through it.
* **Rebinding test:** a lab DNS server alternates the answers for a lab host name between the lab target and the cloud metadata address. The request must only ever reach the pinned address.
* **Output:** a short spike report. Confirm or replace R1 with evidence.
* **Effort:** about 1 day.

### Phase 1: allowlist store and worker writer
* Shared tmpfs volume `vapt360_egress_allow`: read-write in the worker, read-only in the proxy.
* Per job, written atomically under a directory lock **before** the scanner starts and removed in `finally`:
  * `<job_id>.hosts` (dnsmasq hosts format: pinned address → name);
  * `<job_id>.json` (job id, SHA-256 of the token, allowed names and ports, expiry = lease + grace).
* **Lease recovery** also removes files of recovered jobs; expired files are ignored by both helpers.
* **R4 conflict check**, as above.
* **Pin sources:**
  * web/API targets: `validate_resolved_target`'s addresses (already computed); IP literals as is;
  * lab: the lab subnet only when the target is in `SCANNER_LAB_NETWORKS`;
  * Prowler: a reviewed AWS endpoint list resolved and validated by the worker.
* **Worker DNS for validation (R3):** a forwarding resolver reachable **only** from `egress_control`. This can be a second dnsmasq process in the proxy container, on the egress-control address, port 53, forwarding upstream. The worker uses it for validation lookups only. Squid itself never uses it.
* **Tests:** writer, atomicity, cleanup on every exit path, conflict rule, expiry, exclusions never pinned.
* **Effort:** 1.5–2 days.

### Phase 2: proxy helpers and configuration
* `job_auth.py` (basic-auth helper): constant-time compare of the SHA-256 of the token, bounded line protocol, logs the job id only.
* `job_acl.py` (external ACL, `%un %DST %PORT`): the name and port must be in the job's unexpired JSON; IP-literal destinations must match a pin.
* dnsmasq hosts-only resolver (`--no-resolv --no-hosts --hostsdir=/allow --listen-address=127.0.0.1 --bind-interfaces`).
* `squid.conf` rule order:
  1. `deny lab_src`;
  2. `deny !job_auth`;
  3. `deny !job_acl`;
  4. the existing `deny` rules (`!Safe_ports`, `CONNECT !SSL_ports`, `to_localhost`, `denied_names`, `denied_dst`);
  5. the lab allow; then `allow clients`; then `deny all`.

  Plus `dns_nameservers 127.0.0.1`, short DNS TTLs, and `on_error=deny`.
* The health check uses a dedicated health token (file secret) or keeps the loopback-only `deny` probe.
* **Online build:** dnsmasq is a Debian package.
* **Tests:**
  * helper decision matrix (valid, wrong job, wrong token, expired, other job's name, wrong port, pin conflict);
  * config parse;
  * the select_listen integration remains.
* **Effort:** 2 days.

### Phase 3: scanners use per-job credentials
* **Nuclei:** `-proxy http://job-<id>:<token>@egress-proxy-control:3128`. The token appears in the argv of a process inside the worker only. Assess that, and prefer an environment-delivered proxy if Nuclei supports it.
* **ZAP:** set the per-job upstream-proxy credentials through the ZAP API at job start and clear them at the end. ZAP jobs are serialised (assert one ZAP job at a time).
* **Prowler / Kubescape:** `HTTPS_PROXY` with the job token. This is a narrowly reviewed `validate_extra_env` exception: only the `HTTPS_PROXY`/`HTTP_PROXY` keys, only the `job-<uuid>:<token>@` form, and only the configured proxy host.
* Tokens are never logged, persisted, or put in results or metadata. Redaction tests cover all of this.
* **Effort:** 1.5 days.

### Phase 4: lab verification and rollout
* **Lab acceptance:**
  * the rebinding test;
  * an off-target redirect is refused;
  * a token from another job is refused;
  * an expired job is refused;
  * an excluded address is never pinned;
  * lab isolation is unchanged;
  * `verify_proxy_wiring.py` is extended accordingly.
* **Rollout:** build the image with an offline tag, activate the proxy with `--no-deps`, verify, then the worker.
* **Rollback:** retag the previous proxy image (the current global policy keeps working without job credentials only if Phase 3 is rolled back together, so they ship as one release).
* **Effort:** about 1 day.

**Total:** about 7–8 developer days, plus review.

## 3. Interim position (until this ships)
* The DNS-rebinding gap stays **latent**. The worker has no public DNS, so hostname targets in projects with address exclusions fail closed before any request.
* **Do not** give the worker public DNS, and do not widen the proxy policy (for example port 6443 or private ranges for Kubernetes), before this lands.
