# Design: per-job egress destination allowlist (SecureRoot VAPT360)

**Status:** design only. Nothing here is implemented or deployed.

> **Reviewed 2026-11-19:** see [plan-per-job-proxy-allowlist.md](plan-per-job-proxy-allowlist.md). The address check in §3.2 (`%<a` at `http_access`, or helper-side re-resolution) does **not** close DNS rebinding reliably (review R1, R2). The plan replaces it with a hosts-only resolver for Squid, fed by the worker's pins. Implement from the plan, not from §3.2.
**Date:** 2026-11-19. **Applies to:** ZAP, Nuclei, Prowler and Kubescape traffic through `egress-proxy` (Squid).

## 1. Problem

Today, Squid's policy is **global**:
* it allows any public address on ports 80 and 443;
* it allows the lab subnet on port 80;
* it denies everything else.

It does not know which job a request belongs to. This leaves three gaps:

1. **DNS rebinding window (ZAP, Nuclei).** The worker validates a host name against the project's exclusions, then the scanner sends the name to Squid, and Squid resolves it **again**. If the answer changes in between, the request goes to an address that was never checked. Today this is closed only because the worker has no public DNS: hostname targets in projects with exclusions fail closed.
2. **Off-target requests.** A scanner that follows a redirect or a link to another public host is allowed. The scope rule says *the approved target only*.
3. **Cloud APIs (Prowler, Kubescape).** These tools need AWS API endpoints, or a Kubernetes API server, that are not the asset's own address. A global allow for `*.amazonaws.com` would be a large hole for every other scanner.

## 2. Goal

Every request through the proxy is attributed to **one running job**. It is allowed only if its destination is in **that job's allowlist**. The allowlist is computed by the worker from the approved asset, at the moment the job starts. It expires with the job.

## 3. Design

### 3.1 Identity: per-job proxy credentials

* At claim time, the worker generates a random job token (32 bytes) and starts the scanner with the proxy URL `http://job-<job_id>:<token>@egress-proxy:3128`.
  * **Nuclei:** `-proxy`.
  * **ZAP:** a per-job `network` proxy setting, which needs a per-job ZAP context. Until then, ZAP runs one job at a time.
  * **Prowler / Kubescape:** `HTTPS_PROXY`. This needs `validate_extra_env` to accept credentials in **this** variable only. Today it refuses them. This is a deliberate, separately reviewed change.
* Squid authenticates with `auth_param basic` through a helper, and rejects any request without valid job credentials (`http_access deny !job_auth`).
* **The token is short-lived and single-job:**
  * it is written only to the shared allowlist store (§3.3) and the scanner's process;
  * it is never logged (Squid's `logformat` uses `%un` = the job id only, never the password);
  * it is never stored in the database.

### 3.2 Destination check: `external_acl_type`

```
external_acl_type job_dst ttl=0 negative_ttl=0 children-max=5 %un %DST %<a %>rd %PORT \
    /usr/local/lib/vapt360/job_acl.py
acl job_allowed external job_dst
http_access deny !job_allowed
```

* `%<a` is the **address Squid actually connects to** (after its own DNS lookup). The check is on that address, not on the name, so DNS rebinding cannot pass it.
  * When `%<a` is not yet known (CONNECT before resolution), the helper resolves the name itself. It then requires every answer to be allowed, and Squid is configured with `dns_v4_first` and a single DNS answer cache.
  * **Open question 1:** confirm `%<a` availability for `http_access` vs `adapted_http_access` in Squid 6.x. If it isn't available there, use `%DST` plus helper-side resolution, with pinning through a `/etc/hosts`-style `hosts_file` written per job.
* `ttl=0`: every request is checked (no stale cache after the job ends).

### 3.3 Allowlist store

* A tmpfs volume, `vapt360_egress_allow`, mounted read-write in the worker and read-only in the proxy.
* One file per running job, `/allow/<job_id>.json`, mode 0640, written atomically (rename) by the worker **before** the scanner starts and deleted in `finally`. It contains:

  ```json
  {"job_id": "...", "token_sha256": "...", "expires_at": "...",
   "addresses": ["93.184.215.9/32"], "names": ["shop.example.com"],
   "ports": [80, 443]}
  ```

* The helper allows only if all of these hold:
  * the file exists;
  * it is unexpired;
  * the token hash matches;
  * the port is listed;
  * the destination address is inside `addresses`.
* **Expiry:** the job's lease plus a grace period. A crashed worker's files are removed by lease recovery, and the helper ignores expired files anyway.

### 3.4 What goes into the allowlist

| Scanner | Allowed destinations |
|---|---|
| ZAP, Nuclei (web, API) | The worker's `pinned_addresses` for the target host (already computed by `validate_resolved_target`), or the literal IP. Ports from the target URL. **No other hosts.** Redirects to other hosts are refused by the proxy (logged as `off_target`). |
| Lab targets | Unchanged: the lab subnet, port 80, only when the target is in `SCANNER_LAB_NETWORKS`. |
| Prowler (AWS) | The AWS service endpoints for the account's configured regions, as a reviewed static list (`sts`, `iam`, `ec2`, `s3`, `cloudtrail`, `config`, `kms`, …) in `infra/egress-proxy/aws-endpoints.txt`. Names are resolved by the helper; the addresses must be public. **The account is not an address.** Account binding is enforced by the adapter (every OCSF record must carry the asset's account id). |
| Kubescape | The API server URL from an asset attribute (`api_server`, to be added), resolved and pinned like a web target. Private addresses are allowed **only** if they're inside an operator-configured `SCANNER_PRIVATE_CLOUD_NETWORKS`, a separate setting from the lab. |

Exclusions are applied **before** the file is written: an address inside an excluded range never enters an allowlist.

### 3.5 Failure behaviour

* No file, wrong token, expired file or helper error → **deny** (Squid's default for external ACL errors is configured as deny, `on_error=deny`).
* Helper timeout → deny.
* The worker can't write the file → the job fails with `adapter_unavailable` before the scanner starts.

## 4. Changes required (when implemented)

1. `infra/egress-proxy/job_acl.py`: the helper. Standard library only, with a line protocol, bounded reads, and no logging of tokens.
2. `squid.conf`: the `auth_param` helper, `external_acl_type`, and rules in this order:
   1. `deny lab_src`;
   2. `deny !job_auth`;
   3. `deny !job_allowed`;
   4. the existing `denied_dst` and port rules, kept as defence in depth.
3. Worker: a `egress_allowlist.write(job, addresses, ports)` / `remove(job)` context manager around `adapter.run`. The token is generated per job and passed to the adapter through `ScanTarget.attributes`; it is **never** persisted.
4. Compose:
   * the tmpfs volume, mounted read-write in the worker and read-only in the proxy;
   * the proxy health check uses a dedicated health token file.
5. Adapters: the proxy URL with credentials (Nuclei `-proxy`, `HTTPS_PROXY` for the cloud adapters, ZAP per-job proxy).
6. Tests:
   * the helper decision matrix (allowed, wrong job, expired, excluded, rebinding: name resolves to a new address, off-target redirect);
   * Squid config parse;
   * a live lab probe after the Docker VM recovery.

## 5. Risks and open questions

1. `%<a` availability at `http_access` time (§3.2).
2. **ZAP** keeps one global proxy setting. Concurrent ZAP jobs would need per-context proxy rules, or one ZAP instance per job. Until then, ZAP jobs must stay serialised.
3. **Basic auth over the internal network** is cleartext, but the network is internal and the token is single-job. That's acceptable; documented.
4. **AWS endpoint list maintenance:** a missing endpoint gives a Prowler check error, which is visible as `checks_errored`. It never silently widens access.
5. **Helper performance:** `ttl=0` means one helper call per request. ZAP's passive baseline sends tens of requests per minute, which is fine. Re-measure for active profiles.

## 6. Relationship to Phase 1 work already in the repo

* **Prowler and Kubescape adapters:**
  * implemented;
  * fail closed without the proxy;
  * send all API traffic via `HTTPS_PROXY`.
  * Until this design is implemented, Squid's **global** policy applies to them. AWS endpoints are public, so they're reachable; a private Kubernetes API server is refused.
* **Squid listener binding:**
  * implemented in the repo, not deployed;
  * removes the lab-side listener, which is independent of this design.
