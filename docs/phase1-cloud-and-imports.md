# Phase 1: cloud posture adapters and report imports

**Status (2026-11-19):**
* Implemented and tested with fixtures.
* **Not deployed:** the worker and proxy images are not rebuilt, because the Docker VM recovery is pending.
* **No live cloud, cluster, vCenter or Greenbone run has been made.**

No secrets appear in this document.

## 1. What was added

| Component | Module | Kind | State |
|---|---|---|---|
| `prowler` | public cloud | subprocess, AWS only | adapter implemented; **cloud scanning NOT READY** (§2.1) |
| `kubescape` | private cloud | subprocess | adapter implemented; **cloud scanning NOT READY** (§2.1); Kubernetes API connectivity **blocked** (§2.2) |
| `greenbone-import` | network | report import (XML) | implemented; usable through the API once the API runs this code |
| `private-cloud-import` | private cloud | report import (VMware posture JSON) | implemented; same as above |
| Squid listener binding | egress | proxy image | in the repo; applied at the next proxy rebuild |
| Per-job destination allowlist | egress | design | [design-per-job-proxy-allowlist.md](design-per-job-proxy-allowlist.md) |

**New asset rules:**
* `kubernetes_cluster` can now be registered. Its target is the cluster name from the kubeconfig; the `context` attribute is optional.
* `cloud_account` accepts `provider=vmware`; the target is the vCenter host name.
* The private-cloud module now accepts `cloud_account` assets (vCenter).
* The frontend form supports both.

## 2. Cloud adapters (Prowler, Kubescape)

**Both:**
* **Credentials are never held by VAPT360.** Settings name *paths* to read-only mounted files:
  * `PROWLER_AWS_CREDENTIALS_FILE`, optional `PROWLER_AWS_CONFIG_FILE`;
  * `KUBESCAPE_KUBECONFIG_FILE`.

  The adapter passes them as `AWS_SHARED_CREDENTIALS_FILE` / `AWS_CONFIG_FILE` / `KUBECONFIG`.
* **Environment allowlist.** `ProcessRunner` now accepts `extra_env`, limited to an allowlist of location and selector variables. It refuses:
  * any other name (for example `AWS_SECRET_ACCESS_KEY` or `LD_PRELOAD`);
  * values with shell metacharacters or newlines;
  * proxy URLs carrying credentials.
* **Fail closed.** A run never starts without:
  * `SCANNER_EGRESS_PROXY_URL`;
  * the credential or kubeconfig file;
  * (Kubescape) `KUBESCAPE_ARTIFACTS_DIR`.
* **Identity binding.** Every Prowler record must carry the asset's AWS account id, and the Kubescape report's `clusterName` must equal the asset. Otherwise the **whole run is refused**.
* **Bounded output.** The report is written to a private per-run directory, read up to 10 MiB, and the directory is always deleted. A truncated report is refused, not partially parsed.
* **Fixed argv vocabulary.** Exact argv is pinned by tests. A forbidden-flag set blocks:
  * Prowler: inline keys, Security Hub or Slack sending, custom checks, fixers;
  * Kubescape: `--submit`, host scan, image scan, fix.

**Prowler:**
* Uses profile `vapt360-<account id>`.
* Runs `--output-formats json-ocsf --status FAIL --ignore-exit-code-3`.
* CIS levels 1 and 2 both run `--compliance cis_3.0_aws`, because Prowler has no level selector. `all` runs every check.

**Kubescape:**
* Frameworks: `cis` → `cis-v1.23-t1.0.1`, `nsa-cisa` → `nsa`, `all` → `allcontrols`.
* Runs with `--keep-local --use-artifacts-from <dir>`, so nothing is downloaded or submitted.
* Creates one finding per failed control per resource. Severity comes from `scoreFactor` (1–3 low, 4–6 medium, 7–8 high, 9–10 critical).

### 2.1 Cloud scanning readiness: NOT READY

The adapters are implemented and fixture-tested. **That alone does not make cloud scanning available.** Until every item below is done and a live, authorized run has been tested end to end (browser → API → worker → scanner → findings), Prowler and Kubescape jobs end as `adapter_unavailable` and nothing runs.

| # | Requirement | Prowler | Kubescape | State |
|---|---|---|---|---|
| C1 | **Pinned release.** The latest found on 2026-11-19, from source: Prowler **5.50.0**; Kubescape v3 **3.0.48** (legacy line; current is **v4.0.21**, so a v3/v4 decision is needed). | needed | needed | not done |
| C2 | **Checksum-verified install** in the worker image. Prowler is a Python package with many dependencies: use its own venv (e.g. `/opt/prowler`) and an **online** build. Kubescape is a single release binary plus its SHA-256. | needed | needed | not done |
| C3 | **Binary-level argv check** (`prowler aws -h`, `kubescape scan framework -h`). Flags are confirmed against source only. Kubescape output shape (`clusterName` value, `results[].controls[]`) and the `allcontrols` name are unconfirmed. | needed | needed | not done |
| C4 | **`SCANNER_EXECUTABLES`** extended with `prowler=…;kubescape=…`. | needed | needed | not done |
| C5 | **Credentials as Compose secrets**, read-only. AWS: `aws_credentials` (+ `aws_config`), with a profile `vapt360-<account>` that assumes a SecurityAudit + ViewOnlyAccess role. Kubernetes: a `view`-only kubeconfig. Plus settings `PROWLER_AWS_CREDENTIALS_FILE` / `PROWLER_AWS_CONFIG_FILE` / `KUBESCAPE_KUBECONFIG_FILE`. | needed | needed | not done |
| C6 | **Offline framework files**: `kubescape download artifacts` at build time into `/opt/kubescape-artifacts`, plus `KUBESCAPE_ARTIFACTS_DIR`. Not yet confirmed: that `--use-artifacts-from` makes no network calls. | n/a | needed | not done |
| C7 | **Network path.** AWS API endpoints are public HTTPS, which the current proxy policy allows. A per-job destination allowlist is recommended before production. The Kubernetes API is a separate blocker (§2.2). | partly | **blocked** | — |
| C8 | **Identity check before the scan** (audit D6). Today the account/cluster binding is checked on the results, *after* the read-only scan. | recommended | recommended | not done |
| C9 | **Worker memory.** 1 GB may be too little for large AWS accounts. | check | check | — |
| C10 | **Live end-to-end test** on an authorized test account / cluster. | needed | needed | not done |

### 2.2 Separate blocker: Kubernetes API connectivity

Kubescape talks to the cluster's API server through the egress proxy (`HTTPS_PROXY`). The proxy policy refuses:
* any port other than 80/443 (`deny !Safe_ports`, `deny CONNECT !SSL_ports`). Self-managed and on-premises API servers usually listen on **6443**;
* every private or special-purpose address (`denied_dst`). On-premises and private-endpoint clusters (EKS/AKS/GKE private) resolve to such addresses.

**So Kubescape can reach only a managed cluster whose API endpoint is public and on 443.**

**The proxy policy is deliberately NOT changed.** Opening 6443 or private ranges globally would let every scanner (ZAP, Nuclei) reach them. Options for a reviewed design:
1. **Per-job destination allowlist** (`docs/design-per-job-proxy-allowlist.md`): only the Kubescape job's own, authorized API endpoint (address + port) is allowed, only for that job. This is the preferred option.
2. **A dedicated Kubernetes egress path:** a separate internal network and proxy instance, used only by Kubescape, whose policy allows exactly the approved API endpoints from an operator-maintained list (`SCANNER_PRIVATE_CLOUD_NETWORKS`), separate from the lab setting.
3. **Run Kubescape inside the cluster** (operator-run, read-only) and import its JSON through a report import (like Greenbone/VMware). This needs no network path from VAPT360 at all.

Any of these needs a design review and approval **before** implementation.

## 3. Report imports

```
POST /api/v1/projects/{project_id}/assets/{asset_id}/imports/greenbone   Content-Type: application/xml | text/xml
POST /api/v1/projects/{project_id}/assets/{asset_id}/imports/vmware      Content-Type: application/json
```

**Access, scope and limits:**
* Analyst or admin role, and project membership. Rate limited to 10 per 10 minutes per user. The body is the raw file, capped by `IMPORT_MAX_BYTES` (10 MiB).
* **Same gate as a scan** (`validate_asset_for_scan`): not approved, excluded, revoked or expired → 409 with the reason code, and nothing is recorded.

**What an import creates:**
* A **COMPLETED** scan job with no profile, so it can't be claimed by a worker or rerun.
* Its config records only the format, SHA-256 and size; the file itself is not stored.
* Findings go through the normal `ingest_result`, so deduplication, occurrences and reopening all work.
* Audit events `scan_job.imported` and `findings.ingested`.
* The job's outcome is `partial` when anything was dropped.

**Greenbone:**
* Input must be **strict UTF-8** (optional UTF-8 BOM). UTF-16/UTF-32, other byte-order marks, NUL bytes, invalid UTF-8 and non-UTF-8 encoding declarations are refused, and the parser is forced to UTF-8 (audit D1).
* Any DOCTYPE or ENTITY declaration is refused.
* Results are dropped (and counted) when they are:
  * for a host other than the asset;
  * for a host inside the project's excluded ranges;
  * below QoD 70;
  * carrying an invalid OID.
* Severity comes from CVSS when it's present, otherwise from the threat label.

**VMware format `vapt360-vmware-posture/1`:**
* Nesting deeper than 16 levels is refused before decoding, and any decoder error is a 422. The import service also turns unexpected parser errors into 422, never 500 (audit D2).
* Documented in `backend/app/scanners/imports/vmware.py`.
* It's a strict schema: unknown keys are refused, and `vcenter` must equal the asset.
* Only `fail` entries become findings.
* VAPT360 never connects to vCenter; the operator's own read-only tooling produces the file.

Import adapters can't back a scan profile, and `execute` refuses.

## 4. Squid listener binding

* Before Squid starts, `infra/egress-proxy/select_listen.py` writes `/run/vapt360-squid/listen.conf`, which `squid.conf` includes. It contains:
  * `http_port <egress-control address>:3128`;
  * `http_port 127.0.0.1:3128` for the health check.
* The lab address and the address carrying the default route (`scanner_egress`) are excluded. If there isn't **exactly one** candidate, the proxy doesn't start (fail closed).
* **Effect:** lab hosts can no longer open a TCP connection to Squid at all. Today Squid's first rule only refuses their requests.
* **Applies at the next proxy build:** `infra/egress-proxy/Dockerfile` or the offline `infra/offline-refresh/Dockerfile.egress-proxy`. **Not built.**
* After deployment, re-run `infra/lab/isolation_probe.py`:
  * lab → `egress-proxy:3128` must now be **blocked**;
  * `proxy_probe.py` from the worker must still pass.

## 5. Tests

| File | Tests |
|---|---|
| `tests/test_cloud_adapters.py` | 34: env allowlist (unit and a real child process), Prowler and Kubescape argv, closed config, target rules, parsers, identity binding, fail-closed settings, end to end with a fake runner |
| `tests/test_report_imports.py` | 25: Greenbone and VMware parsers, XML safety, host and exclusion filtering, endpoint gate (approval, exclusion, media type, size, membership), job shape, idempotent re-import |
| `tests/test_squid_listen.py` | 8: listener selection, fail-closed cases, config and Dockerfile wiring |
| frontend `src/utils/assets.test.ts` | +2: vCenter and cluster validation |
