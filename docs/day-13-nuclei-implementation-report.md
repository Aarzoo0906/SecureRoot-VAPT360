# Day 13 — Nuclei integration and scanner egress proxy

Date: 5 November 2026. Baseline commit: `0b6f892`. Nothing in this report is
committed; Days 11–13 remain uncommitted working-tree changes by policy.

Evidence labels used below: **[executed]** I ran it and saw the result;
**[test]** proven by an automated test; **[source]** read in the code, not
executed; **[not verified]**; **[blocked]**.

---

## A. Executive summary

**Implemented.** A real `nuclei-api` adapter replaces the planned
placeholder behind the seeded `api-passive` profile. It runs a pinned,
checksum-verified Nuclei v3.11.1 binary with three reviewed templates,
through a new default-deny egress proxy, and parses the JSONL output into
normalized findings. ZAP was moved behind the same proxy, which closes the
host-gateway exposure measured on Day 12.

**Operational.**

* Adapter, parser, registry and worker integration: 578 backend tests pass,
  122 of them in `tests/test_nuclei_adapter.py` **[executed]**.
* Worker image with Nuclei and read-only templates builds and passes its
  runtime checks **[executed]**.
* Egress proxy running and healthy; 45-check connectivity matrix passes
  **[executed]**.
* ZAP 2.17.0 healthy behind the proxy, no direct route out **[executed]**.

**Blocked or not done.**

* No live Nuclei scan of a real target. There is no authorized real target
  in this environment, and a real scan needs your explicit approval.
* Finding persistence and cross-run deduplication do not exist in the
  codebase (only the `Finding` model). Results end at the audit event. This
  is Day 14 work, not something Day 13 could "reuse".
* The TLS template set is vendored but disabled (reason in section D).
* The worker *service* was not started through compose. Its image was
  verified with ad-hoc containers using the same hardening flags; starting
  the service would let it claim whatever is queued in the development
  database **[not verified]**.

**Is live scanning permitted?**

> LIVE SCAN STATUS: BLOCKED — EGRESS OR AUTHORIZATION VERIFICATION INCOMPLETE

Egress control is verified. Authorization is the open half: no approved
real target exists and no real scan has been approved. Two residual egress
risks are listed in section G.

---

## B. Development completed

1. `NucleiScanConfig`: closed Pydantic schema, compatible with the seeded
   profile, conservative bounds (rate 1–5, default 2; request timeout 1–10 s,
   default 5; findings 1–500, default 100; process capped at 15 minutes).
2. Template allowlist: one selectable set (`baseline-headers`, three
   templates, three requests); four TLS templates vetted but disabled.
3. Seven templates vendored byte-exact from nuclei-templates v10.5.1 with a
   SHA-256 manifest, licence file and provenance README.
4. `build_arguments()`: fixed-shape argv, every flag verified against the
   pinned binary, server-controlled `-proxy`, forbidden-flag guard.
5. `parse_nuclei_jsonl()`: bounded, per-line tolerant parser with origin
   filtering, secret-field exclusion, validated CVE/CWE/CVSS/references and
   stable fingerprints.
6. `NucleiAdapter`: `validate_config`, `check_target`, `prepare`, `execute`
   (through the existing `ProcessRunner`), `parse`, run metadata. Fails
   closed without a proxy.
7. Registry: `nuclei-api` is now implemented and not synthetic. No database
   migration was needed.
8. Settings: `nuclei_templates_dir`, `scanner_egress_proxy_url`,
   `scanner_allow_private_targets`. `RawOutput.format` accepts `jsonl`.
9. Worker image: pinned Nuclei with checksum verification, templates
   verified against the manifest and made read-only. New
   `backend/.dockerignore` keeps `.env`, `venv` and tests out of the build
   context.
10. Egress proxy image (`infra/egress-proxy`) and compose wiring: new
    internal network `egress_control`; only the proxy is on
    `scanner_egress`; ZAP configured with the proxy and `-silent`.
11. Private-address check hardened in **both** the Nuclei and ZAP adapters:
    it now rejects everything that is not globally routable, which adds
    `100.64.0.0/10` (carrier-grade NAT), `198.18.0.0/15` and IPv4-mapped
    IPv6 forms that `is_private` missed on this Python version.
12. Documentation: root README, backend README (two new sections, ZAP
    egress section rewritten), both `.env.example` files, templates README.

---

## C. Files created and modified

### Created

| Path | Purpose | Important names |
| --- | --- | --- |
| `backend/app/scanners/api/__init__.py` | package marker | — |
| `backend/app/scanners/api/nuclei.py` | config, allowlist, argv, adapter | `NucleiScanConfig`, `TEMPLATE_ALLOWLIST`, `DISABLED_TEMPLATE_SETS`, `FORBIDDEN_FLAGS`, `validate_nuclei_config`, `reject_private_host`, `approved_target_url`, `template_paths`, `build_arguments`, `NucleiAdapter` |
| `backend/app/scanners/api/nuclei_results.py` | JSONL parser | `parse_nuclei_jsonl`, `normalise_location`, `fingerprint`, `ParseStats`, `_record_to_finding`, `_cvss` |
| `backend/scanner-templates/nuclei/**` | 7 vendored templates, `MANIFEST.sha256`, licence, README, `.gitattributes` (`* -text` so Git never rewrites line endings and breaks hashes or signatures) | — |
| `backend/tests/test_nuclei_adapter.py` | 122 tests | `FakeRunner`, `record()`, `jsonl()` |
| `backend/.dockerignore` | keeps secrets and host files out of the build context | — |
| `infra/egress-proxy/Dockerfile` | Squid image, config parsed at build, runs as `proxy` | — |
| `infra/egress-proxy/squid.conf` | the destination policy | `denied_dst`, `denied_names`, `Safe_ports` |
| `docs/day-13-nuclei-implementation-report.md` | this report | — |

### Modified

| Path | Reason |
| --- | --- |
| `backend/app/core/config.py` | three new settings (templates dir, proxy URL, private-target switch) |
| `backend/app/scanners/schemas.py` | `RawOutput.format` gains `"jsonl"` |
| `backend/app/scanners/registry.py` | registers `NucleiAdapter()` instead of the planned placeholder |
| `backend/app/scanners/web/zap_baseline.py` | private-address check uses `is_global` (finding 11 above) |
| `backend/Dockerfile.worker` | pinned Nuclei + checksum; templates copied, verified, read-only |
| `docker-compose.yml` | `egress-proxy` service, `egress_control` network, worker and ZAP rewired, Nuclei allowlist entry and settings |
| `backend/tests/test_scan_jobs.py` | `api-passive` now reports `adapter_implemented: true` |
| `backend/tests/test_scanner_adapters.py` | implemented-adapter lists include `nuclei-api` |
| `backend/tests/test_worker.py` | the "planned adapter" case now uses `mobile-static` |
| `README.md`, `backend/README.md`, `.env.example`, `backend/.env.example` | documentation |

---

## D. Architecture walkthrough

### The job flow

```
React/API → Scan Job → Authorization/Scope → PostgreSQL queue → Worker
          → Nuclei adapter → ProcessRunner → nuclei → JSONL parser
          → Normalized findings → (persistence: not built) → Audit
```

1. **API.** `POST /api/v1/projects/{id}/scan-jobs` with an asset id, a
   profile id and optional `config_overrides`. The React dashboard does not
   call this yet; it still shows demonstration data.
2. **Scan job.** `scan_job_service.create_scan_job` locks the project row,
   merges the profile config with the overrides and asks the adapter to
   validate the result (`scan_profile_service.effective_config` →
   `NucleiAdapter.validate_config`). A bad override is a 422 here; nothing
   is queued.
3. **Authorization and scope, first time.**
   `scope_service.validate_asset_for_scan` requires an active, unexpired
   authorization whose *current* scope approval includes the asset.
   `asset.is_in_scope` is a cache and is never trusted. The job stores the
   authorization id and the approval id it was created under.
4. **Queue.** The job row itself is the queue entry (`status = queued`).
5. **Worker.** `claim_next_job` takes one row with `FOR UPDATE SKIP LOCKED`
   and a lease. `_revalidate` repeats the scope check and compares the
   stored approval revision; any change fails the job before execution.
6. **Adapter.** `ScannerAdapter.run` is a template method:
   `validate_config → check_target → prepare → execute → parse`. Each step's
   exception type maps to one `ExecutionStatus`.
7. **ProcessRunner.** Resolves the name `nuclei` through the allowlist to
   `/usr/local/bin/nuclei`, validates argv, starts it with `shell=False`,
   a scratch `HOME`, a minimal environment, a timeout and bounded readers.
8. **Nuclei.** Sends three requests to the approved URL through the proxy
   and prints one JSON object per match.
9. **Parser.** Turns lines into `NormalizedFinding` objects, dropping
   anything not on the approved origin.
10. **Persistence.** Not built. The findings exist in the `AdapterResult`
    in memory; a test asserts the `findings` table stays empty.
11. **Audit.** `execution.completed` records counts and metadata (versions,
    template set, parse counters), never request or response content.

### Proxy and network architecture

```
host:5433 ── default ── postgres ── db (internal) ── worker ── zap_control (internal) ── zap
                                                        │                                  │
                                                        └──── egress_control (internal) ───┘
                                                                        │
                                                                  egress-proxy ── scanner_egress ── targets
```

* Three `internal` networks have no gateway. A container that is only on
  internal networks cannot send a packet to the internet or to the host,
  whatever software runs in it.
* The proxy is the single container with a route out, and it decides per
  request. Docker can only say *whether* a container has a route; the proxy
  says *where to*.
* The proxy is not on `db`, so nothing that talks to targets can reach
  PostgreSQL. ZAP is not on `db` either.
* Why this mattered: on Day 12 ZAP could connect to `host.docker.internal`
  and so to every port published on this machine, including the other
  project's services. That request now returns the proxy's 403.

Two things measured today changed the design:

* **Nuclei's `ssl` protocol ignores `-proxy`.** A TLS template aimed at a
  refused destination produced no `CONNECT` line in the proxy log at all.
  From the worker that means it can never reach anything, so the TLS set
  would always be empty. It is disabled rather than offered.
* **`-restrict-local-network-access` breaks proxying.** The same request
  that reached the proxy without the flag never reached it with the flag,
  and Nuclei still exited 0 with no output. The flag is not emitted; the
  proxy enforces the policy instead.

---

## E. Actual code walkthrough

All excerpts are from the working tree.

### 1. Pydantic configuration (`nuclei.py`)

```python
class NucleiScanConfig(_BaseConfig):
    max_duration_minutes: int = Field(default=10, ge=5, le=60)
    mode: Literal["passive"] = "passive"
    spec_source: Literal["asset_attribute", "none"] = "asset_attribute"
    template_set: TemplateSet = "baseline-headers"
    max_requests_per_second: int = Field(default=2, ge=1, le=5)
    request_timeout_seconds: int = Field(default=5, ge=1, le=10)
    max_findings: int = Field(default=100, ge=1, le=500)
```

* `_BaseConfig` sets `extra="forbid"`: an unknown key is an error, not
  something silently ignored. That single setting is what rejects `tags`,
  `templates`, `target`, `proxy`, `executable` and every future invention.
* `Literal[...]` is a closed list checked by the type system. `mode` has one
  legal value; there is no "active".
* `Field(ge=, le=)` bounds every number. The user can make the scan slower
  and smaller, never faster than 5 requests per second.

`validate_nuclei_config` runs `_check_shape` first (shared rule: flat dict,
no credential-looking keys) and converts Pydantic's error into the adapter
contract's `InvalidConfiguration`.

### 2. Template allowlist

```python
TemplateSet = Literal["baseline-headers"]

TEMPLATE_ALLOWLIST: dict[str, tuple[str, ...]] = {
    "baseline-headers": (
        "http/misconfiguration/http-missing-security-headers.yaml",
        "http/technologies/tech-detect.yaml",
        "http/miscellaneous/options-method.yaml",
    ),
}
```

The user picks a *name*; the server owns the mapping from name to files.
`template_paths` builds absolute paths and refuses a base directory that is
relative or contains `..`, and any result that leaves the directory:

```python
full = posixpath.normpath(str(base / name))
if not full.startswith(str(base) + "/") or not full.endswith(".yaml"):
    raise InvalidConfiguration(...)
```

A test (`test_vendored_templates_match_allowlist_and_manifest`) checks that
the files on disk, the manifest and the allowlist are the same set and that
each file's hash matches, so the three cannot drift apart.

### 3. Command construction

```python
cfg = validate_nuclei_config(config)                      # never trust the caller
url = approved_target_url(target, allow_private=allow_private)
args = ["-silent", "-jsonl", "-omit-raw", "-duc", "-nc", "-no-stdin",
        "-no-interactsh", "-disable-unsigned-templates"]
args += ["-retries", "0", "-c", "1", "-bulk-size", "1",
         "-rate-limit", str(cfg["max_requests_per_second"]),
         "-timeout", str(cfg["request_timeout_seconds"])]
if proxy_url is not None:
    if not _PROXY_URL.match(proxy_url):
        raise InvalidConfiguration("scanner egress proxy must look like http://host:port")
    args += ["-proxy", proxy_url]
for path in template_paths(cfg["template_set"], templates_dir):
    args += ["-t", path]
args += ["-u", url]
forbidden = FORBIDDEN_FLAGS & set(args)
if forbidden:
    raise InvalidConfiguration(...)
return validate_arguments(args)
```

Line by line:

* The config is validated *again* even though the job service already did.
  A function that builds a command should not depend on its callers being
  careful.
* `-u` comes only from `approved_target_url`, which takes the backend's
  `ScanTarget`, requires asset type `api`, re-parses the URL and rejects
  private and internal hosts.
* Everything else is a literal. Only two numbers vary, and a test
  (`test_only_bounded_numbers_vary`) proves that two extreme configs differ
  in exactly those two argv positions.
* `-omit-raw` keeps request/response pairs out of the output;
  `-no-interactsh` disables out-of-band callbacks; `-duc` stops update
  checks; `-disable-unsigned-templates` makes a modified template refuse to
  load; `-c 1 -bulk-size 1 -retries 0` remove parallelism and retries.
* `FORBIDDEN_FLAGS & set(args)` is a tripwire. The builder never adds those
  flags; if a future edit does, it fails loudly.
* `validate_arguments` (from the worker) rejects shell metacharacters,
  control characters and oversized argv.

### 4. ProcessRunner (`app/workers/execution.py`, unchanged since Day 10)

```python
path = self.allowlist.resolve(executable)          # name -> absolute path, or refuse
argv = [str(path), *validate_arguments(args)]
workdir = tempfile.mkdtemp(prefix="vapt360-exec-")
env = {"PATH": ..., "LANG": "C.UTF-8", "HOME": workdir, "TMPDIR": workdir, ...}
```

The adapter passes the *name* `"nuclei"`. Only the operator's
`SCANNER_EXECUTABLES` setting can turn a name into a path. The child gets a
fresh scratch directory as `HOME` (Nuclei writes its config there; verified)
and none of the worker's environment, so no database URL or key leaks into
the scanner process. The directory is removed in a `finally`.

### 5. Nuclei execution (`NucleiAdapter.prepare` and `execute`)

```python
proxy_url = self._proxy_url or settings.scanner_egress_proxy_url
if not proxy_url:
    raise AdapterUnavailable("scanner egress proxy is not configured ...")
```

Fail closed: no proxy, no process. The timeout is
`min(max_duration_minutes * 60, NUCLEI_MAX_RUNTIME_SECONDS)`.

```python
try:
    result = runner.run(EXECUTABLE_NAME, list(request.arguments), limits=limits)
except ExecutionPolicyError as exc:
    raise AdapterUnavailable(f"nuclei cannot be executed: {exc}") from None
if result.timed_out:
    raise ExecutionTimeout(...)
if result.exit_code != 0:
    first_err = (result.stderr.strip().splitlines() or ["no error output"])[0]
    raise ScannerExecutionFailure(f"nuclei exited with status {result.exit_code}: {first_err}")
return RawOutput(format="jsonl", content=result.stdout, scanner_version=NUCLEI_VERSION,
                 truncated=result.stdout_truncated)
```

Three different failures get three different categories, so the audit log
says *why*: not allowed to start, ran too long, or ran and failed. A dead
proxy is the third: Nuclei exits 1 with `all proxies are dead` (observed).

### 6. JSONL parsing (`nuclei_results.py`)

```python
for index, line in enumerate(lines):
    line = line.strip()
    if not line:
        continue
    stats.lines_total += 1
    if stats.lines_total > MAX_LINES_EXAMINED or len(findings) >= limit:
        stats.truncated = True
        break
    if len(line.encode("utf-8", "replace")) > MAX_LINE_BYTES:
        stats.skipped_oversized += 1
        continue
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        stats.skipped_malformed += 1
        continue
```

Each line is independent, so one bad line costs one record. Limits are
checked before work is done. After the loop:

```python
if stats.records_valid == 0 and unusable > 0:
    raise OutputParsingFailure(...)
```

Lenient per line, strict per run: if *nothing* was usable, the output is
not JSONL at all (for example an error banner) and the run is a parsing
failure rather than a clean result.

### 7. Severity mapping

```python
severity, source = map_severity(SCANNER_ID, info.get("severity"))
```

`app/scanners/severity.py` holds one table per scanner. Nuclei's `info`,
`low`, `medium`, `high`, `critical` and `unknown` map to the platform enum.
An unrecognised label raises, and the parser counts the record as
`skipped_invalid`. A scanner cannot invent a severity.

### 8. Evidence redaction

```python
excerpt_parts = [f"template: {template_id}"]
if matcher:
    excerpt_parts.append(f"matcher: {matcher}")
...
excerpt = (redact_text(" | ".join(excerpt_parts)) or "")[:MAX_EXCERPT]
```

The strongest redaction is not reading the data. `_record_to_finding` never
touches `request`, `response`, `curl-command` or `extracted-results`. What
it does keep goes through `redact_text` and a length cap. The test puts
fake tokens in all four fields and asserts none appears anywhere in the
serialised findings or the audit metadata.

### 9. Fingerprinting

```python
def fingerprint(template_id, matcher, location):
    key = "\x1f".join([SCANNER_ID, template_id.strip().lower(),
                       (matcher or "").strip().lower(), location.lower()])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()
```

Identity is "this check, this matcher, this place". `location` is the
origin plus path with the query string removed, so `?cache=123` does not
create a new finding. The `\x1f` separator stops `("ab","c")` and
`("a","bc")` from colliding.

### 10. Registry integration

```python
reg.register(NucleiAdapter())  # Day 13: allowlisted baseline templates via the egress proxy
```

Profiles refer to adapters by `scanner_adapter = "nuclei-api"`. Because the
seeded profile's config already validates against the new schema, the
database did not change: `alembic check` reports no new operations
**[executed]**.

### 11. Worker execution

The worker did not need a Nuclei-specific line. It calls `adapter.run`,
copies `result.metadata` into the audit event and transitions the job.
`test_worker_runs_nuclei_job_end_to_end` drives a real job through the real
authorization, queue and audit code with only the process faked.

### 12. Proxy enforcement (`squid.conf`)

```
http_access deny manager
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access deny to_localhost
http_access deny denied_names
http_access deny denied_dst
http_access allow clients
http_access deny all
```

Rules are evaluated top to bottom and the first match decides. Every deny
comes before the single allow, and the last line makes "no rule matched"
mean deny. `denied_dst` is a `dst` ACL: Squid resolves the hostname and
compares the *address*, which is why `10.0.0.1.nip.io` (a public name
pointing at a private address) was refused.

One trap found while building it: `::ffff:0:0/96` (IPv4-mapped IPv6) must
not be in the deny list. Squid stores every IPv4 address in that form, so
the entry means "all of IPv4"; Squid warned and ignored it. IPv4-mapped
requests are still refused by the IPv4 rules (tested).

---

## F. Concepts

1. **Nuclei.** A scanner that sends predefined requests and checks the
   answers against patterns. It does not "think"; it runs recipes.
2. **Nuclei template.** One YAML recipe: what to send, and what in the
   response counts as a match. A template can be harmless (read a header) or
   dangerous (exploit a bug), which is why choosing them is the whole risk.
3. **JSONL.** Text where every line is a complete JSON object. A program can
   read results one line at a time and survive one broken line.
4. **Scanner adapter.** A translator. The platform speaks one language
   (config in, normalized findings out); each tool speaks its own. The
   adapter hides the tool behind the same five steps.
5. **Why `shell=False` matters.** With a shell, the text `; rm -rf /` in an
   argument is a second command. Without a shell, it is just odd text handed
   to the program.
6. **Why arguments are a list.** A list has no quoting. Each element is one
   argument exactly as written, so there is nothing to escape and nothing to
   get wrong.
7. **Why templates need an allowlist.** "Run Nuclei" means nothing until you
   know which templates. Letting a user pick tags or ids is letting them pick
   the attack. An allowlist lets a reviewer read every file that can ever run.
8. **Why rate limiting matters.** A scanner that is too fast is a
   denial-of-service against the client you are trying to help.
9. **Why scope is validated twice.** Time passes between queueing and
   running. An authorization can be revoked or expire in between. The second
   check at execution time is the one that counts.
10. **Why worker isolation matters.** The worker runs third-party tools on
    data from untrusted servers. If one is compromised, non-root, read-only
    files, no capabilities and no network route limit what the attacker gets.
11. **Why egress proxies matter.** A firewall-less container can reach your
    own machine and network. The proxy is one place where "where may
    scanners connect" is written down and enforced.
12. **DNS rebinding.** A hostname answers with a public address when it is
    checked and a private one when it is used. Defence: resolve once, check
    the address, and connect to that same address.
13. **SSRF.** Server-side request forgery: tricking a server into making a
    request on your behalf to a place you cannot reach, such as its internal
    network or cloud metadata service. A scanner is an SSRF machine by
    design, so the destinations must be constrained.
14. **Finding normalization.** Turning every tool's result into one shape
    with the same field names, severity scale and identifiers, so the rest
    of the platform never needs to know which tool spoke.
15. **Fingerprinting.** Computing a stable id from the parts of a finding
    that define it, so the same problem found tomorrow is recognised as the
    same problem.
16. **Evidence redaction.** Removing or never storing secrets (tokens,
    cookies, passwords) that appear in requests and responses, because a
    findings database is read by more people than the target system.
17. **Why scanner output is not trusted.** The target controls part of what
    the scanner prints. Output is input: it is size-limited, validated,
    filtered to the approved target and never used to decide authorization.

---

## G. Testing and verification

### Commands and results **[executed]**

| Command | Result |
| --- | --- |
| `python -m pytest -p no:warnings` (in `backend`) | **578 passed** in 132.72 s |
| `python -m pytest -p no:warnings tests/test_nuclei_adapter.py` | **122 passed** in 6.08 s (included above) |
| `python -m compileall -q app tests` | OK |
| `python -m pip check` | No broken requirements found |
| `python -m alembic current` | `a3c368f65aad (head)` |
| `python -m alembic check` | No new upgrade operations detected |
| `npm run build` / `npm run lint` / `npx tsc -b --noEmit` (frontend) | all exit 0 |
| `docker compose config --quiet` (default, and all profiles) | valid |
| `docker compose build worker egress-proxy` | both succeed |
| `git status` | no staged files; HEAD still `0b6f892` |

Test count: 509 before Day 13, 578 now.

### Docker verification **[executed]**

* Build log: `/tmp/nuclei.zip: OK` and seven `...yaml: OK` lines.
* Worker image under the compose hardening flags: `uid=999(vapt)`,
  `CapEff=0000000000000000`, `NoNewPrivs=1`, Nuclei `v3.11.1`, Nmap `7.95`,
  templates and root filesystem not writable, no `.env`, no Docker socket,
  no JWT secret in the environment.
* Inside the image the registry reports `nuclei-api` implemented and the
  adapter returns `unsupported_target` for `host.docker.internal`,
  `169.254.169.254` and `10.0.0.5`.
* Signature enforcement: a copy of `options-method.yaml` with `OPTIONS`
  changed to `DELETE` was refused (`no templates provided for scan`).
* Proxy container: `user=proxy`, read-only, `cap_drop ALL`, no published
  port, on `egress_control` and `scanner_egress` only.
* ZAP: healthy, on `zap_control` and `egress_control` only, proxy setting
  confirmed through its API, zero unsolicited requests after `-silent`.
* The other project's containers were not touched and are all still up.

### Network verification **[executed]**

45 checks from a throwaway container on `egress_control`: 5 direct attempts
blocked, 2 allowed through the proxy, 38 refused with 403. Categories:
loopback, RFC 1918, CGNAT, link-local and metadata, host gateway by address
and by name, other containers, IPv6 loopback/link-local/unique-local,
IPv4-mapped IPv6, wrong ports, `CONNECT` to non-443, and three public names
that resolve to private addresses. Nuclei itself, aimed at
`http://host.docker.internal:5433`, produced two `TCP_DENIED/403` log lines
and no output.

### Warnings

* Squid prints `WARNING: HTTP requires the use of Via` because `via off` is
  set on purpose (do not advertise the proxy to targets).
* Git prints LF→CRLF warnings for text files. Vendored templates are
  protected by `.gitattributes`. A repository-wide `.gitattributes` is still
  an open decision.

### Unresolved issues

1. **No live scan** (authorization and approval absent).
2. **DNS rebinding race in Squid.** Narrow, not closed. See backend README
   "Residual risks".
3. **The proxy does not restrict to the approved target only**, just away
   from non-public destinations. The parser drops off-origin matches.
4. **Empty Nuclei output is ambiguous.** Exit 0 with no lines can mean "no
   match" or "target never answered". Metadata carries
   `target_response_observed` so the platform does not present it as clean;
   a positive reachability signal is future work.
5. **TLS templates disabled** until raw TLS has a policy-enforcing path.
6. **Worker service not started via compose**; an old stopped
   `vapt360-worker` container and the unused `vapt360_internal` network
   still exist. Removing them is your decision.
7. **Images are large**: the proxy reuses the Python base (308 MB) to avoid
   pulling a new base image. A smaller base is a later optimisation.
8. A proxy failure before any request is logged by the worker as
   `execution.started` followed by `execution.failed`, although no process
   ran. Accurate outcome, slightly misleading event name.

---

## H. Practical exercises

1. **Change a safe value.** In `NucleiScanConfig` lower the
   `max_requests_per_second` ceiling from 5 to 3. Run
   `python -m pytest tests/test_nuclei_adapter.py`.
   *Expected:* tests that use 5 fail (`test_valid_configuration_and_defaults`,
   `test_only_bounded_numbers_vary`, `test_registry_exposes_real_adapter`),
   and so would job creation for the seeded profile, which stores 5. Lesson:
   a schema bound is also a compatibility contract with stored profiles.
   Revert.

2. **Add a reviewed template.** Pick a single-GET template from
   nuclei-templates v10.5.1, read it, copy it byte-exact into
   `scanner-templates/nuclei/http/...`, add its SHA-256 to `MANIFEST.sha256`
   and its path to `TEMPLATE_ALLOWLIST["baseline-headers"]`.
   *Expected:* `test_vendored_templates_match_allowlist_and_manifest` fails
   after each partial step and passes only when file, manifest and allowlist
   agree; `test_allowlist_is_small_concrete_and_yaml_only` still passes
   (limit 5 per set); the image build verifies the new hash.

3. **Add a parser test.** Write a test where `matched-at` is
   `https://api.example.com:443/v1/` and assert the location is
   `https://api.example.com/v1/`.
   *Expected:* passes, because `origin_of` drops the default port. Then try
   `HTTPS://API.EXAMPLE.COM/v1` and predict the result before running.

4. **Trace a finding.** Start from the `record()` helper in the tests.
   Follow it through `parse_nuclei_jsonl` → `_record_to_finding` →
   `NormalizedFinding` → `AdapterResult.findings` →
   `ScanWorker._execute` → the `execution.completed` audit event.
   *Expected:* you find that the trail ends at the audit event with
   `finding_count: 4`, and that
   `select(func.count()).select_from(Finding)` is 0. Write down which
   function Day 14 has to add and where it would be called.

5. **Explain a blocked scan.** Read
   `test_worker_rejects_nuclei_job_when_scope_revision_changes`. The asset
   is still approved in the new scope version. Why does the job fail?
   *Expected answer:* the job recorded the approval it was created under;
   the worker compares revisions, and a job is only valid for the exact
   approval a human signed, not for "some approval".

6. **Break the proxy policy on purpose.** In `squid.conf` move
   `http_access allow clients` above `http_access deny denied_dst`, rebuild
   the proxy image, and rerun the matrix script.
   *Expected:* private destinations stop returning 403. Lesson: in
   first-match rule lists, order is the policy. Revert and rebuild.

---

## I. Interview preparation

1. **What does `extra="forbid"` do in Pydantic, and why use it here?**
   It turns unknown keys into validation errors. For security-relevant
   config it means a new dangerous option cannot be passed just because
   nobody thought to block it.

2. **Why `Literal["passive"]` instead of a string with a validator?**
   The allowed values are part of the type: visible in the schema, checked
   automatically, and impossible to forget in a code path.

3. **How does FastAPI turn an invalid override into a 422 here?**
   The service raises a domain error from the adapter's
   `InvalidConfiguration`; the API layer maps it to 422. Validation lives in
   the adapter so the API, the worker and tests share one rule.

4. **Why is `subprocess` called with a list and `shell=False`?**
   No shell means no interpretation of `;`, `|`, `$()` or backticks. Each
   list element is one argument. Command injection needs a shell or an
   option-injection path; the fixed argv removes both.

5. **What is the difference between command injection and argument
   injection?** Command injection adds a new command. Argument injection
   adds a flag to the intended command, for example a URL value starting
   with `-`. Here the URL must parse as `http(s)://...`, and every flag is a
   literal.

6. **Why resolve executables by name through an allowlist?**
   The code asks for `nuclei`; only the operator's setting maps that to a
   path. A bug in an adapter cannot make the worker run `/bin/sh`.

7. **What is JSONL and why does Nuclei use it?**
   One JSON object per line. Results can be streamed, and a truncated file
   loses one record, not the document. The parser drops the last line when
   the runner reports truncation.

8. **How do you parse untrusted tool output safely?**
   Limit total size, line size, line count and result count before doing
   work; validate every field; never let it choose where data is attributed
   (origin filter); never store raw request or response content.

9. **What is SSRF and how does this design prevent the scanner becoming
   one?** The scanner makes requests to URLs from a database. Three layers:
   targets come only from approved assets, the adapter rejects non-public
   hosts, and the proxy refuses non-public addresses after resolving the
   name itself.

10. **What is DNS rebinding and is this system immune?**
    A name that resolves differently at check time and use time. Not
    immune: Squid checks the resolved address and caches it, which narrows
    the window; a proxy that pins the checked address would close it. This
    is documented as a residual risk.

11. **Why can a container on an `internal` Docker network not reach the
    internet?** The network has no gateway and Docker adds no NAT rule for
    it. There is no route, regardless of what runs in the container.

12. **Why run the proxy as a non-root user with a read-only filesystem?**
    It parses traffic from untrusted servers. If it is exploited, the
    attacker cannot rewrite the policy file or gain capabilities.

13. **Why is scope checked at job creation and again in the worker?**
    Authorization is a fact about a moment in time. Only the check at
    execution time protects against revocation, expiry and scope edits made
    after queueing.

14. **How does `FOR UPDATE SKIP LOCKED` make PostgreSQL a queue?**
    Each worker locks the first unlocked queued row; others skip it instead
    of waiting. With a lease and heartbeat, a crashed worker's job can be
    recovered.

15. **What is a fingerprint and what must it not include?**
    A hash of what defines a finding (scanner, check, matcher, location).
    It must not include timestamps, IP addresses, query strings or anything
    else that changes between runs, or deduplication never matches.

16. **How do you test a scanner integration without scanning anything?**
    Fake the process boundary. `FakeRunner` records the argv and returns
    canned output; a fixture makes `subprocess.Popen` raise if anything
    tries to start a process. Authorization, queue and audit code are real.

17. **You found that a hardening flag made the scanner silently do nothing.
    What is the lesson?** Verify behaviour, not intent. A control that turns
    a scan into an empty success produces false assurance, which is a
    security failure of its own. Measure with the real binary, and make
    "nothing observed" distinguishable from "clean".

18. **Why vendor seven templates instead of installing the full template
    repository?** The image then *cannot* run anything unreviewed, whatever
    argument reaches the binary. An allowlist in code plus thousands of
    files on disk is one bug away from running them.

---

## J. Day 14 preparation

Day 13 ends with normalized findings in memory and counts in the audit log.
Day 14 turns them into stored, deduplicated, displayable records.

**What Day 14 inherits.**

* Three adapters (`nmap-discovery`, `zap-baseline`, `nuclei-api`) that all
  return `AdapterResult` with `NormalizedFinding` objects, each carrying a
  fingerprint.
* Per-run parse statistics in metadata.

**Dependencies and technical debt Day 14 must address.**

1. **Persistence.** The `Finding` model has no fingerprint column, no link
   to the scan job that produced it and no first-seen/last-seen pair. This
   needs a migration, which requires your approval before it runs against
   the development database.
2. **Deduplication.** Decide the uniqueness key (project, asset,
   fingerprint) and the upsert rule: new, seen again, reopened, no longer
   observed.
3. **Fingerprint consistency.** Each adapter computes its own. Compare the
   three recipes and move the common part into one function so "same place"
   means the same thing for every scanner.
4. **Severity normalization.** Nuclei's `unknown` maps to informational;
   ZAP uses risk codes; Nmap findings are rule-derived. Record the original
   label next to the normalized one so the mapping can be audited.
5. **Evidence handling.** Today evidence is a short excerpt. Storing more
   requires a redaction policy, size limits and access control first.
6. **Empty-result ambiguity.** Use `target_response_observed` so a run that
   saw nothing is shown as "inconclusive", not "no issues".
7. **Inventory.** Nmap returns a `NetworkInventory` that is also not stored.
8. **Dashboard.** Replace demonstration data with real queries once
   findings exist; keep role checks on every new endpoint.
9. **Carry-over.** DNS-pinning proxy, TLS template path, starting the
   worker service under compose, cleanup of the old network and container,
   repository-wide `.gitattributes`, and the next consolidated commit.
