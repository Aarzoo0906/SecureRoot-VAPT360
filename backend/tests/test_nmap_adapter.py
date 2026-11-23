"""Day 11: Nmap adapter, XML parser, inventory, worker integration.

No test starts nmap. Process execution is replaced by a fake runner that
returns canned XML; `subprocess.Popen` is patched to fail if anything tries.
"""
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.models.enums import AssetType, ScanModule, ScanStatus, ScopeDecision, Severity
from app.models.finding import Finding
from app.models.scan_profile import ScanProfile
from app.scanners import ErrorCategory, ExecutionStatus, InvalidConfiguration, UnsupportedTarget, registry
from app.scanners.network.nmap import (
    MAX_EXPLICIT_PORTS,
    NmapAdapter,
    NmapScanConfig,
    normalise_port_spec,
)
from app.scanners.network.nmap_xml import MAX_XML_BYTES, parse_nmap_xml
from app.scanners.schemas import ScanTarget
from app.schemas.scan_job import ScanJobCreate
from app.schemas.scope import ScopeEntryCreate
from app.services import scan_job_service, scope_service
from app.workers.execution import ExecutableAllowlist, ExecutionLimits, ProcessResult, ProcessRunner

JOB = uuid.uuid4()
ASSET = uuid.uuid4()
PROJECT = uuid.uuid4()

FORBIDDEN_FLAGS = {"-sS", "-sU", "-sF", "-sX", "-sN", "-sI", "-sA", "-p-", "--script", "-sC", "-A", "-O",
                   "-D", "-S", "-f", "--spoof-mac", "-T4", "-T5", "--min-rate", "-iL", "--badsum", "-e"}

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sT -oX - 10.0.0.0/30" start="1762070400" version="7.93" xmloutputversion="1.05">
<scaninfo type="connect" protocol="tcp" numservices="100" services="21,22,23,80,443"/>
<host starttime="1762070401" endtime="1762070410"><status state="up" reason="syn-ack"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac" vendor="Example"/>
<hostnames><hostname name="gw.lab.example" type="PTR"/><hostname name="gw.lab.example" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="ssh" product="OpenSSH" version="9.2p1 Debian 2" extrainfo="protocol 2.0" method="probed" conf="10"/></port>
<port protocol="tcp" portid="23"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="telnet" method="table" conf="3"/></port>
<port protocol="tcp" portid="80"><state state="closed" reason="conn-refused" reason_ttl="64"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack" reason_ttl="64"/></port>
<port protocol="tcp" portid="8080"><state state="filtered" reason="no-response" reason_ttl="0"/></port>
</ports>
</host>
<host><status state="up" reason="conn-refused"/>
<address addr="10.0.0.2" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="21"><state state="open" reason="syn-ack"/><service name="ftp" product="vsftpd" version="3.0.3"/></port></ports>
</host>
<host><status state="down" reason="no-response"/><address addr="10.0.0.3" addrtype="ipv4"/></host>
<host><status state="up" reason="arp-response"/><address addr="aa:bb:cc:dd:ee:ff" addrtype="mac"/></host>
<runstats><finished time="1762070412" timestr="x" elapsed="12.00" summary="done" exit="success"/><hosts up="3" down="1" total="4"/></runstats>
</nmaprun>
"""

MINIMAL_XML = '<?xml version="1.0"?><nmaprun version="7.93" start="1762070400"><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host></nmaprun>'


# --------------------------------------------------------------------------
# Fakes
# --------------------------------------------------------------------------
class FakeRunner:
    """Stands in for ProcessRunner. Records argv; never starts anything."""

    def __init__(self, stdout=NMAP_XML, exit_code=0, stderr="", timed_out=False, truncated=False):
        self.limits = ExecutionLimits(timeout_seconds=3600, stdout_limit_bytes=MAX_XML_BYTES,
                                      stderr_limit_bytes=65536, grace_seconds=5)
        self.calls: list[tuple[str, list[str], ExecutionLimits]] = []
        self.stdout, self.exit_code, self.stderr, self.timed_out, self.truncated = stdout, exit_code, stderr, timed_out, truncated

    def run(self, executable, args, *, limits=None):
        self.calls.append((executable, list(args), limits))
        return ProcessResult(
            executable=executable, exit_code=None if self.timed_out else self.exit_code,
            stdout=self.stdout, stderr=self.stderr, stdout_truncated=self.truncated,
            stderr_truncated=False, timed_out=self.timed_out, duration_seconds=0.01,
        )


def target(asset_type=AssetType.IP_ADDRESS, value="10.0.0.1") -> ScanTarget:
    return ScanTarget(asset_id=ASSET, project_id=PROJECT, asset_type=asset_type, target=value)


@pytest.fixture(autouse=True)
def no_real_processes(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("Popen must not be called")))


# Operational readiness: private/reserved destinations need an explicit lab
# network, and hostnames are resolved by the platform. The historical tests
# below use 10.0.0.0/8 and 2001:db8::/32 targets, so this module opts in to
# those as its "lab", and DNS is a fixed table (no lookup ever leaves the test).
LAB = "10.0.0.0/8,2001:db8::/32"
DNS = {"host.lab.example": ["10.0.0.7"], "db01.lab.example": ["10.0.0.8"], "a.example.com": ["10.0.0.9"]}


def fake_resolver(host):
    if host not in DNS:
        raise OSError("name not known")
    return list(DNS[host])


@pytest.fixture(autouse=True)
def lab_and_dns(monkeypatch):
    from app.core.config import get_settings
    import app.scanners.network.nmap as nmap_module
    monkeypatch.setattr(get_settings(), "scanner_lab_networks", LAB)
    monkeypatch.setattr(nmap_module, "system_resolver", fake_resolver)


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
def test_default_and_custom_config_valid():
    adapter = NmapAdapter(FakeRunner())
    cfg = adapter.validate_config({})
    assert cfg == {"max_duration_minutes": 60, "port_set": "top-100", "ports": None, "timing": "polite",
                   "host_discovery": True, "service_detection": False}
    cfg = adapter.validate_config({"port_set": "custom", "ports": "443, 80,22,8000-8002,80"})
    assert cfg["ports"] == "22,80,443,8000-8002"
    # The seeded profile config (generic network schema) validates unchanged.
    assert adapter.validate_config({"max_duration_minutes": 60, "port_set": "top-100", "timing": "polite",
                                    "host_discovery": True, "service_detection": False})["port_set"] == "top-100"


@pytest.mark.parametrize("config,fragment", [
    ({"port_set": "all"}, "port_set"),                       # unrestricted scanning is not offered
    ({"port_set": "custom"}, "ports is required"),
    ({"ports": "22"}, "only be set when"),
    ({"port_set": "custom", "ports": "1-65535"}, f"at most {MAX_EXPLICIT_PORTS}"),
    ({"port_set": "custom", "ports": "0,22"}, "invalid port"),
    ({"port_set": "custom", "ports": "22;id"}, "comma-separated"),
    ({"port_set": "custom", "ports": "80-22"}, "invalid port"),
    ({"timing": "aggressive"}, "timing"),
    ({"script": "vuln"}, "script"),
    ({"extra_args": "-sS"}, "extra_args"),
    ({"max_duration_minutes": 1000}, "max_duration_minutes"),
    ({"api_key": "x"}, "credentials"),
])
def test_invalid_config_rejected(config, fragment):
    with pytest.raises(InvalidConfiguration) as exc:
        NmapAdapter(FakeRunner()).validate_config(config)
    assert fragment in exc.value.detail and exc.value.category is ErrorCategory.INVALID_CONFIGURATION


def test_normalise_port_spec_merges_and_limits():
    assert normalise_port_spec("1,2,3,5,4") == "1-5"
    assert normalise_port_spec("443,443,80") == "80,443"
    assert normalise_port_spec("1-1024") == "1-1024"
    with pytest.raises(ValueError):
        normalise_port_spec("1-1025")
    with pytest.raises(ValueError):
        normalise_port_spec("")


# --------------------------------------------------------------------------
# Command construction
# --------------------------------------------------------------------------
def test_default_arguments_are_connect_scan_top_100():
    req = NmapAdapter(FakeRunner()).prepare(JOB, target(), {})
    assert req.arguments == ["-sT", "-n", "-T2", "--max-rate", "50", "--top-ports", "100",
                             "--host-timeout", "3600s", "--max-retries", "2", "-oX", "-", "10.0.0.1"]
    assert req.timeout_seconds == 3600 and req.scanner_id == "nmap-discovery"
    assert req.module is ScanModule.NETWORK


def test_arguments_reflect_options_and_never_contain_forbidden_flags():
    cfg = {"port_set": "custom", "ports": "22,80", "timing": "normal", "host_discovery": False,
           "service_detection": True, "max_duration_minutes": 10}
    req = NmapAdapter(FakeRunner()).prepare(JOB, target(AssetType.NETWORK_RANGE, "10.0.0.0/28"), cfg)
    args = req.arguments
    assert "-T3" in args and "--max-rate" in args and args[args.index("--max-rate") + 1] == "200"
    assert "-Pn" in args and args[args.index("-p") + 1] == "22,80"
    assert "-sV" in args and args[args.index("--version-intensity") + 1] == "2"
    assert args[args.index("--host-timeout") + 1] == "600s"
    assert args[-1] == "10.0.0.0/28" and args[-3:-1] == ["-oX", "-"]
    assert not FORBIDDEN_FLAGS & set(args)
    assert all(arg.startswith("-") or arg.replace(",", "").replace("-", "").replace(".", "").replace("/", "").isalnum() for arg in args)


def test_target_cannot_be_overridden_by_config():
    """The target comes from the approved asset only; config has no slot for it."""
    with pytest.raises(InvalidConfiguration):
        NmapAdapter(FakeRunner()).validate_config({"target": "8.8.8.8"})
    with pytest.raises(InvalidConfiguration):
        NmapAdapter(FakeRunner()).validate_config({"ports": "80", "port_set": "custom", "hosts": "x"})


# --------------------------------------------------------------------------
# Target checks
# --------------------------------------------------------------------------
@pytest.mark.parametrize("asset_type,value,fragment", [
    (AssetType.NETWORK_RANGE, "10.0.0.0/16", "larger than /24"),
    (AssetType.NETWORK_RANGE, "2001:db8::/64", "larger than /120"),
    (AssetType.NETWORK_RANGE, "10.0.0.5/24", "not a valid network_range"),
    (AssetType.IP_ADDRESS, "10.0.0.0/24", "not a valid ip_address"),
    (AssetType.IP_ADDRESS, "999.1.1.1", "not a valid ip_address"),
    (AssetType.DOMAIN, "http://host.example", "not a valid domain"),
    (AssetType.DOMAIN, "host.example; id", "not a valid domain"),
    (AssetType.API, "https://api.example", "does not support asset type"),
    (AssetType.CLOUD_ACCOUNT, "123456789012", "does not support asset type"),
])
def test_unsupported_or_invalid_targets_rejected(asset_type, value, fragment):
    with pytest.raises(UnsupportedTarget) as exc:
        NmapAdapter(FakeRunner()).prepare(JOB, target(asset_type, value), {})
    assert fragment in exc.value.detail


@pytest.mark.parametrize("asset_type,value", [
    (AssetType.NETWORK_RANGE, "10.0.0.0/24"), (AssetType.NETWORK_RANGE, "2001:db8::/120"),
    (AssetType.IP_ADDRESS, "2001:db8::1"), (AssetType.DOMAIN, "host.lab.example"), (AssetType.HOST, "db01.lab.example"),
])
def test_supported_targets_accepted(asset_type, value):
    args = NmapAdapter(FakeRunner()).prepare(JOB, target(asset_type, value), {}).arguments
    # Hostnames are pinned to the platform-resolved, policy-checked address.
    assert args[-1] == (DNS[value][0] if value in DNS else value)


# --------------------------------------------------------------------------
# Execution outcomes
# --------------------------------------------------------------------------
def test_missing_executable_not_allowlisted_and_not_installed(monkeypatch):
    empty = NmapAdapter(ProcessRunner(ExecutableAllowlist.from_setting("")))
    r = empty.run(JOB, target(), {})
    assert r.status is ExecutionStatus.ADAPTER_UNAVAILABLE and "not allowlisted" in r.error.detail
    missing = NmapAdapter(ProcessRunner(ExecutableAllowlist({"nmap": str(__import__("pathlib").Path(sys.executable).parent / "no-nmap-here.exe")})))
    r = missing.run(JOB, target(), {})
    assert r.status is ExecutionStatus.ADAPTER_UNAVAILABLE and "not installed" in r.error.detail
    # Default runner is built from settings, whose allowlist is empty in tests.
    monkeypatch.setattr("app.scanners.network.nmap.get_settings", lambda: type("S", (), {
        "scanner_executables": "", "execution_max_duration_seconds": 3600, "scanner_lab_networks": LAB,
        "execution_stdout_limit_bytes": 1024 * 1024, "execution_stderr_limit_bytes": 65536, "execution_grace_seconds": 5})())
    assert NmapAdapter().run(JOB, target(), {}).status is ExecutionStatus.ADAPTER_UNAVAILABLE


def test_process_timeout():
    r = NmapAdapter(FakeRunner(timed_out=True)).run(JOB, target(), {"max_duration_minutes": 5})
    assert r.status is ExecutionStatus.TIMED_OUT and "300s" in r.error.detail and r.findings == []
    assert r.inventory is None


def test_non_zero_exit_code():
    runner = FakeRunner(stdout="", exit_code=1, stderr="Unknown error\nWARNING: more")
    r = NmapAdapter(runner).run(JOB, target(), {})
    assert r.status is ExecutionStatus.EXECUTION_FAILED
    assert r.error.detail == "nmap exited with status 1: Unknown error"


def test_unresolvable_hostname_fails_before_nmap_runs():
    runner = FakeRunner()
    r = NmapAdapter(runner).run(JOB, target(AssetType.DOMAIN, "nope.invalid"), {})
    assert r.status is ExecutionStatus.TARGET_UNREACHABLE and "could not be resolved" in r.error.detail
    assert runner.calls == []                        # nothing was started


def test_timeout_is_capped_by_runner_limits():
    runner = FakeRunner()
    runner.limits = ExecutionLimits(timeout_seconds=120, stdout_limit_bytes=65536, stderr_limit_bytes=65536, grace_seconds=5)
    NmapAdapter(runner).run(JOB, target(), {"max_duration_minutes": 60})
    executable, args, limits = runner.calls[0]
    assert executable == "nmap" and limits.timeout_seconds == 120 and args[-1] == "10.0.0.1"


@pytest.mark.parametrize("stdout,truncated,status,fragment", [
    ("<nmaprun><host>", False, ExecutionStatus.PARSING_FAILED, "not well-formed"),
    ("", False, ExecutionStatus.PARSING_FAILED, "no output"),
    (NMAP_XML, True, ExecutionStatus.PARSING_FAILED, "truncated"),
    ("<?xml version='1.0'?><root/>", False, ExecutionStatus.INVALID_OUTPUT, "expected <nmaprun>"),
    ('<!DOCTYPE nmaprun [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>', False, ExecutionStatus.INVALID_OUTPUT, "entity"),
    (MINIMAL_XML.replace('state="open"', 'state="weird"'), False, ExecutionStatus.INVALID_OUTPUT, "port state"),
    (MINIMAL_XML.replace('protocol="tcp"', 'protocol="icmp"'), False, ExecutionStatus.INVALID_OUTPUT, "protocol"),
])
def test_bad_output_classified(stdout, truncated, status, fragment):
    r = NmapAdapter(FakeRunner(stdout=stdout, truncated=truncated)).run(JOB, target(), {})
    assert r.status is status and fragment in r.error.detail and r.inventory is None


def test_xml_size_limit():
    big = MINIMAL_XML + "<!-- " + "x" * 2000 + " -->"
    with pytest.raises(Exception) as exc:
        parse_nmap_xml(big, max_bytes=1000)
    assert "exceeds" in str(exc.value)


# --------------------------------------------------------------------------
# Parser and inventory
# --------------------------------------------------------------------------
def test_parser_multiple_hosts_and_ports():
    inv = parse_nmap_xml(NMAP_XML)
    assert inv.scanner_version == "7.93"
    assert inv.started_at == datetime(2025, 11, 2, 8, 0, tzinfo=UTC) and inv.finished_at == datetime(2025, 11, 2, 8, 0, 12, tzinfo=UTC)
    assert (inv.hosts_total, inv.hosts_up, inv.hosts_down) == (4, 3, 1)
    assert [h.address for h in inv.hosts] == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "aa:bb:cc:dd:ee:ff"]
    gw = inv.hosts[0]
    assert gw.address_type == "ipv4" and gw.hostnames == ["gw.lab.example"] and gw.state_reason == "syn-ack"
    assert [(p.port, p.state) for p in gw.ports] == [(22, "open"), (23, "open"), (80, "closed"), (443, "open"), (8080, "filtered")]
    assert [p.port for p in gw.open_ports] == [22, 23, 443]
    ssh = gw.ports[0]
    assert (ssh.service_name, ssh.product, ssh.version, ssh.extra_info, ssh.service_confidence) == ("ssh", "OpenSSH", "9.2p1 Debian 2", "protocol 2.0", 10)
    assert inv.hosts[3].address_type == "mac" and inv.hosts[3].ports == []
    assert inv.hosts[2].state == "down"
    assert inv.summary() == {"hosts_total": 4, "hosts_up": 3, "hosts_down": 1, "open_ports": 4, "services_identified": 3}


def test_parser_missing_service_information_and_runstats():
    inv = parse_nmap_xml(MINIMAL_XML)
    port = inv.hosts[0].ports[0]
    assert port.service_name is None and port.product is None and port.version is None and port.service_confidence is None
    assert port.reason is None and inv.hosts[0].hostnames == [] and inv.finished_at is None
    assert (inv.hosts_total, inv.hosts_up, inv.hosts_down) == (1, 1, 0)


def test_parser_rejects_host_without_address_and_bad_portid():
    with pytest.raises(Exception, match="without an address"):
        parse_nmap_xml('<nmaprun><host><status state="up"/></host></nmaprun>')
    with pytest.raises(Exception, match="portid"):
        parse_nmap_xml('<nmaprun><host><status state="up"/><address addr="1.1.1.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="abc"><state state="open"/></port></ports></host></nmaprun>')


def test_parser_bounds_scanner_strings():
    long = MINIMAL_XML.replace('<state state="open"/>', '<state state="open"/><service name="' + "n" * 500 + '" product="p"/>')
    inv = parse_nmap_xml(long)
    assert len(inv.hosts[0].ports[0].service_name) == 200


# --------------------------------------------------------------------------
# Normalized result
# --------------------------------------------------------------------------
def test_successful_run_separates_inventory_from_findings():
    runner = FakeRunner()
    r = NmapAdapter(runner).run(JOB, target(AssetType.NETWORK_RANGE, "10.0.0.0/30"), {"service_detection": True})
    assert r.status is ExecutionStatus.SUCCEEDED and r.scanner_version == "7.93" and not r.synthetic
    assert r.inventory is not None and r.inventory.open_port_count == 4
    # Only the rule-matched legacy services become (tentative) findings; 22 and 443 do not.
    assert sorted(f.location for f in r.findings) == ["10.0.0.1:23/tcp", "10.0.0.2:21/tcp"]
    telnet = next(f for f in r.findings if f.location.endswith("23/tcp"))
    assert telnet.severity is Severity.MEDIUM and telnet.severity_source == "default"
    assert telnet.confidence.value == "tentative" and telnet.cwe_id == "CWE-319" and telnet.cvss is None
    assert telnet.scanner == "nmap-discovery" and telnet.scanner_finding_id == "exposed-tcp-23"
    assert telnet.asset_id == ASSET and telnet.raw_reference == "host[10.0.0.1]/port[tcp/23]"
    assert r.summary.by_severity[Severity.MEDIUM] == 1 and r.summary.by_severity[Severity.LOW] == 1
    assert r.metadata["hosts_up"] == 3 and r.metadata["open_ports"] == 4 and r.metadata["finding_count"] == 2
    assert r.model_dump_json()
    assert "-sV" in runner.calls[0][1]


def test_clean_run_has_inventory_but_no_findings():
    r = NmapAdapter(FakeRunner(stdout=MINIMAL_XML)).run(JOB, target(), {})
    assert r.is_clean and r.inventory.summary()["open_ports"] == 1 and r.findings == []


def test_inventory_does_not_leak_between_runs():
    adapter = NmapAdapter(FakeRunner())
    ok = adapter.run(JOB, target(), {})
    bad = NmapAdapter(FakeRunner(stdout="<broken")).run(JOB, target(), {})
    assert ok.inventory is not None and bad.inventory is None
    assert adapter.run_metadata(ok.model_dump() and __import__("app.scanners.schemas", fromlist=["RawOutput"]).RawOutput(format="xml", content="x"), []) == {
        "output_format": "xml", "output_truncated": False, "finding_count": 0}


# --------------------------------------------------------------------------
# Worker integration (authorization, audit, no persistence)
# --------------------------------------------------------------------------
@pytest.fixture
def network_profile(db) -> ScanProfile:
    return db.scalar(select(ScanProfile).where(ScanProfile.key == "network-discovery"))


@pytest.fixture
def approved_asset(db, authorization, asset_a, admin):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    return asset_a


@pytest.fixture
def fake_nmap(monkeypatch):
    runner = FakeRunner()
    monkeypatch.setattr(registry.get("nmap-discovery"), "_runner", runner)
    return runner


def nmap_job(db, project, asset, profile, admin, **overrides):
    return scan_job_service.create_scan_job(db, project.id, ScanJobCreate(asset_id=asset.id, profile_id=profile.id, config_overrides=overrides or None), admin)


def test_worker_runs_nmap_job_end_to_end(db, project_a, approved_asset, network_profile, admin, fake_nmap):
    from tests.test_worker import events, make_worker
    job = nmap_job(db, project_a, approved_asset, network_profile, admin, service_detection=True)
    assert job.config["service_detection"] is True and job.scanner == "nmap-discovery"
    worker = make_worker(db)
    worker.run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.COMPLETED, job.error_message
    executable, args, _ = fake_nmap.calls[0]
    assert executable == "nmap" and args[-1] == DNS[approved_asset.target][0] and "-sT" in args and "-sV" in args
    assert approved_asset.target not in args         # Nmap never resolves names itself
    done = events(db, job.id, "execution.completed")[0]
    assert done.metadata_["hosts_up"] == 3 and done.metadata_["open_ports"] == 4 and done.metadata_["finding_count"] == 2
    assert done.metadata_["synthetic"] is False
    stored = db.scalars(select(Finding).where(Finding.asset_id == approved_asset.id)).all()   # Day 14: persisted
    assert len(stored) == 2 and all(f.scanner == "nmap-discovery" and f.first_scan_job_id == job.id == f.last_scan_job_id for f in stored)
    assert {f.scanner_reference for f in stored} == {"exposed-tcp-21", "exposed-tcp-23"}
    assert done.metadata_["findings_created"] == 2 and done.metadata_["findings_persisted"] == 2
    assert events(db, job.id, "findings.ingested")[0].metadata_["occurrence_count"] == 2


def test_worker_rejects_nmap_job_when_authorization_changes(client, db, project_a, approved_asset, network_profile, authorization, asset_a2, admin, admin_headers, fake_nmap):
    from tests.test_worker import events, make_worker
    worker = make_worker(db)
    # Revoked
    job = nmap_job(db, project_a, approved_asset, network_profile, admin)
    client.post(f"/api/v1/authorizations/{authorization.id}/revoke", json={"reason": "stop"}, headers=admin_headers)
    worker.run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and events(db, job.id, "authorization.revalidation")[0].metadata_["reason"] == "revoked"
    assert fake_nmap.calls == []


def test_worker_rejects_expired_and_scope_changed(db, project_a, approved_asset, network_profile, authorization, asset_a2, admin, fake_nmap):
    from tests.test_worker import events, make_worker
    worker = make_worker(db)
    job = nmap_job(db, project_a, approved_asset, network_profile, admin)
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a2.id, decision=ScopeDecision.INCLUDED), admin)
    worker.run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and events(db, job.id, "authorization.revalidation")[0].metadata_["reason"] == "approval_invalidated"

    scope_service.approve_scope(db, authorization.id, admin)
    job2 = nmap_job(db, project_a, approved_asset, network_profile, admin)
    authorization.valid_until = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    worker.run_once(db)
    db.refresh(job2)
    assert job2.status is ScanStatus.FAILED and events(db, job2.id, "authorization.revalidation")[0].metadata_["reason"] == "expired"
    assert fake_nmap.calls == []


def test_worker_detects_approval_mismatch_for_nmap_job(db, project_a, approved_asset, network_profile, authorization, asset_a2, admin, fake_nmap):
    from tests.test_worker import events, make_worker
    job = nmap_job(db, project_a, approved_asset, network_profile, admin)
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a2.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)  # v2: asset still approved, revision differs
    make_worker(db).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and events(db, job.id, "authorization.mismatch")
    assert fake_nmap.calls == []


def test_unauthorized_target_cannot_even_be_queued(db, project_a, asset_a, network_profile, admin, fake_nmap):
    from app.services.exceptions import ScanNotAuthorized
    with pytest.raises(ScanNotAuthorized):
        nmap_job(db, project_a, asset_a, network_profile, admin)
    assert fake_nmap.calls == []


def test_api_cannot_smuggle_nmap_flags(client, db, project_a, approved_asset, network_profile, admin_headers):
    for overrides in ({"port_set": "all"}, {"extra_args": "-sS"}, {"script": "vuln"}, {"target": "8.8.8.8"}):
        r = client.post(f"/api/v1/projects/{project_a.id}/scan-jobs",
                        json={"asset_id": str(approved_asset.id), "profile_id": str(network_profile.id), "config_overrides": overrides},
                        headers=admin_headers)
        assert r.status_code == 422, (overrides, r.text)
    ok = client.post(f"/api/v1/projects/{project_a.id}/scan-jobs",
                     json={"asset_id": str(approved_asset.id), "profile_id": str(network_profile.id),
                           "config_overrides": {"port_set": "custom", "ports": "22,80,443"}},
                     headers=admin_headers)
    assert ok.status_code == 201 and ok.json()["config"]["ports"] == "22,80,443"


# --------------------------------------------------------------------------
# Parser ceilings and worker shutdown (Day 11 completion pass)
# --------------------------------------------------------------------------
def test_parser_rejects_too_many_hosts(monkeypatch):
    import app.scanners.network.nmap_xml as mod
    monkeypatch.setattr(mod, "MAX_HOSTS", 2)
    host = '<host><status state="up"/><address addr="10.0.0.%d" addrtype="ipv4"/></host>'
    xml = '<nmaprun version="7.93">' + "".join(host % i for i in range(3)) + "</nmaprun>"
    with pytest.raises(Exception, match="at most 2"):
        parse_nmap_xml(xml)
    assert len(parse_nmap_xml('<nmaprun version="7.93">' + "".join(host % i for i in range(2)) + "</nmaprun>").hosts) == 2


def test_parser_rejects_too_many_ports(monkeypatch):
    import app.scanners.network.nmap_xml as mod
    monkeypatch.setattr(mod, "MAX_PORTS_PER_HOST", 3)
    port = '<port protocol="tcp" portid="%d"><state state="open"/></port>'
    xml = '<nmaprun version="7.93"><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><ports>' + "".join(port % p for p in range(1, 5)) + "</ports></host></nmaprun>"
    with pytest.raises(Exception, match="at most 3"):
        parse_nmap_xml(xml)


def test_parser_handles_empty_host_list():
    inv = parse_nmap_xml('<nmaprun version="7.93"><runstats><hosts up="0" down="0" total="0"/></runstats></nmaprun>')
    assert inv.hosts == [] and inv.hosts_total == 0 and inv.summary()["open_ports"] == 0


def test_worker_stop_ends_polling_loop(db):
    """Worker cancellation: stop() makes run_forever exit promptly on an empty queue."""
    import threading
    import time as _time
    from tests.test_worker import make_worker
    worker = make_worker(db)
    worker.poll_interval = 0.1
    t = threading.Thread(target=worker.run_forever, daemon=True)
    t.start()
    _time.sleep(0.35)
    assert t.is_alive()
    worker.stop()
    t.join(timeout=3)
    assert not t.is_alive()


# --------------------------------------------------------------------------
# Operational readiness: destination policy, DNS pinning, no false "clean"
# --------------------------------------------------------------------------
from app.core import netpolicy  # noqa: E402

NO_HOST_UP = ('<nmaprun version="7.95"><host><status state="down" reason="no-response"/>'
              '<address addr="93.184.215.14" addrtype="ipv4"/></host>'
              '<runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>')
UNRESOLVED = '<nmaprun version="7.95"><runstats><hosts up="0" down="0" total="0"/></runstats></nmaprun>'


@pytest.mark.parametrize("asset_type,value", [
    (AssetType.IP_ADDRESS, "172.21.0.2"),        # the platform's own Docker networks
    (AssetType.IP_ADDRESS, "192.168.1.10"),
    (AssetType.IP_ADDRESS, "100.64.0.1"),        # CGNAT
    (AssetType.IP_ADDRESS, "127.0.0.1"),
    (AssetType.IP_ADDRESS, "169.254.169.254"),   # cloud metadata
    (AssetType.IP_ADDRESS, "fd00::1"),
    (AssetType.NETWORK_RANGE, "172.21.0.0/24"),
    (AssetType.NETWORK_RANGE, "203.0.113.0/24"),  # documentation range
])
def test_private_and_reserved_targets_refused_without_lab(monkeypatch, asset_type, value):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "scanner_lab_networks", "")
    runner = FakeRunner()
    r = NmapAdapter(runner).run(JOB, target(asset_type, value), {})
    assert r.status is ExecutionStatus.UNSUPPORTED_TARGET and "lab networks" in r.error.detail
    assert runner.calls == []


@pytest.mark.parametrize("value", ["127.0.0.1", "169.254.169.254", "::1"])
def test_loopback_and_link_local_are_never_allowed_even_in_a_lab(value):
    assert not netpolicy.address_allowed(value, netpolicy.parse_lab_networks(LAB))
    r = NmapAdapter(FakeRunner()).run(JOB, target(AssetType.IP_ADDRESS, value), {})
    assert r.status is ExecutionStatus.UNSUPPORTED_TARGET


def test_public_targets_are_allowed_without_lab(monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "scanner_lab_networks", "")
    assert NmapAdapter(FakeRunner()).prepare(JOB, target(AssetType.IP_ADDRESS, "93.184.215.14"), {}).arguments[-1] == "93.184.215.14"
    assert NmapAdapter(FakeRunner()).prepare(JOB, target(AssetType.NETWORK_RANGE, "93.184.215.0/24"), {}).arguments[-1] == "93.184.215.0/24"


def test_range_must_be_entirely_inside_one_lab_network(monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "scanner_lab_networks", "10.77.0.0/25")
    ok = NmapAdapter(FakeRunner()).prepare(JOB, target(AssetType.NETWORK_RANGE, "10.77.0.0/26"), {})
    assert ok.arguments[-1] == "10.77.0.0/26"
    r = NmapAdapter(FakeRunner()).run(JOB, target(AssetType.NETWORK_RANGE, "10.77.0.0/24"), {})
    assert r.status is ExecutionStatus.UNSUPPORTED_TARGET


def test_hostname_resolving_to_internal_address_is_refused(monkeypatch):
    """DNS rebinding / internal names: every resolved address is checked."""
    runner = FakeRunner()
    adapter = NmapAdapter(runner, resolver=lambda host: ["93.184.215.14", "172.21.0.2"])
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "scanner_lab_networks", "")
    r = adapter.run(JOB, target(AssetType.DOMAIN, "rebind.example.org"), {})
    assert r.status is ExecutionStatus.UNSUPPORTED_TARGET and "resolves to a private" in r.error.detail
    assert runner.calls == []


def test_hostname_is_pinned_and_capped(monkeypatch):
    addrs = [f"93.184.215.{i}" for i in range(1, 20)]
    args = NmapAdapter(FakeRunner(), resolver=lambda host: addrs + addrs).prepare(
        JOB, target(AssetType.DOMAIN, "many.example.org"), {}).arguments
    assert args[-8:] == addrs[:8] and "many.example.org" not in args and "-n" in args


@pytest.mark.parametrize("xml", [NO_HOST_UP, UNRESOLVED])
def test_no_host_up_is_a_failure_not_a_clean_result(xml):
    r = NmapAdapter(FakeRunner(stdout=xml)).run(JOB, target(), {})
    assert r.status is ExecutionStatus.TARGET_UNREACHABLE
    assert "no target host responded" in r.error.detail and "Not recorded as a clean result" in r.error.detail
    assert r.findings == [] and r.inventory is None


@pytest.mark.parametrize("value,fragment", [
    ("127.0.0.0/24", "loopback"), ("169.254.0.0/16", "link-local"), ("10.0.0.0/7", "broader"), ("10.0.0.1/24", "not a network"),
])
def test_lab_network_setting_rejects_dangerous_values(value, fragment):
    with pytest.raises(ValueError) as exc:
        netpolicy.parse_lab_networks(value)
    assert fragment in str(exc.value)
    from app.core.config import Settings
    with pytest.raises(Exception):
        Settings(scanner_lab_networks=value, _env_file=None, database_url="postgresql+psycopg://u:p@127.0.0.1:5433/x")
