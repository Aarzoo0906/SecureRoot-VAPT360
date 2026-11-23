"""Day 14: finding ingestion (service level) and its worker integration."""
import hashlib
import json
import threading
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select, text

from app.models.asset import Asset
from app.models.enums import AssetType, Confidence, FindingStatus, ScanModule, ScanStatus, ScopeDecision, Severity
from app.models.finding import Finding
from app.models.finding_occurrence import FindingOccurrence
from app.models.finding_status_change import FindingStatusChange
from app.models.scan_job import ScanJob
from app.scanners.identity import identify
from app.scanners.schemas import AdapterResult, CvssInfo, EvidenceReference, ExecutionStatus, NormalizedFinding
from app.schemas.scope import ScopeEntryCreate
from app.services import finding_lifecycle, finding_service, scope_service
from app.services.exceptions import ValidationFailed
from app.services.finding_service import MAX_FINDINGS_PER_JOB, IngestStats, safe_evidence_excerpt, safe_metadata
from tests.conftest import default_org_id

NOW = datetime.now(UTC)
SECRETS = ("Bearer SECRET-TOKEN-abcdef0123456789", "session=SECRET-COOKIE-VALUE", "password=SECRET-PW",
           "-----BEGIN RSA PRIVATE KEY-----\nSECRETKEYMATERIAL\n-----END RSA PRIVATE KEY-----", "AKIAABCDEFGHIJKLMNOP")


def make_job(db, asset: Asset, scanner="zap-baseline", module=ScanModule.WEB) -> ScanJob:
    job = ScanJob(project_id=asset.project_id, asset_id=asset.id, module=module, scanner=scanner, status=ScanStatus.RUNNING)
    db.add(job)
    db.commit()
    return job


def finding(asset: Asset, *, rule="10020", title="Missing Anti-clickjacking Header", location="https://a.example.com/login",
            scanner="zap-baseline", severity=Severity.MEDIUM, excerpt="param: x | evidence: header absent", **overrides) -> NormalizedFinding:
    values = dict(
        title=title, severity=severity, severity_source="scanner", scanner_severity="Medium", confidence=Confidence.FIRM,
        asset_id=asset.id, location=location, scanner=scanner, scanner_finding_id=rule, cwe_id="CWE-1021",
        references=["https://owasp.org/x"], first_seen=NOW, last_seen=NOW, raw_reference="alerts[0]",
        evidence=[EvidenceReference(kind="excerpt", reference="zap/1/0", excerpt=excerpt)] if excerpt else [],
    )
    values.update(overrides)
    return NormalizedFinding(**values)


def result(job: ScanJob, findings: list[NormalizedFinding], *, synthetic=False, scanner=None, finished=None,
           status=ExecutionStatus.SUCCEEDED, version="2.17.0") -> AdapterResult:
    return AdapterResult(
        job_id=job.id, scanner_id=scanner or job.scanner, scanner_version=version, status=status,
        started_at=(finished or NOW) - timedelta(seconds=5), finished_at=finished or NOW, findings=findings,
        synthetic=synthetic, metadata={},
    )


@pytest.fixture
def approved_asset(db, authorization, asset_a, admin):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    return asset_a


@pytest.fixture
def job(db, asset_a) -> ScanJob:
    return make_job(db, asset_a)


def stored(db, asset) -> list[Finding]:
    return db.scalars(select(Finding).where(Finding.asset_id == asset.id).order_by(Finding.title)).all()


# --------------------------------------------------------------------------
# First ingestion
# --------------------------------------------------------------------------
def test_ingest_creates_finding_occurrence_and_history(db, asset_a, job):
    f = finding(asset_a, identity_extra="x", cvss=CvssInfo(version="3.1", base_score=6.1, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"))
    stats = finding_service.ingest_result(db, job, result(job, [f]))
    db.commit()
    assert (stats.created_count, stats.updated_count, stats.occurrence_count, stats.duplicate_count) == (1, 0, 1, 0)
    assert stats.failed_count == 0 and stats.skipped_count == 0 and stats.findings_reported == 1

    [row] = stored(db, asset_a)
    expected = identify(f, asset_type=asset_a.asset_type, asset_target=asset_a.target)
    assert row.fingerprint == expected.fingerprint and row.fingerprint_version == 2
    assert row.correlation_key == expected.correlation_key is not None
    assert row.project_id == asset_a.project_id and row.first_scan_job_id == job.id == row.last_scan_job_id
    assert row.first_seen_at == row.last_seen_at == NOW and row.occurrence_count == 1 and row.reopened_count == 0
    assert row.status is FindingStatus.OPEN and row.resolved_at is None
    assert row.scanner == "zap-baseline" and row.scanner_reference == "10020"
    assert row.severity is Severity.MEDIUM and row.scanner_severity == "Medium" and row.severity_source == "scanner"
    assert row.confidence is Confidence.FIRM and row.cwe_id == "CWE-1021" and row.references == ["https://owasp.org/x"]
    assert float(row.cvss_score) == 6.1 and row.cvss_version == "3.1" and row.cvss_vector.startswith("CVSS:3.1/")
    assert row.evidence is None                                     # legacy column unused by the new flow

    [occ] = row.occurrences
    assert occ.scan_job_id == job.id and occ.asset_id == asset_a.id and occ.seen_at == NOW
    assert occ.scanner_version == "2.17.0" and occ.severity is Severity.MEDIUM and occ.raw_reference == "alerts[0]"
    assert occ.evidence_excerpt == "param: x | evidence: header absent"
    assert occ.evidence_sha256 == hashlib.sha256(occ.evidence_excerpt.encode()).hexdigest()
    assert occ.metadata_ == {"confidence": "firm", "severity_source": "scanner", "scanner_severity": "Medium",
                             "cvss_score": 6.1, "evidence_items": 1, "identity_extra": "x"}
    [change] = row.status_changes
    assert change.from_status is None and change.to_status is FindingStatus.OPEN and change.changed_by_id is None


def test_ingest_is_idempotent_per_job(db, asset_a, job):
    r = result(job, [finding(asset_a), finding(asset_a, rule="10021", title="X-Content-Type-Options Missing")])
    first = finding_service.ingest_result(db, job, r)
    again = finding_service.ingest_result(db, job, r)
    db.commit()
    assert (first.created_count, first.occurrence_count) == (2, 2)
    assert (again.created_count, again.updated_count, again.occurrence_count, again.duplicate_count) == (0, 0, 0, 2)
    rows = stored(db, asset_a)
    assert len(rows) == 2 and all(r.occurrence_count == 1 and len(r.occurrences) == 1 for r in rows)
    assert db.scalar(select(func.count()).select_from(FindingStatusChange)) == 2


# --------------------------------------------------------------------------
# Repeat observation
# --------------------------------------------------------------------------
def test_repeat_scan_updates_the_same_finding(db, asset_a, job):
    finding_service.ingest_result(db, job, result(job, [finding(asset_a)]))
    db.commit()
    later = make_job(db, asset_a)
    later_time = NOW + timedelta(hours=2)
    stats = finding_service.ingest_result(db, later, result(
        later, [finding(asset_a, title="Missing Anti-clickjacking Header (renamed)", severity=Severity.HIGH,
                        scanner_severity="High", location="https://a.example.com/login?next=/x")], finished=later_time))
    db.commit()
    assert (stats.created_count, stats.updated_count, stats.occurrence_count) == (0, 1, 1)
    [row] = stored(db, asset_a)
    assert row.occurrence_count == 2 and len(row.occurrences) == 2
    assert row.first_seen_at == NOW and row.last_seen_at == later_time
    assert row.first_scan_job_id == job.id and row.last_scan_job_id == later.id
    assert row.title.endswith("(renamed)") and row.severity is Severity.HIGH and row.scanner_severity == "High"
    assert row.status is FindingStatus.OPEN and len(row.status_changes) == 1    # no new history for a repeat


def test_out_of_order_results_keep_the_latest_last_seen(db, asset_a, job):
    finding_service.ingest_result(db, job, result(job, [finding(asset_a)], finished=NOW))
    older = make_job(db, asset_a)
    finding_service.ingest_result(db, older, result(older, [finding(asset_a)], finished=NOW - timedelta(days=1)))
    db.commit()
    [row] = stored(db, asset_a)
    assert row.last_seen_at == NOW and row.first_seen_at == NOW and row.occurrence_count == 2
    assert row.last_scan_job_id == older.id    # the most recently *ingested* job


@pytest.mark.parametrize("status", [FindingStatus.CONFIRMED, FindingStatus.IN_PROGRESS, FindingStatus.ACCEPTED_RISK, FindingStatus.FALSE_POSITIVE])
def test_analyst_statuses_survive_redetection(db, asset_a, job, analyst, status):
    finding_service.ingest_result(db, job, result(job, [finding(asset_a)]))
    db.commit()
    [row] = stored(db, asset_a)
    until = NOW + timedelta(days=30) if status is FindingStatus.ACCEPTED_RISK else None
    finding_lifecycle.change_status(db, row, status, actor=analyst, reason="analyst decision", risk_accepted_until=until)
    db.commit()
    later = make_job(db, asset_a)
    stats = finding_service.ingest_result(db, later, result(later, [finding(asset_a)], finished=NOW + timedelta(hours=1)))
    db.commit()
    db.refresh(row)
    assert row.status is status and stats.reopened_count == 0 and row.occurrence_count == 2
    assert row.risk_accepted_until == until and row.status_changed_by_id == analyst.id


def test_resolved_finding_reported_again_is_reopened(db, asset_a, job, analyst):
    finding_service.ingest_result(db, job, result(job, [finding(asset_a)]))
    db.commit()
    [row] = stored(db, asset_a)
    finding_lifecycle.change_status(db, row, FindingStatus.RESOLVED, actor=analyst, reason="patched in release 4.2")
    db.commit()
    db.refresh(row)
    assert row.status is FindingStatus.RESOLVED and row.resolved_at is not None

    later = make_job(db, asset_a)
    when = NOW + timedelta(days=3)
    stats = finding_service.ingest_result(db, later, result(later, [finding(asset_a)], finished=when))
    db.commit()
    db.refresh(row)
    assert stats.reopened_count == 1 and row.status is FindingStatus.OPEN and row.resolved_at is None
    assert row.reopened_count == 1 and row.status_changed_at == when and row.status_changed_by_id is None
    last = row.status_changes[-1]
    assert (last.from_status, last.to_status, last.changed_by_id) == (FindingStatus.RESOLVED, FindingStatus.OPEN, None)
    assert "reported again" in last.reason


def test_absent_finding_is_not_resolved(db, asset_a, job):
    finding_service.ingest_result(db, job, result(job, [finding(asset_a), finding(asset_a, rule="10021", title="Other")]))
    db.commit()
    later = make_job(db, asset_a)
    finding_service.ingest_result(db, later, result(later, [finding(asset_a)], finished=NOW + timedelta(hours=1)))   # 10021 absent
    db.commit()
    other = next(r for r in stored(db, asset_a) if r.scanner_reference == "10021")
    assert other.status is FindingStatus.OPEN and other.occurrence_count == 1 and other.last_scan_job_id == job.id


# --------------------------------------------------------------------------
# Identity rules through the service
# --------------------------------------------------------------------------
def test_parameters_and_scanners_stay_separate_but_query_strings_do_not(db, asset_a, job):
    nuclei_job = make_job(db, asset_a, scanner="nuclei-api", module=ScanModule.API)
    finding_service.ingest_result(db, job, result(job, [
        finding(asset_a, rule="40012", title="XSS", identity_extra="q"),
        finding(asset_a, rule="40012", title="XSS", identity_extra="page"),
        finding(asset_a, rule="40012", title="XSS", identity_extra="q", location="https://a.example.com/login?x=1"),
    ]))
    finding_service.ingest_result(db, nuclei_job, result(nuclei_job, [
        finding(asset_a, scanner="nuclei-api", rule="http-missing-security-headers", identity_extra="x-frame-options",
                location="https://a.example.com/", title="HTTP Missing Security Headers"),
    ]))
    db.commit()
    rows = stored(db, asset_a)
    assert len(rows) == 3                                       # q, page, nuclei; the ?x=1 row merged into q
    xss_q = next(r for r in rows if r.scanner == "zap-baseline" and r.occurrence_count == 1 and r.title == "XSS")
    assert sum(r.scanner == "zap-baseline" for r in rows) == 2 and xss_q is not None
    zap_header = None
    nuclei = next(r for r in rows if r.scanner == "nuclei-api")
    assert nuclei.correlation_key is not None and all(r.correlation_key is None for r in rows if r.scanner == "zap-baseline")
    # Same weakness from ZAP joins the nuclei group without merging rows.
    finding_service.ingest_result(db, job, result(job, [finding(asset_a, rule="10020")]))
    db.commit()
    zap_header = next(r for r in stored(db, asset_a) if r.scanner_reference == "10020")
    assert zap_header.correlation_key == nuclei.correlation_key and zap_header.id != nuclei.id


def test_nmap_domain_asset_keeps_identity_across_dns_changes(db, asset_a):
    job1 = make_job(db, asset_a, scanner="nmap-discovery", module=ScanModule.NETWORK)
    job2 = make_job(db, asset_a, scanner="nmap-discovery", module=ScanModule.NETWORK)
    telnet = dict(scanner="nmap-discovery", rule="exposed-tcp-23", title="Telnet service exposed", severity=Severity.MEDIUM,
                  scanner_severity=None, severity_source="default", excerpt=None)
    finding_service.ingest_result(db, job1, result(job1, [finding(asset_a, location="203.0.113.7:23/tcp", **telnet)]))
    finding_service.ingest_result(db, job2, result(job2, [finding(asset_a, location="198.51.100.9:23/tcp", **telnet)], finished=NOW + timedelta(days=1)))
    db.commit()
    [row] = stored(db, asset_a)
    assert row.occurrence_count == 2 and row.scanner_severity is None and row.severity_source == "default"
    assert row.occurrences[0].evidence_excerpt is None and row.occurrences[0].evidence_sha256 is None


def test_other_assets_never_merge(db, asset_a, asset_a2):
    j1, j2 = make_job(db, asset_a), make_job(db, asset_a2)
    finding_service.ingest_result(db, j1, result(j1, [finding(asset_a)]))
    finding_service.ingest_result(db, j2, result(j2, [finding(asset_a2)]))
    db.commit()
    assert len(stored(db, asset_a)) == 1 and len(stored(db, asset_a2)) == 1
    assert stored(db, asset_a)[0].fingerprint != stored(db, asset_a2)[0].fingerprint


# --------------------------------------------------------------------------
# Refusals and exclusions
# --------------------------------------------------------------------------
def test_synthetic_results_store_nothing(db, asset_a):
    job = make_job(db, asset_a, scanner="mock")
    r = result(job, [finding(asset_a, scanner="mock", synthetic=True)], synthetic=True)
    stats = finding_service.ingest_result(db, job, r)
    db.commit()
    assert stats.skipped_count == 1 and stats.skipped_reasons == {"synthetic": 1} and stats.created_count == 0
    assert db.scalar(select(func.count()).select_from(Finding)) == 0
    assert db.scalar(select(func.count()).select_from(FindingOccurrence)) == 0


def test_wrong_job_scanner_status_or_asset_are_refused(db, asset_a, asset_a2, job):
    other = make_job(db, asset_a2)
    with pytest.raises(ValidationFailed, match="does not belong"):
        finding_service.ingest_result(db, job, result(other, [finding(asset_a2)]))
    with pytest.raises(ValidationFailed, match="adapter"):
        finding_service.ingest_result(db, job, result(job, [finding(asset_a)], scanner="nuclei-api"))
    with pytest.raises(ValidationFailed, match="succeeded"):
        finding_service.ingest_result(db, job, AdapterResult(
            job_id=job.id, scanner_id=job.scanner, status=ExecutionStatus.EXECUTION_FAILED, started_at=NOW, finished_at=NOW,
            error={"category": "scanner_execution_failure", "detail": "boom"}))
    with pytest.raises(ValidationFailed, match="another project|missing"):
        finding_service.ingest_result(db, job, result(job, [finding(asset_a)]), asset=asset_a2)
    assert db.scalar(select(func.count()).select_from(Finding)) == 0


def test_findings_for_other_assets_or_scanners_are_counted_as_failed(db, asset_a, asset_a2, job):
    stats = finding_service.ingest_result(db, job, result(job, [
        finding(asset_a), finding(asset_a2), finding(asset_a, rule="t", scanner="nuclei-api"),
    ]))
    db.commit()
    assert stats.created_count == 1 and stats.failed_count == 2
    assert stats.skipped_reasons == {"wrong_asset": 1, "wrong_scanner": 1}
    assert len(stored(db, asset_a)) == 1 and stored(db, asset_a2) == []


def test_per_job_cap(db, asset_a, job, monkeypatch):
    monkeypatch.setattr(finding_service, "MAX_FINDINGS_PER_JOB", 3)
    stats = finding_service.ingest_result(db, job, result(job, [finding(asset_a, identity_extra=f"p{i}") for i in range(5)]))
    db.commit()
    assert stats.created_count == 3 and stats.skipped_reasons == {"over_cap": 2}
    assert MAX_FINDINGS_PER_JOB == 500  # the real limit matches the Nuclei hard cap


# --------------------------------------------------------------------------
# Evidence safety
# --------------------------------------------------------------------------
def test_evidence_is_redacted_bounded_and_hashed(db, asset_a, job):
    planted = " | ".join(["Authorization: " + SECRETS[0], "Set-Cookie: " + SECRETS[1], SECRETS[2], SECRETS[3], "key " + SECRETS[4]])
    # Two parts of 1,500 characters: each fits the schema limit, the stored join must not.
    f = finding(asset_a, excerpt=None, evidence=[
        EvidenceReference(kind="excerpt", reference="a", excerpt=planted + " " + "A" * (1500 - len(planted) - 1)),
        EvidenceReference(kind="excerpt", reference="b", excerpt="B" * 1500)])
    finding_service.ingest_result(db, job, result(job, [f]))
    db.commit()
    [occ] = stored(db, asset_a)[0].occurrences
    assert len(occ.evidence_excerpt) <= 2000
    for secret in ("SECRET-TOKEN", "SECRET-COOKIE", "SECRET-PW", "SECRETKEYMATERIAL", "AKIAABCDEFGHIJKLMNOP"):
        assert secret not in occ.evidence_excerpt
    assert "[REDACTED]" in occ.evidence_excerpt
    assert occ.evidence_sha256 == hashlib.sha256(occ.evidence_excerpt.encode()).hexdigest()


def test_non_excerpt_evidence_is_never_read(db, asset_a, job):
    f = finding(asset_a, excerpt=None, evidence=[
        EvidenceReference(kind="request", reference="jobs/1/request.txt", excerpt="GET / HTTP/1.1 Authorization: Bearer SECRET-REQ-TOKEN-1234567890"),
        EvidenceReference(kind="response", reference="jobs/1/response.txt", excerpt="Set-Cookie: SECRET-RESP-COOKIE"),
        EvidenceReference(kind="excerpt", reference="x", excerpt="safe part"),
    ])
    finding_service.ingest_result(db, job, result(job, [f]))
    db.commit()
    [occ] = stored(db, asset_a)[0].occurrences
    assert occ.evidence_excerpt == "safe part" and occ.metadata_["evidence_items"] == 3


def test_safe_evidence_and_metadata_helpers():
    assert safe_evidence_excerpt(NormalizedFinding(title="t", severity=Severity.LOW, asset_id=uuid.uuid4(), scanner="s")) == (None, None)
    f = NormalizedFinding(title="t", severity=Severity.LOW, asset_id=uuid.uuid4(), scanner="s",
                          evidence=[EvidenceReference(kind="excerpt", reference="a", excerpt="  spaced   out  "),
                                    EvidenceReference(kind="excerpt", reference="b", excerpt="token=SECRET-ABCDEFGH")])
    excerpt, digest = safe_evidence_excerpt(f)
    assert excerpt == "spaced out | [REDACTED]" and "SECRET" not in excerpt and digest == hashlib.sha256(excerpt.encode()).hexdigest()
    meta = safe_metadata({"ok": 1, "flag": True, "api_key": "SECRET", "password": "x", "nested": {"a": 1}, "list": [1],
                          "none": None, "text": "x" * 500, "auth": "Authorization: Bearer SECRET-ZZZZZZZZZZ"})
    assert set(meta) == {"ok", "flag", "text", "auth"} and len(meta["text"]) == 200 and "SECRET" not in meta["auth"]
    assert IngestStats(created_count=2).as_metadata()["created_count"] == 2


# --------------------------------------------------------------------------
# Concurrency: two workers persist the same finding at once
# --------------------------------------------------------------------------
def test_concurrent_ingestion_creates_one_finding(test_engine, db, asset_a, admin):
    """Two real connections, both outside the rolled-back test transaction,
    race on the same (asset, fingerprint). The unique key plus ON CONFLICT
    must leave exactly one finding with two occurrences."""
    from sqlalchemy.orm import Session
    from app.core.config import get_settings
    if not get_settings().test_database_url:
        pytest.skip("needs TEST_DATABASE_URL (commits real rows)")
    db.commit()  # make the fixtures visible to other connections? No: they live in the test transaction.
    # Build everything with a committed session instead.
    marker = f"race-{uuid.uuid4().hex[:8]}"
    ids = {}
    try:
        with Session(test_engine) as s:
            from app.models.client import Client
            from app.models.project import Project
            client_row = Client(name=marker, organization_id=default_org_id(s)); s.add(client_row); s.flush()
            project = Project(client_id=client_row.id, name=marker); s.add(project); s.flush()
            asset = Asset(project_id=project.id, name=marker, asset_type=AssetType.DOMAIN, target=f"{marker}.example.com"); s.add(asset); s.flush()
            jobs = [ScanJob(project_id=project.id, asset_id=asset.id, module=ScanModule.WEB, scanner="zap-baseline", status=ScanStatus.RUNNING) for _ in range(2)]
            s.add_all(jobs); s.commit()
            ids.update(client=client_row.id, asset=asset.id, jobs=[j.id for j in jobs])
            f = finding(asset)

        barrier = threading.Barrier(2)
        errors: list[BaseException] = []

        def run(job_id):
            try:
                with Session(test_engine) as s:
                    job_row = s.get(ScanJob, job_id)
                    barrier.wait(timeout=10)
                    finding_service.ingest_result(s, job_row, result(job_row, [f]))
                    s.commit()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=run, args=(jid,)) for jid in ids["jobs"]]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert errors == [], errors
        with test_engine.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM findings WHERE asset_id = :a"), {"a": ids["asset"]}).scalar_one() == 1
            assert conn.execute(text("SELECT occurrence_count FROM findings WHERE asset_id = :a"), {"a": ids["asset"]}).scalar_one() == 2
            assert conn.execute(text("SELECT count(*) FROM finding_occurrences WHERE asset_id = :a"), {"a": ids["asset"]}).scalar_one() == 2
    finally:
        with test_engine.begin() as conn:
            if "asset" in ids:
                conn.execute(text("DELETE FROM findings WHERE asset_id = :a"), {"a": ids["asset"]})
                conn.execute(text("DELETE FROM scan_jobs WHERE asset_id = :a"), {"a": ids["asset"]})
                conn.execute(text("DELETE FROM assets WHERE id = :a"), {"a": ids["asset"]})
            conn.execute(text("DELETE FROM projects WHERE name = :n"), {"n": marker})
            conn.execute(text("DELETE FROM clients WHERE name = :n"), {"n": marker})


# --------------------------------------------------------------------------
# Worker integration
# --------------------------------------------------------------------------
def test_worker_ingests_then_completes_with_audit(db, project_a, approved_asset, admin, monkeypatch):
    """Real worker path with the Nmap adapter faked at the process boundary."""
    from tests.test_nmap_adapter import FakeRunner
    from tests.test_worker import events, make_worker
    from app.models.scan_profile import ScanProfile
    from app.scanners import registry
    from app.schemas.scan_job import ScanJobCreate
    from app.services import scan_job_service
    monkeypatch.setattr(registry.get("nmap-discovery"), "_runner", FakeRunner())
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "network-discovery"))
    job = scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=approved_asset.id, profile_id=profile.id), admin)
    make_worker(db).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.COMPLETED
    types = [e.event_type for e in events(db, job.id)]
    assert types[-2:] == ["findings.ingested", "execution.completed"]
    ingested = events(db, job.id, "findings.ingested")[0]
    assert ingested.metadata_["created_count"] == 2 and ingested.metadata_["occurrence_count"] == 2
    assert ingested.metadata_["scanner"] == "nmap-discovery" and ingested.metadata_["failed_count"] == 0
    assert set(ingested.metadata_) <= {"scanner", "findings_reported", "created_count", "updated_count", "occurrence_count",
                                       "duplicate_count", "reopened_count", "skipped_count", "failed_count"} | {k for k in ingested.metadata_ if k.startswith("skipped_")}
    # Running the same job's result twice (a retry) would add nothing.
    second = make_worker(db, "worker-2")
    assert second.run_once(db) is None


def test_worker_fails_job_when_ingestion_raises(db, project_a, approved_asset, admin, monkeypatch):
    from tests.test_nmap_adapter import FakeRunner
    from tests.test_worker import events, make_worker
    from app.models.scan_profile import ScanProfile
    from app.scanners import registry
    from app.schemas.scan_job import ScanJobCreate
    from app.services import scan_job_service
    monkeypatch.setattr(registry.get("nmap-discovery"), "_runner", FakeRunner())
    monkeypatch.setattr(finding_service, "identify", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("identity exploded")))
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "network-discovery"))
    job = scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=approved_asset.id, profile_id=profile.id), admin)
    make_worker(db).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and "ingestion failed: RuntimeError" in job.error_message
    assert events(db, job.id, "findings.ingestion_failed") and events(db, job.id, "execution.completed") == []
    assert db.scalar(select(func.count()).select_from(Finding)) == 0          # nothing half-written
    assert db.scalar(select(func.count()).select_from(FindingOccurrence)) == 0


def test_worker_lease_loss_persists_nothing(db, project_a, approved_asset, admin, monkeypatch):
    from tests.test_nmap_adapter import FakeRunner
    from tests.test_worker import events, make_worker
    from app.models.scan_profile import ScanProfile
    from app.scanners import registry
    from app.schemas.scan_job import ScanJobCreate
    from app.services import scan_job_service
    monkeypatch.setattr(registry.get("nmap-discovery"), "_runner", FakeRunner())
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "network-discovery"))
    job = scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=approved_asset.id, profile_id=profile.id), admin)
    worker = make_worker(db)
    monkeypatch.setattr(scan_job_service, "renew_lease", lambda *a, **k: False)   # ownership gone after the adapter ran
    worker.run_once(db)
    assert events(db, job.id, "worker.lease_lost") and events(db, job.id, "findings.ingested") == []
    assert db.scalar(select(func.count()).select_from(Finding)) == 0


# --------------------------------------------------------------------------
# Stored location safety (fix 1): applied at the ingestion boundary, so every
# scanner benefits whatever its parser does.
# --------------------------------------------------------------------------
UNSAFE_LOCATIONS = {
    "zap-baseline": ("https://a.example.com/account?token=SECRET-QUERY-TOKEN&x=1", "https://a.example.com/account"),
    "nuclei-api": ("https://api-user:SECRET-USERINFO@a.example.com/v1/keys?api_key=SECRET-API-KEY#frag=SECRET-FRAGMENT",
                   "https://a.example.com/v1/keys"),
}


def test_stored_location_is_sanitised_for_every_scanner(db, asset_a):
    jobs = {"zap-baseline": make_job(db, asset_a), "nuclei-api": make_job(db, asset_a, scanner="nuclei-api", module=ScanModule.API),
            "nmap-discovery": make_job(db, asset_a, scanner="nmap-discovery", module=ScanModule.NETWORK)}
    for scanner, (raw, _) in UNSAFE_LOCATIONS.items():
        finding_service.ingest_result(db, jobs[scanner], result(jobs[scanner], [finding(asset_a, scanner=scanner, location=raw)]))
    nmap = jobs["nmap-discovery"]
    finding_service.ingest_result(db, nmap, result(nmap, [finding(asset_a, scanner="nmap-discovery", rule="open-port", location="203.0.113.7:443/tcp", excerpt=None)]))
    db.commit()
    by_scanner = {row.scanner: row for row in stored(db, asset_a)}
    for scanner, (_, expected) in UNSAFE_LOCATIONS.items():
        assert by_scanner[scanner].location == expected
    assert by_scanner["nmap-discovery"].location == "203.0.113.7:443/tcp"
    for row in by_scanner.values():
        assert "SECRET" not in (row.location or "") and "?" not in row.location and "#" not in row.location and "@" not in row.location
    # Nothing else about the finding carries the raw value either.
    text_blob = json.dumps({c.name: str(getattr(by_scanner["nuclei-api"], c.name)) for c in Finding.__table__.columns})
    assert "SECRET" not in text_blob


def test_sanitised_location_keeps_identity_and_dedup(db, asset_a, job):
    """`?token=A` and `?token=B` on the same page are one finding with one
    clean location; the stored location is refreshed on re-detection."""
    finding_service.ingest_result(db, job, result(job, [finding(asset_a, location="https://a.example.com/account?token=SECRET-A")]))
    second = make_job(db, asset_a)
    finding_service.ingest_result(db, second, result(second, [finding(asset_a, location="https://a.example.com/account?token=SECRET-B#s")]))
    db.commit()
    rows = stored(db, asset_a)
    assert len(rows) == 1 and rows[0].occurrence_count == 2 and rows[0].location == "https://a.example.com/account"


# --------------------------------------------------------------------------
# Lease keeper through ingestion (fix 4)
# --------------------------------------------------------------------------
@pytest.fixture
def keepers(monkeypatch):
    """Every LeaseKeeper the worker builds, so tests can watch it."""
    from app.workers import heartbeat, scan_worker
    created: list = []

    class Recording(heartbeat.LeaseKeeper):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            created.append(self)

    monkeypatch.setattr(scan_worker, "LeaseKeeper", Recording)
    return created


def _nmap_job(db, project_a, approved_asset, admin, monkeypatch):
    from tests.test_nmap_adapter import FakeRunner
    from app.models.scan_profile import ScanProfile
    from app.scanners import registry
    from app.schemas.scan_job import ScanJobCreate
    from app.services import scan_job_service
    monkeypatch.setattr(registry.get("nmap-discovery"), "_runner", FakeRunner())
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "network-discovery"))
    return scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=approved_asset.id, profile_id=profile.id), admin)


def _counting_renewer(answers: dict):
    """Renewer that never touches the test session: counts calls and returns
    `answers['ok']` so a test can revoke ownership at a chosen moment."""
    def factory(job_id):
        def renew() -> bool:
            answers["calls"] += 1
            return answers["ok"]
        return renew
    return factory


def test_heartbeats_continue_while_ingestion_runs(db, project_a, approved_asset, admin, monkeypatch, keepers):
    """Heartbeat every 0.05 s, ingestion takes 0.4 s: renewals must keep
    arriving during ingestion, one keeper is used, and it is stopped after."""
    import time
    from tests.test_worker import events
    from app.workers.scan_worker import ScanWorker
    job = _nmap_job(db, project_a, approved_asset, admin, monkeypatch)
    answers = {"calls": 0, "ok": True}
    worker = ScanWorker("worker-slow", session_factory=lambda: db, lease_seconds=60, heartbeat_seconds=0.05,
                        poll_interval=0.5, lease_renewer=_counting_renewer(answers))
    monkeypatch.setattr(scan_job_service_module(), "renew_lease", lambda *a, **k: True)   # the in-line re-check
    original = finding_service.ingest_result
    seen = {}

    def slow_ingest(session, job_row, result_):
        seen["before"] = answers["calls"]
        time.sleep(0.4)
        seen["after"] = answers["calls"]
        assert keepers[0].running
        return original(session, job_row, result_)

    monkeypatch.setattr(finding_service, "ingest_result", slow_ingest)
    worker.run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.COMPLETED
    assert seen["after"] >= seen["before"] + 3, seen                 # heartbeats arrived during ingestion
    assert len(keepers) == 1 and not keepers[0].running              # one keeper, shut down cleanly
    assert events(db, job.id, "worker.lease_lost") == [] and events(db, job.id, "findings.ingested")
    assert db.scalar(select(func.count()).select_from(Finding)) == 2


def test_lease_lost_during_ingestion_commits_nothing(db, project_a, approved_asset, admin, monkeypatch, keepers):
    """Ownership is revoked while findings are being written: the worker
    must roll everything back, record only `worker.lease_lost`, and must not
    mark the job completed."""
    import time
    from tests.test_worker import events
    from app.workers.scan_worker import ScanWorker
    job = _nmap_job(db, project_a, approved_asset, admin, monkeypatch)
    answers = {"calls": 0, "ok": True}
    worker = ScanWorker("worker-lost", session_factory=lambda: db, lease_seconds=60, heartbeat_seconds=0.05,
                        poll_interval=0.5, lease_renewer=_counting_renewer(answers))
    monkeypatch.setattr(scan_job_service_module(), "renew_lease", lambda *a, **k: True)
    original = finding_service.ingest_result

    def ingest_then_lose(session, job_row, result_):
        stats = original(session, job_row, result_)                 # rows are now pending in the transaction
        assert session.scalar(select(func.count()).select_from(Finding)) == 2
        answers["ok"] = False                                        # another worker took the job
        deadline = time.monotonic() + 5
        while not keepers[0].lost and time.monotonic() < deadline:
            time.sleep(0.01)
        assert keepers[0].lost
        return stats

    monkeypatch.setattr(finding_service, "ingest_result", ingest_then_lose)
    worker.run_once(db)
    db.expire_all()
    job = db.get(ScanJob, job.id)
    assert job.status is ScanStatus.RUNNING                          # the (simulated) new owner's state is untouched
    lost = events(db, job.id, "worker.lease_lost")
    assert len(lost) == 1 and "during ingestion" in lost[0].detail
    assert events(db, job.id, "findings.ingested") == [] and events(db, job.id, "execution.completed") == []
    assert db.scalar(select(func.count()).select_from(Finding)) == 0
    assert db.scalar(select(func.count()).select_from(FindingOccurrence)) == 0
    assert len(keepers) == 1 and not keepers[0].running


def scan_job_service_module():
    from app.services import scan_job_service
    return scan_job_service
