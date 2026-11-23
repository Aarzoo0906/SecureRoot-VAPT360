"""Day 14: finding lifecycle transitions, history and risk-acceptance expiry."""
import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.models.enums import FindingStatus as S
from app.models.enums import ScanModule, ScanStatus, Severity
from app.models.finding import Finding
from app.models.finding_status_change import FindingStatusChange
from app.models.scan_job import ScanJob
from app.scanners.identity import FINGERPRINT_VERSION, compute_finding_fingerprint
from app.services import finding_lifecycle as lc
from app.services.exceptions import NotFoundError, ValidationFailed
from tests.conftest import default_org_id

NOW = datetime.now(UTC)


@pytest.fixture
def finding(db, asset_a) -> Finding:
    job = ScanJob(project_id=asset_a.project_id, asset_id=asset_a.id, module=ScanModule.WEB, scanner="zap-baseline", status=ScanStatus.COMPLETED)
    db.add(job)
    db.flush()
    row = Finding(
        project_id=asset_a.project_id, asset_id=asset_a.id, first_scan_job_id=job.id, last_scan_job_id=job.id,
        fingerprint=compute_finding_fingerprint(asset_id=asset_a.id, scanner="zap-baseline", rule_id="10020", title="t", location="https://a.example.com/"),
        fingerprint_version=FINGERPRINT_VERSION, scanner="zap-baseline", title="Missing header", severity=Severity.MEDIUM,
        first_seen_at=NOW, last_seen_at=NOW,
    )
    db.add(row)
    db.commit()
    return row


def history(db, finding) -> list[tuple]:
    rows = db.scalars(select(FindingStatusChange).where(FindingStatusChange.finding_id == finding.id)
                      .order_by(FindingStatusChange.changed_at, FindingStatusChange.id)).all()
    return [(r.from_status, r.to_status, r.changed_by_id, r.reason) for r in rows]


def test_transition_table_matches_the_approved_design():
    assert lc.ALLOWED_TRANSITIONS == {
        S.OPEN: {S.CONFIRMED, S.IN_PROGRESS, S.RESOLVED, S.ACCEPTED_RISK, S.FALSE_POSITIVE},
        S.CONFIRMED: {S.IN_PROGRESS, S.RESOLVED, S.ACCEPTED_RISK, S.FALSE_POSITIVE},
        S.IN_PROGRESS: {S.CONFIRMED, S.RESOLVED, S.ACCEPTED_RISK, S.FALSE_POSITIVE},
        S.RESOLVED: {S.OPEN}, S.ACCEPTED_RISK: {S.OPEN}, S.FALSE_POSITIVE: {S.OPEN},
    }
    assert lc.REASON_REQUIRED == {S.RESOLVED, S.ACCEPTED_RISK, S.FALSE_POSITIVE}


@pytest.mark.parametrize("path", [
    [S.CONFIRMED, S.IN_PROGRESS, S.RESOLVED, S.OPEN],
    [S.IN_PROGRESS, S.CONFIRMED, S.ACCEPTED_RISK, S.OPEN],
    [S.FALSE_POSITIVE, S.OPEN, S.RESOLVED],
    [S.CONFIRMED, S.FALSE_POSITIVE],
])
def test_allowed_paths_record_history(db, finding, analyst, path):
    for i, status in enumerate(path):
        until = NOW + timedelta(days=10) if status is S.ACCEPTED_RISK else None
        change = lc.change_status(db, finding, status, actor=analyst, reason=f"step {i} justified", risk_accepted_until=until)
        db.commit()
        assert change is not None and change.to_status is status
    db.refresh(finding)
    assert finding.status is path[-1] and finding.status_changed_by_id == analyst.id and finding.status_changed_at is not None
    recorded = history(db, finding)
    assert [h[1] for h in recorded] == path and all(h[2] == analyst.id for h in recorded)
    assert [h[0] for h in recorded] == [S.OPEN] + path[:-1]


@pytest.mark.parametrize("start,target", [
    (S.OPEN, S.OPEN), (S.RESOLVED, S.CONFIRMED), (S.RESOLVED, S.IN_PROGRESS), (S.RESOLVED, S.ACCEPTED_RISK),
    (S.RESOLVED, S.FALSE_POSITIVE), (S.ACCEPTED_RISK, S.RESOLVED), (S.ACCEPTED_RISK, S.CONFIRMED),
    (S.FALSE_POSITIVE, S.RESOLVED), (S.FALSE_POSITIVE, S.CONFIRMED), (S.FALSE_POSITIVE, S.ACCEPTED_RISK),
])
def test_disallowed_or_noop_transitions(db, finding, analyst, start, target):
    if start is not S.OPEN:
        lc.change_status(db, finding, start, actor=analyst, reason="setup reason", risk_accepted_until=NOW + timedelta(days=1) if start is S.ACCEPTED_RISK else None)
        db.commit()
    before = len(history(db, finding))
    if start is target:
        assert lc.change_status(db, finding, target, actor=analyst) is None     # no-op, no row
    else:
        with pytest.raises(ValidationFailed, match="cannot move"):
            lc.change_status(db, finding, target, actor=analyst, reason="whatever reason")
    assert len(history(db, finding)) == before


def test_closing_verdicts_require_a_reason(db, finding, analyst):
    for status in (S.RESOLVED, S.ACCEPTED_RISK, S.FALSE_POSITIVE):
        with pytest.raises(ValidationFailed, match="reason is required"):
            lc.change_status(db, finding, status, actor=analyst, reason="   ")
        with pytest.raises(ValidationFailed, match="at least"):
            lc.change_status(db, finding, status, actor=analyst, reason="ok")
    lc.change_status(db, finding, S.CONFIRMED, actor=analyst)                # no reason needed
    change = lc.change_status(db, finding, S.RESOLVED, actor=analyst, reason="  fixed   in   4.2  " + "x" * 2000)
    assert change.reason.startswith("fixed in 4.2") and len(change.reason) == 1000


def test_resolved_at_and_reopen_counter(db, finding, analyst):
    lc.change_status(db, finding, S.RESOLVED, actor=analyst, reason="fixed properly")
    db.commit()
    db.refresh(finding)
    assert finding.resolved_at is not None and finding.reopened_count == 0
    lc.change_status(db, finding, S.OPEN, actor=analyst, reason="regressed")
    db.commit()
    db.refresh(finding)
    assert finding.resolved_at is None and finding.reopened_count == 1 and finding.status is S.OPEN
    lc.change_status(db, finding, S.FALSE_POSITIVE, actor=analyst, reason="not exploitable")
    lc.change_status(db, finding, S.OPEN, actor=analyst)
    db.commit()
    db.refresh(finding)
    assert finding.reopened_count == 2


def test_risk_acceptance_expiry_rules(db, finding, analyst):
    with pytest.raises(ValidationFailed, match="in the future"):
        lc.change_status(db, finding, S.ACCEPTED_RISK, actor=analyst, reason="business accepts", risk_accepted_until=NOW - timedelta(days=1))
    with pytest.raises(ValidationFailed, match="timezone"):
        lc.change_status(db, finding, S.ACCEPTED_RISK, actor=analyst, reason="business accepts", risk_accepted_until=datetime(2030, 1, 1))
    with pytest.raises(ValidationFailed, match="applies only"):
        lc.change_status(db, finding, S.CONFIRMED, actor=analyst, risk_accepted_until=NOW + timedelta(days=1))
    until = NOW + timedelta(days=90)
    lc.change_status(db, finding, S.ACCEPTED_RISK, actor=analyst, reason="business accepts", risk_accepted_until=until)
    db.commit()
    db.refresh(finding)
    assert finding.status is S.ACCEPTED_RISK and finding.risk_accepted_until == until
    # Open-ended acceptance is allowed too.
    lc.change_status(db, finding, S.OPEN, actor=analyst)
    lc.change_status(db, finding, S.ACCEPTED_RISK, actor=analyst, reason="business accepts indefinitely")
    db.commit()
    db.refresh(finding)
    assert finding.risk_accepted_until is None
    # Leaving accepted_risk clears the expiry.
    lc.change_status(db, finding, S.OPEN, actor=analyst)
    db.commit()
    db.refresh(finding)
    assert finding.risk_accepted_until is None


def test_expired_acceptances_are_reopened_only_on_request(db, finding, analyst, asset_a2):
    until = NOW + timedelta(days=1)
    lc.change_status(db, finding, S.ACCEPTED_RISK, actor=analyst, reason="accepted for a day", risk_accepted_until=until)
    db.commit()
    assert lc.find_expired_risk_acceptances(db, now=NOW) == []
    assert lc.find_expired_risk_acceptances(db, now=until + timedelta(seconds=1)) == [finding]
    db.refresh(finding)
    assert finding.status is S.ACCEPTED_RISK                       # time passing changes nothing by itself
    changes = lc.expire_risk_acceptances(db, now=until + timedelta(hours=1))
    db.commit()
    db.refresh(finding)
    assert len(changes) == 1 and finding.status is S.OPEN and finding.reopened_count == 1 and finding.risk_accepted_until is None
    assert changes[0].changed_by_id is None and "expired" in changes[0].reason
    assert finding.status is not S.RESOLVED                        # expiry never resolves
    assert lc.expire_risk_acceptances(db, now=until + timedelta(days=5)) == []


def test_system_reopen_only_touches_resolved(db, finding, analyst):
    assert lc.reopen_by_system(db, finding, reason="seen again") is None       # open stays open
    lc.change_status(db, finding, S.FALSE_POSITIVE, actor=analyst, reason="not real")
    assert lc.reopen_by_system(db, finding, reason="seen again") is None
    lc.change_status(db, finding, S.OPEN, actor=analyst)
    lc.change_status(db, finding, S.RESOLVED, actor=analyst, reason="fixed it")
    change = lc.reopen_by_system(db, finding, reason="seen again by scanner")
    db.commit()
    db.refresh(finding)
    assert change.changed_by_id is None and finding.status is S.OPEN and finding.resolved_at is None


def test_history_rows_are_never_modified(db, finding, analyst):
    lc.change_status(db, finding, S.CONFIRMED, actor=analyst, reason="first look")
    lc.change_status(db, finding, S.RESOLVED, actor=analyst, reason="fixed properly")
    lc.change_status(db, finding, S.OPEN, actor=analyst)
    db.commit()
    rows = history(db, finding)
    assert rows == [(S.OPEN, S.CONFIRMED, analyst.id, "first look"), (S.CONFIRMED, S.RESOLVED, analyst.id, "fixed properly"),
                    (S.RESOLVED, S.OPEN, analyst.id, None)]
    import inspect
    source = inspect.getsource(lc)
    assert "db.delete(" not in source and ".reason =" not in source.replace("change.reason", "")


def test_get_finding(db, finding):
    assert lc.get_finding(db, finding.id) is finding
    import uuid
    with pytest.raises(NotFoundError):
        lc.get_finding(db, uuid.uuid4())


# --------------------------------------------------------------------------
# Concurrent status changes (fix 2): the row lock serialises analysts
# --------------------------------------------------------------------------
def test_get_finding_can_lock(db, finding):
    assert lc.get_finding(db, finding.id, for_update=True).id == finding.id


def test_concurrent_status_changes_are_serialised(test_engine, analyst):
    """Two real connections. A locks the row and resolves the finding but
    holds its transaction open; B asks for the same row and must wait. When
    A commits, B sees `resolved`: a second `resolved` is a no-op and
    `confirmed` is refused. Exactly one history row results."""
    import threading
    import uuid
    from sqlalchemy import text
    from sqlalchemy.orm import Session
    from app.core.config import get_settings
    from app.models.asset import Asset
    from app.models.client import Client
    from app.models.enums import AssetType
    from app.models.project import Project
    from app.models.user import User
    if not get_settings().test_database_url:
        pytest.skip("needs TEST_DATABASE_URL (commits real rows)")
    marker = f"lock-{uuid.uuid4().hex[:8]}"
    ids: dict = {}
    try:
        with Session(test_engine) as s:
            client_row = Client(name=marker, organization_id=default_org_id(s)); s.add(client_row); s.flush()
            project = Project(client_id=client_row.id, name=marker); s.add(project); s.flush()
            asset = Asset(project_id=project.id, name=marker, asset_type=AssetType.DOMAIN, target=f"{marker}.example.com"); s.add(asset); s.flush()
            job = ScanJob(project_id=project.id, asset_id=asset.id, module=ScanModule.WEB, scanner="zap-baseline", status=ScanStatus.COMPLETED); s.add(job); s.flush()
            row = Finding(project_id=project.id, asset_id=asset.id, first_scan_job_id=job.id, last_scan_job_id=job.id,
                          fingerprint=compute_finding_fingerprint(asset_id=asset.id, scanner="zap-baseline", rule_id="10020", title="t", location="https://x/"),
                          fingerprint_version=FINGERPRINT_VERSION, scanner="zap-baseline", title="locked", severity=Severity.MEDIUM,
                          first_seen_at=NOW, last_seen_at=NOW)
            s.add(row); s.commit()
            ids.update(asset=asset.id, finding=row.id)
        # The analyst from the test transaction is invisible to other connections; make a committed one.
        with Session(test_engine) as s:
            actor = User(email=f"{marker}@example.com", full_name="Analyst B", password_hash=analyst.password_hash, role=analyst.role, is_active=True,
                         organization_id=analyst.organization_id)
            s.add(actor); s.commit(); ids["user"] = actor.id

        a_locked = threading.Event()
        b_started = threading.Event()
        outcome: dict = {}

        def analyst_a():
            with Session(test_engine) as s:
                row = lc.get_finding(s, ids["finding"], for_update=True)
                lc.change_status(s, row, S.RESOLVED, actor=s.get(User, ids["user"]), reason="patched by A")
                a_locked.set()
                b_started.wait(timeout=10)
                time.sleep(0.5)          # B is now blocked on the row lock
                s.commit()

        def analyst_b(target: S, key: str):
            with Session(test_engine) as s:
                a_locked.wait(timeout=10)
                b_started.set()
                row = lc.get_finding(s, ids["finding"], for_update=True)   # blocks until A commits
                try:
                    outcome[key] = lc.change_status(s, row, target, actor=s.get(User, ids["user"]), reason="patched by B")
                    s.commit()
                except ValidationFailed as exc:
                    outcome[key] = exc
                    s.rollback()

        for target, key in ((S.RESOLVED, "same"), (S.CONFIRMED, "forward")):
            a_locked.clear(); b_started.clear()
            with Session(test_engine) as s:   # reset to open between rounds, keeping history
                r = s.get(Finding, ids["finding"])
                if r.status is not S.OPEN:
                    lc.change_status(s, r, S.OPEN, actor=s.get(User, ids["user"]), reason="reset")
                s.commit()
            threads = [threading.Thread(target=analyst_a), threading.Thread(target=analyst_b, args=(target, key))]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            assert not any(t.is_alive() for t in threads)

        assert outcome["same"] is None                                  # already resolved: no second row
        assert isinstance(outcome["forward"], ValidationFailed)         # resolved -> confirmed is not allowed
        with test_engine.connect() as conn:
            rows = conn.execute(text("SELECT from_status, to_status, reason FROM finding_status_changes WHERE finding_id = :f ORDER BY changed_at, id"),
                                {"f": ids["finding"]}).all()
            assert [tuple(r) for r in rows] == [
                ("open", "resolved", "patched by A"), ("resolved", "open", "reset"), ("open", "resolved", "patched by A"),
            ]
            assert conn.execute(text("SELECT status FROM findings WHERE id = :f"), {"f": ids["finding"]}).scalar_one() == "resolved"
    finally:
        with test_engine.begin() as conn:
            if "finding" in ids:
                conn.execute(text("DELETE FROM findings WHERE id = :f"), {"f": ids["finding"]})
            if "asset" in ids:
                conn.execute(text("DELETE FROM scan_jobs WHERE asset_id = :a"), {"a": ids["asset"]})
                conn.execute(text("DELETE FROM assets WHERE id = :a"), {"a": ids["asset"]})
            conn.execute(text("DELETE FROM projects WHERE name = :n"), {"n": marker})
            conn.execute(text("DELETE FROM clients WHERE name = :n"), {"n": marker})
            if "user" in ids:
                conn.execute(text("DELETE FROM users WHERE id = :u"), {"u": ids["user"]})
