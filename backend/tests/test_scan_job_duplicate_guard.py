"""RW-12 C: duplicate active container scan jobs are refused.

Database-free: run with --noconftest. The session is a double that answers the
single SELECT issued by `assert_no_active_duplicate`; concurrency safety rests
on the project lock taken first in `create_scan_job`, checked here by source
order. The end-to-end behaviour is covered by the database-backed test in
test_container_scanning.py.
"""
import inspect
import uuid

import pytest
from sqlalchemy.dialects import postgresql

from app.models.enums import ScanStatus
from app.services import scan_job_service
from app.services.exceptions import ConflictError

ASSET = uuid.UUID("11111111-1111-4111-8111-111111111111")
PROFILE = uuid.UUID("22222222-2222-4222-8222-222222222222")


class _Rows:
    def __init__(self, rows):
        self._rows = rows

    def all(self):
        return self._rows


class _Db:
    def __init__(self, rows):
        self.rows = rows
        self.statements = []

    def execute(self, statement):
        self.statements.append(statement)
        return _Rows(self.rows)


def _job(config):
    return (uuid.uuid4(), config)


def test_no_active_job_allows_creation():
    db = _Db([])
    scan_job_service.assert_no_active_duplicate(db, ASSET, PROFILE, {"platform": "linux/amd64"})
    assert len(db.statements) == 1


def test_an_identical_active_job_is_refused():
    db = _Db([_job({"platform": "linux/amd64"})])
    with pytest.raises(ConflictError, match="already queued or running"):
        scan_job_service.assert_no_active_duplicate(db, ASSET, PROFILE, {"platform": "linux/amd64"})


def test_a_different_configuration_is_a_different_scan():
    db = _Db([_job({"platform": "linux/arm64"})])
    scan_job_service.assert_no_active_duplicate(db, ASSET, PROFILE, {"platform": "linux/amd64"})


@pytest.mark.parametrize("existing, wanted", [(None, {}), ({}, None), (None, None)])
def test_empty_and_missing_configurations_compare_equal(existing, wanted):
    with pytest.raises(ConflictError):
        scan_job_service.assert_no_active_duplicate(_Db([_job(existing)]), ASSET, PROFILE, wanted)


def test_the_query_filters_on_asset_profile_and_active_statuses_only():
    db = _Db([])
    scan_job_service.assert_no_active_duplicate(db, ASSET, PROFILE, {})
    sql = str(db.statements[0].compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
    assert "scan_jobs.asset_id" in sql and "scan_jobs.profile_id" in sql
    assert "'QUEUED'" in sql.upper() and "'RUNNING'" in sql.upper()
    for finished in ("COMPLETED", "FAILED", "CANCELLED"):          # retries after these stay allowed
        assert f"'{finished}'" not in sql.upper()
    assert set(scan_job_service.ACTIVE_STATUSES) == {ScanStatus.QUEUED, ScanStatus.RUNNING}


def test_the_guard_runs_under_the_project_lock_and_before_the_insert():
    source = inspect.getsource(scan_job_service.create_scan_job)
    lock = source.index("lock_project(db, project_id)")
    authorise = source.index("scope_service.validate_asset_for_scan")
    guard = source.index("assert_no_active_duplicate(")
    insert = source.index("job = ScanJob(")
    commit = source.index("db.commit()")
    assert lock < authorise < guard < insert < commit
    assert "ScanModule.CONTAINER" in source[authorise:guard + 80]   # scoped to container scans only
