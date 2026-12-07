"""Task 8, production database security (migration f1b3d5e7a9c2, 2026-11-26)."""
import importlib.util
import pathlib

import pytest
from sqlalchemy import select, text

from app.core.config import get_settings
from app.models.enums import ScanStatus
from tests.test_worker import approved_asset  # noqa: F401  (fixture)

PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")
_MIG = next(pathlib.Path("alembic/versions").glob("*f1b3d5e7a9c2_database_least_privilege.py"))
_spec = importlib.util.spec_from_file_location("least_priv", _MIG)
least_priv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(least_priv)


def _tables(db):
    return [r[0] for r in db.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1"))]


# Phase 3 (migration e5a7c9b1d3f4): the only later worker grants, each in its own feature migration.
LATER_WORKER_GRANTS = {"container_registries": {"SELECT"}, "container_image_scan_results": {"SELECT", "INSERT"}}


def test_worker_has_exactly_the_minimum_table_privileges(db):
    expected = {t: {p.strip() for p in v.split(",")} for t, v in least_priv.WORKER_GRANTS.items()} | LATER_WORKER_GRANTS
    for table in _tables(db):
        actual = {p for p in PRIVS if db.execute(text("SELECT has_table_privilege('vapt360_worker', :t, :p)"),
                                                 {"t": f"public.{table}", "p": p}).scalar()}
        assert actual == expected.get(table, set()), table


@pytest.mark.parametrize("table", ["users", "invitations", "invitation_project_grants", "refresh_tokens",
                                   "password_reset_tokens", "revoked_access_tokens", "organizations", "clients",
                                   "project_members", "reports", "finding_comments"])
def test_worker_cannot_touch_identity_or_unrelated_tenant_tables(db, table):
    sp = db.begin_nested()
    try:
        db.execute(text("SET LOCAL ROLE vapt360_worker"))
        db.execute(text("SELECT set_config('app.scope', 'auth', true)"))     # even with a forged scope
        with pytest.raises(Exception, match="permission denied"):
            db.execute(text(f"SELECT 1 FROM {table} LIMIT 1")).all()
    finally:
        sp.rollback()


def test_application_role_keeps_its_access(db):
    for table in ("users", "invitations", "refresh_tokens", "projects", "findings", "invitation_project_grants"):
        for p in ("SELECT", "INSERT", "UPDATE"):
            assert db.execute(text("SELECT has_table_privilege('vapt360_app', :t, :p)"),
                              {"t": f"public.{table}", "p": p}).scalar(), (table, p)
    assert db.execute(text("SELECT has_table_privilege('vapt360_app', 'public.audit_events', 'UPDATE')")).scalar() is False


def test_future_tables_grant_nothing_to_the_worker(db):
    acl = db.execute(text("SELECT coalesce(string_agg(defaclacl::text, ','), '') FROM pg_default_acl "
                          "WHERE defaclobjtype = 'r'")).scalar()
    assert "vapt360_worker" not in acl and "vapt360_app" in acl


def test_public_cannot_connect_to_the_database(db):
    acl = db.execute(text("SELECT coalesce(datacl::text, '') FROM pg_database WHERE datname = current_database()")).scalar()
    assert acl and not any(item.startswith("=") for item in acl.strip("{}").split(","))


@pytest.mark.parametrize("role", ["vapt360_app", None])
@pytest.mark.parametrize("scope,org,answers", [
    (None, None, False), ("", None, False), ("auth", None, False), ("tenant", "own", False),
    ("worker", None, False), ("none", None, False), ("platform", "own", False), ("platform", None, True)])
def test_platform_statistics_answer_only_in_the_platform_scope(db, admin, role, scope, org, answers):
    sp = db.begin_nested()
    try:
        if role:
            db.execute(text(f"SET LOCAL ROLE {role}"))
        if scope is not None:
            db.execute(text("SELECT set_config('app.scope', :s, true), set_config('app.org_id', :o, true)"),
                       {"s": scope, "o": str(admin.organization_id) if org else ""})
        n = db.execute(text("SELECT count(*) FROM platform_org_stats()")).scalar()
        assert (n > 0) is answers
    finally:
        sp.rollback()


def test_worker_pipeline_runs_under_the_reduced_worker_role(db, project_a, approved_asset, admin, monkeypatch):
    """Real worker path (Nmap faked at the process boundary) with every
    worker transaction under SET LOCAL ROLE vapt360_worker."""
    from tests.test_nmap_adapter import FakeRunner
    from tests.test_worker import events, make_worker
    from app.models.scan_profile import ScanProfile
    from app.scanners import registry
    from app.schemas.scan_job import ScanJobCreate
    from app.services import scan_job_service
    monkeypatch.setattr(registry.get("nmap-discovery"), "_runner", FakeRunner())
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "network-discovery"))
    job = scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=approved_asset.id, profile_id=profile.id), admin)
    db.commit()
    from app.db import rls
    monkeypatch.setattr(get_settings(), "db_session_role", "vapt360_worker")
    rls.preset_context(db, organization_id=None, scope="worker")       # as the live worker's sessions start
    claimed = make_worker(db).run_once(db)
    assert claimed is not None and claimed.id == job.id
    assert db.execute(text("SELECT current_user")).scalar() == "vapt360_worker"
    monkeypatch.setattr(get_settings(), "db_session_role", None)
    db.rollback()
    db.execute(text("RESET ROLE"))
    db.refresh(job)
    assert job.status is ScanStatus.COMPLETED, job.error_message
    ingested = events(db, job.id, "findings.ingested")[0]
    assert ingested.metadata_["created_count"] == 2 and ingested.metadata_["failed_count"] == 0
