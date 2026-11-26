"""Day 2 mobile: APK upload validation, storage, access control and the
scan-job link. Every APK here is built in memory by the test (no real app)."""
import hashlib
import io
import uuid
import zipfile

import pytest
from sqlalchemy import func, select

from app.core.config import get_settings
from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.enums import AssetType, ScopeDecision
from app.models.mobile_artifact import MobileArtifact
from app.models.scan_profile import ScanProfile
from app.schemas.scope import ScopeEntryCreate
from app.services import mobile_artifact_service, scope_service
from app.services.exceptions import ValidationFailed

API = "/api/v1"
APK_TYPE = {"Content-Type": "application/vnd.android.package-archive"}


def build_apk(*, manifest=True, dex=True, extra: dict[str, bytes] | None = None, compress=zipfile.ZIP_DEFLATED, seed=b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as z:
        if manifest:
            z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00binary-axml-placeholder" + seed)
        if dex:
            z.writestr("classes.dex", b"dex\n035\x00" + bytes(range(256)) + seed)
        z.writestr("res/values/strings.xml", b"<resources/>")
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    return buf.getvalue()


@pytest.fixture
def mobile_asset(db, project_a) -> Asset:
    asset = Asset(project_id=project_a.id, name="Lab Android app", asset_type=AssetType.MOBILE_APPLICATION,
                  target="com.vapt360.labapp", attributes={"platform": "android"})
    db.add(asset)
    db.commit()
    return asset


def upload(client, asset, content, headers, name="lab-app.apk", content_type=APK_TYPE):
    return client.post(f"{API}/assets/{asset.id}/mobile-artifacts", params={"file_name": name}, content=content,
                       headers={**headers, **content_type})


# --------------------------------------------------------------------------
# Validation (service level)
# --------------------------------------------------------------------------
def test_valid_apk_facts():
    content = build_apk()
    facts = mobile_artifact_service.validate_apk(content)
    assert facts.sha256 == hashlib.sha256(content).hexdigest()
    assert facts.md5 == hashlib.md5(content).hexdigest()
    assert facts.entry_count == 3 and facts.size_bytes == len(content)


@pytest.mark.parametrize("content, reason", [
    (b"", "empty"),
    (b"%PDF-1.7 not an apk", "ZIP signature"),
    (b"PK\x03\x04" + b"\x00" * 64, "corrupt"),
    (build_apk(manifest=False), "AndroidManifest.xml"),
    (build_apk(dex=False), "classes.dex"),
    (build_apk(extra={"assets/bomb.bin": b"\x00" * (8 * 1024 * 1024)}), "zip bomb"),
    (build_apk(extra={"../evil.so": b"x"}), "unsafe entry path"),
    (build_apk(extra={"/abs/evil.so": b"x"}), "unsafe entry path"),
])
def test_invalid_apks_are_refused(content, reason):
    with pytest.raises(ValidationFailed, match=reason):
        mobile_artifact_service.validate_apk(content)


def test_size_and_entry_limits(monkeypatch):
    content = build_apk()
    monkeypatch.setattr(get_settings(), "mobile_upload_max_bytes", len(content) - 1)
    with pytest.raises(ValidationFailed, match="upload limit"):
        mobile_artifact_service.validate_apk(content)
    monkeypatch.setattr(get_settings(), "mobile_upload_max_bytes", 10 * 1024 * 1024)
    monkeypatch.setattr(get_settings(), "mobile_zip_max_entries", 2)
    with pytest.raises(ValidationFailed, match="entries"):
        mobile_artifact_service.validate_apk(content)


@pytest.mark.parametrize("name, ok", [
    ("app.apk", True), ("My App 1.2.apk", True), ("C:\\Users\\x\\app.apk", True),   # basename only is kept
    ("app.ipa", False), ("app.zip", False), (".apk", False), ("../app", False), ("app.apk.exe", False), ("", False),
])
def test_file_name_rules(name, ok):
    if ok:
        assert mobile_artifact_service.clean_file_name(name).endswith(".apk")
    else:
        with pytest.raises(ValidationFailed):
            mobile_artifact_service.clean_file_name(name)


def test_ipa_has_a_specific_message():
    with pytest.raises(ValidationFailed, match="IPA files are not supported"):
        mobile_artifact_service.clean_file_name("bank.ipa")


# --------------------------------------------------------------------------
# Upload API
# --------------------------------------------------------------------------
def test_analyst_uploads_and_lists(client, db, mobile_asset, analyst_headers):
    content = build_apk()
    r = upload(client, mobile_asset, content, analyst_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["sha256"] == hashlib.sha256(content).hexdigest() and body["file_name"] == "lab-app.apk"
    assert "content" not in body and "md5" not in body
    listed = client.get(f"{API}/assets/{mobile_asset.id}/mobile-artifacts", headers=analyst_headers).json()
    assert [a["id"] for a in listed] == [body["id"]]
    row = db.get(MobileArtifact, uuid.UUID(body["id"]))
    assert row.content == content and row.project_id == mobile_asset.project_id
    event = db.scalar(select(AuditEvent).where(AuditEvent.event_type == "mobile_artifact.uploaded"))
    assert event.metadata_["sha256"] == body["sha256"]
    assert "content" not in event.metadata_


def test_duplicate_upload_conflicts(client, mobile_asset, analyst_headers):
    content = build_apk()
    assert upload(client, mobile_asset, content, analyst_headers).status_code == 201
    r = upload(client, mobile_asset, content, analyst_headers)
    assert r.status_code == 409 and "already been uploaded" in r.json()["detail"]


def test_upload_rejections(client, db, mobile_asset, asset_a, analyst_headers, monkeypatch):
    good = build_apk()
    assert upload(client, mobile_asset, b"not an apk", analyst_headers).status_code == 422
    assert upload(client, mobile_asset, good, analyst_headers, name="x.ipa").status_code == 422
    assert upload(client, mobile_asset, good, analyst_headers, content_type={"Content-Type": "application/json"}).status_code == 415
    assert upload(client, asset_a, good, analyst_headers).status_code == 422          # a domain asset
    ios = Asset(project_id=mobile_asset.project_id, name="iOS", asset_type=AssetType.MOBILE_APPLICATION,
                target="com.vapt360.ios", attributes={"platform": "ios"})
    db.add(ios); db.commit()
    assert upload(client, ios, good, analyst_headers).status_code == 422
    monkeypatch.setattr(get_settings(), "mobile_upload_max_bytes", 1024)
    r = upload(client, mobile_asset, good + b"\x00" * 2048, analyst_headers)
    assert r.status_code == 413


def test_upload_access_control(client, mobile_asset, viewer_headers, admin_headers, project_b, db):
    content = build_apk()
    assert upload(client, mobile_asset, content, viewer_headers).status_code == 403
    assert client.post(f"{API}/assets/{mobile_asset.id}/mobile-artifacts", params={"file_name": "a.apk"}, content=content,
                       headers=APK_TYPE).status_code == 401
    assert upload(client, mobile_asset, content, admin_headers).status_code == 201
    other = Asset(project_id=project_b.id, name="B app", asset_type=AssetType.MOBILE_APPLICATION,
                  target="com.vapt360.b", attributes={"platform": "android"})
    db.add(other); db.commit()
    assert upload(client, other, build_apk(seed=b"b"), admin_headers).status_code == 201   # admin reaches every project


def test_non_member_gets_404(client, db, mobile_asset):
    from app.services import auth_service
    from tests.conftest import STRONG_PASSWORD
    # Created after the project, so (as in production) not a member of it.
    outsider = auth_service.register_user(db, organization_id=auth_service.default_organization_id(db), email="outsider@mobile.example", full_name="Outsider", password=STRONG_PASSWORD)
    token = client.post(f"{API}/auth/login", json={"email": outsider.email, "password": STRONG_PASSWORD}).json()["access_token"]
    h = {"Authorization": f"Bearer {token}"}
    assert upload(client, mobile_asset, build_apk(), h).status_code == 404
    assert client.get(f"{API}/assets/{mobile_asset.id}/mobile-artifacts", headers=h).status_code == 404


def test_delete_is_admin_only(client, mobile_asset, analyst_headers, admin_headers):
    artifact_id = upload(client, mobile_asset, build_apk(), analyst_headers).json()["id"]
    assert client.delete(f"{API}/mobile-artifacts/{artifact_id}", headers=analyst_headers).status_code == 403
    assert client.delete(f"{API}/mobile-artifacts/{artifact_id}", headers=admin_headers).status_code == 204
    assert client.get(f"{API}/mobile-artifacts/{artifact_id}", headers=admin_headers).status_code == 404


# --------------------------------------------------------------------------
# Scan jobs need (and only accept) an artifact of the same asset
# --------------------------------------------------------------------------
@pytest.fixture
def approved_mobile(db, mobile_asset, authorization, admin):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=mobile_asset.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    return mobile_asset


def _profile(db, key):
    return db.scalar(select(ScanProfile).where(ScanProfile.key == key))


def test_mobile_job_requires_its_own_artifact(client, db, approved_mobile, project_a, admin_headers, analyst_headers):
    profile = _profile(db, "mobile-static")
    url = f"{API}/projects/{project_a.id}/scan-jobs"
    r = client.post(url, json={"asset_id": str(approved_mobile.id), "profile_id": str(profile.id)}, headers=admin_headers)
    assert r.status_code == 422 and "uploaded APK" in r.text
    r = client.post(url, json={"asset_id": str(approved_mobile.id), "profile_id": str(profile.id), "artifact_id": str(uuid.uuid4())},
                    headers=admin_headers)
    assert r.status_code == 422 and "does not belong" in r.text
    artifact_id = upload(client, approved_mobile, build_apk(), analyst_headers).json()["id"]
    r = client.post(url, json={"asset_id": str(approved_mobile.id), "profile_id": str(profile.id), "artifact_id": artifact_id},
                    headers=admin_headers)
    assert r.status_code == 201, r.text
    assert r.json()["artifact_id"] == artifact_id and r.json()["status"] == "queued"
    # A queued job pins the artifact: it cannot be deleted from under the worker.
    assert client.delete(f"{API}/mobile-artifacts/{artifact_id}", headers=admin_headers).status_code == 409


def test_artifact_refused_for_other_profiles(client, db, approved_asset_for_web, project_a, admin_headers):
    profile = _profile(db, "network-discovery")
    r = client.post(f"{API}/projects/{project_a.id}/scan-jobs",
                    json={"asset_id": str(approved_asset_for_web.id), "profile_id": str(profile.id), "artifact_id": str(uuid.uuid4())},
                    headers=admin_headers)
    assert r.status_code == 422 and "only accepted for mobile" in r.text


def test_mobile_job_needs_scope_approval(client, db, mobile_asset, authorization, project_a, admin_headers, analyst_headers):
    artifact_id = upload(client, mobile_asset, build_apk(), analyst_headers).json()["id"]
    r = client.post(f"{API}/projects/{project_a.id}/scan-jobs",
                    json={"asset_id": str(mobile_asset.id), "profile_id": str(_profile(db, "mobile-static").id), "artifact_id": artifact_id},
                    headers=admin_headers)
    assert r.status_code in (403, 409, 422) and r.json()["detail"]   # not in an approved scope: refused, nothing queued


@pytest.fixture
def approved_asset_for_web(db, asset_a, authorization, admin):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    return asset_a


# --------------------------------------------------------------------------
# Day 2 remediation: cascade audit on asset deletion, upload rate limiting
# --------------------------------------------------------------------------
def test_asset_deletion_audits_each_cascaded_artifact(client, db, mobile_asset, admin, analyst_headers, admin_headers):
    ids = [upload(client, mobile_asset, build_apk(seed=s), analyst_headers).json()["id"] for s in (b"one", b"two")]
    project_id, asset_id = mobile_asset.project_id, mobile_asset.id
    r = client.delete(f"{API}/assets/{asset_id}", headers=admin_headers)
    assert r.status_code == 204, r.text                                      # behaviour unchanged: still deletable
    db.expire_all()
    assert db.scalar(select(MobileArtifact.id).where(MobileArtifact.asset_id == asset_id)) is None
    events = list(db.scalars(select(AuditEvent).where(AuditEvent.event_type == "mobile_artifact.deleted")))
    assert sorted(e.metadata_["artifact_id"] for e in events) == sorted(ids)
    for e in events:
        assert e.metadata_["reason"] == "asset_deleted" and e.metadata_["asset_id"] == str(asset_id)
        assert len(e.metadata_["sha256"]) == 64 and e.metadata_["size_bytes"] > 0
        assert e.project_id == project_id and e.actor_id == admin.id
        assert "content" not in e.metadata_


def test_asset_deletion_without_artifacts_records_no_artifact_events(client, db, asset_a, admin_headers):
    assert client.delete(f"{API}/assets/{asset_a.id}", headers=admin_headers).status_code == 204
    assert db.scalar(select(AuditEvent.id).where(AuditEvent.event_type == "mobile_artifact.deleted")) is None


def test_asset_with_history_is_still_refused(client, db, approved_mobile, admin_headers, analyst_headers):
    upload(client, approved_mobile, build_apk(), analyst_headers)
    r = client.delete(f"{API}/assets/{approved_mobile.id}", headers=admin_headers)
    assert r.status_code == 409                                              # scope history: refused, as before
    assert db.scalar(select(MobileArtifact.id).where(MobileArtifact.asset_id == approved_mobile.id)) is not None
    assert db.scalar(select(AuditEvent.id).where(AuditEvent.event_type == "mobile_artifact.deleted")) is None


def test_upload_rate_limit_per_user(client, db, mobile_asset, analyst_headers, admin_headers, monkeypatch):
    from app.core import rate_limit
    monkeypatch.setattr(rate_limit, "MOBILE_UPLOAD", rate_limit.Limit("mobile-upload-test", 2, 600))
    assert upload(client, mobile_asset, build_apk(seed=b"1"), analyst_headers).status_code == 201
    assert upload(client, mobile_asset, build_apk(seed=b"2"), analyst_headers).status_code == 201
    r = upload(client, mobile_asset, build_apk(seed=b"3"), analyst_headers)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
    assert db.scalar(select(func.count()).select_from(MobileArtifact).where(MobileArtifact.asset_id == mobile_asset.id)) == 2
    # The budget is per user: another user is unaffected.
    assert upload(client, mobile_asset, build_apk(seed=b"4"), admin_headers).status_code == 201


def test_default_upload_budget_is_bounded():
    from app.core import rate_limit
    assert 1 <= rate_limit.MOBILE_UPLOAD.max_hits <= 20 and rate_limit.MOBILE_UPLOAD.window_seconds >= 300


# --------------------------------------------------------------------------
# Phase 1 (2026-11-23): APK retention via `purge-retention`
# --------------------------------------------------------------------------
def test_purge_retention_deletes_aged_apks_but_keeps_pinned_ones(client, db, approved_mobile, project_a, admin_headers,
                                                                 analyst_headers, monkeypatch, capsys):
    from datetime import UTC, datetime, timedelta

    from app import cli
    from tests.test_report_history import _NoClose

    old_free = upload(client, approved_mobile, build_apk(seed=b"old-free"), analyst_headers).json()["id"]
    old_pinned = upload(client, approved_mobile, build_apk(seed=b"old-pinned"), analyst_headers).json()["id"]
    fresh = upload(client, approved_mobile, build_apk(seed=b"fresh"), analyst_headers).json()["id"]
    r = client.post(f"{API}/projects/{project_a.id}/scan-jobs",
                    json={"asset_id": str(approved_mobile.id), "profile_id": str(_profile(db, "mobile-static").id),
                          "artifact_id": old_pinned}, headers=admin_headers)
    assert r.status_code == 201, r.text                                   # queued job pins old_pinned
    aged = datetime.now(UTC) - timedelta(days=get_settings().mobile_artifact_retention_days + 1)
    for artifact_id in (old_free, old_pinned):
        db.get(MobileArtifact, uuid.UUID(artifact_id)).created_at = aged
    db.commit()
    monkeypatch.setattr(cli, "SessionLocal", lambda: _NoClose(db))

    assert cli.main(["purge-retention"]) == 0
    assert "APKs past retention: 1 (dry run" in capsys.readouterr().out
    db.expire_all()
    assert db.get(MobileArtifact, uuid.UUID(old_free)) is not None       # dry run changed nothing

    assert cli.main(["purge-retention", "--apply"]) == 0
    assert "deleted 1 APK(s)" in capsys.readouterr().out
    db.expire_all()
    assert db.get(MobileArtifact, uuid.UUID(old_free)) is None
    assert db.get(MobileArtifact, uuid.UUID(old_pinned)) is not None     # in use by a queued scan
    assert db.get(MobileArtifact, uuid.UUID(fresh)) is not None          # inside the retention window
    deleted = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "mobile_artifact.deleted")).all()
    assert [e.metadata_["artifact_id"] for e in deleted] == [old_free]
