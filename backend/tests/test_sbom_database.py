"""SBOM tables in PostgreSQL (migration a7c9e2f4b6d8): RLS, privileges,
ownership constraints and storage rules.

REQUIRES THE MIGRATION TO BE APPLIED to the test database. Like every
database-backed test, this file runs through tests/conftest.py, which
upgrades TEST_DATABASE_URL to head at session start. Do not run it (or any
DB-backed pytest command) until applying a7c9e2f4b6d8 to that database has
been approved; see the checkpoint 2 report for the isolated procedure.

Fixture rows are written as the table owner (RLS bypassed) inside the
per-test transaction that conftest rolls back; access is then checked as the
restricted roles (tests/test_rls.py pattern).
"""
from __future__ import annotations

import hashlib

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.models.sbom import SbomComponent, SbomDependency, SbomDocument
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)
from tests.test_rls import AsRole

TABLES = ("sbom_documents", "sbom_components", "sbom_dependencies")
PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
APP_EXPECTED = {
    "sbom_documents": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "sbom_components": {"SELECT", "INSERT"},
    "sbom_dependencies": {"SELECT", "INSERT"},
}
CONTENT = b'{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}'


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _document(project_id, *, asset_id=None, status="completed", content=CONTENT, **kw) -> SbomDocument:
    values = dict(project_id=project_id, asset_id=asset_id, file_name="bom.json", media_type="application/json",
                  file_size=len(content), document_sha256=_sha(content), import_status=status)
    if status == "completed":
        values.update(content=content, original_format="cyclonedx", serialization="json", specification_version="1.6",
                      validation_status="valid")
    else:
        values.update(validation_status="invalid", validation_errors=[{"path": "/", "message": "not an SBOM"}])
    values.update(kw)
    return SbomDocument(**values)


def _component(doc: SbomDocument, ordinal: int, ref: str | None, name: str = "lib", **kw) -> SbomComponent:
    return SbomComponent(sbom_document_id=doc.id, project_id=doc.project_id, ordinal=ordinal, source_reference=ref,
                         identity_key=_sha(f"{name}-{ordinal}".encode()), name=name, **kw)


def _dependency(doc, source, target, *, src_ref="a", tgt_ref="b", status=None, **kw) -> SbomDependency:
    if status is None:
        status = {(True, True): "resolved", (True, False): "unresolved_target",
                  (False, True): "unresolved_source", (False, False): "unresolved"}[(source is not None, target is not None)]
    return SbomDependency(sbom_document_id=doc.id, project_id=doc.project_id,
                          source_component_id=getattr(source, "id", None), target_component_id=getattr(target, "id", None),
                          source_reference=src_ref, target_reference=tgt_ref,
                          relationship_type=kw.pop("relationship_type", "depends_on"), resolution_status=status, **kw)


def _rejected(db, *rows, exc=IntegrityError):
    sp = db.begin_nested()
    try:
        with pytest.raises(exc):
            db.add_all(rows)
            db.flush()
    finally:
        sp.rollback()


@pytest.fixture
def sbom_b(db, tenant_b):
    """A completed document with two components and one dependency in organisation B."""
    doc = _document(tenant_b["project"].id, asset_id=tenant_b["asset"].id)
    db.add(doc)
    db.flush()
    a, b = _component(doc, 0, "a", "alpha", purl="pkg:pypi/alpha@1.0"), _component(doc, 1, "b", "beta")
    db.add_all([a, b])
    db.flush()
    dep = _dependency(doc, a, b)
    db.add(dep)
    db.flush()
    return {"doc": doc, "a": a, "b": b, "dep": dep}


# ---------------------------------------------------------------- RLS

def test_rls_is_enabled_with_the_tenant_project_policy(db):
    rows = dict(db.execute(text("SELECT relname, relrowsecurity FROM pg_class WHERE relname = ANY(:t)"),
                           {"t": list(TABLES)}).all())
    assert rows == {t: True for t in TABLES}
    policies = db.execute(text("SELECT tablename, policyname, cmd, qual, with_check FROM pg_policies "
                               "WHERE tablename = ANY(:t) ORDER BY tablename"), {"t": list(TABLES)}).all()
    assert sorted(p.tablename for p in policies) == sorted(TABLES)
    for p in policies:
        assert p.policyname == "tenant_isolation" and p.cmd == "ALL"
        for expr in (p.qual, p.with_check):
            assert "app_current_scope() = 'tenant'" in expr and "app_current_org()" in expr


def test_each_organisation_sees_only_its_own_sbom_rows(db, sbom_b, tenant_b, admin):
    with AsRole(db, org=tenant_b["org"].id) as r:
        for table in TABLES:
            assert r.scalar(f"SELECT count(*) FROM {table}") >= 1, table
    with AsRole(db, org=admin.organization_id) as r:          # organisation A, manipulated ids
        assert r.scalar("SELECT count(*) FROM sbom_documents WHERE id = :d", d=sbom_b["doc"].id) == 0
        assert r.scalar("SELECT count(*) FROM sbom_components WHERE id = :c", c=sbom_b["a"].id) == 0
        assert r.scalar("SELECT count(*) FROM sbom_dependencies WHERE id = :x", x=sbom_b["dep"].id) == 0


@pytest.mark.parametrize("scope", ["platform", "auth", "none", "worker"])
def test_non_tenant_scopes_see_no_sbom_rows(db, sbom_b, scope):
    with AsRole(db, org=None, scope=scope) as r:
        for table in TABLES:
            assert r.scalar(f"SELECT count(*) FROM {table}") == 0, (scope, table)


def test_a_tenant_scope_with_another_organisation_cannot_write_into_it(db, sbom_b, tenant_b, admin):
    with AsRole(db, org=admin.organization_id) as r:
        with pytest.raises(DBAPIError, match="row-level security"):
            r.db.execute(text(
                "INSERT INTO sbom_documents (project_id, file_name, file_size, document_sha256, import_status, "
                "validation_status) VALUES (:p, 'x.json', 0, :s, 'failed', 'invalid')"),
                {"p": tenant_b["project"].id, "s": "0" * 64})
    with AsRole(db, org=admin.organization_id) as r:
        assert r.db.execute(text("UPDATE sbom_documents SET archive_reason = 'x' WHERE id = :d"),
                            {"d": sbom_b["doc"].id}).rowcount == 0


def test_application_role_deletes_a_document_and_the_cascade_removes_its_rows(db, sbom_b, tenant_b):
    doc_id = sbom_b["doc"].id
    with AsRole(db, org=tenant_b["org"].id) as r:
        assert r.db.execute(text("DELETE FROM sbom_documents WHERE id = :d"), {"d": doc_id}).rowcount == 1
        assert r.scalar("SELECT count(*) FROM sbom_components WHERE sbom_document_id = :d", d=doc_id) == 0
        assert r.scalar("SELECT count(*) FROM sbom_dependencies WHERE sbom_document_id = :d", d=doc_id) == 0


def test_components_and_dependencies_are_immutable_for_the_application_role(db, sbom_b, tenant_b):
    for sql in ("UPDATE sbom_components SET name = 'x'", "DELETE FROM sbom_components",
                "UPDATE sbom_dependencies SET relationship_type = 'x'", "DELETE FROM sbom_dependencies"):
        with AsRole(db, org=tenant_b["org"].id) as r:
            with pytest.raises(DBAPIError, match="permission denied"):
                r.db.execute(text(sql))


# ---------------------------------------------------------------- privileges

@pytest.mark.parametrize("table", TABLES)
def test_exact_privileges(db, table):
    def privileges(role):
        return {p for p in PRIVS if db.execute(text("SELECT has_table_privilege(:r, :t, :p)"),
                                               {"r": role, "t": f"public.{table}", "p": p}).scalar()}
    assert privileges("vapt360_app") == APP_EXPECTED[table]
    assert privileges("vapt360_worker") == set()
    assert privileges("public") == set()
    acl = db.execute(text("SELECT coalesce(relacl::text, '') FROM pg_class WHERE relname = :t"), {"t": table}).scalar()
    assert "vapt360_worker" not in acl


@pytest.mark.parametrize("table", TABLES)
def test_worker_role_is_denied_even_with_a_forged_scope(db, table):
    for scope in ("worker", "tenant", "platform"):
        with AsRole(db, role="vapt360_worker", scope=scope) as r:
            with pytest.raises(DBAPIError, match="permission denied"):
                r.db.execute(text(f"SELECT 1 FROM {table} LIMIT 1")).all()


# ---------------------------------------------------------------- ownership (composite foreign keys)

def test_asset_of_another_project_is_rejected(db, project_a, asset_b):
    _rejected(db, _document(project_a.id, asset_id=asset_b.id))


def test_asset_of_the_same_project_is_accepted_and_asset_deletion_only_clears_the_link(db, project_a, asset_a):
    doc = _document(project_a.id, asset_id=asset_a.id)
    db.add(doc)
    db.flush()
    db.execute(text("DELETE FROM assets WHERE id = :a"), {"a": asset_a.id})
    row = db.execute(text("SELECT asset_id, project_id FROM sbom_documents WHERE id = :d"), {"d": doc.id}).one()
    assert row.asset_id is None and row.project_id == project_a.id


def test_component_cannot_claim_another_project_than_its_document(db, project_a, project_b):
    doc = _document(project_a.id)
    db.add(doc)
    db.flush()
    bad = _component(doc, 0, "a")
    bad.project_id = project_b.id
    _rejected(db, bad)


def test_dependency_cannot_link_components_of_two_documents(db, project_a):
    d1, d2 = _document(project_a.id), _document(project_a.id, content=b'{"other": 1}')
    db.add_all([d1, d2])
    db.flush()
    c1, c2 = _component(d1, 0, "a"), _component(d2, 0, "b")
    db.add_all([c1, c2])
    db.flush()
    _rejected(db, _dependency(d1, c1, c2))


def test_dependency_rules(db, sbom_b):
    doc, a, b = sbom_b["doc"], sbom_b["a"], sbom_b["b"]
    _rejected(db, _dependency(doc, a, a, src_ref="a", tgt_ref="a"))                  # self reference
    _rejected(db, _dependency(doc, a, b, src_ref="a", tgt_ref="b"))                  # duplicate relationship
    _rejected(db, _dependency(doc, a, None, src_ref="a", tgt_ref="z", status="resolved"))   # status mismatch
    _rejected(db, _dependency(doc, a, b, src_ref="a", tgt_ref="b2", relationship_type="Depends On"))
    kept = [_dependency(doc, a, None, src_ref="a", tgt_ref="pkg:missing"),             # unresolved target kept
            _dependency(doc, None, b, src_ref="SPDXRef-DOCUMENT", tgt_ref="b"),         # unresolved source kept
            _dependency(doc, None, None, src_ref="x", tgt_ref="y")]
    db.add_all(kept)
    db.flush()


def test_component_rules(db, sbom_b):
    doc = sbom_b["doc"]
    _rejected(db, _component(doc, 0, "c"))                     # ordinal taken
    _rejected(db, _component(doc, 5, "a"))                     # source reference taken
    _rejected(db, _component(doc, 6, "c", purl="not-a-purl"))
    _rejected(db, _component(doc, 7, "c", name="   "))
    db.add_all([_component(doc, 8, None, "no-ref-1"), _component(doc, 9, None, "no-ref-2")])   # no purl/version/ref
    db.flush()


# ---------------------------------------------------------------- storage rules

def test_failed_import_keeps_metadata_but_never_the_file(db, project_a):
    failed = _document(project_a.id, status="failed")
    db.add(failed)
    db.flush()
    assert db.execute(text("SELECT content IS NULL FROM sbom_documents WHERE id = :d"), {"d": failed.id}).scalar()
    _rejected(db, SbomDocument(project_id=project_a.id, file_name="x.json", file_size=len(CONTENT),
                               document_sha256=_sha(CONTENT), import_status="failed", validation_status="invalid",
                               content=CONTENT))
    _rejected(db, SbomDocument(project_id=project_a.id, file_name="x.json", file_size=0, document_sha256="0" * 64,
                               import_status="failed", validation_status="valid"))


def test_completed_import_requires_its_bytes_and_identified_format(db, project_a):
    _rejected(db, _document(project_a.id, content=CONTENT, original_format=None))
    _rejected(db, SbomDocument(project_id=project_a.id, file_name="x.json", file_size=3, document_sha256="0" * 64,
                               import_status="completed", validation_status="valid", original_format="spdx",
                               serialization="json", specification_version="2.3"))
    _rejected(db, _document(project_a.id, file_size=len(CONTENT) + 1))          # size must match the bytes


def test_same_bytes_once_per_project_while_active(db, project_a, project_b):
    first = _document(project_a.id)
    db.add(first)
    db.flush()
    _rejected(db, _document(project_a.id))
    db.add_all([_document(project_b.id), _document(project_a.id, status="failed", document_sha256=first.document_sha256)])
    db.flush()
    db.execute(text("UPDATE sbom_documents SET archived_at = now() WHERE id = :d"), {"d": first.id})
    db.add(_document(project_a.id))                                              # re-import after archival
    db.flush()


def test_content_is_not_loaded_by_listings(db, project_a):
    doc = _document(project_a.id)
    db.add(doc)
    db.commit()
    db.expunge_all()
    listed = db.scalars(select(SbomDocument).where(SbomDocument.id == doc.id)).one()
    assert "content" not in listed.__dict__
    assert listed.content == CONTENT


def test_orm_relationship_copies_the_document_project_to_components(db, project_a):
    doc = _document(project_a.id)
    doc.components.append(SbomComponent(ordinal=0, source_reference="a", identity_key="1" * 64, name="alpha"))
    db.add(doc)
    db.flush()
    row = db.execute(text("SELECT project_id, sbom_document_id FROM sbom_components WHERE sbom_document_id = :d"),
                     {"d": doc.id}).one()
    assert row.project_id == project_a.id
