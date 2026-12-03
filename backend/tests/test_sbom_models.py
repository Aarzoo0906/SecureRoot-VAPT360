"""SBOM data model (Phase 1, checkpoint 2): metadata-only checks.

No database is used: everything here inspects SQLAlchemy metadata, so the file
also runs with `pytest --noconftest` (no test-database migration). The
database behaviour (RLS, grants, foreign keys) is in tests/test_sbom_database.py.
"""
from __future__ import annotations

import re
import warnings

import pytest
from sqlalchemy import BigInteger, Integer, LargeBinary, String, Text
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import configure_mappers
from sqlalchemy.schema import CreateTable
from sqlalchemy.types import DateTime

import app.models as models
from app.models import Base
from app.models.sbom import MAX_REFERENCE_BYTES, SbomComponent, SbomDependency, SbomDocument

SBOM_TABLES = ("sbom_documents", "sbom_components", "sbom_dependencies")
T = Base.metadata.tables


def _cols(table):
    return {c.name: c for c in T[table].columns}


def _fks(table):
    return {fk.name: ([c.name for c in fk.columns], [e.target_fullname for e in fk.elements], fk.ondelete)
            for fk in T[table].foreign_key_constraints}


def _uniques(table):
    out = {c.name: [col.name for col in c.columns] for c in T[table].constraints if c.__class__.__name__ == "UniqueConstraint"}
    out.update({i.name: [col.name for col in i.columns] for i in T[table].indexes if i.unique})
    return out


def _where(index):
    clause = index.dialect_options["postgresql"]["where"]
    return None if clause is None else str(clause)


def _indexes(table):
    return {i.name: ([c.name for c in i.columns], i.unique, _where(i)) for i in T[table].indexes}


def _checks(table):
    """CHECK constraints by their short name (the naming convention adds `ck_<table>_`)."""
    prefix = f"ck_{table}_"
    return {str(c.name).removeprefix(prefix): str(c.sqltext)
            for c in T[table].constraints if c.__class__.__name__ == "CheckConstraint"}


def test_models_are_registered_for_alembic():
    for name in ("SbomDocument", "SbomComponent", "SbomDependency"):
        assert name in models.__all__ and getattr(models, name).__tablename__ in T
    assert set(SBOM_TABLES) <= set(T)
    # Nothing else was added by the SBOM module: exactly three tables. Phase 2A (2A.4, migration e3b5d7f9a1c4)
    # adds three vulnerability-analysis tables of its own module, listed explicitly so any other addition still fails.
    phase2a = {"sbom_vulnerability_analyses", "sbom_vulnerability_component_results", "sbom_component_vulnerability_matches"}
    # Phase 2 completion (migration b6d8f0a2c4e6) adds exactly one: the SBOM -> Finding Management link table.
    phase2a |= {"sbom_finding_links"}
    assert phase2a <= set(T)
    assert sorted(t for t in T if t.startswith("sbom_") and t not in phase2a) == sorted(SBOM_TABLES)


def test_mappers_configure_without_warnings():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        configure_mappers()


def test_tables_render_for_postgresql():
    for table in SBOM_TABLES:
        ddl = str(CreateTable(T[table]).compile(dialect=postgresql.dialect()))
        assert f"CREATE TABLE {table}" in ddl


# ---------------------------------------------------------------- conventions

@pytest.mark.parametrize("table", SBOM_TABLES)
def test_uuid_primary_key_and_timestamps_follow_conventions(table):
    cols = _cols(table)
    assert [c.name for c in T[table].primary_key.columns] == ["id"]
    assert isinstance(cols["id"].type, UUID) and "gen_random_uuid()" in str(cols["id"].server_default.arg)
    for name in ("created_at", "updated_at"):
        assert isinstance(cols[name].type, DateTime) and cols[name].type.timezone and not cols[name].nullable
        assert "now()" in str(cols[name].server_default.arg)
    assert cols["updated_at"].onupdate is not None
    assert isinstance(cols["project_id"].type, UUID) and not cols["project_id"].nullable
    assert T[table].primary_key.name == f"pk_{table}"


@pytest.mark.parametrize("table", SBOM_TABLES)
def test_jsonb_columns_are_not_null_with_typed_defaults(table):
    for c in T[table].columns:
        if isinstance(c.type, JSONB):
            assert not c.nullable, c.name
            assert str(c.server_default.arg) in ("'[]'::jsonb", "'{}'::jsonb"), c.name


# ---------------------------------------------------------------- sbom_documents

def test_document_columns():
    cols = _cols("sbom_documents")
    required = {"project_id", "file_name", "file_size", "document_sha256", "import_status", "validation_status",
                "validation_errors", "validation_warnings", "component_count", "dependency_count", "provenance",
                "imported_at", "created_at", "updated_at", "id"}
    optional = {"asset_id", "imported_by_id", "media_type", "content", "original_format", "serialization",
                "specification_version", "document_name", "document_serial_number", "document_namespace",
                "document_version", "source_created_at", "archived_at", "archived_by_id", "archive_reason"}
    assert set(cols) == required | optional
    assert {n for n, c in cols.items() if not c.nullable} == required
    assert isinstance(cols["content"].type, LargeBinary)
    assert isinstance(cols["file_size"].type, BigInteger)
    assert isinstance(cols["document_version"].type, Integer)
    assert cols["document_sha256"].type.length == 64 and cols["file_name"].type.length == 200


def test_document_content_is_deferred_like_mobile_artifacts():
    assert SbomDocument.__mapper__.attrs["content"].deferred is True
    from app.models.mobile_artifact import MobileArtifact
    assert MobileArtifact.__mapper__.attrs["content"].deferred is True


def test_document_foreign_keys():
    assert _fks("sbom_documents") == {
        "fk_sbom_documents_project_id_projects": (["project_id"], ["projects.id"], "CASCADE"),
        # The asset must be in the same project; deleting it only clears asset_id.
        "fk_sbom_documents_asset_id_project_id_assets": (["asset_id", "project_id"], ["assets.id", "assets.project_id"],
                                                         "SET NULL (asset_id)"),
        "fk_sbom_documents_imported_by_id_users": (["imported_by_id"], ["users.id"], "SET NULL"),
        "fk_sbom_documents_archived_by_id_users": (["archived_by_id"], ["users.id"], "SET NULL"),
    }
    # The composite target exists on assets (since the core tables).
    assert ["id", "project_id"] in _uniques("assets").values()


def test_document_uniqueness_and_indexes():
    assert _uniques("sbom_documents") == {
        "uq_sbom_documents_id_project_id": ["id", "project_id"],
        "uq_sbom_documents_project_sha256_active": ["project_id", "document_sha256"],
    }
    assert _indexes("sbom_documents") == {
        "ix_sbom_documents_project_id": (["project_id"], False, None),
        "ix_sbom_documents_asset_id": (["asset_id"], False, None),
        "uq_sbom_documents_project_sha256_active": (["project_id", "document_sha256"], True,
                                                    "archived_at IS NULL AND import_status <> 'failed'"),
    }


def test_document_checks_encode_the_storage_rules():
    checks = _checks("sbom_documents")
    assert set(checks) == {
        "original_format_values", "serialization_values", "import_status_values", "validation_status_values",
        "document_sha256_format", "sizes_non_negative", "document_version_positive", "json_shapes",
        "content_matches_file_size", "failed_import_retains_no_content", "completed_import_is_complete",
    }
    assert "content IS NULL" in checks["failed_import_retains_no_content"]
    assert "content IS NOT NULL" in checks["completed_import_is_complete"]
    assert checks["import_status_values"] == "import_status IN ('pending', 'completed', 'failed')"
    assert checks["original_format_values"] == "original_format IS NULL OR original_format IN ('cyclonedx', 'spdx')"


# ---------------------------------------------------------------- sbom_components

def test_component_columns():
    cols = _cols("sbom_components")
    required = {"id", "sbom_document_id", "project_id", "ordinal", "identity_key", "name", "licenses", "checksums",
                "external_references", "component_metadata", "created_at", "updated_at"}
    optional = {"source_reference", "version", "group_name", "component_type", "purl", "cpe", "supplier", "publisher",
                "description"}
    assert set(cols) == required | optional
    assert {n for n, c in cols.items() if not c.nullable} == required        # no purl/CPE/version assumed
    assert isinstance(cols["description"].type, Text)
    assert cols["source_reference"].type.length == MAX_REFERENCE_BYTES


def test_component_ownership_and_uniqueness():
    assert _fks("sbom_components") == {
        "fk_sbom_components_sbom_document_id_project_id_sbom_documents": (
            ["sbom_document_id", "project_id"], ["sbom_documents.id", "sbom_documents.project_id"], "CASCADE"),
    }
    assert _uniques("sbom_components") == {
        "uq_sbom_components_id_sbom_document_id": ["id", "sbom_document_id"],
        "uq_sbom_components_sbom_document_id_ordinal": ["sbom_document_id", "ordinal"],
        "uq_sbom_components_sbom_document_id_source_reference": ["sbom_document_id", "source_reference"],
    }
    assert _indexes("sbom_components") == {
        "ix_sbom_components_project_id_identity_key": (["project_id", "identity_key"], False, None),
        "ix_sbom_components_project_id_purl": (["project_id", "purl"], False, "purl IS NOT NULL"),
    }
    assert set(_checks("sbom_components")) == {"identity_key_format", "name_not_blank", "ordinal_non_negative",
                                               "component_type_format", "purl_format", "source_reference_valid",
                                               "json_shapes"}


# ---------------------------------------------------------------- sbom_dependencies

def test_dependency_columns():
    cols = _cols("sbom_dependencies")
    required = {"id", "sbom_document_id", "project_id", "source_reference", "target_reference", "relationship_type",
                "resolution_status", "dependency_metadata", "created_at", "updated_at"}
    optional = {"source_component_id", "target_component_id"}       # unresolved references are kept
    assert set(cols) == required | optional
    assert {n for n, c in cols.items() if not c.nullable} == required


def test_dependency_ends_must_be_components_of_the_same_document():
    assert _fks("sbom_dependencies") == {
        "fk_sbom_dependencies_sbom_document_id_project_id_sbom_documents": (
            ["sbom_document_id", "project_id"], ["sbom_documents.id", "sbom_documents.project_id"], "CASCADE"),
        "fk_sbom_dependencies_source_component_id_sbom_components": (
            ["source_component_id", "sbom_document_id"], ["sbom_components.id", "sbom_components.sbom_document_id"], "CASCADE"),
        "fk_sbom_dependencies_target_component_id_sbom_components": (
            ["target_component_id", "sbom_document_id"], ["sbom_components.id", "sbom_components.sbom_document_id"], "CASCADE"),
    }
    assert _uniques("sbom_dependencies") == {
        "uq_sbom_dependencies_document_refs_type": ["sbom_document_id", "source_reference", "target_reference", "relationship_type"],
    }
    assert _indexes("sbom_dependencies") == {
        "ix_sbom_dependencies_source_component_id": (["source_component_id"], False, None),
        "ix_sbom_dependencies_target_component_id": (["target_component_id"], False, None),
    }
    checks = _checks("sbom_dependencies")
    assert set(checks) == {"resolution_status_values", "resolution_matches_components", "no_self_reference",
                           "references_valid", "relationship_type_format", "json_shapes"}
    assert "source_reference <> target_reference" in checks["no_self_reference"]


def test_every_composite_fk_has_a_supporting_index_on_its_leading_column():
    """Cascades and joins must not scan: each FK's first column leads some index or unique constraint."""
    for table in SBOM_TABLES:
        leading = {cols[0] for cols in _uniques(table).values()} | {cols[0] for cols, _u, _w in _indexes(table).values()}
        leading.add("id")
        for _name, (cols, _target, _ondelete) in _fks(table).items():
            if cols[0] in ("imported_by_id", "archived_by_id"):
                continue          # user references: SET NULL on a rare user deletion, no lookups by them
            assert cols[0] in leading, (table, cols)


# ---------------------------------------------------------------- relationships

def test_relationships():
    doc = SbomDocument.__mapper__.relationships
    assert doc["components"].mapper.class_ is SbomComponent and doc["components"].passive_deletes
    assert doc["dependencies"].mapper.class_ is SbomDependency and doc["dependencies"].passive_deletes
    assert {c.name for c in doc["asset"].local_columns} == {"asset_id"}
    # The component's document relationship follows the composite key (copies project_id too).
    comp = SbomComponent.__mapper__.relationships["document"]
    assert {c.name for c in comp.local_columns} == {"sbom_document_id", "project_id"}
    dep = SbomDependency.__mapper__.relationships
    assert {c.name for c in dep["source_component"].local_columns} == {"source_component_id"}
    assert {c.name for c in dep["target_component"].local_columns} == {"target_component_id"}


def test_new_models_do_not_touch_finding_tables():
    for table in SBOM_TABLES:
        targets = {e.column.table.name for fk in T[table].foreign_key_constraints for e in fk.elements}
        assert not targets & {"findings", "finding_occurrences", "finding_status_changes", "scan_jobs"}, table
    assert not re.search(r"sbom", " ".join(T["findings"].columns.keys()))
