"""SBOM ingestion pipeline (checkpoint 3B): canonical -> rows, transaction
boundaries, rollback, audit and bounded execution. Database-free: run with
--noconftest. The in-memory repository enforces the migration's constraints
(tests/sbom_api_support.py), so a mapping defect fails here."""
from __future__ import annotations

import asyncio
import hashlib
import json
import uuid

import pytest
from sqlalchemy.exc import IntegrityError

from app.models.enums import UserRole
from app.modules.sbom import service
from app.modules.sbom.execution import BoundedExecutor, ParserBusy
from app.modules.sbom.parsers import parse_sbom
from app.modules.sbom.repository import DUPLICATE_INDEX, DuplicateDocument, is_duplicate_violation
from app.modules.sbom.validation.limits import DEFAULT_LIMITS
from tests.sbom_api_support import InjectedFailure, InMemorySbomRepository, make_user
from tests.sbom_parser_support import fixture_bytes

PROJECT = uuid.uuid4()
USER = make_user(UserRole.ANALYST)


def _upload(content: bytes, name: str = "bom.json") -> service.UploadedFile:
    return service.UploadedFile(file_name=name, media_type="application/json", content=content,
                                sha256=hashlib.sha256(content).hexdigest())


def _import(repo, content: bytes, asset_id=None):
    return service.parse_and_store(repo, user=USER, project_id=PROJECT, asset_id=asset_id, upload=_upload(content),
                                   limits=DEFAULT_LIMITS)


# ---------------------------------------------------------------- document mapping

def test_completed_document_mapping():
    repo = InMemorySbomRepository()
    content = fixture_bytes("cyclonedx-1.6.json")
    doc = _import(repo, content).document
    assert repo.documents[doc.id] is doc
    assert (doc.project_id, doc.imported_by_id, doc.file_name, doc.media_type) == (PROJECT, USER.id, "bom.json", "application/json")
    assert doc.content == content and doc.file_size == len(content)
    assert doc.document_sha256 == hashlib.sha256(content).hexdigest()
    assert (doc.original_format, doc.serialization, doc.specification_version) == ("cyclonedx", "json", "1.6")
    assert (doc.import_status, doc.validation_status) == ("completed", "valid_with_warnings")
    assert doc.document_serial_number == "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79" and doc.document_version == 2
    assert doc.source_created_at.isoformat() == "2024-05-01T10:00:00+00:00"
    assert (doc.component_count, doc.dependency_count) == (6, 6)
    assert doc.validation_errors == [] and {w["code"] for w in doc.validation_warnings} == {"services_not_components", "unresolved_reference"}
    p = doc.provenance
    assert p["primary_component_reference"] == "acme-portal"
    assert p["authors"] == [{"name": "Jane Developer", "email": "jane@example.com", "kind": "person"}]
    assert p["tools"] == [{"name": "example-sbom-generator", "version": "2.1.0", "vendor": "example"}]
    json.dumps(p)                                                  # JSONB-ready


def test_spdx_document_mapping_keeps_namespace_and_creators():
    repo = InMemorySbomRepository()
    doc = _import(repo, fixture_bytes("spdx-2.3.spdx")).document
    assert (doc.original_format, doc.serialization, doc.specification_version) == ("spdx", "tag_value", "2.3")
    assert doc.document_namespace == "https://example.com/spdx/acme-portal-3.2.0-6f1c2a7e"
    assert doc.document_serial_number is None and doc.document_version is None
    assert doc.provenance["creators"][0].startswith("Organization: Example Corp")


# ---------------------------------------------------------------- component mapping

def test_component_rows_preserve_every_canonical_field_in_source_order():
    content = fixture_bytes("cyclonedx-1.6.json")
    repo = InMemorySbomRepository()
    doc = _import(repo, content).document
    rows, _ = repo.children_of(doc.id)
    canonical = parse_sbom(content).sbom.components
    assert [r["ordinal"] for r in rows] == [c.ordinal for c in canonical] == list(range(6))
    for row, c in zip(rows, canonical):
        assert (row["source_reference"], row["identity_key"], row["name"], row["version"], row["group_name"],
                row["component_type"], row["purl"], row["cpe"], row["supplier"], row["publisher"], row["description"]) == (
            c.source_reference, c.identity_key, c.name, c.version, c.group, c.component_type, c.purl, c.cpe,
            c.supplier, c.publisher, c.description)
        assert row["licenses"] == [x.model_dump(mode="json", exclude_none=True) for x in c.licenses]
        assert row["checksums"] == [x.model_dump(mode="json", exclude_none=True) for x in c.checksums]
        assert row["external_references"] == [x.model_dump(mode="json", exclude_none=True) for x in c.external_references]
        assert row["component_metadata"] == c.metadata
        assert row["sbom_document_id"] == doc.id and row["project_id"] == PROJECT
    assert len({r["id"] for r in rows}) == 6
    assert rows[5]["source_reference"] is None                    # zlib: no bom-ref, none invented


# ---------------------------------------------------------------- dependency mapping

def test_dependency_rows_resolve_to_components_of_the_same_document():
    repo = InMemorySbomRepository()
    doc = _import(repo, fixture_bytes("spdx-2.3.json")).document
    components, dependencies = repo.children_of(doc.id)
    by_ref = {c["source_reference"]: c["id"] for c in components}
    assert len(dependencies) == 7
    for d in dependencies:
        assert d["source_component_id"] == by_ref.get(d["source_reference"]) if d["resolution_status"] in ("resolved", "unresolved_target") else d["source_component_id"] is None
        if d["resolution_status"] in ("resolved", "unresolved_source"):
            assert d["target_component_id"] == by_ref[d["target_reference"]]
        else:
            assert d["target_component_id"] is None
    kinds = {d["target_reference"]: d["dependency_metadata"].get("target_kind") for d in dependencies}
    assert kinds["NONE"] == "none" and kinds["DocumentRef-base-image:SPDXRef-Package-glibc"] == "external_document"
    describes = next(d for d in dependencies if d["relationship_type"] == "describes")
    assert describes["source_reference"] == "SPDXRef-DOCUMENT" and describes["dependency_metadata"]["source_kind"] == "document"


def test_unknown_relationship_types_are_stored_as_parsed():
    content = json.dumps({**json.loads(fixture_bytes("spdx-2.2.json")), "relationships": [
        {"spdxElementId": "SPDXRef-Package-example-tool", "relationshipType": "VENDORED_FROM", "relatedSpdxElement": "SPDXRef-File-cli"}]}).encode()
    repo = InMemorySbomRepository()
    doc = _import(repo, content).document
    _, deps = repo.children_of(doc.id)
    vendored = next(d for d in deps if d["relationship_type"] == "vendored_from")
    assert vendored["dependency_metadata"]["recognised"] is False and vendored["resolution_status"] == "resolved"


def test_inconsistent_resolution_from_a_parser_defect_rolls_back():
    content = fixture_bytes("cyclonedx-1.4.json")
    outcome = parse_sbom(content)
    broken = outcome.sbom.model_copy(update={"dependencies": [
        outcome.sbom.dependencies[0].model_copy(update={"target_reference": "not-a-component"})]})
    repo = InMemorySbomRepository()
    with pytest.raises(service.InconsistentResolution):
        service.store_completed(repo, user=USER, project_id=PROJECT, asset_id=None, upload=_upload(content),
                                outcome=outcome.model_copy(update={"sbom": broken}))
    assert repo.documents == {} and repo.components == [] and repo.audits == [] and repo.rollbacks == 1


# ---------------------------------------------------------------- transaction integrity

@pytest.mark.parametrize("step", ["add_document", "insert_components", "insert_dependencies", "record_audit", "commit"])
def test_any_failure_rolls_back_the_whole_import(step):
    repo = InMemorySbomRepository()
    repo.fail_on = {step}
    with pytest.raises(InjectedFailure):
        _import(repo, fixture_bytes("cyclonedx-1.6.json"))
    assert repo.documents == {} and repo.components == [] and repo.dependencies == [] and repo.audits == []
    assert repo.rollbacks == 1 and repo.commits == 0


def test_successful_import_is_one_commit_with_its_audit_event():
    repo = InMemorySbomRepository()
    doc = _import(repo, fixture_bytes("spdx-2.3.json")).document
    assert repo.commits == 1 and repo.rollbacks == 0
    [event] = repo.audits
    assert event["event_type"] == "sbom.imported" and event["outcome"] == "success" and event["actor"] is USER
    assert event["project_id"] == PROJECT
    meta = event["metadata"]
    assert meta["document_id"] == str(doc.id) and meta["format"] == "spdx" and meta["specification_version"] == "2.3"
    assert meta["component_count"] == 4 and meta["dependency_count"] == 7 and meta["unresolved_references"] == 1
    assert "content" not in meta and all(not isinstance(v, (dict, list)) for v in meta.values())


def test_failed_import_is_its_own_transaction_without_file_or_children():
    repo = InMemorySbomRepository()
    result = _import(repo, b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library"}]}')
    doc = result.document
    assert result.failed and repo.commits == 1
    assert (doc.import_status, doc.validation_status, doc.content) == ("failed", "invalid", None)
    assert (doc.original_format, doc.serialization, doc.specification_version) == ("cyclonedx", "json", "1.6")
    assert doc.validation_errors[0]["code"] == "missing_field"
    assert repo.children_of(doc.id) == ([], [])
    assert repo.audit_types() == ["sbom.import_failed"]
    assert repo.audits[0]["metadata"]["error_codes"] == "missing_field,component_without_name"   # codes only, no content


def test_unsupported_import_is_failed_and_not_validated():
    repo = InMemorySbomRepository()
    doc = _import(repo, b'{"bomFormat":"CycloneDX","specVersion":"1.7"}').document
    assert (doc.import_status, doc.validation_status, doc.specification_version) == ("failed", "not_validated", "1.7")


def test_failed_import_rollback_on_audit_failure():
    repo = InMemorySbomRepository()
    repo.fail_on = {"record_audit"}
    with pytest.raises(InjectedFailure):
        _import(repo, b"garbage")
    assert repo.documents == {} and repo.audits == [] and repo.rollbacks == 1


def test_duplicate_during_insert_rolls_back_and_raises():
    repo = InMemorySbomRepository()
    content = fixture_bytes("cyclonedx-1.4.json")
    repo.commit_concurrent_document(PROJECT, hashlib.sha256(content).hexdigest())
    with pytest.raises(DuplicateDocument):
        _import(repo, content)
    assert len(repo.documents) == 1 and repo.components == [] and repo.rollbacks == 1


def test_only_the_partial_unique_index_counts_as_a_duplicate():
    class Diag:
        def __init__(self, name):
            self.constraint_name = name

    class Orig(Exception):
        def __init__(self, sqlstate, name):
            self.sqlstate, self.diag = sqlstate, Diag(name)

    def error(sqlstate, name):
        return IntegrityError("INSERT ...", {}, Orig(sqlstate, name))
    assert is_duplicate_violation(error("23505", DUPLICATE_INDEX))
    assert not is_duplicate_violation(error("23505", "pk_sbom_documents"))           # another unique key
    assert not is_duplicate_violation(error("23503", DUPLICATE_INDEX))               # not a unique violation
    assert not is_duplicate_violation(error("23514", "ck_sbom_documents_json_shapes"))
    assert not is_duplicate_violation(IntegrityError("x", {}, Exception("no diag")))


# ---------------------------------------------------------------- labels

@pytest.mark.parametrize("raw,expected", [
    ("bom.json", "bom.json"), ("../../etc/passwd", "passwd"), ("C:\\Users\\x\\sbom.xml", "sbom.xml"),
    ('we"ird;name\r\n.spdx', "we_ird_name__.spdx"), ("ünïcødé.json", "_n_c_d_.json"), ("", "sbom"), (None, "sbom"),
    ("...", "sbom"), ("a" * 300, "a" * 200),
])
def test_file_names_become_safe_ascii_labels(raw, expected):
    assert service.clean_file_name(raw) == expected


@pytest.mark.parametrize("raw,expected", [
    ("application/json; charset=utf-8", "application/json"), ("TEXT/SPDX", "text/spdx"),
    ("application/vnd.cyclonedx+xml", "application/vnd.cyclonedx+xml"), ("nonsense", None), (None, None),
    ("text/plain\r\nX-Injected: 1", None),
])
def test_media_types_are_normalised_or_dropped(raw, expected):
    assert service.clean_media_type(raw) == expected


# ---------------------------------------------------------------- bounded execution

def test_executor_refuses_beyond_its_admission_limit():
    executor = BoundedExecutor(concurrency=1, max_waiting=1, wait_seconds=5)

    async def scenario():
        gate = asyncio.Event()
        loop = asyncio.get_running_loop()
        release = []

        def slow():
            fut = asyncio.run_coroutine_threadsafe(gate.wait(), loop)
            fut.result(timeout=5)
            return "done"

        first = asyncio.create_task(executor.run(slow))
        second = asyncio.create_task(executor.run(lambda: "second"))
        await asyncio.sleep(0.2)
        assert executor.admitted == 2
        with pytest.raises(ParserBusy):
            await executor.run(lambda: "third")             # beyond concurrency + max_waiting
        gate.set()
        release.extend([await first, await second])
        return release
    assert asyncio.run(scenario()) == ["done", "second"]
    assert executor.admitted == 0


def test_executor_times_out_a_waiting_request():
    executor = BoundedExecutor(concurrency=1, max_waiting=1, wait_seconds=0.2)

    async def scenario():
        gate = asyncio.Event()
        loop = asyncio.get_running_loop()

        def slow():
            asyncio.run_coroutine_threadsafe(gate.wait(), loop).result(timeout=5)

        first = asyncio.create_task(executor.run(slow))
        await asyncio.sleep(0.1)
        with pytest.raises(ParserBusy):
            await executor.run(lambda: None)                  # waits 0.2 s for the slot, then gives up
        gate.set()
        await first
    asyncio.run(scenario())


def test_executor_bounds_are_validated():
    with pytest.raises(ValueError):
        BoundedExecutor(concurrency=0)
