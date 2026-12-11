"""SBOM persistence on the request's SQLAlchemy session (checkpoint 3B).

A thin adapter, so the import pipeline (service.py) states its transaction
boundaries explicitly and can be tested without a database. It never
commits or rolls back on its own: only `commit()` / `rollback()` do, and
only the service calls them.

The session is the request session from `get_db`, so every statement runs
under the caller's row-level security context (set by `get_current_user`).

Checkpoint 5A adds the read-only project-wide inventory (below the
Protocol): SQL aggregation over the existing rows, no stored model.
"""
from __future__ import annotations

import re
import uuid
from typing import Any, Literal, Protocol

from sqlalchemy import Select, String, and_, any_, case, cast, column, distinct, func, insert, or_, select, true
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, aggregate_order_by
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased

from app.models.asset import Asset
from app.models.sbom import SbomComponent, SbomDependency, SbomDocument
from app.services import audit_service

# The partial unique index of migration a7c9e2f4b6d8: one active, not failed
# document per (project, sha256).
DUPLICATE_INDEX = "uq_sbom_documents_project_sha256_active"
_UNIQUE_VIOLATION = "23505"


class DuplicateDocument(Exception):
    """The same bytes are already imported (active, not failed) in this project."""

    def __init__(self, existing_id: uuid.UUID | None = None) -> None:
        super().__init__("duplicate SBOM document")
        self.existing_id = existing_id


def is_duplicate_violation(exc: IntegrityError) -> bool:
    """True only for a unique violation of DUPLICATE_INDEX; any other
    integrity error (foreign key, check, another unique key) is not a duplicate."""
    orig = getattr(exc, "orig", None)
    diag = getattr(orig, "diag", None)
    return getattr(orig, "sqlstate", None) == _UNIQUE_VIOLATION and getattr(diag, "constraint_name", None) == DUPLICATE_INDEX


class SbomRepository(Protocol):
    def active_duplicate(self, project_id: uuid.UUID, sha256: str) -> uuid.UUID | None: ...
    def add_document(self, document: SbomDocument) -> None: ...
    def insert_components(self, rows: list[dict[str, Any]]) -> None: ...
    def insert_dependencies(self, rows: list[dict[str, Any]]) -> None: ...
    def record_audit(self, event_type: str, **kwargs: Any) -> None: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...
    def get_document(self, document_id: uuid.UUID) -> SbomDocument | None: ...
    def document_content(self, document_id: uuid.UUID) -> bytes | None: ...
    def list_documents(self, project_id: uuid.UUID, *, asset_id: uuid.UUID | None, import_status: str | None,
                       include_archived: bool, limit: int, offset: int) -> tuple[list[SbomDocument], int]: ...
    def list_components(self, document_id: uuid.UUID, *, limit: int, offset: int) -> tuple[list[SbomComponent], int]: ...
    def list_dependencies(self, document_id: uuid.UUID, *, resolution_status: str | None, limit: int,
                          offset: int) -> tuple[list[SbomDependency], int]: ...
    # Project-wide inventory (checkpoint 5A, remediated in 5B): every method is
    # scoped by project_id and answers from ONE SQL statement per response part.
    def list_inventory(self, project_id: uuid.UUID, *, q: str | None, component_type: str | None,
                       asset_id: uuid.UUID | None, document_id: uuid.UUID | None, sort: InventorySort,
                       order: SortOrder, limit: int, offset: int, include_files: bool = True) -> tuple[list[dict[str, Any]], int]: ...
    def component_detail(self, project_id: uuid.UUID, identity_key: str, *, limit: int,
                         offset: int) -> dict[str, Any] | None: ...
    def list_component_relationships(self, project_id: uuid.UUID, identity_key: str, *, direction: Direction,
                                     limit: int, offset: int) -> tuple[list[dict[str, Any]], int] | None: ...


# ---------------------------------------------------------------- project-wide inventory (checkpoint 5A)
#
# A read model over the existing rows; nothing is stored. One inventory entry
# per identity_key (a component at one version, see
# normalization/components.py:identity_key), aggregated over the project's
# ACTIVE documents only: completed imports that are not archived. Failed
# imports have no components (CHECK constraint); archived documents are
# excluded explicitly.
#
# Every statement filters on project_id itself (the caller has already passed
# ensure_project); row-level security is a second, independent boundary.
# User input only ever reaches SQL as bound parameters; sort columns come from
# a fixed table, never from the request.
#
# Snapshot consistency (checkpoint 5B remediation): the request transaction
# has already been started by authentication (READ COMMITTED; app/api/deps.py)
# when a route runs, so its isolation level can no longer be raised without
# ending the caller's transaction. Instead every response is assembled by ONE
# statement, and one statement always reads one snapshot:
#   * list: the aggregation is a CTE read by both the total and the page, and
#     the page's licences come from a LATERAL join of the same statement;
#   * detail: entry, licences, checksums, the occurrence page and its total,
#     and the other versions come from one statement (preceded only by the
#     entry's identity basis, which cannot change for a given identity_key);
#   * relationships: existence, total and page come from one statement.

InventorySort = Literal["name", "documents", "occurrences"]
SortOrder = Literal["asc", "desc"]
Direction = Literal["dependencies", "dependents"]
INVENTORY_SORTS: tuple[str, ...] = ("name", "documents", "occurrences")
DEFAULT_ORDER: dict[str, SortOrder] = {"name": "asc", "documents": "desc", "occurrences": "desc"}
MAX_INVENTORY_LICENSES = 10        # per entry on the list page
MAX_DETAIL_LICENSES = 50
MAX_DETAIL_CHECKSUMS = 20
MAX_OTHER_VERSIONS = 50
LIKE_ESCAPE = "\\"

# The version of a canonical purl: the last "@..." of the path part (before
# "?qualifiers" / "#subpath"). A path "@" that is followed by "/" is a
# namespace (e.g. an unencoded npm scope "@angular/core"), never a version.
# The same pattern is valid in PostgreSQL (ARE) and Python.
PURL_VERSION_PATTERN = r"^([^?#]*)@[^/?#]*((?:[?#].*)?)$"
_PURL_VERSION = re.compile(PURL_VERSION_PATTERN, re.DOTALL)


def escape_like(value: str) -> str:
    """`value` as a literal inside an ILIKE/LIKE pattern (escape character: backslash)."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def purl_without_version(purl: str) -> str:
    return _PURL_VERSION.sub(r"\1\2", purl, count=1)


def purl_version_prefix(versionless: str) -> str:
    """LIKE pattern for every purl of the same package path WITH a version:
    the versionless path (before "?" / "#") escaped, then "@" and anything.
    It is only a cheap prefilter; the exact versionless comparison decides."""
    path = versionless.split("?", 1)[0].split("#", 1)[0]
    return escape_like(path) + "@%"


def _active_document(project_id: uuid.UUID, document_id_column, document=SbomDocument):
    """Join condition: the row's document is an active, completed import of the project."""
    return and_(document.id == document_id_column, document.project_id == project_id,
                document.archived_at.is_(None), document.import_status == "completed")


def _latest(value, *, tie=SbomComponent.id):
    """The value of the most recent occurrence in the group (newest import, then
    component id): every display column comes from that same row."""
    return func.array_agg(aggregate_order_by(value, SbomDocument.imported_at.desc(), tie))[1]


def matching_keys_query(project_id: uuid.UUID, conditions: list) -> Select:
    """identity_keys that satisfy EVERY filter, each through SOME active
    occurrence (different occurrences may satisfy different filters), in ONE
    scan of the project's active occurrences: rows matching any filter are
    grouped by key and HAVING keeps the keys for which each filter holds."""
    stmt = (select(SbomComponent.identity_key.label("identity_key")).select_from(SbomComponent)
            .join(SbomDocument, _active_document(project_id, SbomComponent.sbom_document_id))
            .where(SbomComponent.project_id == project_id, conditions[0] if len(conditions) == 1 else or_(*conditions))
            .group_by(SbomComponent.identity_key))
    if len(conditions) > 1:
        stmt = stmt.having(and_(*[func.bool_or(condition) for condition in conditions]))
    return stmt


FILE_COMPONENT_TYPE = "file"


def inventory_query(project_id: uuid.UUID, *, q: str | None = None, component_type: str | None = None,
                    asset_id: uuid.UUID | None = None, document_id: uuid.UUID | None = None,
                    identity_key: str | None = None, detail: bool = False, include_files: bool = True) -> Select:
    """One row per identity_key. Filters decide WHICH entries are listed (an entry
    qualifies when, for every filter, some active occurrence satisfies it); the
    counts, dates and licences always cover ALL of the entry's active
    occurrences in the project.

    The filters are applied BEFORE the aggregation, so only qualifying entries
    are aggregated: all of them together select the matching keys in one scan
    (matching_keys_query), and the aggregation takes those keys as ONE array,
    `identity_key = ANY(CAST((SELECT array_agg(...)) AS varchar[]))`. The
    array is computed once (an InitPlan) and drives the (project_id,
    identity_key) index, whatever the planner estimates for the key set; a
    per-filter `IN (subquery)` semi-join was planned as keys x documents
    nested loops on PostgreSQL (5B filter optimisation, measured at Tier M)."""
    columns = [
        SbomComponent.identity_key.label("identity_key"),
        _latest(SbomComponent.name).label("name"),
        _latest(SbomComponent.group_name).label("group_name"),
        _latest(SbomComponent.version).label("version"),
        _latest(SbomComponent.component_type).label("component_type"),
        _latest(SbomComponent.purl).label("purl"),
        func.count(distinct(SbomComponent.sbom_document_id)).label("document_count"),
        func.count(SbomComponent.id).label("occurrence_count"),
        func.min(SbomDocument.imported_at).label("first_seen_at"),
        func.max(SbomDocument.imported_at).label("last_seen_at"),
    ]
    if detail:
        columns += [_latest(SbomComponent.cpe).label("cpe"), _latest(SbomComponent.supplier).label("supplier"),
                    _latest(SbomComponent.publisher).label("publisher"),
                    _latest(SbomComponent.description).label("description")]
    stmt = (select(*columns).select_from(SbomComponent)
            .join(SbomDocument, _active_document(project_id, SbomComponent.sbom_document_id))
            .where(SbomComponent.project_id == project_id)
            .group_by(SbomComponent.identity_key))
    if identity_key is not None:
        stmt = stmt.where(SbomComponent.identity_key == identity_key)
    if not include_files and component_type is None:
        # D-09: Syft lists every file of an image as a `file` component; the inventory lists packages unless file
        # entries are asked for (include_files, or component_type=file). The rows stay stored and are shown in the
        # document view. Applied to the aggregated entry (its current type), so the total and the page agree.
        stmt = stmt.having(_latest(SbomComponent.component_type).is_distinct_from(FILE_COMPONENT_TYPE))
    prefilters = []
    if q:
        pattern = f"%{escape_like(q)}%"
        prefilters.append(or_(SbomComponent.name.ilike(pattern, escape=LIKE_ESCAPE),
                              SbomComponent.group_name.ilike(pattern, escape=LIKE_ESCAPE),
                              SbomComponent.purl.ilike(pattern, escape=LIKE_ESCAPE)))
    if component_type is not None:
        prefilters.append(SbomComponent.component_type == component_type)
    if asset_id is not None:
        prefilters.append(SbomDocument.asset_id == asset_id)
    if document_id is not None:
        prefilters.append(SbomComponent.sbom_document_id == document_id)
    if prefilters:
        keys = matching_keys_query(project_id, prefilters).subquery("matching_keys")
        key_array = cast(select(func.array_agg(keys.c.identity_key)).scalar_subquery(), ARRAY(String))
        stmt = stmt.where(SbomComponent.identity_key == any_(key_array))    # no matching key: ANY(NULL) -> no rows
    return stmt


def inventory_order(grouped, sort: str, order: str) -> list:
    if sort not in INVENTORY_SORTS or order not in ("asc", "desc"):
        raise ValueError("unsupported sort")      # the route accepts only the allow-listed values

    def directed(expr):
        return expr.asc() if order == "asc" else expr.desc()

    name = func.lower(grouped.c.name)
    primary = {"name": [directed(name), directed(grouped.c.version).nulls_last()],
               "documents": [directed(grouped.c.document_count), name.asc()],
               "occurrences": [directed(grouped.c.occurrence_count), name.asc()]}[sort]
    return [*primary, grouped.c.identity_key.asc()]       # identity_key last: a total, stable order


def json_values_lateral(project_id: uuid.UUID, key_column, column_name: str, alias: str):
    """LATERAL subquery: the DISTINCT JSON objects of a component array column
    (licences or checksums) over ALL active occurrences of `key_column`'s
    entry, as one jsonb array. Whole elements only (no parameterised
    expression that DISTINCT/ORDER BY would have to repeat); normalised in Python."""
    component = aliased(SbomComponent, name=f"{alias}_c")
    document = aliased(SbomDocument, name=f"{alias}_d")
    element = (func.jsonb_array_elements(getattr(component, column_name))
               .table_valued(column("value", JSONB), joins_implicitly=True).alias(f"{alias}_e"))
    return (select(func.jsonb_agg(aggregate_order_by(distinct(element.c.value), element.c.value)).label(column_name))
            .select_from(component)
            .join(document, _active_document(project_id, component.sbom_document_id, document))
            .join(element, func.jsonb_typeof(element.c.value) == "object")
            .where(component.project_id == project_id, component.identity_key == key_column)
            .lateral(alias))


def inventory_page_statement(project_id: uuid.UUID, *, q: str | None, component_type: str | None,
                             asset_id: uuid.UUID | None, document_id: uuid.UUID | None, sort: str, order: str,
                             limit: int, offset: int, include_files: bool = True) -> Select:
    """ONE statement for a list response: the total, the page and the page's
    licences all read the same snapshot. It always returns at least one row
    (the total); page columns are NULL when the page is empty."""
    inventory = inventory_query(project_id, q=q, component_type=component_type, asset_id=asset_id,
                                document_id=document_id, include_files=include_files).cte("inventory")
    total = select(func.count().label("total")).select_from(inventory).subquery("total")
    page = select(inventory).order_by(*inventory_order(inventory, sort, order)).limit(limit).offset(offset).subquery("page")
    licenses = json_values_lateral(project_id, page.c.identity_key, "licenses", "lic")
    return (select(total.c.total, page, licenses.c.licenses)
            .select_from(total).outerjoin(page, true()).outerjoin(licenses, true())
            .order_by(*inventory_order(page, sort, order)))


def identity_basis_query(project_id: uuid.UUID, identity_key: str) -> Select:
    """The fields an identity_key is derived from (purl; else type, group, name):
    identical for every occurrence of the key, so they cannot change under a
    concurrent import. Only used to build the other-versions condition."""
    return (select(SbomComponent.purl, SbomComponent.name, SbomComponent.group_name, SbomComponent.component_type)
            .select_from(SbomComponent)
            .join(SbomDocument, _active_document(project_id, SbomComponent.sbom_document_id))
            .where(SbomComponent.project_id == project_id, SbomComponent.identity_key == identity_key).limit(1))


def occurrences_query(project_id: uuid.UUID, identity_key: str) -> Select:
    """Every active occurrence of one entry, newest import first, with its document and asset."""
    return (select(SbomComponent.id.label("component_id"), SbomComponent.sbom_document_id,
                   SbomDocument.document_name, SbomDocument.file_name, SbomDocument.original_format,
                   SbomDocument.serialization, SbomDocument.specification_version, SbomDocument.asset_id,
                   Asset.name.label("asset_name"), SbomDocument.imported_at, SbomComponent.ordinal,
                   SbomComponent.source_reference, SbomComponent.name, SbomComponent.version, SbomComponent.group_name,
                   SbomComponent.component_type, SbomComponent.purl, SbomComponent.cpe, SbomComponent.licenses,
                   SbomComponent.checksums)
            .select_from(SbomComponent)
            .join(SbomDocument, _active_document(project_id, SbomComponent.sbom_document_id))
            .outerjoin(Asset, and_(Asset.id == SbomDocument.asset_id, Asset.project_id == project_id))
            .where(SbomComponent.project_id == project_id, SbomComponent.identity_key == identity_key)
            .order_by(SbomDocument.imported_at.desc(), SbomDocument.id, SbomComponent.ordinal))


def other_versions_query(project_id: uuid.UUID, component: dict[str, Any]) -> Select:
    """Other identity_keys of the same package in the project: the same purl
    without its version, or (no purl on either side) the same type, group and
    name. A component without a purl never matches one with a purl, so two
    packages that merely share a name are not presented as versions.

    5B remediation: a cheap, escaped LIKE prefilter on the versionless path
    (or the exact versionless purl itself) runs first, so regexp_replace is
    evaluated only for plausible candidates; the exact versionless
    comparison stays the deciding condition."""
    stmt = (select(SbomComponent.identity_key.label("identity_key"), _latest(SbomComponent.version).label("version"),
                   _latest(SbomComponent.purl).label("purl"),
                   func.count(distinct(SbomComponent.sbom_document_id)).label("document_count"),
                   func.max(SbomDocument.imported_at).label("last_seen_at"))
            .select_from(SbomComponent)
            .join(SbomDocument, _active_document(project_id, SbomComponent.sbom_document_id))
            .where(SbomComponent.project_id == project_id, SbomComponent.identity_key != component["identity_key"])
            .group_by(SbomComponent.identity_key))
    if component.get("purl"):
        versionless = purl_without_version(component["purl"])
        stmt = stmt.where(
            or_(SbomComponent.purl.like(purl_version_prefix(versionless), escape=LIKE_ESCAPE), SbomComponent.purl == versionless),
            func.regexp_replace(SbomComponent.purl, PURL_VERSION_PATTERN, r"\1\2") == versionless)
    else:
        stmt = stmt.where(SbomComponent.purl.is_(None), SbomComponent.name == component["name"],
                          SbomComponent.group_name.is_not_distinct_from(component.get("group_name")),
                          SbomComponent.component_type.is_not_distinct_from(component.get("component_type")))
    return stmt.order_by(func.max(SbomDocument.imported_at).desc(), SbomComponent.identity_key).limit(MAX_OTHER_VERSIONS + 1)


def component_detail_statement(project_id: uuid.UUID, identity_key: str, basis: dict[str, Any], *,
                               limit: int, offset: int) -> Select:
    """ONE statement for a detail response: the entry, its licences and
    checksums, the occurrence page (its total is the entry's
    occurrence_count) and the other versions read the same snapshot. No row
    when the entry has no active occurrence."""
    entry = inventory_query(project_id, identity_key=identity_key, detail=True).subquery("entry")
    licenses = json_values_lateral(project_id, entry.c.identity_key, "licenses", "lic")
    checksums = json_values_lateral(project_id, entry.c.identity_key, "checksums", "chk")
    occ = occurrences_query(project_id, identity_key).limit(limit).offset(offset).subquery("occ")
    occurrences = select(func.jsonb_agg(aggregate_order_by(
        func.to_jsonb(occ.table_valued()), occ.c.imported_at.desc(), occ.c.sbom_document_id, occ.c.ordinal))).scalar_subquery()
    ver = other_versions_query(project_id, {**basis, "identity_key": identity_key}).subquery("ver")
    versions = select(func.jsonb_agg(aggregate_order_by(
        func.to_jsonb(ver.table_valued()), ver.c.last_seen_at.desc(), ver.c.identity_key))).scalar_subquery()
    return (select(entry, licenses.c.licenses.label("all_licenses"), checksums.c.checksums.label("all_checksums"),
                   occurrences.label("occurrence_rows"), versions.label("version_rows"))
            .select_from(entry).outerjoin(licenses, true()).outerjoin(checksums, true()))


def relationships_query(project_id: uuid.UUID, identity_key: str, direction: Direction) -> Select:
    """Relationships of the entry's occurrences across active documents, one row
    per (relationship type, related entry). An end that did not resolve to a
    component keeps its raw reference and has no identity (none is invented);
    unresolved ends are grouped by that reference."""
    own, other = aliased(SbomComponent, name="own"), aliased(SbomComponent, name="other")
    if direction == "dependencies":
        own_id, other_id, other_ref = SbomDependency.source_component_id, SbomDependency.target_component_id, SbomDependency.target_reference
    else:
        own_id, other_id, other_ref = SbomDependency.target_component_id, SbomDependency.source_component_id, SbomDependency.source_reference
    unresolved_ref = case((other.id.is_(None), other_ref), else_=None)

    def latest(value):
        return func.array_agg(aggregate_order_by(value, SbomDocument.imported_at.desc(), SbomDependency.id))[1]

    return (select(SbomDependency.relationship_type.label("relationship_type"),
                   other.identity_key.label("related_identity_key"),
                   unresolved_ref.label("unresolved_reference"),
                   latest(other_ref).label("related_reference"),
                   latest(other.name).label("related_name"), latest(other.version).label("related_version"),
                   latest(other.group_name).label("related_group_name"),
                   latest(other.component_type).label("related_component_type"),
                   latest(other.purl).label("related_purl"),
                   func.count(distinct(SbomDependency.sbom_document_id)).label("document_count"))
            .select_from(SbomDependency)
            .join(SbomDocument, _active_document(project_id, SbomDependency.sbom_document_id))
            .join(own, and_(own.id == own_id, own.project_id == project_id))
            .outerjoin(other, and_(other.id == other_id, other.project_id == project_id))
            .where(SbomDependency.project_id == project_id, own.identity_key == identity_key)
            .group_by(SbomDependency.relationship_type, other.identity_key, unresolved_ref))


def relationships_order(grouped) -> list:
    return [grouped.c.relationship_type.asc(), grouped.c.related_identity_key.is_(None).asc(),
            func.lower(grouped.c.related_name).asc().nulls_last(), grouped.c.related_reference.asc(),
            grouped.c.related_identity_key.asc()]


def relationships_page_statement(project_id: uuid.UUID, identity_key: str, direction: Direction, *,
                                 limit: int, offset: int) -> Select:
    """ONE statement: whether the entry exists, the relationship total and the
    page read the same snapshot. Always one row at least (existence, total)."""
    present = (select(SbomComponent.id).select_from(SbomComponent)
               .join(SbomDocument, _active_document(project_id, SbomComponent.sbom_document_id))
               .where(SbomComponent.project_id == project_id, SbomComponent.identity_key == identity_key)
               .exists())
    relationships = relationships_query(project_id, identity_key, direction).cte("relationships")
    head = select(present.label("present"), select(func.count()).select_from(relationships).scalar_subquery().label("total")).subquery("head")
    page = select(relationships).order_by(*relationships_order(relationships)).limit(limit).offset(offset).subquery("page")
    return select(head.c.present, head.c.total, page).select_from(head).outerjoin(page, true()).order_by(*relationships_order(page))


def distinct_licenses(values: list[Any], cap: int) -> tuple[list[dict[str, str]], bool]:
    """Licences as {kind, value}, deduplicated (the declared/concluded source is dropped), in first-seen order."""
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in values:
        if not isinstance(item, dict) or not isinstance(item.get("value"), str):
            continue
        key = (str(item.get("kind") or ""), item["value"])
        if key not in seen:
            seen.add(key)
            out.append({"kind": key[0], "value": key[1]})
    return out[:cap], len(out) > cap


def distinct_checksums(values: list[Any], cap: int) -> tuple[list[dict[str, str]], bool]:
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in values:
        if not isinstance(item, dict) or not isinstance(item.get("algorithm"), str) or not isinstance(item.get("value"), str):
            continue
        key = (item["algorithm"], item["value"])
        if key not in seen:
            seen.add(key)
            out.append({"algorithm": key[0], "value": key[1]})
    return out[:cap], len(out) > cap


class SqlAlchemySbomRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    # ------------------------------------------------------------ writes (no commit here)
    def active_duplicate(self, project_id: uuid.UUID, sha256: str) -> uuid.UUID | None:
        return self.db.scalar(select(SbomDocument.id).where(
            SbomDocument.project_id == project_id, SbomDocument.document_sha256 == sha256,
            SbomDocument.archived_at.is_(None), SbomDocument.import_status != "failed").limit(1))

    def add_document(self, document: SbomDocument) -> None:
        self.db.add(document)
        try:
            self.db.flush()
        except IntegrityError as exc:
            if is_duplicate_violation(exc):
                raise DuplicateDocument() from exc
            raise

    def insert_components(self, rows: list[dict[str, Any]]) -> None:
        if rows:
            self.db.execute(insert(SbomComponent), rows)

    def insert_dependencies(self, rows: list[dict[str, Any]]) -> None:
        if rows:
            self.db.execute(insert(SbomDependency), rows)

    def record_audit(self, event_type: str, **kwargs: Any) -> None:
        audit_service.record(self.db, event_type, **kwargs)     # flushes only

    def commit(self) -> None:
        self.db.commit()

    def rollback(self) -> None:
        self.db.rollback()

    # ------------------------------------------------------------ reads
    def get_document(self, document_id: uuid.UUID) -> SbomDocument | None:
        return self.db.get(SbomDocument, document_id)       # `content` is deferred: not loaded

    def document_content(self, document_id: uuid.UUID) -> bytes | None:
        return self.db.scalar(select(SbomDocument.content).where(SbomDocument.id == document_id))

    def list_documents(self, project_id, *, asset_id, import_status, include_archived, limit, offset):
        conditions = [SbomDocument.project_id == project_id]
        if asset_id is not None:
            conditions.append(SbomDocument.asset_id == asset_id)
        if import_status is not None:
            conditions.append(SbomDocument.import_status == import_status)
        if not include_archived:
            conditions.append(SbomDocument.archived_at.is_(None))
        total = self.db.scalar(select(func.count()).select_from(SbomDocument).where(*conditions)) or 0
        rows = self.db.scalars(select(SbomDocument).where(*conditions)
                               .order_by(SbomDocument.imported_at.desc(), SbomDocument.id).limit(limit).offset(offset))
        return list(rows), total

    def list_components(self, document_id, *, limit, offset):
        condition = SbomComponent.sbom_document_id == document_id
        total = self.db.scalar(select(func.count()).select_from(SbomComponent).where(condition)) or 0
        rows = self.db.scalars(select(SbomComponent).where(condition).order_by(SbomComponent.ordinal).limit(limit).offset(offset))
        return list(rows), total

    def list_dependencies(self, document_id, *, resolution_status, limit, offset):
        conditions = [SbomDependency.sbom_document_id == document_id]
        if resolution_status is not None:
            conditions.append(SbomDependency.resolution_status == resolution_status)
        total = self.db.scalar(select(func.count()).select_from(SbomDependency).where(*conditions)) or 0
        # The unique key (document, source, target, type) makes this order total and stable.
        rows = self.db.scalars(select(SbomDependency).where(*conditions).order_by(
            SbomDependency.source_reference, SbomDependency.relationship_type, SbomDependency.target_reference,
            SbomDependency.id).limit(limit).offset(offset))
        return list(rows), total

    # ------------------------------------------------------------ project-wide inventory (reads only)
    def list_inventory(self, project_id, *, q, component_type, asset_id, document_id, sort, order, limit, offset,
                       include_files=True):
        """One statement: total, page and the page's licences from one snapshot."""
        rows = [dict(r) for r in self.db.execute(inventory_page_statement(
            project_id, q=q, component_type=component_type, asset_id=asset_id, document_id=document_id,
            sort=sort, order=order, limit=limit, offset=offset, include_files=include_files)).mappings()]
        total = int(rows[0]["total"]) if rows else 0
        items = []
        for r in rows:
            if r["identity_key"] is None:          # the empty page: only the total row
                continue
            licenses = r.pop("licenses") or []
            r.pop("total", None)
            r["licenses"], r["licenses_truncated"] = distinct_licenses(licenses, MAX_INVENTORY_LICENSES)
            items.append(r)
        return items, total

    def component_detail(self, project_id, identity_key, *, limit, offset):
        """The identity basis, then ONE statement for everything the response shows."""
        basis = self.db.execute(identity_basis_query(project_id, identity_key)).mappings().first()
        if basis is None:
            return None
        row = self.db.execute(component_detail_statement(project_id, identity_key, dict(basis),
                                                         limit=limit, offset=offset)).mappings().first()
        if row is None:
            return None
        entry = dict(row)
        entry["licenses"], entry["licenses_truncated"] = distinct_licenses(entry.pop("all_licenses") or [], MAX_DETAIL_LICENSES)
        entry["checksums"], entry["checksums_truncated"] = distinct_checksums(entry.pop("all_checksums") or [], MAX_DETAIL_CHECKSUMS)
        versions = entry.pop("version_rows") or []
        entry["other_versions"], entry["other_versions_truncated"] = versions[:MAX_OTHER_VERSIONS], len(versions) > MAX_OTHER_VERSIONS
        entry["occurrences"] = {"items": entry.pop("occurrence_rows") or [], "total": entry["occurrence_count"],
                                "limit": limit, "offset": offset}
        return entry

    def list_component_relationships(self, project_id, identity_key, *, direction, limit, offset):
        """One statement: existence, total and page. None when the entry does not exist."""
        rows = [dict(r) for r in self.db.execute(relationships_page_statement(
            project_id, identity_key, direction, limit=limit, offset=offset)).mappings()]
        if not rows or not rows[0]["present"]:
            return None
        total = int(rows[0]["total"])
        items = []
        for r in rows:
            if r["relationship_type"] is None:     # the empty page
                continue
            r.pop("present", None)
            r.pop("total", None)
            r.pop("unresolved_reference", None)
            r["resolution"] = "resolved" if r["related_identity_key"] is not None else "unresolved"
            items.append(r)
        return items, total
