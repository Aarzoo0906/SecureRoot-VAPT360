"""VEX import, correlation, lifecycle and analyst decisions (Phase 2B).

Transactions: every operation is one database transaction ending in one commit (the audit service never
commits on its own). Parsing runs before the transaction, in the SBOM module's bounded parser executor
(routes). A rejected upload is recorded as a failed document row (no bytes kept) with its validation
errors, in its own transaction.

Import: duplicate bytes in the project -> 409 (audited, nothing stored); a different document with the same
source id and version as an active one -> 409 `document_version_exists`; otherwise the document and its
statements are stored and correlated, and documents with the same source id are superseded by version /
update time (the older one becomes "superseded", never deleted).
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import rate_limit
from app.models.project import Project
from app.models.sbom_vex import (
    VexDecision, VexDecisionEvent, VexDocument, VexStatement, VexStatementComponent,
)
from app.models.user import User
from app.modules.sbom_vex import repository as repo
from app.modules.sbom_vex.correlation import Inventory, resolve_vulnerability
from app.modules.sbom_vex.parsing import ParsedVex, VexRejected
from app.modules.sbom_vulnerabilities import repository as analysis_repo
from app.services import audit_service


class VexRefused(Exception):
    """A refusal with a fixed code (mapped to an HTTP status by the routes)."""

    def __init__(self, code: str, status: int, **extra: Any) -> None:
        super().__init__(code)
        self.code, self.status, self.extra = code, status, extra


@dataclass
class Upload:
    file_name: str
    media_type: str | None
    content: bytes
    sha256: str


def _audit(db: Session, event: str, user: User | None, project: Project, detail: str, outcome: str = "success", **metadata: Any) -> None:
    audit_service.record(db, event, outcome=outcome, actor=user, project_id=project.id, organization_id=project.organization_id,
                         detail=detail, metadata=metadata)


# ---------------------------------------------------------------- import

def record_duplicate(db: Session, user: User, project: Project, upload: Upload, existing_id: uuid.UUID) -> None:
    _audit(db, "sbom.vex_import_rejected", user, project, "VEX document already imported in this project", outcome="failure",
           reason="duplicate_document", sha256=upload.sha256, existing_document_id=str(existing_id), file_name=upload.file_name)
    db.commit()


def record_rejected(db: Session, user: User, project: Project, upload: Upload, exc: VexRejected) -> VexDocument:
    doc = VexDocument(organization_id=project.organization_id, project_id=project.id, uploaded_by_id=user.id, file_name=upload.file_name,
                      media_type=upload.media_type, file_size=len(upload.content), document_sha256=upload.sha256, import_status="failed",
                      validation_errors=exc.issues[:50])
    db.add(doc)
    db.flush()
    _audit(db, "sbom.vex_upload_requested", user, project, "VEX document uploaded", document_id=str(doc.id), sha256=upload.sha256,
           file_size=len(upload.content))
    _audit(db, "sbom.vex_import_rejected", user, project, "VEX document rejected", outcome="failure", document_id=str(doc.id),
           reason=exc.code, validation_status=exc.status, error_count=len(exc.issues))
    db.commit()
    db.refresh(doc)
    return doc


def import_document(db: Session, user: User, project: Project, upload: Upload, parsed: ParsedVex) -> VexDocument:
    if parsed.source_document_id:
        for other in repo.same_source(db, project.id, parsed.format, parsed.source_document_id):
            if other.source_version == parsed.source_version and other.document_sha256 != upload.sha256:
                _audit(db, "sbom.vex_import_rejected", user, project, "VEX document version already imported", outcome="failure",
                       reason="document_version_exists", existing_document_id=str(other.id))
                db.commit()
                raise VexRefused("document_version_exists", 409, existing_document_id=str(other.id))
    doc = VexDocument(
        organization_id=project.organization_id, project_id=project.id, uploaded_by_id=user.id, file_name=upload.file_name,
        media_type=upload.media_type, file_size=len(upload.content), document_sha256=upload.sha256, import_status="completed",
        format=parsed.format, spec_version=parsed.spec_version, source_document_id=parsed.source_document_id,
        source_version=parsed.source_version, author=parsed.author, author_role=parsed.author_role, publisher=parsed.publisher,
        issued_at=parsed.issued_at, source_updated_at=parsed.updated_at, statement_count=len(parsed.statements),
        validation_warnings=parsed.warnings[:50], content=upload.content)
    db.add(doc)
    try:
        db.flush()
    except IntegrityError:                     # a concurrent upload of the same bytes won the race
        db.rollback()
        raise VexRefused("duplicate_document", 409) from None
    _audit(db, "sbom.vex_upload_requested", user, project, "VEX document uploaded", document_id=str(doc.id), sha256=upload.sha256,
           file_size=len(upload.content))
    _audit(db, "sbom.vex_validation_completed", user, project, "VEX document validated", document_id=str(doc.id), format=parsed.format,
           spec_version=parsed.spec_version, statements=len(parsed.statements), warnings=len(parsed.warnings))
    catalogue = repo.catalogue_ids(db, {i for s in parsed.statements for i in (s.vulnerability_id, *s.aliases)})
    db.execute(insert(VexStatement.__table__), [{
        "id": uuid.uuid4(), "organization_id": project.organization_id, "project_id": project.id, "document_id": doc.id,
        "ordinal": s.ordinal, "vulnerability_id": s.vulnerability_id, "vulnerability_aliases": s.aliases,
        **dict(zip(("canonical_id", "vulnerability_resolution"), resolve_vulnerability(s.vulnerability_id, s.aliases, catalogue))),
        "product_ref": s.product_ref, "product_purl": s.product_purl, "product_cpe": s.product_cpe, "status": s.status,
        "status_source": s.status_source, "justification": s.justification, "justification_source": s.justification_source,
        "impact_statement": s.impact_statement, "action_statement": s.action_statement, "detail": s.detail, "responses": s.responses,
        "statement_timestamp": s.timestamp, "correlation_status": "unresolved", "correlation_reason": s.product_issue or "not_correlated",
        "source_statement": s.source} for s in parsed.statements])
    _supersede(db, user, project, doc)
    counts = _correlate(db, user, project, doc, {s.ordinal: s.product_issue for s in parsed.statements})
    _audit(db, "sbom.vex_import_completed", user, project, "VEX document imported", document_id=str(doc.id),
           statements=len(parsed.statements), **counts)
    _conflicts(db, user, project, doc)
    db.commit()
    db.refresh(doc)
    return doc


def _supersede(db: Session, user: User, project: Project, doc: VexDocument) -> None:
    if not doc.source_document_id:
        return
    group = [d for d in repo.same_source(db, project.id, doc.format, doc.source_document_id)]
    if len(group) < 2:
        return
    order = lambda d: (d.source_version or 0, d.source_updated_at or d.issued_at or d.created_at, d.created_at)  # noqa: E731
    newest = max(group, key=order)
    for d in group:
        if d.id != newest.id:
            d.lifecycle_status, d.superseded_by_id = "superseded", newest.id
            _audit(db, "sbom.vex_document_superseded", user, project, "VEX document superseded by a newer version",
                   document_id=str(d.id), superseded_by=str(newest.id))
    db.flush()


PRODUCT_ISSUES = ("bom_link_not_supported", "unresolved_reference", "version_ranges_not_supported", "no_product_identifier")


def _correlate(db: Session, user: User, project: Project, doc: VexDocument, product_issues: dict[int, str | None] | None = None) -> dict[str, int]:
    """(Re)correlate every statement of `doc` against the project's CURRENT inventory: one inventory read, one
    statement read, one delete, grouped updates and one bulk insert (no per-statement queries)."""
    rows = repo.inventory_rows(db, project.id)
    if rows is None:
        raise VexRefused("inventory_too_large", 422)
    inventory = Inventory(rows)
    statements = db.execute(select(VexStatement.id, VexStatement.ordinal, VexStatement.product_purl, VexStatement.product_cpe,
                                   VexStatement.correlation_reason)
                            .where(VexStatement.document_id == doc.id, VexStatement.project_id == project.id)).all()
    ids = [s.id for s in statements]
    if ids:
        db.execute(delete(VexStatementComponent).where(VexStatementComponent.project_id == project.id,
                                                       VexStatementComponent.statement_id.in_(ids)))
    links, counts = [], {"resolved": 0, "unresolved": 0, "ambiguous": 0, "not_in_project": 0}
    groups: dict[tuple[str, str | None], list[uuid.UUID]] = {}
    for s in statements:
        if product_issues is not None:
            issue = product_issues.get(s.ordinal)
        else:                                  # re-correlation: product problems found at parse time persist
            issue = s.correlation_reason if s.correlation_reason in PRODUCT_ISSUES else None
        result = inventory.correlate(s.product_purl, s.product_cpe, issue)
        counts[result.status] += 1
        groups.setdefault((result.status, result.reason), []).append(s.id)
        if result.status == "resolved":
            links.extend({"id": uuid.uuid4(), "organization_id": project.organization_id, "project_id": project.id,
                          "statement_id": s.id, "identity_key": k, "match_method": result.method} for k in result.identity_keys)
    for (status, reason), group in groups.items():
        for i in range(0, len(group), 1000):
            db.execute(update(VexStatement).where(VexStatement.project_id == project.id, VexStatement.id.in_(group[i:i + 1000]))
                       .values(correlation_status=status, correlation_reason=reason))
    if links:
        db.execute(insert(VexStatementComponent.__table__), links)
    # The database clock, like sbom_documents.imported_at, so the staleness comparison never mixes clocks. now() is the
    # transaction start: an SBOM committed while this correlation ran counts as newer (flagged stale, never missed).
    doc.correlated_at = func.now()
    db.flush()
    _audit(db, "sbom.vex_statements_correlated", user, project, "VEX statements correlated with SBOM components",
           document_id=str(doc.id), **counts)
    return counts


def _conflicts(db: Session, user: User, project: Project, doc: VexDocument) -> None:
    """Conflicts among the vulnerabilities this document names (M2: evaluated in SQL, bounded by the document)."""
    mine = repo.document_canonical_ids(db, project.id, doc.id)
    if not mine:
        return
    analysis = analysis_repo.latest_analysis(db, project.id, completed=True)
    keys, total = repo.pair_page(db, project.id, analysis, conflict=True, canonical_ids=mine, limit=20, offset=0)
    if total:
        _audit(db, "sbom.vex_conflict_detected", user, project, "Conflicting VEX statements detected", outcome="failure",
               document_id=str(doc.id), conflicts=total, pairs=[{"vulnerability": c, "component": k} for c, k in keys])


def recorrelate(db: Session, user: User, project: Project, doc: VexDocument) -> dict[str, int]:
    if doc.import_status != "completed":
        raise VexRefused("document_not_imported", 422)
    counts = _correlate(db, user, project, doc)
    _conflicts(db, user, project, doc)
    db.commit()
    return counts


def withdraw(db: Session, user: User, project: Project, doc: VexDocument, reason: str | None) -> VexDocument:
    if doc.import_status != "completed" or doc.lifecycle_status == "withdrawn":
        raise VexRefused("document_not_withdrawable", 409)
    doc.lifecycle_status, doc.withdrawn_at, doc.withdrawn_by_id = "withdrawn", func.now(), user.id
    doc.withdrawal_reason = (reason or "").strip()[:500] or None
    _audit(db, "sbom.vex_document_withdrawn", user, project, "VEX document withdrawn", document_id=str(doc.id))
    db.commit()
    db.refresh(doc)
    return doc


# ---------------------------------------------------------------- decisions

DECISION_FIELDS = ("status", "justification", "comment", "evidence_refs", "remediation", "statement_id", "statement_verdict")


def _event(db: Session, d: VexDecision, action: str, user: User) -> None:
    db.add(VexDecisionEvent(organization_id=d.organization_id, project_id=d.project_id, decision_id=d.id, version=d.version,
                            action=action, status=d.status, justification=d.justification, state=d.state, comment=d.comment,
                            evidence_refs=list(d.evidence_refs or []), remediation=d.remediation, statement_id=d.statement_id,
                            statement_verdict=d.statement_verdict, actor_id=user.id))


def _check_statement(db: Session, project: Project, canonical_id: str, identity_key: str, statement_id: uuid.UUID | None,
                     verdict: str | None = None, status: str | None = None) -> None:
    if statement_id is None:
        return
    found = repo.statement(db, project.id, statement_id)
    if found is None or found[0].canonical_id != canonical_id:
        raise VexRefused("statement_not_applicable", 422)
    if verdict == "accepted" and status != found[0].status:
        # M1: accepting a statement adopts ITS status; a different conclusion is a rejection with the analyst's own status.
        raise VexRefused("accepted_status_mismatch", 422)
    keys = {c["identity_key"] for c in repo.statement_components(db, project.id, [statement_id]).get(statement_id, [])}
    if identity_key not in keys:
        raise VexRefused("statement_not_applicable", 422)


def create_decision(db: Session, user: User, project: Project, values: dict[str, Any]) -> VexDecision:
    rate_limit.enforce(rate_limit.SBOM_VEX_DECISION, str(user.id))
    if not repo.component_in_project(db, project.id, values["identity_key"]):
        raise VexRefused("component_not_found", 404)
    _check_statement(db, project, values["canonical_id"], values["identity_key"], values.get("statement_id"),
                     values.get("statement_verdict"), values.get("status"))
    d = VexDecision(organization_id=project.organization_id, project_id=project.id, canonical_id=values["canonical_id"],
                    identity_key=values["identity_key"], state="decided", decided_by_id=user.id, version=1,
                    **{k: values.get(k) for k in DECISION_FIELDS if k != "evidence_refs"}, evidence_refs=values.get("evidence_refs") or [])
    db.add(d)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise VexRefused("decision_exists", 409) from None
    _event(db, d, "created", user)
    _audit(db, "sbom.vex_decision_created", user, project, "Analyst VEX decision recorded", decision_id=str(d.id),
           vulnerability=d.canonical_id, component=d.identity_key, status=d.status)
    db.commit()
    db.refresh(d)
    return d


def update_decision(db: Session, user: User, project: Project, d: VexDecision, expected_version: int, values: dict[str, Any]) -> VexDecision:
    rate_limit.enforce(rate_limit.SBOM_VEX_DECISION, str(user.id))
    _check_statement(db, project, d.canonical_id, d.identity_key, values.get("statement_id"), values.get("statement_verdict"),
                     values.get("status"))
    changed = db.execute(update(VexDecision).where(VexDecision.id == d.id, VexDecision.project_id == project.id,
                                                   VexDecision.version == expected_version)
                         .values(**{k: values.get(k) for k in DECISION_FIELDS if k != "evidence_refs"},
                                 evidence_refs=values.get("evidence_refs") or [], state="decided", decided_by_id=user.id,
                                 version=VexDecision.version + 1, updated_at=func.now())).rowcount
    if changed != 1:
        db.rollback()
        raise VexRefused("decision_changed", 409)        # optimistic concurrency: someone else changed it
    db.refresh(d)
    _event(db, d, "updated", user)
    _audit(db, "sbom.vex_decision_updated", user, project, "Analyst VEX decision changed", decision_id=str(d.id),
           version=d.version, status=d.status)
    db.commit()
    db.refresh(d)
    return d


def reopen_decision(db: Session, user: User, project: Project, d: VexDecision, expected_version: int, comment: str | None) -> VexDecision:
    rate_limit.enforce(rate_limit.SBOM_VEX_DECISION, str(user.id))
    if d.state == "reopened":
        raise VexRefused("decision_already_open", 409)
    changed = db.execute(update(VexDecision).where(VexDecision.id == d.id, VexDecision.project_id == project.id,
                                                   VexDecision.version == expected_version)
                         .values(state="reopened", comment=comment if comment is not None else d.comment, decided_by_id=user.id,
                                 version=VexDecision.version + 1, updated_at=func.now())).rowcount
    if changed != 1:
        db.rollback()
        raise VexRefused("decision_changed", 409)
    db.refresh(d)
    _event(db, d, "reopened", user)
    _audit(db, "sbom.vex_decision_reopened", user, project, "Analyst VEX decision reopened", decision_id=str(d.id), version=d.version)
    db.commit()
    db.refresh(d)
    return d
