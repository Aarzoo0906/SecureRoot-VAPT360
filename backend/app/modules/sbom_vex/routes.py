"""VEX API (Phase 2B), mounted only while FEATURE_SBOM_VEX_ENABLED, FEATURE_SBOM_VULNERABILITIES_ENABLED and
FEATURE_SBOM_ENABLED are all true (module.py). Every route authenticates, checks project access through the SBOM
module's ProjectAccess BEFORE reading anything (write access for changes), and every query names the project.

    POST  /sbom/vex/documents?project_id=&file_name=&reimport=  upload (raw JSON body, <= 5 MiB) -> 202 queued; poll the
                                                                document until completed/failed (Phase 2 completion)
    GET   /sbom/vex/documents?project_id=&import_status=&lifecycle=&format=&q=&limit=&offset=
    GET   /sbom/vex/documents/{document_id}?project_id=
    POST  /sbom/vex/documents/{document_id}/withdraw?project_id=                                   analyst/admin
    POST  /sbom/vex/documents/{document_id}/correlate?project_id=                                  analyst/admin
    GET   /sbom/vex/statements?project_id=&document_id=&status=&correlation=&q=&identity_key=&vulnerability=&limit=&offset=
    GET   /sbom/vex/statements/{statement_id}?project_id=
    GET   /sbom/vex/reconciliation?project_id=&status=&source=&review_required=&conflict=&q=&limit=&offset=
    GET   /sbom/vex/vulnerabilities/{vuln_id}?project_id=       pairs, statements, catalogue intelligence
    GET   /sbom/vex/components/{identity_key}?project_id=
    GET   /sbom/vex/overview?project_id=
    GET   /sbom/vex/status?project_id=
    POST  /sbom/vex/decisions?project_id=                                                          analyst/admin
    PATCH /sbom/vex/decisions/{decision_id}?project_id=        (expected_version)                 analyst/admin
    POST  /sbom/vex/decisions/{decision_id}/reopen?project_id=  (expected_version)                 analyst/admin
    GET   /sbom/vex/decisions/{decision_id}/history?project_id=

Status codes: 202 upload queued (asynchronous import, Phase 2 completion: validation errors and the final
status are on the document, import_status queued -> processing -> completed | failed with error_code); 201 created
(decisions); 409 duplicate document, withdrawn document without reimport=true, decision exists or changed meanwhile
(optimistic concurrency), document not withdrawable; 413 too large; 415 multipart; 422 invalid input; 429 rate limit;
503 import capacity busy (Retry-After); 404 anything the caller cannot see; 403 role too low; 401 unauthenticated.
Error details are fixed codes or parser codes, never exception text.
"""
from __future__ import annotations

import hashlib
import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_analyst_or_admin, require_tenant_member
from app.api.routes.mobile import _read_capped
from app.core import rate_limit
from app.db.session import get_db
from app.models.sbom_vex import VexDecision
from app.models.user import User
from app.modules.sbom import service as sbom_service
from app.modules.sbom.access import ProjectAccess
from app.modules.sbom_vex.executor import ImportCapacityExceeded
from app.modules.sbom_vex import repository as repo
from app.modules.sbom_vex import schemas as s
from app.modules.sbom_vex import service
from app.modules.sbom_vex.parsing import MAX_DOCUMENT_BYTES, VexRejected, precheck
from app.modules.sbom_vex.reconciliation import PairResult, reconcile
from app.modules.sbom_vulnerabilities import repository as analysis_repo
from app.services.access_service import Need

router = APIRouter(prefix="/sbom/vex", tags=["sbom-vex"])

MAX_PAGE = 200
MAX_OFFSET = 100_000
IdentityKey = Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")]
VulnId = Annotated[str, Path(pattern=r"^[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9._:-]{1,80}$", max_length=100)]
StatusFilter = Literal["affected", "not_affected", "fixed", "under_investigation"]


def get_access(db: Session = Depends(get_db)) -> ProjectAccess:
    return ProjectAccess(db)


def _refused(exc: service.VexRefused) -> HTTPException:
    return HTTPException(exc.status, {"code": exc.code, **exc.extra} if exc.extra else exc.code)


def _decision_out(d) -> s.DecisionOut | None:
    return s.DecisionOut.model_validate(d) if d is not None else None


def _pairs(db: Session, project_id: uuid.UUID, results: list[PairResult]) -> list[s.PairOut]:
    names = repo.component_names(db, project_id, {r.identity_key for r in results})
    decisions = {}
    ids = [uuid.UUID(r.decision.id) for r in results if r.decision]
    if ids:
        decisions = {str(d.id): d for d in db.scalars(select(VexDecision).where(VexDecision.project_id == project_id, VexDecision.id.in_(ids)))}
    return [s.PairOut(canonical_id=r.canonical_id, identity_key=r.identity_key,
                      component=s.ComponentRef(identity_key=r.identity_key, **names[r.identity_key]) if r.identity_key in names else None,
                      match_class=r.match_class, match_sources=list(r.match_sources), statements=[s.PairStatement(**x) for x in r.statements],
                      vex_status=r.vex_status, conflict=r.conflict, effective_status=r.effective_status, effective_source=r.effective_source,
                      review_state=r.review_state,
                      decision=_decision_out(decisions.get(r.decision.id)) if r.decision else None, review_required=r.review_required,
                      review_reasons=r.review_reasons, explanation=r.explanation) for r in results]


def _statement_out(db: Session, project_id: uuid.UUID, rows, detail: bool = False):
    comps = repo.statement_components(db, project_id, [st.id for st, _ in rows])
    cls = s.StatementDetail if detail else s.StatementOut
    return [cls.model_validate(st).model_copy(update={"document_format": d.format, "document_author": d.author or d.publisher,
                                                      "document_lifecycle": d.lifecycle_status,
                                                      "components": [s.ComponentRef(**c) for c in comps.get(st.id, [])]})
            for st, d in rows]


def _page_results(db: Session, project_id: uuid.UUID, analysis, keys: list[tuple[str, str]]) -> list[PairResult]:
    """Full reconciliation (statements, explanation) for the pairs of ONE page only, in page order (M2)."""
    _, matches, statements, decisions = repo.reconciliation_inputs(db, project_id, pairs=keys, analysis=analysis)
    by_key = {(r.canonical_id, r.identity_key): r
              for r in reconcile(matches, statements, decisions, analysis.completed_at if analysis else None)}
    return [by_key[k] for k in keys if k in by_key]


def _reconcile(db: Session, project_id: uuid.UUID, **narrow):
    """One vulnerability or one component: at most MAX_PAGE pairs, selected in SQL, then reconciled."""
    analysis = analysis_repo.latest_analysis(db, project_id, completed=True)
    keys, _ = repo.pair_page(db, project_id, analysis, limit=MAX_PAGE, offset=0, **narrow)
    return analysis, _page_results(db, project_id, analysis, keys)


# ---------------------------------------------------------------- documents

@router.post("/documents", response_model=s.DocumentDetail, status_code=status.HTTP_202_ACCEPTED,
             responses={409: {"description": "Duplicate document, or withdrawn document without reimport=true"},
                        413: {"description": "Larger than 5 MiB"}, 503: {"description": "Import capacity busy"}})
async def upload_document(request: Request, project_id: uuid.UUID = Query(),
                          file_name: str | None = Query(default=None, max_length=255),
                          reimport: bool = Query(default=False, description="Explicitly re-import the bytes of a withdrawn document"),
                          current_user: User = Depends(require_analyst_or_admin), db: Session = Depends(get_db),
                          access: ProjectAccess = Depends(get_access)):
    """Asynchronous import (Phase 2 completion, F): size, type and duplicate checks here; validation, storage and
    correlation in the bounded background executor. The document is the job record: poll GET /documents/{id}."""
    project = await run_in_threadpool(access.project, current_user, project_id, Need.WRITE)
    rate_limit.enforce(rate_limit.SBOM_VEX_UPLOAD, str(current_user.id))
    content_type = request.headers.get("content-type")
    if (content_type or "").lower().startswith("multipart/"):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "send the VEX file itself as the request body, not a multipart form")
    content = await _read_capped(request, MAX_DOCUMENT_BYTES)
    upload = service.Upload(file_name=sbom_service.clean_file_name(file_name), media_type=sbom_service.clean_media_type(content_type),
                            content=content, sha256=hashlib.sha256(content).hexdigest())
    try:
        precheck(content)                      # XML / binary / non-object refused before anything is stored
    except VexRejected as exc:
        doc = await run_in_threadpool(service.record_rejected, db, current_user, project, upload, exc)
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, {
            "code": exc.code, "document_id": str(doc.id), "validation_status": exc.status, "errors": exc.issues[:50]}) from None
    try:
        doc = await run_in_threadpool(service.request_import, db, current_user, project, upload, reimport=reimport)
    except ImportCapacityExceeded:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "import_capacity_busy", headers={"Retry-After": "30"}) from None
    except service.VexRefused as exc:
        raise _refused(exc) from None
    return await run_in_threadpool(_detail, db, project.id, doc)


def _stalled(doc) -> bool:
    from datetime import UTC, datetime, timedelta
    if doc.import_status not in service.PENDING:
        return False
    started = doc.processing_started_at or doc.created_at
    return started is not None and started < datetime.now(UTC) - timedelta(minutes=service.ABANDON_AFTER_MINUTES)


def _detail(db: Session, project_id: uuid.UUID, doc) -> s.DocumentDetail:
    out = s.DocumentDetail.model_validate(doc)
    out.stalled = _stalled(doc)
    if doc.import_status == "completed":
        out.correlation = repo.document_correlation(db, project_id, doc.id)
    return out


@router.get("/documents", response_model=s.DocumentPage)
def list_documents(project_id: uuid.UUID = Query(),
                   import_status: Literal["queued", "processing", "completed", "failed"] | None = Query(default=None),
                   lifecycle: Literal["active", "superseded", "withdrawn"] | None = Query(default=None),
                   format: Literal["cyclonedx", "openvex"] | None = Query(default=None),
                   q: str | None = Query(default=None, min_length=1, max_length=200),
                   limit: int = Query(default=50, ge=1, le=MAX_PAGE), offset: int = Query(default=0, ge=0, le=MAX_OFFSET),
                   current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
                   access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    rows, total = repo.list_documents(db, project.id, import_status=import_status, lifecycle=lifecycle, fmt=format, q=q,
                                      limit=limit, offset=offset)
    return s.DocumentPage(items=[s.DocumentOut.model_validate(d).model_copy(update={"stalled": _stalled(d)}) for d in rows],
                          total=total, limit=limit, offset=offset)


@router.get("/documents/{document_id}", response_model=s.DocumentDetail)
def get_document(document_id: uuid.UUID, project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member),
                 db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    doc = repo.document(db, project.id, document_id)
    if doc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VEX document not found")
    return _detail(db, project.id, doc)


@router.post("/documents/{document_id}/withdraw", response_model=s.DocumentDetail)
def withdraw_document(document_id: uuid.UUID, body: s.WithdrawRequest, project_id: uuid.UUID = Query(),
                      current_user: User = Depends(require_analyst_or_admin), db: Session = Depends(get_db),
                      access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.WRITE)
    doc = repo.document(db, project.id, document_id)
    if doc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VEX document not found")
    try:
        doc = service.withdraw(db, current_user, project, doc, body.reason)
    except service.VexRefused as exc:
        raise _refused(exc) from None
    return _detail(db, project.id, doc)


@router.post("/documents/{document_id}/correlate", response_model=s.DocumentDetail)
def correlate_document(document_id: uuid.UUID, project_id: uuid.UUID = Query(), current_user: User = Depends(require_analyst_or_admin),
                       db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.WRITE)
    rate_limit.enforce(rate_limit.SBOM_VEX_DECISION, str(current_user.id))
    doc = repo.document(db, project.id, document_id)
    if doc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VEX document not found")
    try:
        service.recorrelate(db, current_user, project, doc)
    except service.VexRefused as exc:
        raise _refused(exc) from None
    return _detail(db, project.id, repo.document(db, project.id, document_id))


# ---------------------------------------------------------------- statements

@router.get("/statements", response_model=s.StatementPage)
def list_statements(project_id: uuid.UUID = Query(), document_id: uuid.UUID | None = Query(default=None),
                    status_: StatusFilter | None = Query(default=None, alias="status"),
                    correlation: Literal["resolved", "unresolved", "ambiguous", "not_in_project"] | None = Query(default=None),
                    q: str | None = Query(default=None, min_length=1, max_length=200),
                    identity_key: str | None = Query(default=None, pattern=r"^[0-9a-f]{64}$"),
                    vulnerability: str | None = Query(default=None, pattern=r"^[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9._:-]{1,80}$", max_length=100),
                    limit: int = Query(default=50, ge=1, le=MAX_PAGE), offset: int = Query(default=0, ge=0, le=MAX_OFFSET),
                    current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
                    access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    rows, total = repo.list_statements(db, project.id, document_id=document_id, status=status_, correlation=correlation, q=q,
                                       identity_key=identity_key, canonical_id=vulnerability, limit=limit, offset=offset)
    return s.StatementPage(items=_statement_out(db, project.id, rows), total=total, limit=limit, offset=offset)


@router.get("/statements/{statement_id}", response_model=s.StatementDetail)
def get_statement(statement_id: uuid.UUID, project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member),
                  db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    row = repo.statement(db, project.id, statement_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VEX statement not found")
    return _statement_out(db, project.id, [row], detail=True)[0]


# ---------------------------------------------------------------- reconciliation

@router.get("/reconciliation", response_model=s.ReconciliationPage)
def reconciliation(project_id: uuid.UUID = Query(), status_: StatusFilter | None = Query(default=None, alias="status"),
                   source: Literal["analyst", "none"] | None = Query(default=None),
                   review_required: bool | None = Query(default=None), conflict: bool | None = Query(default=None),
                   review_state: Literal[repo.REVIEW_STATES] | None = Query(default=None),  # type: ignore[valid-type]
                   q: str | None = Query(default=None, min_length=1, max_length=200),
                   limit: int = Query(default=50, ge=1, le=MAX_PAGE), offset: int = Query(default=0, ge=0, le=MAX_OFFSET),
                   current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
                   access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    # M2: filtering, ordering, paging and counting happen in PostgreSQL; only the page's pairs are reconciled in Python.
    analysis = analysis_repo.latest_analysis(db, project.id, completed=True)
    keys, total = repo.pair_page(db, project.id, analysis, status=status_, source=source, review_required=review_required,
                                 conflict=conflict, review_state=review_state, q=q, limit=limit, offset=offset)
    counts = repo.pair_counts(db, project.id, analysis)
    return s.ReconciliationPage(analysis_id=analysis.id if analysis else None, analysis_completed_at=analysis.completed_at if analysis else None,
                                items=_pairs(db, project.id, _page_results(db, project.id, analysis, keys)), total=total, limit=limit,
                                offset=offset, counts={k: v for k, v in counts.items() if isinstance(v, int)})


@router.get("/vulnerabilities/{vuln_id}", response_model=s.VulnerabilityVex)
def vulnerability(vuln_id: VulnId, project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member),
                  db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    _, results = _reconcile(db, project.id, canonical_id=vuln_id)
    rows, _ = repo.list_statements(db, project.id, document_id=None, status=None, correlation=None, q=None, identity_key=None,
                                   canonical_id=vuln_id, limit=MAX_PAGE, offset=0)
    if not results and not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vulnerability not found")
    return s.VulnerabilityVex(canonical_id=vuln_id, pairs=_pairs(db, project.id, results), statements=_statement_out(db, project.id, rows),
                              intelligence=s.Intelligence(**repo.intelligence(db, vuln_id)))


@router.get("/components/{identity_key}", response_model=s.ComponentVex)
def component(identity_key: IdentityKey, project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member),
              db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    if not repo.component_in_project(db, project.id, identity_key):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Component not found")
    _, results = _reconcile(db, project.id, identity_key=identity_key)
    rows, _ = repo.list_statements(db, project.id, document_id=None, status=None, correlation=None, q=None, identity_key=identity_key,
                                   canonical_id=None, limit=MAX_PAGE, offset=0)
    names = repo.component_names(db, project.id, {identity_key})
    return s.ComponentVex(identity_key=identity_key, component=s.ComponentRef(identity_key=identity_key, **names[identity_key]) if names else None,
                          pairs=_pairs(db, project.id, results), statements=_statement_out(db, project.id, rows))


def _stale(db: Session, project_id: uuid.UUID) -> bool:
    latest_inventory = repo.latest_inventory_import(db, project_id)
    if latest_inventory is None:
        return False
    return repo.correlation_stale(db, project_id, latest_inventory)


@router.get("/overview", response_model=s.Overview)
def overview(project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
             access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    analysis = analysis_repo.latest_analysis(db, project.id, completed=True)
    counts = repo.pair_counts(db, project.id, analysis)                 # M2: computed by PostgreSQL, nothing loaded
    recent, _ = repo.list_documents(db, project.id, import_status=None, lifecycle=None, fmt=None, q=None, limit=5, offset=0)
    return s.Overview(documents=repo.document_counts(db, project.id), statements_by_status=repo.statement_status_counts(db, project.id),
                      correlation=repo.unresolved_counts(db, project.id), components_by_status=counts["components_by_status"],
                      conflicts=counts["conflicts"], review_required=counts["review_required"], unreviewed_matches=counts["unreviewed_matches"],
                      awaiting_review=counts["awaiting_review"], review_states=counts["review_states"],
                      recent_documents=[s.DocumentOut.model_validate(d) for d in recent], correlation_stale=_stale(db, project.id),
                      analysis_completed_at=analysis.completed_at if analysis else None)


@router.get("/status", response_model=s.VexStatusOut)
def vex_status(project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
               access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    recent, _ = repo.list_documents(db, project.id, import_status="completed", lifecycle=None, fmt=None, q=None, limit=1, offset=0)
    return s.VexStatusOut(
        supported_formats=[{"format": "cyclonedx", "versions": "1.4, 1.5, 1.6", "serialization": "json"},
                           {"format": "openvex", "versions": "0.2.0", "serialization": "json"}],
        provenance="unverified", signature_verification=False, documents=repo.document_counts(db, project.id),
        latest_import_at=recent[0].created_at if recent else None, latest_inventory_import_at=repo.latest_inventory_import(db, project.id),
        correlation_stale=_stale(db, project.id))


# ---------------------------------------------------------------- decisions

@router.post("/decisions", response_model=s.DecisionOut, status_code=status.HTTP_201_CREATED)
def create_decision(body: s.DecisionCreate, project_id: uuid.UUID = Query(), current_user: User = Depends(require_analyst_or_admin),
                    db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.WRITE)
    try:
        return s.DecisionOut.model_validate(service.create_decision(db, current_user, project, body.model_dump()))
    except service.VexRefused as exc:
        raise _refused(exc) from None


def _owned_decision(db: Session, project_id: uuid.UUID, decision_id: uuid.UUID):
    d = repo.decision(db, project_id, decision_id)
    if d is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Decision not found")
    return d


@router.patch("/decisions/{decision_id}", response_model=s.DecisionOut)
def update_decision(decision_id: uuid.UUID, body: s.DecisionUpdate, project_id: uuid.UUID = Query(),
                    current_user: User = Depends(require_analyst_or_admin), db: Session = Depends(get_db),
                    access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.WRITE)
    d = _owned_decision(db, project.id, decision_id)
    values = body.model_dump(exclude={"expected_version"})
    try:
        return s.DecisionOut.model_validate(service.update_decision(db, current_user, project, d, body.expected_version, values))
    except service.VexRefused as exc:
        raise _refused(exc) from None


@router.post("/decisions/{decision_id}/reopen", response_model=s.DecisionOut)
def reopen_decision(decision_id: uuid.UUID, body: s.DecisionReopen, project_id: uuid.UUID = Query(),
                    current_user: User = Depends(require_analyst_or_admin), db: Session = Depends(get_db),
                    access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.WRITE)
    d = _owned_decision(db, project.id, decision_id)
    try:
        return s.DecisionOut.model_validate(service.reopen_decision(db, current_user, project, d, body.expected_version, body.comment))
    except service.VexRefused as exc:
        raise _refused(exc) from None


@router.get("/decisions/{decision_id}/history", response_model=s.DecisionHistory)
def decision_history(decision_id: uuid.UUID, project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member),
                     db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    d = _owned_decision(db, project.id, decision_id)
    return s.DecisionHistory(decision=s.DecisionOut.model_validate(d),
                             events=[s.DecisionEventOut.model_validate(e) for e in repo.history(db, project.id, d.id)])
