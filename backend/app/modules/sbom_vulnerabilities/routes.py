"""Project-level SBOM vulnerability analysis API (Phase 2A, checkpoint 2A.4).

Mounted only while FEATURE_SBOM_VULNERABILITIES_ENABLED and FEATURE_SBOM_ENABLED
are both true (module.py). Every route authenticates, then calls
ensure_project (through the SBOM module's ProjectAccess) BEFORE reading
anything, and every query names that project explicitly.

    GET  /sbom/vulnerabilities?project_id=&q=&match_class=&ecosystem=&severity=&source=&sort=&limit=&offset=
    GET  /sbom/vulnerabilities/{vuln_id}?project_id=
    GET  /sbom/vulnerabilities/{vuln_id}/findings?project_id=      related existing findings (read-only, <= 50)
    GET  /sbom/components/{identity_key}/vulnerabilities?project_id=
    POST /sbom/vulnerability-analyses?project_id=                  analyst/admin with project write
    GET  /sbom/vulnerability-analyses/latest?project_id=
    GET  /sbom/vulnerability-intelligence/status                   global catalogue state, no tenant data

Status codes: 202 analysis queued; 409 an analysis is already queued/running;
422 no active SBOM components / empty catalogue / invalid parameters; 429 rate
limit (6 per user per 10 minutes); 503 analysis capacity busy (Retry-After);
404 for any project, component or vulnerability the caller cannot see; 403
role or project role too low; 401 unauthenticated. Error bodies are fixed
codes, never exception text.
"""
from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_analyst_or_admin, require_tenant_member
from app.db.session import get_db
from app.models.user import User
from app.modules.sbom.access import ProjectAccess
from app.modules.sbom_vulnerabilities import repository as repo
from app.modules.sbom_vulnerabilities import schemas as s
from app.modules.sbom_vulnerabilities.evaluation import freshness
from app.modules.sbom_vulnerabilities.executor import AnalysisCapacityExceeded
from app.modules.sbom_vulnerabilities.service import AnalysisRefused, request_analysis
from app.services.access_service import Need

router = APIRouter(prefix="/sbom", tags=["sbom-vulnerabilities"])

MAX_PAGE = 200
MAX_OFFSET = 100_000
IdentityKey = Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")]
VulnId = Annotated[str, Path(pattern=r"^[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9._:-]{1,80}$", max_length=100)]
NOT_FOUND = "Vulnerability not found"


def get_access(db: Session = Depends(get_db)) -> ProjectAccess:
    return ProjectAccess(db)


def _severity_band(score: float | None) -> str:
    return repo.severity_band(score)            # the same bands as the severity filter


def _freshness(db: Session, project_id: uuid.UUID, analysis) -> s.FreshnessOut | None:
    if analysis is None:
        return None
    docs, latest_import, _ = repo.inventory_state(db, project_id)
    catalogue_at, _ = repo.catalogue_state(db)
    f = freshness(analysis_document_count=analysis.active_document_count,
                  analysis_latest_import=analysis.latest_document_imported_at,
                  analysis_catalogue_snapshot=analysis.catalogue_snapshot_at, current_document_count=docs,
                  current_latest_import=latest_import, current_catalogue_snapshot=catalogue_at)
    abandoned = False
    if analysis.status in ("queued", "running"):
        from datetime import UTC, datetime, timedelta
        # Same age rule as repository.mark_abandoned: a running analysis counts from started_at.
        abandoned = (analysis.started_at or analysis.requested_at) < datetime.now(UTC) - timedelta(minutes=repo.ABANDON_AFTER_MINUTES)
    return s.FreshnessOut(stale=f.stale, stale_reasons=list(f.stale_reasons), newer_intelligence=f.newer_intelligence,
                          current_document_count=docs, current_latest_document_imported_at=latest_import,
                          current_catalogue_snapshot_at=catalogue_at, abandoned=abandoned)


def _completed(db: Session, project_id: uuid.UUID):
    return repo.latest_analysis(db, project_id, completed=True)


# ---------------------------------------------------------------- analyses

@router.post("/vulnerability-analyses", response_model=s.AnalysisAccepted, status_code=status.HTTP_202_ACCEPTED,
             responses={409: {"description": "An analysis is already queued or running"},
                        422: {"description": "No active SBOM components, or no imported catalogue"},
                        429: {"description": "Rate limit"}, 503: {"description": "Analysis capacity busy"}})
def start_analysis(project_id: uuid.UUID = Query(), current_user: User = Depends(require_analyst_or_admin),
                   db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.WRITE)
    try:
        analysis = request_analysis(db, current_user, project)
    except AnalysisCapacityExceeded:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "analysis_capacity_busy", headers={"Retry-After": "60"}) from None
    except AnalysisRefused as exc:
        code = status.HTTP_409_CONFLICT if exc.code == "analysis_already_running" else status.HTTP_422_UNPROCESSABLE_CONTENT
        raise HTTPException(code, exc.code) from None
    return s.AnalysisAccepted(analysis=s.AnalysisOut.model_validate(analysis))


@router.get("/vulnerability-analyses/latest", response_model=s.LatestAnalysisResponse)
def latest(project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member),
           db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    analysis = repo.latest_analysis(db, project.id)
    done = analysis if analysis is not None and analysis.status == "completed" else _completed(db, project.id)
    _, _, identities = repo.inventory_state(db, project.id)
    _, catalogue_records = repo.catalogue_state(db)
    return s.LatestAnalysisResponse(
        analysis=s.AnalysisOut.model_validate(analysis) if analysis else None,
        latest_completed=s.AnalysisOut.model_validate(done) if done else None,
        freshness=_freshness(db, project.id, done), catalogue_records=catalogue_records,
        can_analyse=identities > 0 and catalogue_records > 0)


# ---------------------------------------------------------------- vulnerabilities

@router.get("/vulnerabilities", response_model=s.VulnerabilityPage)
def list_vulnerabilities(
    project_id: uuid.UUID = Query(),
    q: str | None = Query(default=None, min_length=1, max_length=200),
    match_class: s.MatchClassValue | None = Query(default=None),
    ecosystem: str | None = Query(default=None, min_length=1, max_length=100),
    severity: Literal["critical", "high", "medium", "low", "unscored"] | None = Query(default=None),
    source: Literal["osv", "nvd"] | None = Query(default=None),
    sort: Literal["severity", "match", "components", "id"] = Query(default="severity"),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE),
    offset: int = Query(default=0, ge=0, le=MAX_OFFSET),
    current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
    access: ProjectAccess = Depends(get_access),
):
    project = access.project(current_user, project_id, Need.READ)
    analysis = _completed(db, project.id)
    if analysis is None:
        return s.VulnerabilityPage(analysis=None, items=[], total=0, limit=limit, offset=offset, summary=None)
    rows, total = repo.list_vulnerabilities(db, analysis, q=q, match_class=match_class, ecosystem=ecosystem, source=source,
                                            severity=severity, sort=sort, limit=limit, offset=offset)
    rank_name = {0: "confirmed", 1: "probable", 2: "insufficient_information"}
    items = [s.VulnerabilityListItem(
        canonical_id=r["canonical_id"], best_match_class=rank_name[r["best_rank"]], component_count=r["component_count"],
        confirmed=r["confirmed"], probable=r["probable"], insufficient=r["insufficient"], sources=sorted(r["sources"] or []),
        max_cvss_score=float(r["max_score"]) if r["max_score"] is not None else None,
        severity=_severity_band(float(r["max_score"]) if r["max_score"] is not None else None), summary=r["summary"])
        for r in rows]
    return s.VulnerabilityPage(analysis=s.AnalysisOut.model_validate(analysis), items=items, total=total, limit=limit,
                               offset=offset, summary=s.VulnerabilitySummary(**repo.vulnerability_summary(db, analysis)))


@router.get("/vulnerabilities/{vuln_id}", response_model=s.VulnerabilityDetail)
def vulnerability_detail(vuln_id: VulnId, project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member),
                         db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    analysis = _completed(db, project.id)
    matches = repo.matches_for(db, analysis, canonical_id=vuln_id) if analysis else []
    if not matches:                              # only vulnerabilities matched in THIS project are visible
        raise HTTPException(status.HTTP_404_NOT_FOUND, NOT_FOUND)
    records = repo.records_detail(db, list(dict.fromkeys(m["source_record_id"] for m in matches)))
    return s.VulnerabilityDetail(canonical_id=vuln_id, analysis=s.AnalysisOut.model_validate(analysis),
                                 records=[s.SourceRecordOut(**r) for r in records], matches=[s.MatchOut(**m) for m in matches])


@router.get("/vulnerabilities/{vuln_id}/findings", response_model=s.RelatedFindings)
def related_findings(vuln_id: VulnId, project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member),
                     db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    """Existing findings of this project that name the vulnerability's CVE ids. Read-only: nothing is created or changed."""
    project = access.project(current_user, project_id, Need.READ)
    analysis = _completed(db, project.id)
    if analysis is None or not repo.matches_for(db, analysis, canonical_id=vuln_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, NOT_FOUND)
    cves = repo.cve_aliases(db, analysis, vuln_id)
    findings = repo.related_findings(db, project.id, cves)
    items = [s.RelatedFinding(id=f.id, title=f.title, severity=getattr(f.severity, "value", str(f.severity)),
                              status=getattr(f.status, "value", str(f.status)), asset_id=f.asset_id, scanner=f.scanner,
                              cve_ids=list(f.cve_ids or [])[:10], last_seen_at=f.last_seen_at) for f in findings]
    return s.RelatedFindings(canonical_id=vuln_id, cve_ids_searched=cves, items=items, limit=repo.MAX_RELATED_FINDINGS)


@router.get("/components/{identity_key}/vulnerabilities", response_model=s.ComponentVulnerabilities)
def component_vulnerabilities(identity_key: IdentityKey, project_id: uuid.UUID = Query(),
                              current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
                              access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    analysis = _completed(db, project.id)
    result = repo.component_result(db, analysis, identity_key) if analysis else None
    if result is None and not repo.component_in_inventory(db, project.id, identity_key):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Component not found")
    matches = repo.matches_for(db, analysis, identity_key=identity_key) if analysis else []
    return s.ComponentVulnerabilities(identity_key=identity_key,
                                      analysis=s.AnalysisOut.model_validate(analysis) if analysis else None,
                                      freshness=_freshness(db, project.id, analysis),
                                      result=s.ComponentResultOut.model_validate(result) if result else None,
                                      matches=[s.MatchOut(**m) for m in matches])


@router.get("/vulnerability-intelligence/status", response_model=s.IntelligenceStatus)
def intelligence_status(current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db)):
    """Global catalogue counts and last import times only; no tenant data, no file names."""
    st = repo.intelligence_status(db)
    total = st["osv"]["active"] + st["nvd"]["active"]
    return s.IntelligenceStatus(osv=s.SourceStatus(**st["osv"]), nvd=s.SourceStatus(**st["nvd"]), total_active=total,
                                sufficient_for_analysis=total > 0)
