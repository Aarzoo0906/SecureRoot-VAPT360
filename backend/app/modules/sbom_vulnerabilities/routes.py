"""Project-level SBOM vulnerability analysis API (Phase 2A, checkpoint 2A.4).

Mounted only while FEATURE_SBOM_VULNERABILITIES_ENABLED and FEATURE_SBOM_ENABLED
are both true (module.py). Every route authenticates, then calls
ensure_project (through the SBOM module's ProjectAccess) BEFORE reading
anything, and every query names that project explicitly.

    GET  /sbom/vulnerabilities?project_id=&q=&match_class=&ecosystem=&severity=&source=&risk_level=&exploited=
                              &vex_state=&sort=&limit=&offset=      prioritised list (risk, exploitation, VEX, findings)
    GET  /sbom/vulnerabilities/{vuln_id}?project_id=                 records, matches, per-component contextual risk
    GET  /sbom/vulnerabilities/{vuln_id}/findings?project_id=      related existing findings (read-only, <= 50)
    GET  /sbom/vulnerabilities/{vuln_id}/promotion?project_id=&identity_key=   promotion eligibility (Phase 2 completion)
    POST /sbom/vulnerabilities/{vuln_id}/promote?project_id=        promote a pair to Finding Management (analyst/admin)
    POST /sbom/vulnerabilities/{vuln_id}/links?project_id=          link a pair to an existing finding (analyst/admin)
    DELETE /sbom/finding-links/{link_id}?project_id=                remove a manual link (analyst/admin)
    GET  /sbom/findings/{finding_id}/sbom-links                     SBOM evidence of a finding (Finding detail)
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

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import require_analyst_or_admin, require_tenant_member
from app.core import rate_limit
from app.db.session import get_db
from app.models.finding import Finding
from app.models.user import User
from app.modules.sbom.access import ProjectAccess
from app.modules.sbom_vulnerabilities import finding_link as fl
from app.modules.sbom_vulnerabilities import prioritisation as prio
from app.modules.sbom_vulnerabilities import repository as repo
from app.modules.sbom_vulnerabilities import risk as risk_model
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
    risk_level: s.RiskLevel | None = Query(default=None),
    exploited: Literal["kev", "epss", "any", "none"] | None = Query(default=None),
    vex_state: Literal["affected", "not_affected", "fixed", "under_investigation", "no_decision", "stale", "conflicting",
                       "awaiting_review", "reopened"] | None = Query(default=None),
    sort: Literal["risk", "severity", "exploited", "match", "components", "criticality", "id"] = Query(default="severity"),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE),
    offset: int = Query(default=0, ge=0, le=MAX_OFFSET),
    document_id: uuid.UUID | None = Query(default=None),
    current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
    access: ProjectAccess = Depends(get_access),
):
    """Prioritised list (Phase 2 completion). `document_id` (Phase 3) narrows it to the components of one SBOM
    document of this project (e.g. one container image); the summary's risk counts follow the same scope. `severity` bands use the source score, else the calculated one; `sort=risk`
    ranks by contextual risk (risk.py). The VEX filter and columns use ANALYST decisions only and are ignored while the
    VEX module is disabled."""
    project = access.project(current_user, project_id, Need.READ)
    analysis = _completed(db, project.id)
    if analysis is None:
        return s.VulnerabilityPage(analysis=None, items=[], total=0, limit=limit, offset=offset, summary=None)
    vex = fl.vex_enabled()
    # One statement for page + risk summary when they share the same per-pair facts (prio.list_with_risk_summary).
    rows, total, risk = prio.list_with_risk_summary(db, analysis, vex=vex, q=q, match_class=match_class,
                                                    ecosystem=ecosystem, source=source, severity=severity,
                                                    risk_level=risk_level, exploited=exploited,
                                                    vex_state=vex_state if vex else None, sort=sort, limit=limit,
                                                    offset=offset, document_id=document_id)
    items = [_list_item(r, vex) for r in rows]
    kev_ok, epss_ok = prio.exploit_data_available(db)
    summary = s.VulnerabilitySummary(**repo.vulnerability_summary(db, analysis),
                                     risk=s.RiskSummary(**risk, kev_data_available=kev_ok,
                                                        epss_data_available=epss_ok))
    return s.VulnerabilityPage(analysis=s.AnalysisOut.model_validate(analysis), items=items, total=total, limit=limit,
                               offset=offset, summary=summary)


_RANK_NAME = {0: "confirmed", 1: "probable", 2: "insufficient_information"}


def _f(value) -> float | None:
    return float(value) if value is not None else None


def _list_item(r: dict, vex: bool) -> s.VulnerabilityListItem:
    if not vex:
        vex_out = None
    else:
        effective = "none" if r["decided"] == 0 else (r["one_effective"] if r["n_effective"] == 1 and r["decided"] == r["component_count"]
                                                      else "mixed")
        vex_out = s.VexListOut(effective=effective, decided=r["decided"], stale=r["stale"], conflicting=r["conflicting"],
                               awaiting_review=r["awaiting_review"], reopened=r["reopened"])
    return s.VulnerabilityListItem(
        canonical_id=r["canonical_id"], best_match_class=_RANK_NAME[r["best_rank"]], component_count=r["component_count"],
        confirmed=r["confirmed"], probable=r["probable"], insufficient=r["insufficient"], sources=sorted(r["sources"] or []),
        max_cvss_score=_f(r["max_score"]), severity_score=_f(r["severity_score"]), severity_origin=r["severity_origin"],
        max_calculated_score=_f(r["max_calculated"]), severity=_severity_band(_f(r["severity_score"])), summary=r["summary"],
        risk=s.RiskOut(level=r["risk_level"], score=r["risk_score"], provisional=r["risk_score"] is None
                       and r["risk_level"] not in ("not_affected", "fixed")),
        exploit=s.ExploitOut(kev=bool(r["kev"]), epss=_f(r["epss"])), vex=vex_out,
        findings=s.LinkedFindingsOut(linked=r["linked"], open=r["linked_open"]))


def _pair_risk(db: Session, analysis, *, canonical_id: str | None = None, identity_key: str | None = None) -> list[s.PairRiskOut]:
    """Per-component contextual risk with explanations: SQL facts, assessed by risk.assess() (bounded)."""
    rows = prio.pair_rows(db, analysis, vex=fl.vex_enabled(), canonical_id=canonical_id, identity_key=identity_key, limit=200)
    kev_ok, epss_ok = prio.exploit_data_available(db)
    out = []
    for row in rows:
        inputs = prio.inputs_from_row(row, kev_available=kev_ok, epss_available=epss_ok)
        result = risk_model.assess(inputs)
        out.append(s.PairRiskOut(
            canonical_id=row["canonical_id"], identity_key=row["identity_key"], package_name=row["package_name"],
            version=row["version"], ecosystem=row["ecosystem"], match_class=inputs.match_class, level=result.level,
            score=result.score, provisional=result.provisional, complete=result.complete, severity_score=result.severity_score,
            severity_origin=result.severity_origin, source_score=inputs.source_score, calculated_score=inputs.calculated_score,
            exploit=result.exploit, kev=inputs.kev_listed, epss=inputs.epss, criticality=inputs.criticality,
            exposure=inputs.exposure, criticality_known_worst=inputs.criticality_known_worst,
            exposure_known_worst=inputs.exposure_known_worst, effective_vex_status=inputs.effective_vex_status,
            vex_review_state=inputs.vex_review_state, unknowns=result.unknowns, explanation=result.explanation))
    return out


@router.get("/vulnerabilities/{vuln_id}", response_model=s.VulnerabilityDetail)
def vulnerability_detail(vuln_id: VulnId, project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member),
                         db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    analysis = _completed(db, project.id)
    matches = repo.matches_for(db, analysis, canonical_id=vuln_id) if analysis else []
    if not matches:                              # only vulnerabilities matched in THIS project are visible
        raise HTTPException(status.HTTP_404_NOT_FOUND, NOT_FOUND)
    records = repo.records_detail(db, list(dict.fromkeys(m["source_record_id"] for m in matches)))
    cves = repo.cve_aliases(db, analysis, vuln_id)
    kev_ok, epss_ok = prio.exploit_data_available(db)
    exploitation = s.ExploitationOut(**repo.exploitation_for(db, cves), kev_data_available=kev_ok, epss_data_available=epss_ok)
    return s.VulnerabilityDetail(canonical_id=vuln_id, analysis=s.AnalysisOut.model_validate(analysis),
                                 records=[s.SourceRecordOut(**r) for r in records], matches=[s.MatchOut(**m) for m in matches],
                                 risk=_pair_risk(db, analysis, canonical_id=vuln_id), exploitation=exploitation)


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
                                      matches=[s.MatchOut(**m) for m in matches],
                                      risk=_pair_risk(db, analysis, identity_key=identity_key) if analysis and matches else [])


@router.get("/vulnerability-intelligence/status", response_model=s.IntelligenceStatus)
def intelligence_status(current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db)):
    """Global catalogue counts and last import times only; no tenant data, no file names."""
    st = repo.intelligence_status(db)
    total = st["osv"]["active"] + st["nvd"]["active"]
    exploitation = repo.exploitation_status(db)
    return s.IntelligenceStatus(osv=s.SourceStatus(**st["osv"]), nvd=s.SourceStatus(**st["nvd"]), total_active=total,
                                sufficient_for_analysis=total > 0, kev=s.KevStatus(**exploitation["kev"]),
                                epss=s.EpssStatus(**exploitation["epss"]),
                                latest_runs={k: s.ImportRunSummary(**v) for k, v in repo.latest_runs(db).items()})


# ---------------------------------------------------------------- Finding Management integration (Phase 2 completion, C)

def _refused(exc: fl.PromotionRefused) -> HTTPException:
    if exc.extra:
        return HTTPException(exc.status, {"code": exc.code, **exc.extra})
    return HTTPException(exc.status, exc.code)


def _link_out(link, finding: Finding | None = None) -> s.FindingLinkOut:
    ref = None
    if finding is not None:
        ref = s.FindingRef(id=finding.id, title=finding.title, severity=getattr(finding.severity, "value", str(finding.severity)),
                           status=getattr(finding.status, "value", str(finding.status)), asset_id=finding.asset_id,
                           scanner=finding.scanner)
    return s.FindingLinkOut(id=link.id, finding_id=link.finding_id, asset_id=link.asset_id, canonical_id=link.canonical_id,
                            identity_key=link.identity_key, link_kind=link.link_kind, match_class=link.match_class,
                            purl=link.purl, component_version=link.component_version, reason=link.reason,
                            analysis_id=link.analysis_id, sbom_document_id=link.sbom_document_id,
                            created_by_id=link.created_by_id, created_at=link.created_at, finding=ref)


def _finding_ref(f: Finding) -> s.FindingRef:
    return s.FindingRef(id=f.id, title=f.title, severity=getattr(f.severity, "value", str(f.severity)),
                        status=getattr(f.status, "value", str(f.status)), asset_id=f.asset_id, scanner=f.scanner)


def _vex_out(vex: dict | None) -> s.VexPairOut | None:
    if vex is None:
        return None
    return s.VexPairOut(**{k: vex[k] for k in ("effective_status", "effective_source", "review_state", "decision_id",
                                                "decision_version", "decision_state")})


@router.get("/vulnerabilities/{vuln_id}/promotion", response_model=s.PromotionEligibility)
def promotion_eligibility(vuln_id: VulnId, project_id: uuid.UUID = Query(),
                          identity_key: str = Query(pattern=r"^[0-9a-f]{64}$"),
                          current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
                          access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    try:
        e = fl.eligibility(db, project, _completed(db, project.id), vuln_id, identity_key)
    except fl.PromotionRefused as exc:
        raise _refused(exc) from None
    return s.PromotionEligibility(
        canonical_id=e["canonical_id"], identity_key=e["identity_key"], match_class=e["match_class"], promotable=e["promotable"],
        requires_confirmation=e["requires_confirmation"], blocked_by_vex=e["blocked_by_vex"],
        severity_undetermined=e["severity_undetermined"], severity_undetermined_reason=e["severity_undetermined_reason"],
        candidate_assets=[s.AssetRef.model_validate(a) for a in e["candidate_assets"]],
        links=[_link_out(link, f) for link, f in e["links"]], related_findings=[_finding_ref(f) for f in e["related_findings"]],
        vex=_vex_out(e["vex"]), cve_ids=e["cve_ids"])


@router.post("/vulnerabilities/{vuln_id}/promote", response_model=s.PromotionResult,
             responses={200: {"description": "Already promoted (idempotent)"}, 201: {"description": "Finding linked"},
                        404: {"description": "Pair, asset or project not found"},
                        409: {"description": "Analyst VEX decision, related finding exists"},
                        422: {"description": "Match not confirmed, reason or asset required"}, 429: {"description": "Rate limit"}})
def promote(vuln_id: VulnId, body: s.PromoteRequest, response: Response, project_id: uuid.UUID = Query(),
            current_user: User = Depends(require_analyst_or_admin), db: Session = Depends(get_db),
            access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.WRITE)
    rate_limit.enforce(rate_limit.SBOM_FINDING_LINK, str(current_user.id))
    try:
        link, finding, created = fl.promote(db, current_user, project, canonical_id=vuln_id, identity_key=body.identity_key,
                                            asset_id=body.asset_id, reason=body.reason, confirm_uncertain=body.confirm_uncertain,
                                            allow_related=body.allow_related)
    except fl.PromotionRefused as exc:
        db.rollback()
        raise _refused(exc) from None
    db.commit()
    response.status_code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
    return s.PromotionResult(created=created, link=_link_out(link, finding))


@router.post("/vulnerabilities/{vuln_id}/links", response_model=s.FindingLinkOut, status_code=status.HTTP_201_CREATED)
def link_finding(vuln_id: VulnId, body: s.LinkRequest, project_id: uuid.UUID = Query(),
                 current_user: User = Depends(require_analyst_or_admin), db: Session = Depends(get_db),
                 access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.WRITE)
    rate_limit.enforce(rate_limit.SBOM_FINDING_LINK, str(current_user.id))
    try:
        link = fl.link_existing(db, current_user, project, canonical_id=vuln_id, identity_key=body.identity_key,
                                finding_id=body.finding_id, reason=body.reason)
    except fl.PromotionRefused as exc:
        db.rollback()
        raise _refused(exc) from None
    db.commit()
    return _link_out(link, db.get(Finding, link.finding_id))


@router.delete("/finding-links/{link_id}", status_code=status.HTTP_204_NO_CONTENT)
def unlink_finding(link_id: uuid.UUID, project_id: uuid.UUID = Query(), current_user: User = Depends(require_analyst_or_admin),
                   db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.WRITE)
    rate_limit.enforce(rate_limit.SBOM_FINDING_LINK, str(current_user.id))
    try:
        fl.unlink(db, current_user, project, link_id)
    except fl.PromotionRefused as exc:
        db.rollback()
        raise _refused(exc) from None
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/findings/{finding_id}/sbom-links", response_model=s.FindingSbomLinks)
def finding_sbom_links(finding_id: uuid.UUID, current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
                       access: ProjectAccess = Depends(get_access)):
    """SBOM evidence of a finding. The finding's project is authorised exactly like the project routes (404 when invisible)."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    access.project(current_user, finding.project_id, Need.READ, not_found="Finding not found")
    items = [s.FindingSbomLink(link=_link_out(i["link"]), current_match_class=i["current_match_class"],
                               still_matched=i["still_matched"], vex=_vex_out(i["vex"]),
                               suggestion=s.FindingSuggestion(**i["suggestion"]) if i["suggestion"] else None)
             for i in fl.finding_links(db, finding)]
    return s.FindingSbomLinks(finding_id=finding.id, items=items)
