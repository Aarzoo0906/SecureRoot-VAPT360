"""SBOM vulnerabilities -> Finding Management (Phase 2 completion, workstream C).

No second finding system. Promotion creates (or finds) an ordinary `findings` row through the SAME path as a
report import: one evidence-only scan job (module "sbom", scanner "sbom-analysis", status COMPLETED,
profile_id NULL - so it can never be queued, claimed or re-run) per (analysis, asset), and
`finding_service.ingest_result`, which owns identity, de-duplication and history. A row in sbom_finding_links
records why the finding relates to the SBOM pair.

Policy (approved 2026-12-03)
* CONFIRMED matches are eligible for promotion. PROBABLE / INSUFFICIENT_INFORMATION matches are only promoted when
  an analyst explicitly confirms it (confirm_uncertain) with a written reason; the match class at promotion time is
  stored on the link and in the evidence. Nothing is ever promoted automatically.
* A finding needs an asset: the asset linked to the SBOM document(s) holding the component, or one the analyst
  names (it must belong to the project). Several candidate assets -> the analyst must choose.
* Duplicates: identity = (asset, fingerprint over scanner + canonical vulnerability id + component identity key,
  which includes the version) - the existing unique key of findings - plus one link per (project, asset,
  vulnerability, component). Aliases are checked too: a link of the same component on the same asset under any
  CVE/GHSA alias of this vulnerability returns that link. A promotion of an already promoted pair is idempotent
  (returns the existing link and finding; created = false). Promotions are serialised per project
  (lock_project, the same lock scan jobs and imports take) and the unique constraint is the final guard.
* An existing finding from another scanner on that asset that names one of the vulnerability's CVE ids blocks a
  promotion (409 related_finding_exists) unless the analyst links to it instead, or explicitly asks to create a
  separate finding (allow_related). A link never changes the finding's data.
* VEX trust policy (M1) is untouched: only an effective ANALYST decision counts. A pair an analyst decided is
  not_affected / fixed is not promoted (409); imported statements - including "not_affected" - never block a
  promotion and never close, suppress or change a finding. Where an analyst decision suggests a finding status
  change, the suggestion is shown; the change itself is made through the normal finding status workflow
  (finding_lifecycle, analyst/admin, audited, reversible by reopening).
* SBOM removal never deletes findings (links keep the snapshot; SET NULL on the document/analysis references).
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.enums import Confidence, FindingStatus, ScanModule, ScanStatus, Severity
from app.models.finding import Finding
from app.models.project import Project
from app.models.sbom import SbomComponent, SbomDocument
from app.models.sbom_finding_link import SbomFindingLink as L
from app.models.scan_job import ScanJob
from app.models.user import User
from app.modules.sbom.vulnerabilities.cvss import resolve_severity, severity_band
from app.modules.sbom_vulnerabilities import repository as repo
from app.scanners.identity import compute_finding_fingerprint
from app.scanners.schemas import AdapterResult, CvssInfo, EvidenceReference, ExecutionStatus, NormalizedFinding
from app.services import audit_service, finding_service
from app.services.project_service import lock_project

SCANNER_ID = "sbom-analysis"
OPEN_STATUSES = (FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.IN_PROGRESS)
MIN_REASON = 10
MAX_REASON = 1000
MAX_RELATED = 20
_RANK = {"confirmed": 0, "probable": 1, "insufficient_information": 2}
_BAND_TO_SEVERITY = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}
_CONFIDENCE = {"confirmed": Confidence.FIRM, "probable": Confidence.TENTATIVE, "insufficient_information": Confidence.TENTATIVE}
# P1-6 A: a vulnerability without a usable CVSS score (e.g. a CVSS v4.0 vector without a source score) has an
# UNDETERMINED severity. The findings table has no "undetermined" severity value (adding one needs a migration of the
# severity enum), so such a finding keeps the documented placeholder MEDIUM ("never low") but only after an analyst
# explicitly confirms it with a reason, and it is flagged on the finding itself: severity_source 'default' and
# scanner_severity UNDETERMINED_LABEL (both shown by the Findings UI and the PDF report), plus an evidence note.
UNDETERMINED_LABEL = "undetermined - needs review"
UNDETERMINED_PLACEHOLDER = Severity.MEDIUM
# Suggested finding transition for an effective analyst VEX decision (shown, never applied automatically).
VEX_SUGGESTION = {"not_affected": FindingStatus.FALSE_POSITIVE, "fixed": FindingStatus.RESOLVED}


class PromotionRefused(Exception):
    def __init__(self, code: str, status: int, **extra: Any) -> None:
        super().__init__(code)
        self.code, self.status, self.extra = code, status, extra


def vex_enabled() -> bool:
    """The VEX module's own enablement rule, on the same settings the API mounts modules with."""
    from app.core.config import get_settings
    from app.modules.sbom_vex.module import _enabled
    return _enabled(get_settings())


# ---------------------------------------------------------------- reads

def _pair_matches(db: Session, analysis, canonical_id: str, identity_key: str) -> list[dict[str, Any]]:
    if analysis is None:
        return []
    return repo.matches_for(db, analysis, canonical_id=canonical_id, identity_key=identity_key)


def _best_class(matches: list[dict[str, Any]]) -> str:
    return min((m["match_class"] for m in matches), key=lambda c: _RANK[c])


def candidate_assets(db: Session, project_id: uuid.UUID, identity_key: str) -> list[Asset]:
    """Assets linked to the active SBOM documents that contain the component."""
    ids = db.scalars(select(SbomDocument.asset_id).distinct()
                     .join(SbomComponent, (SbomComponent.sbom_document_id == SbomDocument.id)
                           & (SbomComponent.project_id == SbomDocument.project_id))
                     .where(SbomDocument.project_id == project_id, SbomDocument.archived_at.is_(None),
                            SbomDocument.import_status == "completed", SbomDocument.asset_id.is_not(None),
                            SbomComponent.identity_key == identity_key)).all()
    if not ids:
        return []
    return list(db.scalars(select(Asset).where(Asset.id.in_(ids), Asset.project_id == project_id).order_by(Asset.name, Asset.id)))


def vulnerability_identifiers(db: Session, analysis, canonical_id: str) -> tuple[list[str], set[str]]:
    """(CVE ids, every identifier incl. aliases) of the vulnerability, from the matched source records."""
    cves = repo.cve_aliases(db, analysis, canonical_id)
    ids = {canonical_id.upper()} | {c.upper() for c in cves}
    for m in repo.matches_for(db, analysis, canonical_id=canonical_id):
        ids.add(m["source_id"].upper())
    for record in repo.records_detail(db, list({m["source_record_id"] for m in repo.matches_for(db, analysis, canonical_id=canonical_id)})):
        ids.update(a.upper() for a in record["aliases"])
    return cves, ids


def related_findings(db: Session, project_id: uuid.UUID, cves: list[str], *, asset_id: uuid.UUID | None = None,
                     exclude: set[uuid.UUID] = frozenset()) -> list[Finding]:
    """Existing non-SBOM findings of the project (optionally one asset) naming one of the CVE ids."""
    if not cves:
        return []
    stmt = select(Finding).where(Finding.project_id == project_id, Finding.scanner != SCANNER_ID,
                                 or_(*[Finding.cve_ids.contains([c]) for c in cves[:20]]))
    if asset_id is not None:
        stmt = stmt.where(Finding.asset_id == asset_id)
    return [f for f in db.scalars(stmt.order_by(Finding.last_seen_at.desc(), Finding.id).limit(MAX_RELATED)) if f.id not in exclude]


def links_for_pair(db: Session, project_id: uuid.UUID, canonical_id: str, identity_key: str,
                   ids: set[str] | None = None) -> list[tuple[L, Finding]]:
    """Links of the pair. With `ids` (vulnerability_identifiers) also the links stored under an alias / former key of
    this vulnerability (P1-6 C: a key that moved on re-import stays attached; the same D-04 alias rule as promotion)."""
    keys = {canonical_id} | {i for i in (ids or ())}
    rows = db.execute(select(L, Finding).join(Finding, Finding.id == L.finding_id)
                      .where(L.project_id == project_id, L.identity_key == identity_key)
                      .order_by(L.created_at, L.id)).all()
    upper = {k.upper() for k in keys}
    return [(link, f) for link, f in rows if link.canonical_id == canonical_id or link.canonical_id.upper() in upper]


def effective_vex(db: Session, project_id: uuid.UUID, analysis, canonical_id: str, identity_key: str) -> dict[str, Any] | None:
    """The pair's VEX summary (M1/M2 rules; effective = analyst only), or None while the VEX module is disabled."""
    if not vex_enabled() or analysis is None:
        return None
    from app.modules.sbom_vex import repository as vex_repo
    row = vex_repo.pair_summaries(db, project_id, analysis, canonical_id=canonical_id, identity_key=identity_key).get(
        (canonical_id, identity_key))
    decision = vex_repo.decision_for(db, project_id, canonical_id, identity_key)
    return {"effective_status": row["effective_status"] if row else None,
            "effective_source": row["effective_source"] if row else "none",
            "review_state": row["review_state"] if row else "no_statement",
            "decision_id": decision.id if decision else None, "decision_version": decision.version if decision else None,
            "decision_state": decision.state if decision else None,
            "justification": decision.justification if decision else None}


def eligibility(db: Session, project: Project, analysis, canonical_id: str, identity_key: str) -> dict[str, Any]:
    matches = _pair_matches(db, analysis, canonical_id, identity_key)
    if not matches:
        raise PromotionRefused("pair_not_found", 404)
    best = _best_class(matches)
    assets = candidate_assets(db, project.id, identity_key)
    cves, ids = vulnerability_identifiers(db, analysis, canonical_id)
    links = links_for_pair(db, project.id, canonical_id, identity_key, ids)
    related = related_findings(db, project.id, cves, exclude={f.id for _, f in links})
    vex = effective_vex(db, project.id, analysis, canonical_id, identity_key)
    blocked = vex is not None and vex["effective_status"] in VEX_SUGGESTION
    sev = resolved_severity(db, analysis, canonical_id, identity_key)
    return {"canonical_id": canonical_id, "identity_key": identity_key, "match_class": best,
            "promotable": best == "confirmed" and not blocked,
            "requires_confirmation": best != "confirmed" or sev.undetermined, "blocked_by_vex": blocked,
            "severity_undetermined": sev.undetermined, "severity_undetermined_reason": sev.undetermined_reason,
            "candidate_assets": assets, "links": links, "related_findings": related, "vex": vex, "cve_ids": cves}


# ---------------------------------------------------------------- writes

def _evidence_job(db: Session, project: Project, asset: Asset, analysis, user: User, now: datetime) -> ScanJob:
    """One COMPLETED, never-claimable evidence job per (analysis, asset): the FK anchor findings require."""
    job = db.scalar(select(ScanJob).where(ScanJob.project_id == project.id, ScanJob.asset_id == asset.id,
                                          ScanJob.module == ScanModule.SBOM, ScanJob.scanner == SCANNER_ID,
                                          ScanJob.config["analysis_id"].astext == str(analysis.id)).limit(1))
    if job is not None:
        return job
    job = ScanJob(project_id=project.id, asset_id=asset.id, profile_id=None, module=ScanModule.SBOM, scanner=SCANNER_ID,
                  config={"analysis_id": str(analysis.id), "source": "sbom_vulnerability_promotion"},
                  status=ScanStatus.COMPLETED, outcome="succeeded", requested_by_id=user.id,
                  queued_at=now, started_at=now, finished_at=now)
    db.add(job)
    db.flush()
    return job


def _installed_version(match: dict[str, Any]) -> str | None:
    """The component's installed version (the binary version for an OS package); the per-advisory evaluated version
    only when the component result has none."""
    return match.get("component_version") or match.get("evaluated_version")


def _normalized(asset: Asset, canonical_id: str, identity_key: str, matches: list[dict[str, Any]], analysis,
                cves: list[str], best: str, reason: str | None) -> NormalizedFinding:
    m0 = sorted(matches, key=lambda m: (_RANK[m["match_class"]], m["source"], m["source_id"]))[0]
    package = m0.get("package_name") or m0.get("package_name_original") or "component"
    version = _installed_version(m0)                     # the title names the installed binary package and version
    evaluated = m0.get("evaluated_version")
    fixed = sorted({str(v) for m in matches for v in (m.get("fixed_versions") or [])})[:10]
    title = f"{canonical_id} in {package}{' ' + version if version else ''}"[:300]
    excerpt = (f"SBOM analysis {analysis.id}: {m0.get('ecosystem') or 'component'} {package} "
               f"{version or '(no version)'} matched {canonical_id} as {best.replace('_', ' ')} "
               f"(sources: {', '.join(sorted({m['source'] + ' ' + m['source_id'] for m in matches}))[:400]}).")
    if evaluated and evaluated != version:
        notes = [str(n) for n in ((m0.get("evidence") or {}).get("notes") or [])][:3]
        excerpt += f" Evaluated at version {evaluated}" + (f": {'; '.join(notes)[:400]}." if notes else ".")
    if reason:
        excerpt += f" Promoted by an analyst: {reason}"
    return NormalizedFinding(
        title=title, description=(m0.get("summary") or None), severity=Severity.MEDIUM, severity_source="default",
        confidence=_CONFIDENCE[best], asset_id=asset.id, location=(m0.get("purl") or m0.get("cpe") or package)[:500],
        scanner=SCANNER_ID, scanner_finding_id=canonical_id, identity_extra=identity_key, cve_ids=cves[:50],
        remediation=(f"Upgrade to a fixed version: {', '.join(fixed)}." if fixed else None),
        evidence=[EvidenceReference(kind="excerpt", reference=f"sbom-analysis:{analysis.id}"[:300], excerpt=excerpt[:2000])])


def resolved_severity(db: Session, analysis, canonical_id: str, identity_key: str):
    """The pair's resolved severity (cvss.resolve_severity) over the severities of the records matched for the pair:
    the same records and the same rule (source score, else calculated, else none) as the list SQL's sev_score."""
    ids = list({m["source_record_id"] for m in _pair_matches(db, analysis, canonical_id, identity_key)})
    rows = [s for record in repo.records_detail(db, ids) for s in record["severities"]]
    return resolve_severity(rows)


def promotion_severity(resolved) -> tuple[Severity, str, CvssInfo | None, str | None]:
    """(severity, severity_source, cvss, scanner_severity) of a promoted finding from a ResolvedSeverity (pure).

    Scored -> the CVSS band (severity_source 'cvss', the score's own version and vector kept). Undetermined -> the
    placeholder with severity_source 'default' and scanner_severity UNDETERMINED_LABEL, never a silent band."""
    if resolved.score is None:
        return UNDETERMINED_PLACEHOLDER, "default", None, UNDETERMINED_LABEL
    vector = resolved.vector[:200] if resolved.vector else None
    cvss = CvssInfo(version=resolved.version, base_score=resolved.score, vector=vector) if resolved.version else None
    if cvss is None:                                   # cannot happen for a cvss row; never claim 'cvss' without it
        return _BAND_TO_SEVERITY[severity_band(resolved.score)], "default", None, None
    return _BAND_TO_SEVERITY[severity_band(resolved.score)], "cvss", cvss, None


def _severity(db: Session, analysis, canonical_id: str, identity_key: str) -> tuple[Severity, str, CvssInfo | None, str | None]:
    """Finding severity from the vulnerability's CVSS (documented rule): source score first (any CVSS version,
    v4.0 included), else calculated; band -> platform severity (severity_source 'cvss'). No usable score ->
    UNDETERMINED (see UNDETERMINED_LABEL); promote() only gets here after the analyst confirmed it."""
    return promotion_severity(resolved_severity(db, analysis, canonical_id, identity_key))


def _audit(db: Session, event: str, user: User, project: Project, detail: str, **meta: Any) -> None:
    asset_id = meta.pop("asset_id", None)
    scan_job_id = meta.pop("scan_job_id", None)
    audit_service.record(db, event, outcome="success", detail=detail, actor=user, project_id=project.id,
                         asset_id=asset_id, scan_job_id=scan_job_id, organization_id=project.organization_id,
                         metadata={k: (str(v) if isinstance(v, uuid.UUID) else v) for k, v in meta.items()})


def _clean_reason(reason: str | None, required: bool) -> str | None:
    text = " ".join((reason or "").split())
    if not text:
        if required:
            raise PromotionRefused("reason_required", 422)
        return None
    if len(text) < MIN_REASON:
        raise PromotionRefused("reason_too_short", 422)
    return text[:MAX_REASON]


def _existing_alias_link(db: Session, project_id: uuid.UUID, asset_id: uuid.UUID, identity_key: str, ids: set[str]) -> L | None:
    rows = db.scalars(select(L).where(L.project_id == project_id, L.asset_id == asset_id, L.identity_key == identity_key))
    return next((link for link in rows if link.canonical_id.upper() in ids), None)


def promote(db: Session, user: User, project: Project, *, canonical_id: str, identity_key: str,
            asset_id: uuid.UUID | None = None, reason: str | None = None, confirm_uncertain: bool = False,
            allow_related: bool = False) -> tuple[L, Finding, bool]:
    """Create (or return) the finding for an SBOM pair. Returns (link, finding, created). The caller commits."""
    lock_project(db, project.id)                                   # serialise promotions with scans/imports per project
    analysis = repo.latest_analysis(db, project.id, completed=True)
    matches = _pair_matches(db, analysis, canonical_id, identity_key)
    if not matches:
        raise PromotionRefused("pair_not_found", 404)
    best = _best_class(matches)
    if best != "confirmed" and not confirm_uncertain:
        raise PromotionRefused("match_not_confirmed", 422, match_class=best)
    sev = resolved_severity(db, analysis, canonical_id, identity_key)
    if sev.undetermined and not confirm_uncertain:     # P1-6 A: never a silent substitute severity
        raise PromotionRefused("severity_undetermined", 422, reason=sev.undetermined_reason)
    reason = _clean_reason(reason, required=best != "confirmed" or sev.undetermined)

    candidates = candidate_assets(db, project.id, identity_key)
    if asset_id is not None:
        asset = db.get(Asset, asset_id)
        if asset is None or asset.project_id != project.id:
            raise PromotionRefused("asset_not_found", 404)
    elif len(candidates) == 1:
        asset = candidates[0]
    elif not candidates:
        raise PromotionRefused("asset_required", 422)
    else:
        raise PromotionRefused("asset_ambiguous", 422, candidates=[str(a.id) for a in candidates])

    cves, ids = vulnerability_identifiers(db, analysis, canonical_id)
    existing = _existing_alias_link(db, project.id, asset.id, identity_key, ids)
    if existing is not None:                                       # idempotent: a repeated request changes nothing
        return existing, db.get(Finding, existing.finding_id), False
    vex = effective_vex(db, project.id, analysis, canonical_id, identity_key)
    if vex is not None and vex["effective_status"] in VEX_SUGGESTION:
        raise PromotionRefused(f"vex_decision_{vex['effective_status']}", 409, decision_id=str(vex["decision_id"]))
    related = related_findings(db, project.id, cves, asset_id=asset.id)
    if related and not allow_related:
        raise PromotionRefused("related_finding_exists", 409, findings=[str(f.id) for f in related])

    now = datetime.now(UTC)
    job = _evidence_job(db, project, asset, analysis, user, now)
    nf = _normalized(asset, canonical_id, identity_key, matches, analysis, cves, best, reason)
    severity, source, cvss, label = promotion_severity(sev)
    update: dict[str, Any] = {"severity": severity, "severity_source": source, "cvss": cvss, "scanner_severity": label}
    if sev.undetermined:
        note = (f"Severity undetermined ({sev.undetermined_reason}): no source CVSS score and none calculable; "
                f"{severity.value} is a placeholder - set the severity after review. ")
        evidence = [e.model_copy(update={"excerpt": (note + (e.excerpt or ""))[:2000]}) for e in nf.evidence]
        update["evidence"] = evidence
    nf = nf.model_copy(update=update)
    result = AdapterResult(job_id=job.id, scanner_id=SCANNER_ID, status=ExecutionStatus.SUCCEEDED, started_at=now,
                           finished_at=now, findings=[nf], metadata={"analysis_id": str(analysis.id)})
    stats = finding_service.ingest_result(db, job, result, asset=asset)
    fingerprint = compute_finding_fingerprint(asset_id=asset.id, scanner=SCANNER_ID, rule_id=canonical_id, title=nf.title,
                                              location=nf.location, identity_extra=identity_key, asset_type=asset.asset_type,
                                              asset_target=asset.target)
    finding = db.scalar(select(Finding).where(Finding.asset_id == asset.id, Finding.fingerprint == fingerprint))
    if finding is None:                                            # cannot happen after a successful ingest
        raise PromotionRefused("promotion_failed", 500)
    m0 = matches[0]
    document_id = db.scalar(select(SbomDocument.id).join(SbomComponent, SbomComponent.sbom_document_id == SbomDocument.id)
                            .where(SbomDocument.project_id == project.id, SbomDocument.asset_id == asset.id,
                                   SbomDocument.archived_at.is_(None), SbomComponent.identity_key == identity_key).limit(1))
    link_id = db.execute(pg_insert(L).values(
        organization_id=project.organization_id, project_id=project.id, finding_id=finding.id, asset_id=asset.id,
        canonical_id=canonical_id, identity_key=identity_key, link_kind="promoted", match_class=best,
        purl=(m0.get("purl") or None), component_version=_installed_version(m0), reason=reason,
        analysis_id=analysis.id, sbom_document_id=document_id, scan_job_id=job.id, created_by_id=user.id)
        .on_conflict_do_nothing(constraint="uq_sbom_finding_links_pair_asset").returning(L.id)).scalar_one_or_none()
    created = link_id is not None
    link = db.get(L, link_id) if created else db.scalar(select(L).where(
        L.project_id == project.id, L.asset_id == asset.id, L.canonical_id == canonical_id, L.identity_key == identity_key))
    if created:
        _audit(db, "sbom.finding_promoted", user, project, f"SBOM vulnerability {canonical_id} promoted to a finding",
               asset_id=asset.id, scan_job_id=job.id, finding_id=finding.id, link_id=link.id, vulnerability=canonical_id,
               component=identity_key, match_class=best, finding_created=stats.created_count == 1,
               uncertain=best != "confirmed")
    return link, finding, created


def link_existing(db: Session, user: User, project: Project, *, canonical_id: str, identity_key: str,
                  finding_id: uuid.UUID, reason: str | None = None) -> L:
    lock_project(db, project.id)
    analysis = repo.latest_analysis(db, project.id, completed=True)
    matches = _pair_matches(db, analysis, canonical_id, identity_key)
    if not matches:
        raise PromotionRefused("pair_not_found", 404)
    finding = db.get(Finding, finding_id)
    if finding is None or finding.project_id != project.id:
        raise PromotionRefused("finding_not_found", 404)
    reason = _clean_reason(reason, required=False)
    # D-04: the same vulnerability under an alias id (CVE <-> GHSA/OSV) is the same pair, exactly as for promotion;
    # the unique constraint alone only sees identical canonical ids.
    _, ids = vulnerability_identifiers(db, analysis, canonical_id)
    if _existing_alias_link(db, project.id, finding.asset_id, identity_key, ids) is not None:
        raise PromotionRefused("already_linked", 409)
    link_id = db.execute(pg_insert(L).values(
        organization_id=project.organization_id, project_id=project.id, finding_id=finding.id, asset_id=finding.asset_id,
        canonical_id=canonical_id, identity_key=identity_key, link_kind="linked", match_class=_best_class(matches),
        purl=matches[0].get("purl"), component_version=_installed_version(matches[0]), reason=reason,
        analysis_id=analysis.id, created_by_id=user.id)
        .on_conflict_do_nothing(constraint="uq_sbom_finding_links_pair_asset").returning(L.id)).scalar_one_or_none()
    if link_id is None:
        raise PromotionRefused("already_linked", 409)
    link = db.get(L, link_id)
    _audit(db, "sbom.finding_linked", user, project, f"SBOM vulnerability {canonical_id} linked to an existing finding",
           asset_id=finding.asset_id, finding_id=finding.id, link_id=link.id, vulnerability=canonical_id, component=identity_key)
    return link


def unlink(db: Session, user: User, project: Project, link_id: uuid.UUID) -> None:
    """Remove a manual link (kind 'linked' only). A promoted link documents how a finding was created and stays."""
    link = db.get(L, link_id)
    if link is None or link.project_id != project.id:
        raise PromotionRefused("link_not_found", 404)
    if link.link_kind != "linked":
        raise PromotionRefused("promoted_link_is_permanent", 409)
    _audit(db, "sbom.finding_unlinked", user, project, "SBOM vulnerability link removed", asset_id=link.asset_id,
           finding_id=link.finding_id, link_id=link.id, vulnerability=link.canonical_id, component=link.identity_key)
    db.delete(link)


def finding_links(db: Session, finding: Finding) -> list[dict[str, Any]]:
    """SBOM evidence of one finding (Finding detail view): each link with the pair's CURRENT match class, effective
    analyst VEX status and - only as a suggestion - the finding status that decision would justify."""
    analysis = repo.latest_analysis(db, finding.project_id, completed=True)
    out = []
    for link in db.scalars(select(L).where(L.finding_id == finding.id, L.project_id == finding.project_id).order_by(L.created_at)):
        key = link.canonical_id
        matches = _pair_matches(db, analysis, key, link.identity_key)
        if not matches and analysis is not None:
            # P1-6 C: the link's key may have moved on a catalogue re-import (e.g. GHSA -> its newly assigned CVE);
            # follow it only through explicit identifiers, to exactly one current vulnerability.
            current = repo.resolve_vulnerability_key(db, key)
            if current and current != key:
                moved = _pair_matches(db, analysis, current, link.identity_key)
                if moved:
                    key, matches = current, moved
        vex = effective_vex(db, finding.project_id, analysis, key, link.identity_key)
        suggestion = None
        if vex and vex["effective_status"] in VEX_SUGGESTION and finding.status in OPEN_STATUSES:
            target = VEX_SUGGESTION[vex["effective_status"]]
            suggestion = {"to_status": target.value,
                          "reason": (f"VEX analyst decision {vex['decision_id']} (version {vex['decision_version']}): "
                                     f"{vex['effective_status'].replace('_', ' ')}"
                                     + (f" - {vex['justification'].replace('_', ' ')}" if vex["justification"] else "")
                                     )[:1000]}
        elif vex and vex["review_state"] in ("reopened", "stale") and finding.status not in OPEN_STATUSES:
            suggestion = {"to_status": FindingStatus.OPEN.value,
                          "reason": f"VEX decision {vex['review_state']}: re-assess this finding"}
        out.append({"link": link, "current_match_class": _best_class(matches) if matches else None,
                    "still_matched": bool(matches), "vex": vex, "suggestion": suggestion, "current_canonical_id": key})
    return out
