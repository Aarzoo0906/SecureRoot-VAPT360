"""SQL for project-level SBOM vulnerability analysis (Phase 2A, checkpoint 2A.4).

Every tenant query names the authorised `project_id` explicitly (RLS only
checks the organisation; membership is ensure_project's job). Catalogue
queries read only active records (withdrawn OSV / rejected NVD never match).

Bounded access:
* the inventory is read with keyset pagination, `CHUNK` identities at a time;
* candidates are fetched per chunk with ONE query for OSV packages and ONE for
  NVD CPE pairs (each set <= CHUNK), plus one for their aliases / trees;
* results and matches are bulk-inserted per chunk; no per-component query.
"""
from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Select, and_, bindparam, case, distinct, func, insert, literal, or_, select, true, tuple_, update
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.sbom import SbomComponent, SbomDocument
from app.models.sbom_vulnerability import (
    ACTIVE_STATUSES, SbomComponentVulnerabilityMatch as M, SbomVulnerabilityAnalysis as A,
    SbomVulnerabilityComponentResult as CR,
)
from app.models.vulnerability import (
    VulnAffectedPackage as AP, VulnAlias as AL, VulnReference as REF, VulnSeverity as SEV, VulnSourceRecord as R,
    VulnSyncRun as RUN,
)
from app.modules.sbom_vulnerabilities.evaluation import ComponentRow, nvd_record, osv_record
from app.modules.sbom_vulnerabilities.references import is_trusted

CHUNK = 500
MAX_RELATED_FINDINGS = 50
MAX_DETAIL_PER_RECORD = 50
ABANDON_AFTER_MINUTES = 30
LIKE_ESCAPE = "\\"
# Half-open bands [lower, upper) of the source-supplied CVSS base score (0.0-10.0, one decimal); the ONE table used
# for both the displayed band (severity_band) and the severity filter. 0.0 (CVSS "None") is grouped with Low: the
# platform scale has no None band, and the display always showed it as Low. A missing score is "unscored".
SEVERITY_BANDS = {"critical": (9.0, None), "high": (7.0, 9.0), "medium": (4.0, 7.0), "low": (0.0, 4.0)}


def severity_band(score: float | None) -> str:
    if score is None:
        return "unscored"
    for band, (lower, upper) in SEVERITY_BANDS.items():
        if score >= lower and (upper is None or score < upper):
            return band
    return "low"                                # below 0 cannot be stored (base_score CHECK 0..10)


def _active_documents(project_id: uuid.UUID):
    return and_(SbomDocument.project_id == project_id, SbomDocument.archived_at.is_(None),
                SbomDocument.import_status == "completed")


# ---------------------------------------------------------------- inventory and snapshots

def inventory_state(db: Session, project_id: uuid.UUID) -> tuple[int, datetime | None, int]:
    """(active completed documents, latest import time, distinct component identities)."""
    docs, latest = db.execute(select(func.count(), func.max(SbomDocument.imported_at))
                              .where(_active_documents(project_id))).one()
    identities = db.execute(select(func.count(distinct(SbomComponent.identity_key)))
                            .join(SbomDocument, SbomDocument.id == SbomComponent.sbom_document_id)
                            .where(SbomComponent.project_id == project_id, _active_documents(project_id))).scalar_one()
    return int(docs), latest, int(identities)


def catalogue_state(db: Session) -> tuple[datetime | None, int]:
    """(latest completed import run, active catalogue records)."""
    latest = db.execute(select(func.max(RUN.finished_at)).where(RUN.status == "completed")).scalar_one()
    active = db.execute(select(func.count()).select_from(R).where(R.status == "active")).scalar_one()
    return latest, int(active)


def component_chunk(db: Session, project_id: uuid.UUID, after: str | None, limit: int = CHUNK) -> list[ComponentRow]:
    """Distinct identities of the active inventory (latest occurrence's purl/CPE/version), keyset-paged."""
    stmt = (select(SbomComponent.identity_key, SbomComponent.purl, SbomComponent.cpe, SbomComponent.version)
            .ext(distinct_on(SbomComponent.identity_key))
            .join(SbomDocument, SbomDocument.id == SbomComponent.sbom_document_id)
            .where(SbomComponent.project_id == project_id, _active_documents(project_id))
            .order_by(SbomComponent.identity_key, SbomDocument.imported_at.desc(), SbomComponent.id)
            .limit(limit))
    if after is not None:
        stmt = stmt.where(SbomComponent.identity_key > after)
    return [ComponentRow(*row) for row in db.execute(stmt).all()]


# ---------------------------------------------------------------- candidates

class Candidates:
    """Engine records of one chunk, indexed by the identity that selected them (no all-pairs evaluation)."""

    def __init__(self, key_form=None) -> None:
        self.records: dict[uuid.UUID, Any] = {}
        self.canonical: dict[uuid.UUID, str] = {}
        self.by_key: dict[tuple[str, str], list[uuid.UUID]] = defaultdict(list)
        # P1-6 B: the form keys are indexed AND looked up in (OSV: the ecosystem's comparison form); identity for NVD.
        self.key_form = key_form or (lambda key: key)

    def for_key(self, key: tuple[str, str] | None) -> list[tuple[uuid.UUID, Any]]:
        if key is None:
            return []
        return [(rid, self.records[rid]) for rid in dict.fromkeys(self.by_key.get(self.key_form(key), []))]

    def for_keys(self, keys: list[tuple[str, str]]) -> list[tuple[uuid.UUID, Any]]:
        """Records of several keys (Phase 3: a distribution package's binary AND source name), each record once."""
        ids = dict.fromkeys(rid for key in keys for rid in self.by_key.get(self.key_form(key), []))
        return [(rid, self.records[rid]) for rid in ids]


def osv_package_key(key: tuple[str, str]) -> tuple[str, str]:
    """(ecosystem, comparison form of the name) - purl.comparison_key, the matcher's own rule."""
    from app.modules.sbom.vulnerabilities.purl import comparison_key
    return key[0], comparison_key(key[0], key[1])


def osv_package_condition(packages: set[tuple[str, str]]):
    """WHERE condition selecting the catalogue's OSV affected rows of `packages` (ecosystem, name) (P1-6 B).

    Case-sensitive ecosystems: exact (ecosystem, package_name) tuples (index ix_vuln_affected_packages_ecosystem_
    package_name). NuGet / Packagist: catalogue rows store the name as the feed states it (any case), so they are
    compared as lower(package_name) within the ecosystem; bound parameters only. Python str.lower() and PostgreSQL
    lower() agree for the ASCII names these registries allow."""
    from app.modules.sbom.vulnerabilities.purl import CASE_INSENSITIVE_ECOSYSTEMS
    exact = sorted(k for k in packages if k[0] not in CASE_INSENSITIVE_ECOSYSTEMS)
    folded: dict[str, set[str]] = defaultdict(set)
    for ecosystem, name in packages:
        if ecosystem in CASE_INSENSITIVE_ECOSYSTEMS:
            folded[ecosystem].add(name.lower())
    parts = [tuple_(AP.ecosystem, AP.package_name).in_(exact)] if exact else []
    parts += [and_(AP.ecosystem == ecosystem, func.lower(AP.package_name).in_(sorted(names)))
              for ecosystem, names in sorted(folded.items())]
    return or_(*parts) if len(parts) > 1 else parts[0]


def osv_candidates(db: Session, packages: set[tuple[str, str]]) -> Candidates:
    """Active OSV records affecting any (ecosystem, normalised name) of the chunk; one query + one for aliases."""
    out = Candidates(key_form=osv_package_key)
    if not packages:
        return out
    rows = db.execute(select(AP.record_id, R.source_id, R.canonical_id, AP.ecosystem, AP.package_name, AP.package_name_original,
                             AP.ranges, AP.versions, AP.versions_truncated)
                      .join(R, R.id == AP.record_id)
                      .where(AP.source == "osv", R.status == "active", osv_package_condition(packages))).all()
    by_record: dict[uuid.UUID, list[dict[str, Any]]] = defaultdict(list)
    source_ids: dict[uuid.UUID, str] = {}
    for r in rows:
        by_record[r.record_id].append({"ecosystem": r.ecosystem, "package_name_original": r.package_name_original,
                                       "ranges": r.ranges, "versions": r.versions, "versions_truncated": r.versions_truncated})
        source_ids[r.record_id] = r.source_id
        out.canonical[r.record_id] = r.canonical_id
        out.by_key[osv_package_key((r.ecosystem, r.package_name))].append(r.record_id)
    aliases: dict[uuid.UUID, list[str]] = defaultdict(list)
    if by_record:
        for rid, alias in db.execute(select(AL.record_id, AL.alias).where(AL.record_id.in_(list(by_record)))).all():
            aliases[rid].append(alias)
    out.records = {rid: osv_record(source_ids[rid], aliases[rid], False, affected) for rid, affected in by_record.items()}
    return out


def nvd_candidates(db: Session, cpe_pairs: set[tuple[str, str]]) -> Candidates:
    """Active NVD records with a vulnerable cpeMatch for any (vendor, product) of the chunk; trees kept whole."""
    out = Candidates()
    if not cpe_pairs:
        return out
    pairs = db.execute(select(AP.record_id, AP.cpe_vendor, AP.cpe_product).distinct()
                       .where(AP.source == "nvd", tuple_(AP.cpe_vendor, AP.cpe_product).in_(sorted(cpe_pairs)))).all()
    ids = list({p.record_id for p in pairs})
    if not ids:
        return out
    rows = db.execute(select(R.id, R.source_id, R.canonical_id, R.configurations)
                      .where(R.id.in_(ids), R.source == "nvd", R.status == "active")).all()
    out.records = {r.id: nvd_record(r.source_id, False, r.configurations) for r in rows}
    out.canonical = {r.id: r.canonical_id for r in rows}
    for p in pairs:
        if p.record_id in out.records:
            out.by_key[(p.cpe_vendor, p.cpe_product)].append(p.record_id)
    return out


# ---------------------------------------------------------------- writes (inside the analysis transaction)

def insert_results(db: Session, results: list[dict[str, Any]], matches: list[dict[str, Any]]) -> None:
    if results:
        db.execute(insert(CR.__table__), results)
    if matches:
        db.execute(insert(M.__table__), matches)


def mark_abandoned(db: Session, project_id: uuid.UUID) -> list[uuid.UUID]:
    """Queued/running analyses of this project older than ABANDON_AFTER_MINUTES (e.g. the API process restarted)
    -> failed. Age: a running analysis counts from started_at, a queued one from requested_at, so a long wait in
    the queue never abandons an analysis that started recently. Returns the ids that were marked."""
    age_from = func.coalesce(A.started_at, A.requested_at)
    rows = db.execute(update(A).where(A.project_id == project_id, A.status.in_(ACTIVE_STATUSES),
                                      # hardening I1: a bound interval parameter, no SQL text built from values
                                      age_from < func.now() - bindparam("abandon_after", timedelta(minutes=ABANDON_AFTER_MINUTES)))
                      .values(status="failed", failed_at=func.clock_timestamp(), error_code="abandoned", updated_at=func.now())
                      .returning(A.id)).all()
    return [row[0] for row in rows]


# ---------------------------------------------------------------- reads

def latest_analysis(db: Session, project_id: uuid.UUID, *, completed: bool = False) -> A | None:
    stmt = select(A).where(A.project_id == project_id)
    if completed:
        stmt = stmt.where(A.status == "completed")
    return db.execute(stmt.order_by(A.requested_at.desc(), A.id).limit(1)).scalar_one_or_none()


def _like(q: str) -> str:
    return "%" + q.replace(LIKE_ESCAPE, LIKE_ESCAPE * 2).replace("%", "\\%").replace("_", "\\_") + "%"


def _severity_scores():
    """Highest CVSS base score of the match's source record, as a LATERAL index lookup per match
    (ix_vuln_severities_record_id). RW-11 / D-10: the previous form aggregated the WHOLE vuln_severities table
    (GROUP BY record_id over every catalogue record) on every call; this is the per-record technique already used by
    prioritisation._pairs_sql. Same value per record, so results are unchanged."""
    return (select(func.max(SEV.base_score).label("score"))
            .where(SEV.record_id == M.source_record_id, SEV.kind == "cvss", SEV.base_score.is_not(None))
            .lateral("sev"))


def vulnerability_groups(analysis: A, *, q: str | None, match_class: str | None, ecosystem: str | None,
                         source: str | None, with_severity: bool = True) -> Select:
    """One row per canonical vulnerability of the analysis (project-scoped), with aggregates. `with_severity=False`
    omits the severity lookup and `max_score` (callers that only count, e.g. vulnerability_summary)."""
    conditions = [M.analysis_id == analysis.id, M.project_id == analysis.project_id]
    if match_class:
        conditions.append(M.match_class == match_class)
    if source:
        conditions.append(M.source == source)
    if ecosystem:
        conditions.append(CR.ecosystem == ecosystem)
    if q:
        pattern = _like(q)
        conditions.append(or_(M.canonical_id.ilike(pattern, escape=LIKE_ESCAPE), M.source_id.ilike(pattern, escape=LIKE_ESCAPE),
                              CR.package_name.ilike(pattern, escape=LIKE_ESCAPE), R.summary.ilike(pattern, escape=LIKE_ESCAPE)))
    rank = case((M.match_class == "confirmed", 0), (M.match_class == "probable", 1), else_=2)
    columns = [M.canonical_id.label("canonical_id"),
               func.min(rank).label("best_rank"),
               func.count(distinct(M.identity_key)).label("component_count"),
               func.count().filter(M.match_class == "confirmed").label("confirmed"),
               func.count().filter(M.match_class == "probable").label("probable"),
               func.count().filter(M.match_class == "insufficient_information").label("insufficient"),
               func.array_agg(distinct(M.source)).label("sources")]
    sev = _severity_scores() if with_severity else None
    if sev is not None:
        columns.append(func.max(sev.c.score).label("max_score"))
    columns.append(func.max(R.summary).label("summary"))
    stmt = (select(*columns)
            .select_from(M)
            .join(CR, and_(CR.analysis_id == M.analysis_id, CR.identity_key == M.identity_key))
            .join(R, R.id == M.source_record_id))
    if sev is not None:
        # one row per match (an aggregate without GROUP BY), so the outer join never multiplies rows
        stmt = stmt.outerjoin(sev, true())
    return stmt.where(*conditions).group_by(M.canonical_id)


def list_vulnerabilities(db: Session, analysis: A, *, q: str | None, match_class: str | None, ecosystem: str | None,
                         source: str | None, severity: str | None, sort: str, limit: int, offset: int):
    groups = vulnerability_groups(analysis, q=q, match_class=match_class, ecosystem=ecosystem, source=source).subquery("g")
    stmt = select(groups)
    if severity == "unscored":
        stmt = stmt.where(groups.c.max_score.is_(None))
    elif severity:
        lower, upper = SEVERITY_BANDS[severity]
        stmt = stmt.where(groups.c.max_score >= lower)
        if upper is not None:
            stmt = stmt.where(groups.c.max_score < upper)
    order = {"severity": [groups.c.max_score.desc().nulls_last(), groups.c.best_rank],
             "match": [groups.c.best_rank, groups.c.max_score.desc().nulls_last()],
             "components": [groups.c.component_count.desc(), groups.c.best_rank],
             "id": []}[sort]
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(*order, groups.c.canonical_id).limit(limit).offset(offset)).mappings().all()
    return [dict(r) for r in rows], int(total)


def vulnerability_summary(db: Session, analysis: A) -> dict[str, int]:
    # Counts only: no severity lookup (RW-11 / D-10; it ran on every vulnerability-list page load).
    groups = vulnerability_groups(analysis, q=None, match_class=None, ecosystem=None, source=None,
                                  with_severity=False).subquery("g")
    row = db.execute(select(func.count(), func.count().filter(groups.c.best_rank == 0),
                            func.count().filter(groups.c.best_rank == 1), func.count().filter(groups.c.best_rank == 2))
                     .select_from(groups)).one()
    affected = db.execute(select(func.count(distinct(M.identity_key)))
                          .where(M.analysis_id == analysis.id, M.project_id == analysis.project_id)).scalar_one()
    return {"vulnerabilities": row[0], "with_confirmed": row[1], "probable_only": row[2], "insufficient_only": row[3],
            "affected_components": int(affected)}


def matches_for(db: Session, analysis: A, *, canonical_id: str | None = None, identity_key: str | None = None) -> list[dict[str, Any]]:
    conditions = [M.analysis_id == analysis.id, M.project_id == analysis.project_id]
    if canonical_id is not None:
        conditions.append(M.canonical_id == canonical_id)
    if identity_key is not None:
        conditions.append(M.identity_key == identity_key)
    rank = case((M.match_class == "confirmed", 0), (M.match_class == "probable", 1), else_=2)
    rows = db.execute(select(M, CR.package_name, CR.package_name_original, CR.ecosystem, CR.purl, CR.cpe,
                             CR.evaluated_version.label("component_version"), R.summary)
                      .join(CR, and_(CR.analysis_id == M.analysis_id, CR.identity_key == M.identity_key))
                      .join(R, R.id == M.source_record_id)
                      .where(*conditions).order_by(rank, M.canonical_id, M.identity_key, M.source_id).limit(500)).all()
    out = []
    for row in rows:
        m = row[0]
        out.append({c: getattr(m, c) for c in ("identity_key", "source_record_id", "source", "source_id", "canonical_id",
                                                "match_class", "matched_identifier", "evaluated_version", "comparator",
                                                "matched_range", "fixed_versions", "reasons", "evidence")}
                   | {"package_name": row.package_name, "package_name_original": row.package_name_original,
                      "ecosystem": row.ecosystem, "purl": row.purl, "cpe": row.cpe, "summary": row.summary,
                      # the installed (binary) version of the component; evaluated_version is the version this
                      # advisory entry was evaluated at (a Debian/Ubuntu source version can differ)
                      "component_version": row.component_version})
    return out


def records_detail(db: Session, record_ids: list[uuid.UUID]) -> list[dict[str, Any]]:
    """Source records with aliases, severities, references and affected packages (each bounded)."""
    if not record_ids:
        return []
    records = db.execute(select(R).where(R.id.in_(record_ids)).order_by(R.source, R.source_id)).scalars().all()
    def children(model, order):
        grouped: dict[uuid.UUID, list[Any]] = defaultdict(list)
        for row in db.execute(select(model).where(model.record_id.in_(record_ids)).order_by(model.record_id, order)).scalars():
            if len(grouped[row.record_id]) < MAX_DETAIL_PER_RECORD:
                grouped[row.record_id].append(row)
        return grouped
    aliases, sevs = children(AL, AL.alias), children(SEV, SEV.ordinal)
    refs, affected = children(REF, REF.ordinal), children(AP, AP.ordinal)
    out = []
    for r in records:
        out.append({"id": r.id, "source": r.source, "source_id": r.source_id, "canonical_id": r.canonical_id, "status": r.status,
                    "vuln_status": r.vuln_status, "source_identifier": r.source_identifier, "schema_version": r.schema_version,
                    "published_at": r.published_at, "modified_at": r.modified_at, "withdrawn_at": r.withdrawn_at,
                    "summary": r.summary, "details": r.details,
                    "aliases": [a.alias for a in aliases[r.id]],
                    "severities": [{"kind": s.kind, "cvss_version": s.cvss_version, "vector": s.vector,
                                    "base_score": float(s.base_score) if s.base_score is not None else None,
                                    "base_severity": s.base_severity, "source_label": s.source_label,
                                    "metric_type": s.metric_type,
                                    "calculated_base_score": float(s.calculated_base_score) if s.calculated_base_score is not None else None,
                                    "calculation_code": s.calculation_code} for s in sevs[r.id]],
                    "references": [{"url": x.url, "ref_type": x.ref_type, "source_label": x.source_label, "tags": x.tags,
                                    "trusted": is_trusted(x.url)} for x in refs[r.id]],
                    "affected": [{"ecosystem": a.ecosystem, "package_name": a.package_name_original or a.package_name,
                                  "purl": a.purl, "cpe_criteria": a.cpe_criteria, "ranges": a.ranges,
                                  "versions": (a.versions or [])[:50], "versions_truncated": a.versions_truncated or len(a.versions or []) > 50,
                                  "configuration_ref": a.configuration_ref} for a in affected[r.id]]})
    return out


def related_findings(db: Session, project_id: uuid.UUID, cve_ids: list[str]) -> list[Finding]:
    if not cve_ids:
        return []
    containment = [Finding.cve_ids.contains([cve]) for cve in cve_ids[:20]]
    return list(db.execute(select(Finding).where(Finding.project_id == project_id, or_(*containment))
                           .order_by(Finding.last_seen_at.desc(), Finding.id).limit(MAX_RELATED_FINDINGS)).scalars())


def cve_aliases(db: Session, analysis: A, canonical_id: str) -> list[str]:
    """The canonical id (when a CVE) and the validated CVE aliases of the records matched in this analysis."""
    record_ids = select(M.source_record_id).where(M.analysis_id == analysis.id, M.project_id == analysis.project_id,
                                                  M.canonical_id == canonical_id)
    aliases = db.execute(select(AL.alias).where(AL.record_id.in_(record_ids), AL.alias_type == "cve")
                         .union(select(R.source_id).where(R.id.in_(record_ids), R.source == "nvd"))).scalars().all()
    ids = ([canonical_id] if canonical_id.startswith("CVE-") else []) + sorted(set(aliases) - {canonical_id})
    return ids


def resolve_vulnerability_key(db: Session, key: str) -> str | None:
    """P1-6 C: the CURRENT canonical id of a stored decision/link key (identifiers.resolve_key over the active
    catalogue records that name `key` as canonical id, own id or alias); None when not resolvable unambiguously.
    Global catalogue read only (no tenant data)."""
    from app.modules.sbom.vulnerabilities.identifiers import resolve_key
    if not key:
        return None
    ids = select(AL.record_id).where(AL.alias == key)
    rows = db.execute(select(R.id, R.source_id, R.canonical_id).where(
        R.status == "active", or_(R.canonical_id == key, R.source_id == key, R.id.in_(ids))).limit(200)).all()
    if not rows:
        return None
    aliases: dict[uuid.UUID, list[str]] = defaultdict(list)
    for rid, alias in db.execute(select(AL.record_id, AL.alias).where(AL.record_id.in_([r.id for r in rows]))).all():
        aliases[rid].append(alias)
    return resolve_key(key, [(r.source_id, r.canonical_id, tuple(aliases[r.id])) for r in rows])


def component_result(db: Session, analysis: A, identity_key: str) -> CR | None:
    return db.execute(select(CR).where(CR.analysis_id == analysis.id, CR.project_id == analysis.project_id,
                                       CR.identity_key == identity_key)).scalar_one_or_none()


def component_in_inventory(db: Session, project_id: uuid.UUID, identity_key: str) -> bool:
    return db.execute(select(literal(1)).select_from(SbomComponent)
                      .join(SbomDocument, SbomDocument.id == SbomComponent.sbom_document_id)
                      .where(SbomComponent.project_id == project_id, SbomComponent.identity_key == identity_key,
                             _active_documents(project_id)).limit(1)).first() is not None


CATALOGUE_SOURCES = ("osv", "nvd")


def intelligence_status(db: Session) -> dict[str, Any]:
    """Counts and last completed import per catalogue source (OSV, NVD). `vuln_sync_runs` also records the KEV and EPSS
    file imports (Phase 2 completion); they are not catalogue sources and are excluded here, not looked up."""
    counts = db.execute(select(R.source, R.status, func.count()).where(R.source.in_(CATALOGUE_SOURCES))
                        .group_by(R.source, R.status)).all()
    runs = db.execute(select(RUN.source, func.max(RUN.finished_at))
                      .where(RUN.status == "completed", RUN.source.in_(CATALOGUE_SOURCES)).group_by(RUN.source)).all()
    out: dict[str, Any] = {s: {"active": 0, "withdrawn": 0, "rejected": 0, "last_import_at": None} for s in CATALOGUE_SOURCES}
    for source, state, n in counts:
        out[source][state] = int(n)
    for source, finished in runs:
        out[source]["last_import_at"] = finished
    return out


RUN_SOURCES = ("osv", "nvd", "kev", "epss")


def latest_runs(db: Session) -> dict[str, dict[str, Any]]:
    """The most recent import run per source (any status), without file names: status, times and counts only, so an
    operator can see a failed or still-running import next to the last successful one."""
    rows = db.execute(
        select(RUN.source, RUN.status, RUN.started_at, RUN.finished_at, RUN.records_seen, RUN.inserted_count,
               RUN.updated_count, RUN.unchanged_count, RUN.rejected_count)
        .where(RUN.source.in_(RUN_SOURCES))
        .order_by(RUN.source, RUN.started_at.desc(), RUN.id.desc())
        .ext(distinct_on(RUN.source))).all()
    return {r.source: {"status": r.status, "started_at": r.started_at, "finished_at": r.finished_at,
                       "records_seen": int(r.records_seen), "inserted": int(r.inserted_count),
                       "updated": int(r.updated_count), "unchanged": int(r.unchanged_count),
                       "rejected": int(r.rejected_count)} for r in rows}


def exploitation_status(db: Session) -> dict[str, Any]:
    """KEV and EPSS catalogue state (2026-12-10): counts, the source's own dates and the last completed import. Global
    intelligence, no tenant data. Missing data stays None (never a substituted value)."""
    from app.models.vulnerability import VulnEpssScore, VulnKevEntry
    kev_active, kev_removed, kev_latest_added = db.execute(select(
        func.count().filter(VulnKevEntry.removed_at.is_(None)), func.count().filter(VulnKevEntry.removed_at.is_not(None)),
        func.max(VulnKevEntry.date_added).filter(VulnKevEntry.removed_at.is_(None)))).one()
    kev_version = db.scalar(select(VulnKevEntry.catalog_version).where(VulnKevEntry.removed_at.is_(None),
                                                                       VulnKevEntry.catalog_version.is_not(None))
                            .order_by(VulnKevEntry.updated_at.desc()).limit(1))
    epss_count, epss_date = db.execute(select(func.count(), func.max(VulnEpssScore.score_date))).one()
    epss_model = db.scalar(select(VulnEpssScore.model_version).where(VulnEpssScore.score_date == epss_date,
                                                                    VulnEpssScore.model_version.is_not(None)).limit(1)) \
        if epss_date is not None else None
    completed = dict(db.execute(select(RUN.source, func.max(RUN.finished_at))
                                .where(RUN.status == "completed", RUN.source.in_(("kev", "epss")))
                                .group_by(RUN.source)).all())
    return {"kev": {"active": int(kev_active), "removed": int(kev_removed), "latest_date_added": kev_latest_added,
                    "catalog_version": kev_version, "last_import_at": completed.get("kev")},
            "epss": {"scores": int(epss_count), "score_date": epss_date, "model_version": epss_model,
                     "last_import_at": completed.get("epss")}}


def exploitation_for(db: Session, cve_ids: list[str]) -> dict[str, Any]:
    """KEV entries (not removed) and EPSS scores of the given CVE ids (Phase 2 completion; imported files only)."""
    from app.models.vulnerability import VulnEpssScore, VulnKevEntry
    cves = sorted({c.upper() for c in cve_ids})[:50]
    if not cves:
        return {"kev": [], "epss": []}
    kev = db.scalars(select(VulnKevEntry).where(VulnKevEntry.cve_id.in_(cves), VulnKevEntry.removed_at.is_(None))
                     .order_by(VulnKevEntry.cve_id)).all()
    epss = db.scalars(select(VulnEpssScore).where(VulnEpssScore.cve_id.in_(cves)).order_by(VulnEpssScore.cve_id)).all()
    return {"kev": [{"cve_id": k.cve_id, "vendor_project": k.vendor_project, "product": k.product,
                     "vulnerability_name": k.vulnerability_name, "date_added": k.date_added, "due_date": k.due_date,
                     "known_ransomware": k.known_ransomware} for k in kev],
            "epss": [{"cve_id": e.cve_id, "epss": float(e.epss), "percentile": float(e.percentile), "score_date": e.score_date}
                     for e in epss]}
