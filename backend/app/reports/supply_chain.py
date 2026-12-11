"""Software supply chain sections of the consolidated project PDF (Phase 3, 2026-12-10; revised the same day).

SBOM inventory, SBOM vulnerability intelligence, VEX statements and analyst decisions, container image security and
container vulnerability intelligence, built from stored records only.

Vulnerability intelligence is NOT the same as formal findings. A vulnerability match is a catalogue advisory that applies
(or may apply) to a component version in an SBOM; it becomes a formal finding only when an analyst promotes it. The
report lists every match independently of Finding Management, in two record sets:

* SBOM vulnerability intelligence: matches on the components of uploaded SBOM documents;
* container vulnerability intelligence: matches on the components of each scanned image's generated SBOM.

Their totals are record counts per set. The combined record count is their sum, and the report states separately how
many distinct identifiers that is (overlap is computed, never assumed).

Rules, the same as `app/reports/context.py`:

* Read-only and project-scoped: every query names the project (RLS scopes the organisation underneath).
* Facts only: a missing CVSS score is "unscored" and its contextual risk "undetermined"; a component that could not be
  checked is "not assessed" or "not identifiable", never vulnerability-free. Nothing is invented or promoted.
* Report options: the category filter includes or excludes this whole module; the asset selection narrows SBOM
  documents (by their asset) and container images; the severity filter applies to vulnerability records by their CVSS
  band (unscored records only when every severity is selected). Everything excluded by an option is counted and stated.
* Untrusted text goes through `clean` (redaction, control characters, bounds); the template autoescapes everything.
* Bounded for safety, never silently: the limits are far above the validated data and every truncation is stated.
"""
from __future__ import annotations

import re
import uuid
from collections import Counter, defaultdict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, func, select, text
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.container import ContainerImage, ContainerImageScanResult, ContainerRegistry
from app.models.enums import AssetType, ScanModule, Severity
from app.models.finding import Finding
from app.models.project import Project
from app.models.sbom import SbomComponent, SbomDependency, SbomDocument
from app.models.sbom_finding_link import SbomFindingLink
from app.models.sbom_vex import VexDecision, VexDecisionEvent, VexDocument, VexStatement
from app.models.sbom_vulnerability import SbomVulnerabilityComponentResult as CR
from app.models.scan_job import ScanJob
from app.models.user import User

MAX_COMPONENTS = 3000
MAX_DEPENDENCIES = 1000
MAX_VULNERABILITIES = 2000       # per record set (uploaded SBOMs; each image)
MAX_COMPONENTS_PER_VULN = 12
MAX_VEX_STATEMENTS = 500
MAX_VEX_DECISIONS = 500
MAX_DECISION_EVENTS = 10
MAX_RECOMMENDATIONS = 60
MAX_IMAGES = 25
MAX_IMAGE_HISTORY = 20
SHORT = 200
LONG = 1000
DETAILS = 600

SEVERITY_BANDS = ("critical", "high", "medium", "low", "unscored")
BAND_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
              "unscored": "Undetermined (no CVSS score)"}
RISK_LEVELS = ("critical", "high", "medium", "low", "undetermined", "not_affected", "fixed")
RISK_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
              "undetermined": "Undetermined (no CVSS score)", "not_affected": "Not affected (VEX)", "fixed": "Fixed (VEX)"}
MATCH_LABEL = {"confirmed": "Confirmed", "probable": "Probable", "insufficient_information": "Insufficient information"}
RANK_MATCH = {0: "confirmed", 1: "probable", 2: "insufficient_information"}
VEX_STATUS_LABEL = {"not_affected": "Not affected", "affected": "Affected", "fixed": "Fixed",
                    "under_investigation": "Under investigation", "in_triage": "In triage"}

# Component coverage buckets, in display order. The four "not" states are distinct on purpose.
COVERAGE = (
    ("matched", "Vulnerabilities matched",
     "Identified; at least one advisory in the loaded catalogue applies, or may apply, to this version."),
    ("no_known_advisory", "Assessed: no vulnerability matched",
     "Identified; its ecosystem is loaded in the catalogue and no loaded advisory applies to this version. Valid only for "
     "the catalogue snapshot used."),
    ("ecosystem_not_loaded", "Not evaluated: no catalogue data for the ecosystem",
     "Identified, but no advisories for its ecosystem are loaded, so no catalogue match is available. Not evaluated, not "
     "proven safe."),
    ("unsupported", "Not evaluated: unsupported ecosystem or identifier",
     "The identifier names an ecosystem the matching engine does not support. Not evaluated, not proven safe."),
    ("unidentified", "Not identifiable: no package identifier",
     "The SBOM gives no purl or CPE (files, binaries, operating-system metadata), so the component cannot be matched."),
)
COVERAGE_LABEL = {k: label for k, label, _ in COVERAGE}
NOT_ASSESSED = ("ecosystem_not_loaded", "unsupported", "unidentified")


def _clean(value: Any, limit: int = SHORT) -> str | None:
    from app.reports.context import clean
    return clean(value, limit)


def _iso(dt: datetime | None) -> str | None:
    return dt.astimezone(UTC).isoformat() if dt else None


def _f(value: Any) -> float | None:
    return float(value) if value is not None else None


def _band(score: float | None) -> str:
    from app.modules.sbom_vulnerabilities.repository import severity_band
    return severity_band(score)


def _bytes(value: int | None) -> str | None:
    if value is None:
        return None
    from app.modules.container.service import _bytes as fmt
    return fmt(value)


_NUM = re.compile(r"(\d+)")


def version_key(value: str) -> tuple:
    """Natural ordering for display (7.4.3 before 7.15.1); not an ecosystem version comparison."""
    return tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in _NUM.split(value) if part)


def _coverage_key(cr: Any, loaded: set[str]) -> str:
    if (cr.confirmed_count or 0) + (cr.probable_count or 0) + (cr.insufficient_count or 0) > 0:
        return "matched"
    if cr.identification_status != "identified":
        return "unsupported" if cr.reason_code == "unsupported_ecosystem" else "unidentified"
    if cr.reason_code == "unsupported_ecosystem" or not cr.ecosystem:
        return "unsupported"
    return "no_known_advisory" if cr.ecosystem in loaded else "ecosystem_not_loaded"


def _loaded_ecosystems(db: Session, ecosystems: set[str]) -> set[str]:
    """Ecosystems with at least one OSV affected-package row in the catalogue (index lookup per ecosystem)."""
    out = set()
    for eco in sorted(ecosystems):
        if db.execute(text("SELECT EXISTS (SELECT 1 FROM vuln_affected_packages WHERE source = 'osv' AND ecosystem = :e)"),
                      {"e": eco}).scalar_one():
            out.add(eco)
    return out


def _counter_rows(counter: Counter, keys: tuple[str, ...], labels: dict[str, str]) -> list[dict[str, Any]]:
    top = max([counter.get(k, 0) for k in keys] + [1])
    return [{"key": k, "label": labels[k], "count": counter.get(k, 0), "pct": round(100 * counter.get(k, 0) / top)} for k in keys]


class _Options:
    """How the report options apply to the supply chain sections."""

    def __init__(self, req, selected_assets: list[Asset], all_assets: bool):
        self.selected_ids = {a.id for a in selected_assets}
        self.all_assets = all_assets
        self.bands = {s.value for s in req.severities if s is not Severity.INFORMATIONAL}
        self.all_severities = set(req.severities) == set(Severity)

    def document_included(self, doc: SbomDocument) -> bool:
        return self.all_assets or (doc.asset_id is not None and doc.asset_id in self.selected_ids)

    def band_included(self, band: str) -> bool:
        return self.all_severities if band == "unscored" else band in self.bands

    def describe(self) -> dict[str, Any]:
        return {"all_assets": self.all_assets, "all_severities": self.all_severities,
                "severities": [BAND_LABEL[b] for b in SEVERITY_BANDS if b in self.bands]}


# --------------------------------------------------------------------------------------------------------------------
def build(db: Session, project: Project, *, req, selected_assets: list[Asset], all_assets: bool,
          finding_refs: dict[uuid.UUID, str], now: datetime) -> dict[str, Any]:
    """The `supply_chain` context: SBOM documents, inventory, both vulnerability record sets, VEX and container images."""
    from app.modules.sbom_vulnerabilities import finding_link as fl
    from app.modules.sbom_vulnerabilities import prioritisation as prio
    from app.modules.sbom_vulnerabilities import repository as vrepo

    pid = project.id
    opts = _Options(req, selected_assets, all_assets)
    out: dict[str, Any] = {"options": opts.describe(),
                           "limits": {"components": MAX_COMPONENTS, "dependencies": MAX_DEPENDENCIES,
                                      "vulnerabilities": MAX_VULNERABILITIES, "components_per_vulnerability": MAX_COMPONENTS_PER_VULN,
                                      "vex_statements": MAX_VEX_STATEMENTS, "vex_decisions": MAX_VEX_DECISIONS}}

    # ---------------------------------------------------------------- SBOM documents
    docs = list(db.scalars(select(SbomDocument).where(SbomDocument.project_id == pid)
                           .order_by(SbomDocument.imported_at, SbomDocument.id)))
    image_doc_ids = set(db.scalars(select(ContainerImageScanResult.sbom_document_id).where(
        ContainerImageScanResult.project_id == pid, ContainerImageScanResult.sbom_document_id.is_not(None))))
    selected_images = [a for a in selected_assets if a.asset_type is AssetType.CONTAINER_IMAGE]
    selected_image_docs = set(db.scalars(select(ContainerImageScanResult.sbom_document_id).where(
        ContainerImageScanResult.project_id == pid, ContainerImageScanResult.sbom_document_id.is_not(None),
        ContainerImageScanResult.asset_id.in_([a.id for a in selected_images])))) if selected_images else set()

    def included(d: SbomDocument) -> bool:
        return (d.id in selected_image_docs) if d.id in image_doc_ids else opts.document_included(d)

    shown = [d for d in docs if included(d)]
    doc_name = {d.id: _clean(d.file_name) for d in docs}
    active = [d for d in shown if d.import_status == "completed" and d.archived_at is None]
    uploaded_ids = [d.id for d in active if d.id not in image_doc_ids]
    out["documents"] = [{
        "name": doc_name[d.id], "format": {"cyclonedx": "CycloneDX", "spdx": "SPDX"}.get(d.original_format or "", d.original_format),
        "spec": d.specification_version, "serialization": d.serialization, "status": d.import_status,
        "validation": d.validation_status, "errors": len(d.validation_errors or []), "warnings": len(d.validation_warnings or []),
        "components": d.component_count, "dependencies": d.dependency_count, "imported_at": _iso(d.imported_at),
        "archived": d.archived_at is not None, "sha256": d.document_sha256,
        "origin": "Container image scan (Syft)" if d.id in image_doc_ids else "Uploaded"} for d in shown]
    out["document_counts"] = {"total": len(shown), "active": len(active), "uploaded_active": len(uploaded_ids),
                              "image_active": len(active) - len(uploaded_ids),
                              "failed": sum(1 for d in shown if d.import_status == "failed"),
                              "archived": sum(1 for d in shown if d.archived_at is not None),
                              "excluded_by_assets": len(docs) - len(shown)}

    # ---------------------------------------------------------------- analysis
    analysis = vrepo.latest_analysis(db, pid, completed=True)
    latest_any = vrepo.latest_analysis(db, pid)
    latest_import = max((d.imported_at for d in active), default=None)
    out["analysis"] = None if analysis is None else {
        "completed_at": _iso(analysis.completed_at), "catalogue_snapshot_at": _iso(analysis.catalogue_snapshot_at),
        "catalogue_records": analysis.catalogue_record_count, "documents": analysis.active_document_count,
        "components": analysis.component_count, "identified": analysis.identified_component_count,
        "unidentified": analysis.unidentified_component_count,
        "stale": bool(latest_import and analysis.latest_document_imported_at and latest_import > analysis.latest_document_imported_at),
    }
    out["analysis_pending"] = latest_any is not None and latest_any.status != "completed"

    # ---------------------------------------------------------------- inventory and coverage
    cr_by_key: dict[str, Any] = {}
    loaded: set[str] = set()
    if analysis is not None:
        for cr in db.scalars(select(CR).where(CR.analysis_id == analysis.id, CR.project_id == pid)):
            cr_by_key[cr.identity_key] = cr
        loaded = _loaded_ecosystems(db, {c.ecosystem for c in cr_by_key.values() if c.ecosystem})
    active_ids = [d.id for d in active]
    comp_total = 0
    components: list[dict[str, Any]] = []
    coverage: Counter = Counter()
    eco_rows: dict[str, Counter] = defaultdict(Counter)
    not_assessed_by: dict[tuple[str, str], int] = Counter()
    if active_ids:
        comp_total = int(db.execute(select(func.count()).select_from(SbomComponent).where(
            SbomComponent.project_id == pid, SbomComponent.sbom_document_id.in_(active_ids))).scalar_one())
        rows = db.execute(select(SbomComponent.sbom_document_id, SbomComponent.identity_key, SbomComponent.name,
                                 SbomComponent.version, SbomComponent.group_name, SbomComponent.purl,
                                 SbomComponent.component_type)
                          .where(SbomComponent.project_id == pid, SbomComponent.sbom_document_id.in_(active_ids))
                          .order_by(SbomComponent.sbom_document_id, SbomComponent.ordinal)).all()
        seen: set[str] = set()
        for r in rows:
            cr = cr_by_key.get(r.identity_key)
            key = _coverage_key(cr, loaded) if cr is not None else None
            if key and r.identity_key not in seen:               # project coverage counts each identity once
                seen.add(r.identity_key)
                coverage[key] += 1
                eco = cr.ecosystem or ("(no identifier)" if key == "unidentified" else "(unsupported)")
                eco_rows[eco][key] += 1
                if key in NOT_ASSESSED:
                    not_assessed_by[(key, eco)] += 1
            if len(components) < MAX_COMPONENTS:
                name = f"{r.group_name}/{r.name}" if r.group_name and not (r.purl or "").startswith("pkg:") else r.name
                components.append({"document": doc_name.get(r.sbom_document_id), "name": _clean(name, 300),
                                   "version": _clean(r.version), "purl": _clean(r.purl, 400), "type": r.component_type,
                                   "ecosystem": cr.ecosystem if cr is not None else None, "coverage_key": key or "not_analysed",
                                   "coverage": COVERAGE_LABEL.get(key, "Not analysed") if key else "Not analysed (no completed analysis)"})
    out["components"] = components
    out["components_total"] = comp_total
    out["components_truncated"] = comp_total > len(components)
    out["coverage"] = [{"key": k, "label": label, "explanation": expl, "count": coverage.get(k, 0)} for k, label, expl in COVERAGE]
    out["coverage_identities"] = sum(coverage.values())
    out["not_assessed_total"] = sum(coverage.get(k, 0) for k in NOT_ASSESSED)
    out["ecosystems"] = sorted(({"ecosystem": eco, "total": sum(c.values()), "matched": c.get("matched", 0),
                                 "assessed": eco in loaded,
                                 "status": ("Assessed" if eco in loaded else
                                            "Not evaluated: no catalogue data" if not eco.startswith("(") else
                                            "Not identifiable" if eco == "(no identifier)" else "Not evaluated: unsupported")}
                                for eco, c in eco_rows.items()), key=lambda e: (-e["total"], e["ecosystem"]))

    # ---------------------------------------------------------------- dependency relationships
    dep_total = 0
    deps: list[dict[str, Any]] = []
    if active_ids:
        dep_total = int(db.execute(select(func.count()).select_from(SbomDependency).where(
            SbomDependency.project_id == pid, SbomDependency.sbom_document_id.in_(active_ids))).scalar_one())
        src, tgt = SbomComponent.__table__.alias("src"), SbomComponent.__table__.alias("tgt")
        for r in db.execute(select(SbomDependency.sbom_document_id, SbomDependency.source_reference, SbomDependency.target_reference,
                                   SbomDependency.relationship_type, SbomDependency.resolution_status,
                                   src.c.name.label("sn"), src.c.version.label("sv"), tgt.c.name.label("tn"), tgt.c.version.label("tv"))
                            .outerjoin(src, and_(src.c.id == SbomDependency.source_component_id, src.c.project_id == pid))
                            .outerjoin(tgt, and_(tgt.c.id == SbomDependency.target_component_id, tgt.c.project_id == pid))
                            .where(SbomDependency.project_id == pid, SbomDependency.sbom_document_id.in_(active_ids))
                            .order_by(SbomDependency.sbom_document_id, SbomDependency.source_reference, SbomDependency.target_reference)
                            .limit(MAX_DEPENDENCIES)).all():
            deps.append({"document": doc_name.get(r.sbom_document_id),
                         "source": _clean(f"{r.sn} {r.sv or ''}".strip() if r.sn else r.source_reference, 300),
                         "target": _clean(f"{r.tn} {r.tv or ''}".strip() if r.tn else r.target_reference, 300),
                         "type": r.relationship_type.replace("_", " ").lower(), "resolution": r.resolution_status})
    out["dependencies"], out["dependencies_total"] = deps, dep_total
    out["dependencies_truncated"] = dep_total > len(deps)

    # ---------------------------------------------------------------- vulnerability intelligence
    vex = fl.vex_enabled()
    out["vex_enabled"] = vex
    kev_ok, epss_ok = prio.exploit_data_available(db)
    out["exploit_data"] = {"kev": kev_ok, "epss": epss_ok}
    promoted = _promoted(db, pid, finding_refs)
    out["promoted"] = promoted
    decisions = _decisions_by_vulnerability(db, pid)

    out["sbom_set"] = (_record_set(db, pid, analysis, vex, opts, uploaded_ids, promoted, decisions, cr_by_key, loaded)
                       if analysis is not None else None)
    out["containers"] = _containers(db, project, selected_images, analysis, vex, opts, promoted, decisions, cr_by_key, loaded)

    # combined: record count across the sets, and the distinct identifiers they contain (overlap computed, not assumed)
    sets = ([out["sbom_set"]] if out["sbom_set"] else []) + [i["set"] for i in out["containers"]["images"] if i["set"]]
    records = sum(s["total"] for s in sets)
    distinct_ids = set()
    for s in sets:
        distinct_ids.update(s["all_ids"])
    out["combined"] = {"records": records, "distinct": len(distinct_ids), "overlap": records - len(distinct_ids),
                       "sbom": out["sbom_set"]["total"] if out["sbom_set"] else 0,
                       "container": sum(i["set"]["total"] for i in out["containers"]["images"] if i["set"]),
                       "included": sum(len(s["rows"]) for s in sets),
                       "affected_components": len({k for s in sets for k in s["affected_keys"]}),
                       "kev": len({r["id"] for s in sets for r in s["all_rows"] if r["kev"]})}
    for s in sets:                               # internal working data, not for the template
        s.pop("all_ids", None)

    out["recommendations"] = _recommendations(sets)
    out["unassessed_recommendations"] = _unassessed_recommendations(not_assessed_by)
    for s in sets:
        s.pop("all_rows", None)
        s.pop("affected_keys", None)

    # ---------------------------------------------------------------- VEX
    out["vex"] = _vex(db, pid, analysis, vex)
    return out


# --------------------------------------------------------------------------------------------------------------------
def _pairs(db: Session, pid: uuid.UUID, analysis, doc_ids: list[uuid.UUID]) -> dict[str, list[dict[str, Any]]]:
    """Every (vulnerability, component) match of the analysis on the components of these documents, with the matching
    advisory record (source, id, summary, details) and the advisory's fixed versions."""
    if not doc_ids:
        return {}
    rows = db.execute(text("""
        SELECT mm.canonical_id, mm.identity_key, mm.match_class, mm.source, mm.source_id, mm.fixed_versions,
               cr.ecosystem, cr.package_name, cr.evaluated_version, cr.purl, r.summary, r.details
        FROM sbom_component_vulnerability_matches mm
        JOIN sbom_vulnerability_component_results cr ON cr.analysis_id = mm.analysis_id AND cr.identity_key = mm.identity_key
        JOIN vuln_source_records r ON r.id = mm.source_record_id
        WHERE mm.project_id = :p AND mm.analysis_id = CAST(:aid AS uuid)
          AND mm.identity_key IN (SELECT c.identity_key FROM sbom_components c
                                  WHERE c.project_id = :p AND c.sbom_document_id = ANY(CAST(:docs AS uuid[])))
        ORDER BY mm.canonical_id, cr.package_name, cr.evaluated_version, mm.source, mm.source_id"""),
        {"p": pid, "aid": str(analysis.id), "docs": [str(d) for d in doc_ids]}).mappings().all()
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        out[r["canonical_id"]].append(dict(r))
    return out


def _record_set(db: Session, pid: uuid.UUID, analysis, vex: bool, opts: _Options, doc_ids: list[uuid.UUID],
                promoted: list[dict[str, Any]], decisions: dict[str, list[dict[str, Any]]], cr_by_key: dict[str, Any],
                loaded: set[str], *, asset_id: uuid.UUID | None = None, image_name: str | None = None) -> dict[str, Any] | None:
    """One vulnerability record set: one row per vulnerability identifier (never duplicated by its sources or
    components), each with its component associations, sources, fixed versions, VEX and analyst decisions."""
    from app.modules.sbom_vulnerabilities import prioritisation as prio
    if not doc_ids:
        return {"total": 0, "rows": [], "all_rows": [], "all_ids": set(), "affected_keys": set(), "excluded_by_severity": 0,
                "truncated": False, "counts": _set_counts([], set()), "documents": 0}
    raw, total = prio.list_vulnerabilities(db, analysis, vex=vex, sort="risk", limit=MAX_VULNERABILITIES, offset=0,
                                           document_ids=doc_ids)
    pairs = _pairs(db, pid, analysis, doc_ids)
    refs = defaultdict(list)
    for p in promoted:
        if asset_id is None or p["asset_id"] == asset_id:
            refs[p["canonical_id"]].append(p["ref"] or "not in this report")
    rows = []
    for r in raw:
        row = _vuln_row(r, vex)
        comp: dict[str, dict[str, Any]] = {}
        sources, fixed = set(), set()
        details = None
        for m in pairs.get(row["id"], []):
            c = comp.setdefault(m["identity_key"], {"package": _clean(m["package_name"], 300), "version": _clean(m["evaluated_version"]),
                                                    "ecosystem": m["ecosystem"], "purl": _clean(m["purl"], 400),
                                                    "match": MATCH_LABEL.get(m["match_class"], m["match_class"]), "fixed": set()})
            c["fixed"].update(str(x) for x in (m["fixed_versions"] or []))
            fixed.update(str(x) for x in (m["fixed_versions"] or []))
            sources.add(f"{m['source'].upper()} {m['source_id']}")
            if details is None and m["details"]:
                details = m["details"]
        comps = [{**c, "fixed": sorted(c["fixed"], key=version_key)} for c in comp.values()]
        row.update(components_list=comps[:MAX_COMPONENTS_PER_VULN], components_more=max(0, len(comps) - MAX_COMPONENTS_PER_VULN),
                   affected_keys=set(comp), advisories=sorted(sources), fixed=sorted(fixed, key=version_key),
                   details=_clean(details, DETAILS), findings=refs.get(row["id"], []),
                   decisions=[d for d in decisions.get(row["id"], []) if d["identity_key"] in comp], image=image_name)
        rows.append(row)
    shown = [r for r in rows if opts.band_included(r["severity"])]
    affected = set().union(*[r["affected_keys"] for r in rows]) if rows else set()
    for r in rows:
        r.pop("affected_keys")
    return {"total": int(total), "rows": shown, "all_rows": rows, "all_ids": {r["id"] for r in rows}, "affected_keys": affected,
            "excluded_by_severity": len(rows) - len(shown), "truncated": int(total) > len(rows),
            "counts": _set_counts(rows, affected), "documents": len(doc_ids)}


def _set_counts(rows: list[dict[str, Any]], affected: set[str]) -> dict[str, Any]:
    match = Counter(r["match_key"] for r in rows)
    bands = Counter(r["severity"] for r in rows)
    risk = Counter(r["risk_level"] for r in rows)
    return {"total": len(rows), "confirmed": match.get("confirmed", 0), "probable": match.get("probable", 0),
            "insufficient": match.get("insufficient_information", 0), "affected_components": len(affected),
            "kev": sum(1 for r in rows if r["kev"]), "undetermined_risk": risk.get("undetermined", 0),
            "with_findings": sum(1 for r in rows if r.get("findings")),
            "severity_rows": _counter_rows(bands, SEVERITY_BANDS, BAND_LABEL),
            "risk_rows": _counter_rows(risk, RISK_LEVELS, RISK_LABEL)}


def _vuln_row(r: dict[str, Any], vex: bool) -> dict[str, Any]:
    score = _f(r.get("severity_score"))
    level = r.get("risk_level")
    effective = None
    if vex:
        effective = ("none" if r["decided"] == 0 else
                     r["one_effective"] if r["n_effective"] == 1 and r["decided"] == r["component_count"] else "mixed")
    match_key = RANK_MATCH[r["best_rank"]]
    return {"id": r["canonical_id"], "summary": _clean(r.get("summary"), 300), "match_key": match_key,
            "match": MATCH_LABEL[match_key], "components": r["component_count"],
            "score": score, "score_origin": r.get("severity_origin"), "severity": _band(score),
            "risk_level": level, "risk_label": RISK_LABEL.get(level, level), "risk_score": r.get("risk_score"),
            "provisional": r.get("risk_score") is None and level not in ("not_affected", "fixed", "undetermined"),
            "kev": bool(r.get("kev")), "epss": _f(r.get("epss")),
            "vex": None if effective in (None, "none") else VEX_STATUS_LABEL.get(effective, effective),
            "stale": bool(r.get("stale"))}


def _recommendations(sets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One recommendation per affected package version, across both record sets (so a package in an uploaded SBOM and
    an image is one row naming both), ordered by contextual risk. Fixed versions are quoted from the advisories in
    natural order; no target version is chosen. Records closed by a VEX status are omitted."""
    order = {lvl: i for i, lvl in enumerate(RISK_LEVELS)}
    groups: dict[tuple, dict[str, Any]] = {}
    for s in sets:
        for v in s["all_rows"]:
            if v["risk_level"] in ("not_affected", "fixed"):
                continue
            for c in v["components_list"]:
                key = (c["ecosystem"], c["package"], c["version"])
                g = groups.setdefault(key, {"ecosystem": c["ecosystem"], "package": c["package"], "version": c["version"],
                                            "ids": set(), "fixed": set(), "worst": None, "findings": set(), "where": set()})
                g["ids"].add(v["id"])
                g["fixed"].update(c["fixed"])
                g["findings"].update(f for f in v["findings"] if f != "not in this report")
                g["where"].add(v["image"] or "Uploaded SBOM")
                if g["worst"] is None or order.get(v["risk_level"], 99) < order.get(g["worst"], 99):
                    g["worst"] = v["risk_level"]
    out = []
    for g in groups.values():
        fixed = sorted(g["fixed"], key=version_key)
        priority = ("Priority 1" if g["worst"] in ("critical", "high") else "Priority 2" if g["worst"] == "medium" else "Priority 3")
        out.append({"ecosystem": g["ecosystem"], "package": g["package"], "version": g["version"],
                    "vulnerabilities": sorted(g["ids"]), "count": len(g["ids"]), "priority": priority,
                    "worst": RISK_LABEL.get(g["worst"], "Not ranked"), "worst_key": g["worst"], "where": sorted(g["where"]),
                    "fixed": fixed,
                    "action": ("Upgrade to a version that contains the fixes and re-run the analysis." if fixed else
                               "No fixed version is published in the advisories: apply vendor guidance, replace or isolate the "
                               "component, or record an analyst VEX decision with evidence."),
                    "findings": sorted(g["findings"])})
    out.sort(key=lambda g: (order.get(g["worst_key"], 99), -g["count"], g["package"] or ""))
    return out[:MAX_RECOMMENDATIONS]


def _unassessed_recommendations(not_assessed_by: Counter) -> list[dict[str, Any]]:
    text_by = {
        "ecosystem_not_loaded": "Import the advisory feed for this ecosystem (for example the OSV {eco} feed) through the audited "
                                "catalogue command, then re-run the analysis.",
        "unsupported": "Assess these components manually or with a tool that supports their ecosystem; they were not evaluated.",
        "unidentified": "Regenerate the SBOM with package identifiers (purl or CPE) where possible, or review these files and "
                        "binaries manually; they cannot be matched.",
    }
    rows = []
    for (key, eco), n in sorted(not_assessed_by.items(), key=lambda kv: (-kv[1], kv[0])):
        rows.append({"reason": COVERAGE_LABEL[key], "ecosystem": eco, "count": n, "action": text_by[key].format(eco=eco)})
    return rows


def _promoted(db: Session, pid: uuid.UUID, finding_refs: dict[uuid.UUID, str]) -> list[dict[str, Any]]:
    from app.reports.context import severity_meta, status_label
    rows = db.execute(select(SbomFindingLink, Finding.title, Finding.severity, Finding.status, Asset.name, Asset.asset_type)
                      .join(Finding, and_(Finding.id == SbomFindingLink.finding_id, Finding.project_id == pid))
                      .join(Asset, and_(Asset.id == SbomFindingLink.asset_id, Asset.project_id == pid))
                      .where(SbomFindingLink.project_id == pid)
                      .order_by(SbomFindingLink.canonical_id, SbomFindingLink.created_at)).all()
    out = []
    for link, title, severity, status, asset_name, asset_type in rows:
        out.append({"ref": finding_refs.get(link.finding_id), "finding_id": link.finding_id,
                    "canonical_id": link.canonical_id, "title": _clean(title, 300), "severity": severity_meta(severity),
                    "status": status_label(status), "asset": _clean(asset_name), "asset_type": asset_type.value.replace("_", " "),
                    "link_kind": link.link_kind, "match_class": MATCH_LABEL.get(link.match_class or "", link.match_class),
                    "component_version": _clean(link.component_version), "purl": _clean(link.purl, 400),
                    "linked_at": _iso(link.created_at), "document_id": link.sbom_document_id, "asset_id": link.asset_id})
    return out


def _decisions_by_vulnerability(db: Session, pid: uuid.UUID) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in db.scalars(select(VexDecision).where(VexDecision.project_id == pid).limit(MAX_VEX_DECISIONS)):
        out[d.canonical_id].append({"identity_key": d.identity_key, "status": VEX_STATUS_LABEL.get(d.status, d.status),
                                    "justification": _clean(d.justification, 60), "state": d.state.replace("_", " "),
                                    "at": _iso(d.updated_at)})
    return out


def _vex(db: Session, pid: uuid.UUID, analysis, enabled: bool) -> dict[str, Any]:
    from app.modules.sbom_vex import repository as xrepo
    docs = list(db.scalars(select(VexDocument).where(VexDocument.project_id == pid)
                           .order_by(VexDocument.created_at, VexDocument.id)))
    doc_by_id = {d.id: d for d in docs}
    documents = [{"name": _clean(d.file_name), "format": {"openvex": "OpenVEX", "cyclonedx": "CycloneDX VEX", "csaf": "CSAF VEX"}.get(
                      d.format or "", d.format), "spec": d.spec_version, "status": d.import_status, "lifecycle": d.lifecycle_status,
                  "author": _clean(d.author), "role": _clean(d.author_role), "publisher": _clean(d.publisher),
                  "provenance": d.provenance, "issued_at": _iso(d.issued_at), "statements": d.statement_count,
                  "error": _clean(d.error_code, 60), "imported_at": _iso(d.created_at)} for d in docs]
    st_total = int(db.execute(select(func.count()).select_from(VexStatement).where(VexStatement.project_id == pid)).scalar_one())
    statements = []
    st_rows = list(db.scalars(select(VexStatement).where(VexStatement.project_id == pid)
                              .order_by(VexStatement.canonical_id, VexStatement.document_id, VexStatement.ordinal)
                              .limit(MAX_VEX_STATEMENTS)))
    comps = xrepo.statement_components(db, pid, [s.id for s in st_rows])
    for s in st_rows:
        d = doc_by_id.get(s.document_id)
        statements.append({
            "vulnerability": _clean(s.vulnerability_id, 100), "canonical_id": _clean(s.canonical_id, 100),
            "product": _clean(s.product_purl or s.product_cpe or s.product_ref, 400),
            "status": VEX_STATUS_LABEL.get(s.status, s.status), "justification": _clean(s.justification, 60),
            "impact": _clean(s.impact_statement, LONG), "action": _clean(s.action_statement, LONG),
            "timestamp": _iso(s.statement_timestamp),
            "document": _clean(d.file_name) if d else None, "author": _clean(d.author) if d else None,
            "provenance": d.provenance if d else None, "lifecycle": d.lifecycle_status if d else None,
            "correlation": s.correlation_status.replace("_", " "), "correlation_reason": _clean(s.correlation_reason, 60),
            "components": [_clean(f"{c.get('name') or c['identity_key'][:12]} {c.get('version') or ''}".strip(), 200)
                           for c in comps.get(s.id, [])][:10]})
    dec_total = int(db.execute(select(func.count()).select_from(VexDecision).where(VexDecision.project_id == pid)).scalar_one())
    dec_rows = db.execute(select(VexDecision, User.full_name).outerjoin(User, User.id == VexDecision.decided_by_id)
                          .where(VexDecision.project_id == pid)
                          .order_by(VexDecision.canonical_id, VexDecision.identity_key).limit(MAX_VEX_DECISIONS)).all()
    names = xrepo.component_names(db, pid, {d.identity_key for d, _ in dec_rows})
    history: dict[uuid.UUID, list[dict[str, Any]]] = defaultdict(list)
    ids = [d.id for d, _ in dec_rows]
    if ids:
        for ev, actor in db.execute(select(VexDecisionEvent, User.full_name).outerjoin(User, User.id == VexDecisionEvent.actor_id)
                                    .where(VexDecisionEvent.project_id == pid, VexDecisionEvent.decision_id.in_(ids))
                                    .order_by(VexDecisionEvent.decision_id, VexDecisionEvent.version, VexDecisionEvent.created_at)).all():
            history[ev.decision_id].append({"version": ev.version, "action": ev.action, "status": VEX_STATUS_LABEL.get(ev.status, ev.status),
                                            "justification": _clean(ev.justification, 60), "state": ev.state.replace("_", " "),
                                            "at": _iso(ev.created_at),
                                            "by": _clean(actor) if actor else ("Former user" if ev.actor_id else "System")})
    pair_state: dict[tuple[str, str], dict[str, Any]] = {}
    if analysis is not None and enabled and dec_rows:
        try:
            pair_state = xrepo.pair_summaries(db, pid, analysis, canonical_ids=sorted({d.canonical_id for d, _ in dec_rows}))
        except Exception:                                   # status is optional context; never break the report
            pair_state = {}
    decisions = []
    for d, decider in dec_rows:
        n = names.get(d.identity_key, {})
        ps = pair_state.get((d.canonical_id, d.identity_key))
        decisions.append({
            "canonical_id": _clean(d.canonical_id, 100),
            "component": _clean(f"{n.get('name') or 'Component no longer in the inventory'} {n.get('version') or ''}".strip(), 300),
            "status": VEX_STATUS_LABEL.get(d.status, d.status), "justification": _clean(d.justification, 60),
            "state": d.state.replace("_", " "), "comment": _clean(d.comment, LONG), "remediation": _clean(d.remediation, LONG),
            "by": _clean(decider) if decider else ("Former user" if d.decided_by_id else "Not recorded"),
            "created_at": _iso(d.created_at), "at": _iso(d.updated_at), "version": d.version,
            "history": history.get(d.id, [])[-MAX_DECISION_EVENTS:], "events": len(history.get(d.id, [])),
            "statement_verdict": d.statement_verdict, "evidence_refs": len(d.evidence_refs or []),
            "stale": (bool(ps.get("stale")) if ps is not None else None),
            "in_analysis": ps is not None,
            "review_state": (ps.get("review_state") or "").replace("_", " ") if ps is not None else None})
    review = None
    if analysis is not None and enabled:
        counts = xrepo.pair_counts(db, pid, analysis)
        review = {"pairs": counts.get("pairs", 0), "decided": counts.get("decided", 0),
                  "with_statements": counts.get("with_statements", 0), "conflicts": counts.get("conflicts", 0),
                  "review_required": counts.get("review_required", 0), "awaiting_review": counts.get("awaiting_review", 0),
                  "unreviewed": counts.get("unreviewed_matches", 0)}
    return {"enabled": enabled, "documents": documents, "document_counts": xrepo.document_counts(db, pid),
            "statements": statements, "statement_total": st_total, "statements_truncated": st_total > len(statements),
            "decisions": decisions, "decision_total": dec_total, "decisions_truncated": dec_total > len(decisions),
            "review": review}


def _containers(db: Session, project: Project, images: list[Asset], analysis, vex: bool, opts: _Options,
                promoted: list[dict[str, Any]], decisions: dict[str, list[dict[str, Any]]], cr_by_key: dict[str, Any],
                loaded: set[str]) -> dict[str, Any]:
    pid = project.id
    out_images = []
    for asset in images[:MAX_IMAGES]:
        results = list(db.scalars(select(ContainerImageScanResult).where(
            ContainerImageScanResult.project_id == pid, ContainerImageScanResult.asset_id == asset.id)
            .order_by(ContainerImageScanResult.created_at.desc(), ContainerImageScanResult.id.desc()).limit(MAX_IMAGE_HISTORY)))
        jobs = list(db.scalars(select(ScanJob).where(ScanJob.project_id == pid, ScanJob.asset_id == asset.id,
                                                     ScanJob.module == ScanModule.CONTAINER)
                               .order_by(ScanJob.queued_at.desc(), ScanJob.id.desc()).limit(MAX_IMAGE_HISTORY)))
        image = db.execute(select(ContainerImage).where(ContainerImage.project_id == pid, ContainerImage.asset_id == asset.id)
                           .order_by(ContainerImage.last_seen_at.desc()).limit(1)).scalar_one_or_none()
        latest = next((r for r in results if r.import_status == "imported"), results[0] if results else None)
        registry = None
        host = latest.registry_host if latest else (image.registry_host if image else None)
        if host:
            reg = db.execute(select(ContainerRegistry).where(ContainerRegistry.organization_id == project.organization_id,
                                                              ContainerRegistry.host == host).limit(1)).scalar_one_or_none()
            # auth_mode only: the credential reference is never read into the report
            registry = {"host": _clean(host), "name": _clean(reg.name) if reg else None,
                        "auth_mode": reg.auth_mode if reg else None, "enabled": reg.is_enabled if reg else None}
        doc_id = latest.sbom_document_id if latest and latest.import_status == "imported" else None
        cov: Counter = Counter()
        ecos: Counter = Counter()
        comp_count = 0
        if doc_id is not None:
            for key, in db.execute(select(SbomComponent.identity_key).where(SbomComponent.project_id == pid,
                                                                           SbomComponent.sbom_document_id == doc_id)).all():
                comp_count += 1
                cr = cr_by_key.get(key)
                if cr is not None:
                    cov[_coverage_key(cr, loaded)] += 1
                    ecos[cr.ecosystem or "(no identifier)"] += 1
        os_name = next((e.split(":")[0] + " " + e.split(":")[1].lstrip("v") for e in ecos
                        if ":" in e and e.split(":")[0] in ("Alpine", "Debian", "Ubuntu", "Rocky Linux", "AlmaLinux")), None)
        name = _clean(asset.name)
        vset = (_record_set(db, pid, analysis, vex, opts, [doc_id], promoted, decisions, cr_by_key, loaded,
                            asset_id=asset.id, image_name=name)
                if analysis is not None and doc_id is not None else None)
        job_rows = [{"queued_at": _iso(j.queued_at), "started_at": _iso(j.started_at), "finished_at": _iso(j.finished_at),
                     "status": j.status.value, "scanner": j.scanner, "error": _clean(j.error_message, 300)} for j in jobs]
        out_images.append({
            "name": name, "reference": _clean(asset.target, 500), "registry": registry,
            "repository": _clean(latest.repository if latest else (image.repository if image else None)),
            "tag": _clean(latest.tag if latest else (image.tag if image else None)),
            "pinned_digest": latest.requested_digest if latest else None,
            "resolved_digest": latest.resolved_digest if latest else (image.digest if image else None),
            "index_digest": latest.index_digest if latest else None,
            "manifest_digest": latest.manifest_digest if latest else None,
            "config_digest": latest.config_digest if latest else None,
            "media_type": latest.manifest_media_type if latest else None,
            "platform": latest.platform if latest else (image.platform if image else None),
            "os": os_name,
            "layers": latest.layer_count if latest else None,
            "compressed": _bytes(latest.compressed_bytes) if latest else None,
            "uncompressed": _bytes(latest.uncompressed_bytes) if latest else None,
            "scanner": latest.scanner if latest else None, "scanner_version": latest.scanner_version if latest else None,
            "sbom_format": latest.sbom_format if latest else None, "sbom_sha256": latest.sbom_sha256 if latest else None,
            "sbom_size": latest.sbom_size if latest else None, "import_status": latest.import_status if latest else None,
            "imported_at": _iso(latest.imported_at) if latest else None,
            "scanned_at": _iso(latest.created_at) if latest else None,
            "criticality": asset.criticality, "exposure": asset.exposure,
            "component_count": comp_count,
            "coverage": [{"key": k, "label": label, "count": cov.get(k, 0)} for k, label, _ in COVERAGE],
            "ecosystems": sorted(({"ecosystem": e, "count": n, "assessed": e in loaded} for e, n in ecos.items()),
                                 key=lambda e: (-e["count"], e["ecosystem"])),
            "set": vset,
            "promoted": [p for p in promoted if p["asset_id"] == asset.id],
            "history": [{"at": _iso(r.created_at), "digest": r.resolved_digest, "platform": r.platform,
                         "import_status": r.import_status, "error": _clean(r.import_error_code, 60)} for r in results],
            "jobs": job_rows,
            "jobs_completed": sum(1 for j in jobs if j.status.value == "completed"),
            "jobs_failed": sum(1 for j in jobs if j.status.value in ("failed", "cancelled")),
            "state": ("Scanned and analysed" if doc_id is not None and analysis is not None else
                      "Scanned; SBOM imported, analysis pending" if doc_id is not None else
                      "Scan attempted; no completed scan" if jobs else "Not scanned"),
        })
    return {"images": out_images, "image_total": len(images), "images_truncated": len(images) > MAX_IMAGES}


def _latest_image_document(db: Session, pid: uuid.UUID, asset_id: uuid.UUID) -> uuid.UUID | None:
    return db.execute(select(ContainerImageScanResult.sbom_document_id).where(
        ContainerImageScanResult.project_id == pid, ContainerImageScanResult.asset_id == asset_id,
        ContainerImageScanResult.import_status == "imported", ContainerImageScanResult.sbom_document_id.is_not(None))
        .order_by(ContainerImageScanResult.created_at.desc(), ContainerImageScanResult.id.desc()).limit(1)).scalar_one_or_none()


# --------------------------------------------------------------------------------------------------------------------
def preview_counts(db: Session, project: Project, *, req, selected_assets: list[Asset], all_assets: bool) -> dict[str, Any]:
    """Informational totals for the report preview (counts only, same scope rules as `build`)."""
    from app.modules.sbom_vulnerabilities import finding_link as fl
    from app.modules.sbom_vulnerabilities import prioritisation as prio
    from app.modules.sbom_vulnerabilities import repository as vrepo
    pid = project.id
    opts = _Options(req, selected_assets, all_assets)
    images = [a for a in selected_assets if a.asset_type is AssetType.CONTAINER_IMAGE]
    image_docs = set(db.scalars(select(ContainerImageScanResult.sbom_document_id).where(
        ContainerImageScanResult.project_id == pid, ContainerImageScanResult.sbom_document_id.is_not(None))))
    docs = list(db.scalars(select(SbomDocument).where(SbomDocument.project_id == pid, SbomDocument.import_status == "completed",
                                                      SbomDocument.archived_at.is_(None))))
    uploaded = [d.id for d in docs if d.id not in image_docs and opts.document_included(d)]
    # the same document per image as the report: the latest imported scan result's SBOM
    image_doc_ids = [doc for doc in (_latest_image_document(db, pid, a.id) for a in images[:MAX_IMAGES]) if doc is not None]
    components = int(db.execute(select(func.count()).select_from(SbomComponent).where(
        SbomComponent.project_id == pid, SbomComponent.sbom_document_id.in_(uploaded + image_doc_ids))).scalar_one()) if (uploaded or image_doc_ids) else 0
    analysis = vrepo.latest_analysis(db, pid, completed=True)
    sbom_total = container_total = 0
    if analysis is not None:
        vex = fl.vex_enabled()
        if uploaded:
            sbom_total = prio.list_vulnerabilities(db, analysis, vex=vex, limit=1, offset=0, document_ids=uploaded)[1]
        for doc in image_doc_ids:
            container_total += prio.list_vulnerabilities(db, analysis, vex=vex, limit=1, offset=0, document_id=doc)[1]
    return {"sbom_documents": len(uploaded) + len(image_doc_ids), "container_images": len(images), "components": components,
            "sbom_vulnerability_matches": int(sbom_total), "container_vulnerability_matches": int(container_total),
            "analysis_available": analysis is not None,
            "severity_filter_applies": not opts.all_severities}
