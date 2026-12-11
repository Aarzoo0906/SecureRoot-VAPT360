"""Prioritised vulnerability list: contextual risk, exploitation, VEX status and linked findings, in SQL
(Phase 2 completion, workstreams A, B and D).

One statement evaluates, for every (vulnerability, component) pair of the project's latest completed analysis:
  * severity: highest source-supplied CVSS base score, else highest calculated score (vuln_severities)
  * exploitation: CISA KEV listing (not removed) / highest EPSS of the vulnerability's CVE ids
  * context: worst known criticality / exposure of the assets linked to the SBOM documents holding the component,
    and whether any of them is unknown
  * VEX (only while the VEX module is enabled): the M1/M2 pair summary (sbom_vex.repository._SUMMARY_SQL) -
    effective status (ANALYST decisions only), review state, conflict
  * the contextual risk of risk.assess(), mirrored exactly (numeric arithmetic, same constants, same levels)
and then aggregates per vulnerability (the riskiest pair represents it). Filtering, counting, sorting and paging
all happen in PostgreSQL; the API never loads the project's pairs into memory. Every user value is a bound
parameter; the SQL text only varies by fixed, internal fragments.

tests/test_phase2_completion_database.py (test_sql_risk_agrees_with_the_python_model_pair_by_pair) proves the SQL ranking
agrees with risk.assess() pair by pair.
"""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.modules.sbom_vulnerabilities import risk as R

LIKE_ESCAPE = "\\"
CVE_RE = "^CVE-[0-9]{4}-[0-9]{4,}$"
SORTS = ("risk", "severity", "exploited", "match", "components", "criticality", "id")
RISK_LEVELS = R.LEVELS
EXPLOIT_FILTERS = ("kev", "epss", "any", "none")
VEX_FILTERS = ("affected", "not_affected", "fixed", "under_investigation", "no_decision", "stale", "conflicting",
               "awaiting_review", "reopened")
SEVERITY_BANDS = {"critical": (9.0, None), "high": (7.0, 9.0), "medium": (4.0, 7.0), "low": (0.0, 4.0)}


def _factor_sql(rank_col: str, unknown_col: str, table: dict[str, Any], order: list[str]) -> str:
    """CASE turning the worst known rank into its multiplier; unknown -> greatest(1.00, worst known)."""
    known = "CASE " + " ".join(f"WHEN {rank_col} = {len(order) - i} THEN {table[v]}" for i, v in enumerate(order)) + " END"
    return f"(CASE WHEN NOT {unknown_col} THEN {known} ELSE greatest(1.00, coalesce({known}, 1.00)) END)"


CRIT_ORDER = ["critical", "high", "medium", "low"]           # rank 4..1
EXPO_ORDER = ["internet_facing", "internal", "isolated"]     # rank 3..1
_LEVEL_ORDER_SQL = "CASE risk_level " + " ".join(f"WHEN '{k}' THEN {v}" for k, v in R.LEVEL_ORDER.items()) + " END"


def _pairs_sql(*, vex: bool, match_where: str) -> str:
    """Plan-robust (the M2 technique): no join between two intermediate results. Per-pair facts are fetched with
    LATERAL index lookups on base tables (severities by record, KEV/EPSS by CVE id, components/documents/assets by
    project + identity key), and the VEX summary is merged by UNION ALL + GROUP BY, never joined. Measured on 5,000
    pairs inserted in the same transaction (no planner statistics): the first, join-based version did not finish in
    17 minutes; this one is in the verification report."""
    from app.modules.sbom_vex.repository import _SUMMARY_SQL
    prefix = (_SUMMARY_SQL.rstrip() + ",\n") if vex else "WITH "
    crit_case = " ".join(f"WHEN '{v}' THEN {len(CRIT_ORDER) - i}" for i, v in enumerate(CRIT_ORDER))
    expo_case = " ".join(f"WHEN '{v}' THEN {len(EXPO_ORDER) - i}" for i, v in enumerate(EXPO_ORDER))
    cf = _factor_sql("crit_rank", "crit_unknown", R.CRITICALITY_FACTOR, CRIT_ORDER)
    ef = _factor_sql("expo_rank", "expo_unknown", R.EXPOSURE_FACTOR, EXPO_ORDER)
    lvl = R.LEVEL_THRESHOLDS
    fact_cols = ("match_rank", "src", "calc", "summary", "ecosystem", "package_name", "version", "purl", "has_osv", "has_nvd",
                 "crit_rank", "crit_unknown", "expo_rank", "expo_unknown", "asset_count", "kev", "epss", "epss_date")
    if vex:
        merged = ",\n".join(
            f"         (array_agg({c}) FILTER (WHERE src_tag = 'f'))[1] AS {c}" for c in fact_cols)
        nulls = ", ".join(f"NULL AS {c}" for c in fact_cols)
        facts = f"""facts AS MATERIALIZED (
  SELECT canonical_id, identity_key,
{merged},
         (array_agg(effective_status) FILTER (WHERE src_tag = 'v'))[1] AS effective_status,
         (array_agg(review_state) FILTER (WHERE src_tag = 'v'))[1] AS review_state,
         coalesce(bool_or(conflict) FILTER (WHERE src_tag = 'v'), false) AS conflict
  FROM (SELECT canonical_id, identity_key, 'f' AS src_tag, {", ".join(fact_cols)},
               CAST(NULL AS text) AS effective_status, CAST(NULL AS text) AS review_state, CAST(NULL AS boolean) AS conflict
        FROM facts0
        UNION ALL
        SELECT canonical_id, identity_key, 'v', {nulls}, effective_status, review_state, conflict FROM summary) u
  GROUP BY canonical_id, identity_key
  HAVING bool_or(src_tag = 'f')
),"""
        # NULL literals in the 'v' branch take their types from the first branch of the UNION ALL.
    else:
        facts = """facts AS MATERIALIZED (
  SELECT f.*, CAST(NULL AS text) AS effective_status, CAST(NULL AS text) AS review_state, false AS conflict FROM facts0 f
),"""
    return prefix + f"""
m AS MATERIALIZED (
  SELECT mm.canonical_id, mm.identity_key, mm.match_class, mm.source, mm.source_id, mm.source_record_id,
         cr.ecosystem, cr.package_name, cr.purl, cr.evaluated_version, r.summary, sv.src, sv.calc
  FROM sbom_component_vulnerability_matches mm
  JOIN sbom_vulnerability_component_results cr ON cr.analysis_id = mm.analysis_id AND cr.identity_key = mm.identity_key
  JOIN vuln_source_records r ON r.id = mm.source_record_id
  LEFT JOIN LATERAL (SELECT max(s.base_score) AS src, max(s.calculated_base_score) AS calc
                     FROM vuln_severities s WHERE s.record_id = mm.source_record_id AND s.kind = 'cvss') sv ON true
  WHERE mm.project_id = :p AND mm.analysis_id = CAST(:aid AS uuid) {match_where}
),
docctx AS MATERIALIZED (
  -- The project's active SBOM documents with their asset context: computed ONCE (a handful of rows), so the
  -- per-pair lookup below never scans sbom_documents again.
  SELECT d.id AS document_id, a.id AS asset_id, a.criticality, a.exposure
  FROM sbom_documents d LEFT JOIN assets a ON a.id = d.asset_id AND a.project_id = d.project_id
  WHERE d.project_id = :p AND d.archived_at IS NULL AND d.import_status = 'completed'
),
pairs AS MATERIALIZED (
  SELECT canonical_id, identity_key,
         min(CASE match_class WHEN 'confirmed' THEN 0 WHEN 'probable' THEN 1 ELSE 2 END) AS match_rank,
         max(src) AS src, max(calc) AS calc, max(summary) AS summary, max(ecosystem) AS ecosystem,
         max(package_name) AS package_name, max(evaluated_version) AS version, max(purl) AS purl,
         bool_or(source = 'osv') AS has_osv, bool_or(source = 'nvd') AS has_nvd
  FROM m GROUP BY canonical_id, identity_key
),
facts0 AS MATERIALIZED (
  SELECT p.*, cx.crit_rank, coalesce(cx.crit_unknown, true) AS crit_unknown, cx.expo_rank,
         coalesce(cx.expo_unknown, true) AS expo_unknown, coalesce(cx.asset_count, 0) AS asset_count,
         coalesce(xx.kev, false) AS kev, xx.epss, xx.epss_date
  FROM pairs p
  LEFT JOIN LATERAL (
    SELECT max(CASE dc.criticality {crit_case} END) AS crit_rank, bool_or(dc.criticality IS NULL) AS crit_unknown,
           max(CASE dc.exposure {expo_case} END) AS expo_rank, bool_or(dc.exposure IS NULL) AS expo_unknown,
           count(DISTINCT dc.asset_id) AS asset_count
    -- OFFSET 0 is an optimisation fence: the component lookup is planned on its own, so it can only use
    -- ix_sbom_components_project_id_identity_key (without statistics the planner otherwise scanned a whole
    -- document's components through the (sbom_document_id, source_reference) index for every pair).
    FROM (SELECT c.sbom_document_id FROM sbom_components c
          WHERE c.project_id = :p AND c.identity_key = p.identity_key OFFSET 0) cc
    JOIN docctx dc ON dc.document_id = cc.sbom_document_id
  ) cx ON true
  LEFT JOIN LATERAL (
    -- Scalar lookups on the unique cve_id indexes (one row each): never a scan of the KEV/EPSS tables per pair.
    SELECT bool_or(EXISTS (SELECT 1 FROM vuln_kev_entries k WHERE k.cve_id = c.cve AND k.removed_at IS NULL)) AS kev,
           max((SELECT e.epss FROM vuln_epss_scores e WHERE e.cve_id = c.cve)) AS epss,
           max((SELECT e.score_date FROM vuln_epss_scores e WHERE e.cve_id = c.cve)) AS epss_date
    FROM (SELECT upper(a.alias) AS cve FROM sbom_component_vulnerability_matches mx
          JOIN vuln_aliases a ON a.record_id = mx.source_record_id
          WHERE mx.analysis_id = CAST(:aid AS uuid) AND mx.project_id = :p AND mx.canonical_id = p.canonical_id
            AND a.alias_type = 'cve'
          UNION SELECT upper(mx.source_id) FROM sbom_component_vulnerability_matches mx
          WHERE mx.analysis_id = CAST(:aid AS uuid) AND mx.project_id = :p AND mx.canonical_id = p.canonical_id
            AND mx.source_id ~* '{CVE_RE}'
          UNION SELECT upper(p.canonical_id) WHERE p.canonical_id ~* '{CVE_RE}') c
  ) xx ON true
),
{facts}
scored AS (
  SELECT f.*, coalesce(f.src, f.calc) AS sev_score,
         CASE WHEN f.src IS NOT NULL THEN 'source' WHEN f.calc IS NOT NULL THEN 'calculated' END AS sev_origin,
         CASE WHEN f.kev THEN {R.KEV_POINTS} WHEN f.epss >= {R.EPSS_HIGH} THEN {R.EPSS_HIGH_POINTS}
              WHEN f.epss >= {R.EPSS_ELEVATED} THEN {R.EPSS_ELEVATED_POINTS} ELSE 0 END AS pts,
         {cf} AS cf, {ef} AS ef
  FROM facts f
),
rawed AS (
  SELECT s.*, CAST(least(100, greatest(0, round((coalesce(s.sev_score, 0) * 10 + s.pts) * s.cf * s.ef))) AS int) AS raw
  FROM scored s
),
leveled AS (
  SELECT r.*,
         CASE WHEN r.effective_status IN ('not_affected', 'fixed') THEN r.effective_status
              WHEN r.sev_score IS NULL THEN CASE WHEN r.kev THEN 'high' ELSE 'undetermined' END
              WHEN r.raw >= {lvl[0][1]} THEN 'critical'
              WHEN r.raw >= {lvl[1][1]} OR r.kev THEN 'high'
              WHEN r.raw >= {lvl[2][1]} THEN 'medium' ELSE 'low' END AS risk_level,
         CASE WHEN r.effective_status IN ('not_affected', 'fixed') THEN -1
              WHEN r.sev_score IS NULL THEN CASE WHEN r.kev THEN {R.KEV_POINTS} ELSE 0 END
              ELSE r.raw END AS sort_value,
         (r.sev_score IS NOT NULL AND NOT r.crit_unknown AND NOT r.expo_unknown
          AND coalesce(r.effective_status NOT IN ('not_affected', 'fixed'), true)) AS complete
  FROM rawed r
),
ranked AS (SELECT l.*, {_LEVEL_ORDER_SQL} AS level_order FROM leveled l)
"""


def _match_where(params: dict[str, Any], *, q: str | None, match_class: str | None, ecosystem: str | None,
                 source: str | None, canonical_id: str | None = None, identity_key: str | None = None,
                 document_id: uuid.UUID | None = None, document_ids: list[uuid.UUID] | None = None) -> str:
    where: list[str] = []
    if document_ids is not None:
        # Report (2026-12-10): components of a SET of SBOM documents (e.g. the uploaded SBOMs, without the documents
        # generated by container image scans), within this project. An empty set matches nothing.
        where.append("AND mm.identity_key IN (SELECT c.identity_key FROM sbom_components c WHERE c.project_id = :p "
                     "AND c.sbom_document_id = ANY(CAST(:f_docs AS uuid[])))")
        params["f_docs"] = [str(d) for d in document_ids]
    if document_id:
        # Phase 3: only components of one SBOM document (one container image), within this project.
        where.append("AND mm.identity_key IN (SELECT c.identity_key FROM sbom_components c WHERE c.project_id = :p "
                     "AND c.sbom_document_id = CAST(:f_doc AS uuid))")
        params["f_doc"] = str(document_id)
    if match_class:
        where.append("AND mm.match_class = :f_match"); params["f_match"] = match_class
    if source:
        where.append("AND mm.source = :f_source"); params["f_source"] = source
    if ecosystem:
        where.append("AND cr.ecosystem = :f_eco"); params["f_eco"] = ecosystem
    if canonical_id:
        where.append("AND mm.canonical_id = :f_cid"); params["f_cid"] = canonical_id
    if identity_key:
        where.append("AND mm.identity_key = :f_key"); params["f_key"] = identity_key
    if q:
        params["f_q"] = "%" + q.replace(LIKE_ESCAPE, LIKE_ESCAPE * 2).replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("AND (mm.canonical_id ILIKE :f_q OR mm.source_id ILIKE :f_q OR cr.package_name ILIKE :f_q "
                     "OR r.summary ILIKE :f_q)")
    return " ".join(where)


def _params(project_id: uuid.UUID, analysis, vex: bool) -> dict[str, Any]:
    params: dict[str, Any] = {"p": project_id, "aid": str(analysis.id)}
    if vex:
        params.update(acat=analysis.completed_at, cid=None, key=None, cids=None)
    return params


_GROUP_SQL = """
, grouped AS MATERIALIZED (
  SELECT k.canonical_id,
         min(match_rank) AS best_rank, count(*) AS component_count,
         count(*) FILTER (WHERE match_rank = 0) AS confirmed, count(*) FILTER (WHERE match_rank = 1) AS probable,
         count(*) FILTER (WHERE match_rank = 2) AS insufficient,
         bool_or(has_osv) AS has_osv, bool_or(has_nvd) AS has_nvd,
         -- Source first (module docstring): the highest SOURCE score whenever any pair has one, else the highest
         -- calculated score. max(sev_score) let a higher calculated score of another pair win while the origin still
         -- said 'source' (2026-12-04 audit finding; regression test in test_phase2_completion_database.py).
         max(src) AS max_score, max(calc) AS max_calculated, coalesce(max(src), max(calc)) AS severity_score,
         CASE WHEN max(src) IS NOT NULL THEN 'source' WHEN max(calc) IS NOT NULL THEN 'calculated' END AS severity_origin,
         bool_or(kev) AS kev, max(epss) AS epss, max(summary) AS summary,
         max(crit_rank) AS crit_rank, bool_or(crit_unknown) AS crit_unknown,
         max(expo_rank) AS expo_rank, bool_or(expo_unknown) AS expo_unknown,
         (array_agg(risk_level ORDER BY level_order, sort_value DESC, match_rank, identity_key))[1] AS risk_level,
         min(level_order) AS risk_order,
         (array_agg(sort_value ORDER BY level_order, sort_value DESC, match_rank, identity_key))[1] AS risk_sort,
         (array_agg(CASE WHEN complete THEN raw END ORDER BY level_order, sort_value DESC, match_rank, identity_key))[1] AS risk_score,
         (array_agg(identity_key ORDER BY level_order, sort_value DESC, match_rank, identity_key))[1] AS top_identity_key,
         count(*) FILTER (WHERE effective_status IS NOT NULL) AS decided,
         count(DISTINCT effective_status) AS n_effective, min(effective_status) AS one_effective,
         coalesce(array_agg(DISTINCT effective_status) FILTER (WHERE effective_status IS NOT NULL), CAST('{}' AS text[])) AS effective_set,
         count(*) FILTER (WHERE review_state = 'stale') AS stale, count(*) FILTER (WHERE conflict) AS conflicting,
         count(*) FILTER (WHERE review_state = 'awaiting_review') AS awaiting_review,
         count(*) FILTER (WHERE review_state = 'reopened') AS reopened
  FROM ranked k GROUP BY k.canonical_id
)
"""

# Linked findings of the rows of ONE page only (index ix_sbom_finding_links_project_pair), never the whole project.
_LINKS_LATERAL = """
LEFT JOIN LATERAL (
  SELECT count(*) AS linked, count(*) FILTER (WHERE f.status IN ('open', 'confirmed', 'in_progress')) AS linked_open
  FROM sbom_finding_links l JOIN findings f ON f.id = l.finding_id
  WHERE l.project_id = :p AND l.canonical_id = g.canonical_id
) lk ON true
"""

_ORDER = {
    "risk": "risk_order, risk_sort DESC, best_rank",
    "severity": "severity_score DESC NULLS LAST, best_rank",
    "exploited": "kev DESC, epss DESC NULLS LAST, risk_order, risk_sort DESC",
    "match": "best_rank, severity_score DESC NULLS LAST",
    "components": "component_count DESC, best_rank",
    "criticality": "crit_rank DESC NULLS LAST, risk_order, risk_sort DESC",
    "id": "canonical_id",
}


def _vuln_where(params: dict[str, Any], *, severity: str | None, risk_level: str | None, exploited: str | None,
                vex_state: str | None) -> list[str]:
    where = ["true"]
    if severity == "unscored":
        where.append("severity_score IS NULL")
    elif severity:
        lower, upper = SEVERITY_BANDS[severity]
        where.append("severity_score >= :f_lo"); params["f_lo"] = lower
        if upper is not None:
            where.append("severity_score < :f_hi"); params["f_hi"] = upper
    if risk_level:
        where.append("risk_level = :f_risk"); params["f_risk"] = risk_level
    if exploited == "kev":
        where.append("kev")
    elif exploited == "epss":
        where.append(f"epss >= {R.EPSS_ELEVATED}")
    elif exploited == "any":
        where.append(f"(kev OR epss >= {R.EPSS_ELEVATED})")
    elif exploited == "none":
        where.append(f"(NOT kev AND coalesce(epss < {R.EPSS_ELEVATED}, true))")
    if vex_state in ("affected", "not_affected", "fixed", "under_investigation"):
        where.append(":f_vex = ANY(effective_set)"); params["f_vex"] = vex_state
    elif vex_state == "no_decision":
        where.append("decided < component_count")
    elif vex_state == "stale":
        where.append("stale > 0")
    elif vex_state == "conflicting":
        where.append("conflicting > 0")
    elif vex_state == "awaiting_review":
        where.append("awaiting_review > 0")
    elif vex_state == "reopened":
        where.append("reopened > 0")
    return where


def _with_sources(row: dict[str, Any]) -> dict[str, Any]:
    row["sources"] = [name for name, flag in (("nvd", row.pop("has_nvd", False)), ("osv", row.pop("has_osv", False))) if flag]
    return row


def list_vulnerabilities(db: Session, analysis, *, vex: bool, q: str | None = None, match_class: str | None = None,
                         ecosystem: str | None = None, source: str | None = None, severity: str | None = None,
                         risk_level: str | None = None, exploited: str | None = None, vex_state: str | None = None,
                         sort: str = "risk", limit: int = 50, offset: int = 0,
                         document_id: uuid.UUID | None = None,
                         document_ids: list[uuid.UUID] | None = None) -> tuple[list[dict[str, Any]], int]:
    params = _params(analysis.project_id, analysis, vex)
    sql = _pairs_sql(vex=vex, match_where=_match_where(params, q=q, match_class=match_class, ecosystem=ecosystem,
                                                       source=source, document_id=document_id,
                                                       document_ids=document_ids)) + _GROUP_SQL
    where = _vuln_where(params, severity=severity, risk_level=risk_level, exploited=exploited, vex_state=vex_state)
    params.update(lim=limit, off=offset)
    order = f"{_ORDER[sort]}, canonical_id"
    page = (f"SELECT g.*, coalesce(lk.linked, 0) AS linked, coalesce(lk.linked_open, 0) AS linked_open FROM ("
            f"SELECT *, count(*) OVER () AS total FROM grouped WHERE {' AND '.join(where)} ORDER BY {order} "
            f"LIMIT :lim OFFSET :off) g {_LINKS_LATERAL} ORDER BY {order.replace('canonical_id', 'g.canonical_id')}")
    rows = db.execute(text(sql + page), params).mappings().all()
    if rows:
        return [_with_sources(dict(r)) for r in rows], int(rows[0]["total"])
    if offset:
        total = db.execute(text(sql + f"SELECT count(*) FROM grouped WHERE {' AND '.join(where)}"), params).scalar_one()
        return [], int(total)
    return [], 0


_SUMMARY_KEYS = ("by_level", "kev", "epss_elevated", "calculated_only", "unscored", "with_stale_decisions",
                 "linked_to_findings")


def _summary_columns(prefix: str = "") -> str:
    """The risk-summary aggregates over `grouped`, one row. `prefix` renames the output columns (used when they share a
    row with grouped's own columns, e.g. `kev`)."""
    n = {k: prefix + k for k in _SUMMARY_KEYS}
    return f"""
        (SELECT coalesce(json_object_agg(risk_level, n), '{{}}') FROM (
           SELECT risk_level, count(*) AS n FROM grouped GROUP BY risk_level) x) AS {n['by_level']},
        (SELECT count(*) FROM grouped WHERE kev) AS {n['kev']},
        (SELECT count(*) FROM grouped WHERE epss >= {R.EPSS_ELEVATED}) AS {n['epss_elevated']},
        (SELECT count(*) FROM grouped WHERE severity_origin = 'calculated') AS {n['calculated_only']},
        (SELECT count(*) FROM grouped WHERE severity_score IS NULL) AS {n['unscored']},
        (SELECT count(*) FROM grouped WHERE stale > 0) AS {n['with_stale_decisions']},
        (SELECT count(DISTINCT l.canonical_id) FROM sbom_finding_links l WHERE l.project_id = :p
           AND EXISTS (SELECT 1 FROM sbom_component_vulnerability_matches mx WHERE mx.analysis_id = CAST(:aid AS uuid)
                       AND mx.project_id = :p AND mx.canonical_id = l.canonical_id)) AS {n['linked_to_findings']}"""


def _summary_dict(values: dict[str, Any]) -> dict[str, Any]:
    return {"by_level": {k: int(v) for k, v in values["by_level"].items()},
            **{k: int(values[k]) for k in _SUMMARY_KEYS if k != "by_level"}}


def risk_summary(db: Session, analysis, *, vex: bool, document_id: uuid.UUID | None = None,
                 document_ids: list[uuid.UUID] | None = None) -> dict[str, Any]:
    """Project-wide (or, Phase 3, one document's; or a set of documents') counts per risk level and exploitation, one
    statement (grouped is materialised once)."""
    params = _params(analysis.project_id, analysis, vex)
    match_where = (_match_where(params, q=None, match_class=None, ecosystem=None, source=None, document_id=document_id,
                                document_ids=document_ids)
                   if document_id or document_ids is not None else "")
    sql = _pairs_sql(vex=vex, match_where=match_where) + _GROUP_SQL
    row = db.execute(text(sql + "SELECT " + _summary_columns()), params).mappings().one()
    return _summary_dict(dict(row))


def list_with_risk_summary(db: Session, analysis, *, vex: bool, q: str | None = None, match_class: str | None = None,
                           ecosystem: str | None = None, source: str | None = None, severity: str | None = None,
                           risk_level: str | None = None, exploited: str | None = None, vex_state: str | None = None,
                           sort: str = "risk", limit: int = 50, offset: int = 0, document_id: uuid.UUID | None = None,
                           ) -> tuple[list[dict[str, Any]], int, dict[str, Any]]:
    """The list page, its total and the risk summary of GET /sbom/vulnerabilities.

    P6 / RW-11 (2026-12-10): list_vulnerabilities and risk_summary each rebuilt the same per-pair facts (`grouped`, the
    expensive part: ~0.4 s each at 20,000 components), so one request computed them twice. The summary is never
    narrowed by the match-level filters (q, match_class, ecosystem, source), only by document_id. When none of those
    filters is set, both build an IDENTICAL `grouped` (same match_where, same parameters), so one statement serves both
    from the single materialised CTE. With any of them set the two differ and the two original statements run. The
    severity / risk / exploitation / VEX filters apply after grouping (in the page only), exactly as before."""
    if q or match_class or ecosystem or source:
        rows, total = list_vulnerabilities(db, analysis, vex=vex, q=q, match_class=match_class, ecosystem=ecosystem,
                                           source=source, severity=severity, risk_level=risk_level, exploited=exploited,
                                           vex_state=vex_state, sort=sort, limit=limit, offset=offset, document_id=document_id)
        return rows, total, risk_summary(db, analysis, vex=vex, document_id=document_id)
    params = _params(analysis.project_id, analysis, vex)
    match_where = (_match_where(params, q=None, match_class=None, ecosystem=None, source=None, document_id=document_id)
                   if document_id else "")
    sql = _pairs_sql(vex=vex, match_where=match_where) + _GROUP_SQL
    where = " AND ".join(_vuln_where(params, severity=severity, risk_level=risk_level, exploited=exploited,
                                     vex_state=vex_state))
    params.update(lim=limit, off=offset)
    order = f"{_ORDER[sort]}, canonical_id"
    # One summary row, LEFT JOINed to the page (so an empty page still returns the summary). Summary columns carry a
    # `rs_` prefix: grouped has its own `kev`. The page ORDER BY only names grouped / lk columns.
    stmt = (f", page AS (SELECT * FROM grouped WHERE {where} ORDER BY {order} LIMIT :lim OFFSET :off)\n"
            f"SELECT s.*, g.*, coalesce(lk.linked, 0) AS linked, coalesce(lk.linked_open, 0) AS linked_open\n"
            f"FROM (SELECT {_summary_columns('rs_')}, (SELECT count(*) FROM grouped WHERE {where}) AS rs_total) s\n"
            f"LEFT JOIN (page g {_LINKS_LATERAL}) ON true\n"
            f"ORDER BY {order.replace('canonical_id', 'g.canonical_id')}")
    result = db.execute(text(sql + stmt), params).mappings().all()
    first = dict(result[0])
    summary = _summary_dict({k: first["rs_" + k] for k in _SUMMARY_KEYS})
    total = int(first["rs_total"])
    rows = []
    for r in result:
        if r["canonical_id"] is None:  # empty page: the summary row only
            continue
        row = {k: v for k, v in r.items() if not k.startswith("rs_")}
        rows.append(_with_sources(row))
    return rows, total, summary


def pair_rows(db: Session, analysis, *, vex: bool, canonical_id: str | None = None, identity_key: str | None = None,
              limit: int = 500) -> list[dict[str, Any]]:
    """Per-pair facts and SQL risk for one vulnerability or one component (bounded)."""
    params = _params(analysis.project_id, analysis, vex)
    sql = _pairs_sql(vex=vex, match_where=_match_where(params, q=None, match_class=None, ecosystem=None, source=None,
                                                       canonical_id=canonical_id, identity_key=identity_key))
    params["lim"] = limit
    rows = db.execute(text(sql + "SELECT * FROM ranked ORDER BY level_order, sort_value DESC, match_rank, canonical_id, "
                                 "identity_key LIMIT :lim"), params).mappings().all()
    return [dict(r) for r in rows]


_CRIT_BY_RANK = {len(CRIT_ORDER) - i: v for i, v in enumerate(CRIT_ORDER)}
_EXPO_BY_RANK = {len(EXPO_ORDER) - i: v for i, v in enumerate(EXPO_ORDER)}
_MATCH_BY_RANK = {0: "confirmed", 1: "probable", 2: "insufficient_information"}


def exploit_data_available(db: Session) -> tuple[bool, bool]:
    row = db.execute(text("SELECT EXISTS (SELECT 1 FROM vuln_kev_entries WHERE removed_at IS NULL), "
                          "EXISTS (SELECT 1 FROM vuln_epss_scores)")).one()
    return bool(row[0]), bool(row[1])


def inputs_from_row(row: dict[str, Any], *, kev_available: bool, epss_available: bool) -> R.RiskInputs:
    """The risk.assess() inputs of one pair row (used for explanations and the parity tests)."""
    crit = _CRIT_BY_RANK.get(row["crit_rank"]) if row["crit_rank"] is not None else None
    expo = _EXPO_BY_RANK.get(row["expo_rank"]) if row["expo_rank"] is not None else None
    return R.RiskInputs(
        source_score=float(row["src"]) if row["src"] is not None else None,
        calculated_score=float(row["calc"]) if row["calc"] is not None else None,
        kev_listed=bool(row["kev"]), kev_data_available=kev_available,
        epss=float(row["epss"]) if row["epss"] is not None else None, epss_data_available=epss_available,
        criticality=None if row["crit_unknown"] else crit, exposure=None if row["expo_unknown"] else expo,
        criticality_known_worst=crit if row["crit_unknown"] else None,
        exposure_known_worst=expo if row["expo_unknown"] else None,
        match_class=_MATCH_BY_RANK[row["match_rank"]],
        effective_vex_status=row.get("effective_status"), vex_review_state=row.get("review_state"))
