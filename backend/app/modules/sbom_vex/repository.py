"""Data access for VEX (Phase 2B). Every tenant query names the project explicitly (RLS is the second layer).

Bounded reads: lists are paged (<= 200); a correlation run reads the project's distinct component
identities once (<= INVENTORY_LIMIT) instead of one query per statement; reconciliation reads the latest
completed analysis' matches, the applicable statements and the decisions in three queries.
"""
from __future__ import annotations

import uuid
from collections import defaultdict
from typing import Any

from sqlalchemy import and_, func, or_, select, text, tuple_
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.models.sbom import SbomComponent, SbomDocument
from app.models.sbom_vex import VexDecision, VexDecisionEvent, VexDocument, VexStatement, VexStatementComponent
from app.models.sbom_vulnerability import SbomComponentVulnerabilityMatch as M
from app.models.vulnerability import VulnAlias, VulnSeverity, VulnSourceRecord, VulnSyncRun
from app.modules.sbom.vulnerabilities.identifiers import normalise_identifier
from app.modules.sbom_vex.correlation import InventoryRow
from app.modules.sbom_vex.reconciliation import DecisionView, MatchView, StatementView, evidence_digest, evidence_line
from app.modules.sbom_vulnerabilities import repository as analysis_repo

INVENTORY_LIMIT = 200_000
MAX_PAGE = 200
LIKE_ESCAPE = "\\"
RANK = {"confirmed": 0, "probable": 1, "insufficient_information": 2}


def _like(q: str) -> str:
    return "%" + q.replace(LIKE_ESCAPE, LIKE_ESCAPE * 2).replace("%", "\\%").replace("_", "\\_") + "%"


# ---------------------------------------------------------------- inventory and catalogue (correlation inputs)

def inventory_rows(db: Session, project_id: uuid.UUID) -> list[InventoryRow] | None:
    """Distinct component identities of the project's active SBOM documents (latest occurrence's purl/cpe);
    None when the inventory exceeds INVENTORY_LIMIT (correlation is then refused, not truncated)."""
    stmt = (select(SbomComponent.identity_key, SbomComponent.purl, SbomComponent.cpe)
            .ext(distinct_on(SbomComponent.identity_key))
            .join(SbomDocument, SbomDocument.id == SbomComponent.sbom_document_id)
            .where(SbomComponent.project_id == project_id, SbomDocument.project_id == project_id,
                   SbomDocument.archived_at.is_(None), SbomDocument.import_status == "completed",
                   or_(SbomComponent.purl.is_not(None), SbomComponent.cpe.is_not(None)))
            .order_by(SbomComponent.identity_key, SbomDocument.imported_at.desc())
            .limit(INVENTORY_LIMIT + 1))
    rows = [InventoryRow(*r) for r in db.execute(stmt).all()]
    return None if len(rows) > INVENTORY_LIMIT else rows


def latest_inventory_import(db: Session, project_id: uuid.UUID):
    return db.execute(select(func.max(SbomDocument.imported_at)).where(
        SbomDocument.project_id == project_id, SbomDocument.archived_at.is_(None), SbomDocument.import_status == "completed")).scalar()


def catalogue_ids(db: Session, ids: set[str]) -> dict[str, str]:
    """identifier (record id or alias) -> canonical id, from the global catalogue (active records only)."""
    out: dict[str, str] = {}
    chunk = sorted(ids)
    for i in range(0, len(chunk), 1000):
        part = chunk[i:i + 1000]
        for sid, canonical in db.execute(select(VulnSourceRecord.source_id, VulnSourceRecord.canonical_id)
                                         .where(VulnSourceRecord.source_id.in_(part), VulnSourceRecord.status == "active")):
            out.setdefault(sid, canonical)
        for alias, canonical in db.execute(select(VulnAlias.alias, VulnSourceRecord.canonical_id)
                                           .join(VulnSourceRecord, VulnSourceRecord.id == VulnAlias.record_id)
                                           .where(VulnAlias.alias.in_(part), VulnSourceRecord.status == "active")):
            out.setdefault(alias, canonical)
    return out


# ---------------------------------------------------------------- documents

def active_duplicate(db: Session, project_id: uuid.UUID, sha256: str) -> uuid.UUID | None:
    """A live copy of the same bytes: queued, processing or completed and not withdrawn (= uq_vex_documents_project_sha256_live)."""
    return db.execute(select(VexDocument.id).where(VexDocument.project_id == project_id, VexDocument.document_sha256 == sha256,
                                                   VexDocument.import_status.in_(("queued", "processing", "completed")),
                                                   VexDocument.lifecycle_status != "withdrawn")).scalar()


def withdrawn_duplicate(db: Session, project_id: uuid.UUID, sha256: str) -> VexDocument | None:
    """The most recently withdrawn completed document with exactly these bytes (re-import policy, workstream H)."""
    return db.execute(select(VexDocument).where(VexDocument.project_id == project_id, VexDocument.document_sha256 == sha256,
                                                VexDocument.import_status == "completed", VexDocument.lifecycle_status == "withdrawn")
                      .order_by(VexDocument.withdrawn_at.desc(), VexDocument.id).limit(1)).scalar_one_or_none()


def same_source(db: Session, project_id: uuid.UUID, fmt: str, source_document_id: str) -> list[VexDocument]:
    return list(db.scalars(select(VexDocument).where(
        VexDocument.project_id == project_id, VexDocument.format == fmt, VexDocument.source_document_id == source_document_id,
        VexDocument.import_status == "completed", VexDocument.lifecycle_status == "active")))


def document(db: Session, project_id: uuid.UUID, document_id: uuid.UUID) -> VexDocument | None:
    # populate_existing: always the row as committed now (asynchronous imports change it from another session).
    return db.execute(select(VexDocument).where(VexDocument.project_id == project_id, VexDocument.id == document_id)
                      .execution_options(populate_existing=True)).scalar_one_or_none()


def list_documents(db: Session, project_id: uuid.UUID, *, import_status: str | None, lifecycle: str | None, fmt: str | None,
                   q: str | None, limit: int, offset: int) -> tuple[list[VexDocument], int]:
    cond = [VexDocument.project_id == project_id]
    if import_status:
        cond.append(VexDocument.import_status == import_status)
    if lifecycle:
        cond.append(VexDocument.lifecycle_status == lifecycle)
    if fmt:
        cond.append(VexDocument.format == fmt)
    if q:
        p = _like(q)
        cond.append(or_(VexDocument.file_name.ilike(p, escape=LIKE_ESCAPE), VexDocument.author.ilike(p, escape=LIKE_ESCAPE),
                        VexDocument.source_document_id.ilike(p, escape=LIKE_ESCAPE)))
    total = db.execute(select(func.count()).select_from(VexDocument).where(*cond)).scalar_one()
    rows = list(db.scalars(select(VexDocument).where(*cond).order_by(VexDocument.created_at.desc(), VexDocument.id).limit(limit).offset(offset)))
    return rows, int(total)


# ---------------------------------------------------------------- statements

def list_statements(db: Session, project_id: uuid.UUID, *, document_id: uuid.UUID | None, status: str | None,
                    correlation: str | None, q: str | None, identity_key: str | None, canonical_id: str | None,
                    limit: int, offset: int) -> tuple[list[tuple[VexStatement, VexDocument]], int]:
    cond = [VexStatement.project_id == project_id, VexDocument.project_id == project_id]
    if document_id:
        cond.append(VexStatement.document_id == document_id)
    if status:
        cond.append(VexStatement.status == status)
    if correlation:
        cond.append(VexStatement.correlation_status == correlation)
    if canonical_id:
        cond.append(VexStatement.canonical_id == canonical_id)
    if identity_key:
        cond.append(VexStatement.id.in_(select(VexStatementComponent.statement_id).where(
            VexStatementComponent.project_id == project_id, VexStatementComponent.identity_key == identity_key)))
    if q:
        p = _like(q)
        cond.append(or_(VexStatement.vulnerability_id.ilike(p, escape=LIKE_ESCAPE), VexStatement.canonical_id.ilike(p, escape=LIKE_ESCAPE),
                        VexStatement.product_ref.ilike(p, escape=LIKE_ESCAPE)))
    base = select(VexStatement, VexDocument).join(VexDocument, and_(VexDocument.id == VexStatement.document_id,
                                                                     VexDocument.project_id == VexStatement.project_id))
    total = db.execute(select(func.count()).select_from(base.where(*cond).subquery())).scalar_one()
    rows = db.execute(base.where(*cond).order_by(VexStatement.canonical_id, VexDocument.created_at.desc(), VexStatement.ordinal)
                      .limit(limit).offset(offset)).all()
    return [(r[0], r[1]) for r in rows], int(total)


def statement(db: Session, project_id: uuid.UUID, statement_id: uuid.UUID) -> tuple[VexStatement, VexDocument] | None:
    row = db.execute(select(VexStatement, VexDocument).join(VexDocument, and_(VexDocument.id == VexStatement.document_id,
                                                                              VexDocument.project_id == VexStatement.project_id))
                     .where(VexStatement.project_id == project_id, VexStatement.id == statement_id)).first()
    return (row[0], row[1]) if row else None


def statement_components(db: Session, project_id: uuid.UUID, statement_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[dict[str, Any]]]:
    out: dict[uuid.UUID, list[dict[str, Any]]] = defaultdict(list)
    if not statement_ids:
        return out
    rows = db.execute(select(VexStatementComponent.statement_id, VexStatementComponent.identity_key, VexStatementComponent.match_method)
                      .where(VexStatementComponent.project_id == project_id, VexStatementComponent.statement_id.in_(statement_ids))).all()
    keys = {r.identity_key for r in rows}
    names = component_names(db, project_id, keys)
    for r in rows:
        out[r.statement_id].append({"identity_key": r.identity_key, "match_method": r.match_method, **names.get(r.identity_key, {})})
    return out


def component_names(db: Session, project_id: uuid.UUID, keys: set[str]) -> dict[str, dict[str, Any]]:
    if not keys:
        return {}
    rows = db.execute(select(SbomComponent.identity_key, SbomComponent.name, SbomComponent.version, SbomComponent.purl, SbomComponent.cpe)
                      .ext(distinct_on(SbomComponent.identity_key))
                      .where(SbomComponent.project_id == project_id, SbomComponent.identity_key.in_(sorted(keys)))
                      .order_by(SbomComponent.identity_key, SbomComponent.created_at.desc())).all()
    return {r.identity_key: {"name": r.name, "version": r.version, "purl": r.purl, "cpe": r.cpe} for r in rows}


# ---------------------------------------------------------------- reconciliation inputs

def reconciliation_inputs(db: Session, project_id: uuid.UUID, *, canonical_id: str | None = None, identity_key: str | None = None,
                          pairs: list[tuple[str, str]] | None = None, analysis=None):
    """(analysis, matches, applicable statements, decisions) for the project, narrowed to one vulnerability, one
    component or an explicit list of (canonical_id, identity_key) pairs (one page; M2: never the whole project)."""
    analysis = analysis if analysis is not None else analysis_repo.latest_analysis(db, project_id, completed=True)
    matches: list[MatchView] = []
    if pairs is not None and not pairs:
        return analysis, [], [], []
    if analysis is not None:
        cond = [M.analysis_id == analysis.id, M.project_id == project_id]
        if canonical_id:
            cond.append(M.canonical_id == canonical_id)
        if identity_key:
            cond.append(M.identity_key == identity_key)
        if pairs:
            cond.append(tuple_(M.canonical_id, M.identity_key).in_(pairs))
        agg: dict[tuple[str, str], tuple[int, set[str], list[str]]] = {}
        for c, k, cls, src, sid, ver, raw in db.execute(
                select(M.canonical_id, M.identity_key, M.match_class, M.source, M.source_id, M.evaluated_version,
                       VulnSourceRecord.raw_sha256).join(VulnSourceRecord, VulnSourceRecord.id == M.source_record_id).where(*cond)):
            rank, sources, lines = agg.get((c, k), (9, set(), []))
            agg[(c, k)] = (min(rank, RANK[cls]), sources | {src}, lines + [evidence_line(src, sid, cls, ver, raw)])
        inverse = {v: k for k, v in RANK.items()}
        matches = [MatchView(c, k, inverse[r], tuple(sorted(s)), tuple(lines)) for (c, k), (r, s, lines) in agg.items()]
    scond = [VexStatement.project_id == project_id, VexStatementComponent.project_id == project_id,
             VexStatement.correlation_status == "resolved", VexStatement.vulnerability_resolution != "ambiguous",
             VexDocument.import_status == "completed", VexDocument.lifecycle_status == "active"]
    if canonical_id:
        scond.append(VexStatement.canonical_id == canonical_id)
    if identity_key:
        scond.append(VexStatementComponent.identity_key == identity_key)
    if pairs:
        scond.append(tuple_(VexStatement.canonical_id, VexStatementComponent.identity_key).in_(pairs))
    srows = db.execute(select(VexStatement, VexStatementComponent.identity_key, VexDocument)
                       .join(VexStatementComponent, and_(VexStatementComponent.statement_id == VexStatement.id,
                                                         VexStatementComponent.project_id == VexStatement.project_id))
                       .join(VexDocument, and_(VexDocument.id == VexStatement.document_id, VexDocument.project_id == VexStatement.project_id))
                       .where(*scond)).all()
    statements = [StatementView(str(s.id), str(d.id), s.canonical_id, key, s.status, s.justification, s.impact_statement,
                                s.action_statement, d.author or d.publisher or "unknown",
                                s.statement_timestamp or d.source_updated_at or d.issued_at, d.created_at)
                  for s, key, d in srows]
    dcond = [VexDecision.project_id == project_id]
    if canonical_id:
        dcond.append(VexDecision.canonical_id == canonical_id)
    if identity_key:
        dcond.append(VexDecision.identity_key == identity_key)
    if pairs:
        dcond.append(tuple_(VexDecision.canonical_id, VexDecision.identity_key).in_(pairs))
    decisions = [DecisionView(str(d.id), d.canonical_id, d.identity_key, d.status, d.justification, d.state,
                              str(d.statement_id) if d.statement_id else None, d.statement_verdict, d.updated_at, d.version,
                              d.evidence_digest)
                 for d in db.scalars(select(VexDecision).where(*dcond))]
    return analysis, matches, statements, decisions


# ---------------------------------------------------------------- pair summaries in SQL (corrective task M2)
#
# The rules of reconciliation.reconcile() (docstring rules 1-7) evaluated by PostgreSQL, so filtering, counting
# and pagination never load a project's statements, matches or decisions into application memory. The Python
# reconciler then runs only for the pairs of one page (<= MAX_PAGE) to build statements and explanations.
# Every CTE names the project (and RLS applies on top). Parity with reconcile() is asserted by
# tests/test_sbom_vex_database.py::test_sql_pair_summary_agrees_with_the_python_reconciler.

_SUMMARY_SQL = """
WITH applicable AS (
  SELECT s.id, s.canonical_id, l.identity_key, s.status,
         (coalesce(s.justification, '') <> '' OR coalesce(s.impact_statement, '') <> '') AS justified,
         coalesce(nullif(btrim(regexp_replace(lower(coalesce(nullif(d.author, ''), nullif(d.publisher, ''), 'unknown')),
                                               '[[:space:]]+', ' ', 'g')), ''), 'unknown') AS pub,
         coalesce(s.statement_timestamp, d.source_updated_at, d.issued_at, d.created_at) AS eff,
         d.created_at AS imported
  FROM vex_statements s
  -- statement_id alone: the composite FK fk_vex_statement_components_statement_project already binds the link to the
  -- statement's project (s.project_id = :p below). Repeating project_id made the planner AND the whole project's
  -- (project_id, identity_key) index for every statement without statistics (M2 profiling, 555k buffer reads at 5,000).
  JOIN vex_statement_components l ON l.statement_id = s.id
  JOIN vex_documents d ON d.id = s.document_id AND d.project_id = s.project_id
  WHERE s.project_id = :p AND s.correlation_status = 'resolved' AND s.vulnerability_resolution <> 'ambiguous'
    AND d.import_status = 'completed' AND d.lifecycle_status = 'active'
    AND (CAST(:cid AS text) IS NULL OR s.canonical_id = :cid) AND (CAST(:key AS text) IS NULL OR l.identity_key = :key)
    AND (CAST(:cids AS text[]) IS NULL OR s.canonical_id = ANY(CAST(:cids AS text[])))
),
newest AS (
  SELECT DISTINCT ON (canonical_id, identity_key, pub) canonical_id, identity_key, status, justified
  FROM applicable ORDER BY canonical_id, identity_key, pub, eff DESC, imported DESC, CAST(id AS text) DESC
),
-- Plan-robust (corrective task M2): pair keys are never joined to each other; every source contributes rows to one
-- UNION ALL that is aggregated per pair (hash/sort aggregate), so freshly loaded data without planner statistics cannot
-- produce nested-loop joins over thousands of pairs.
sources AS (
  SELECT canonical_id, identity_key, 'n' AS src, status, justified, CAST(NULL AS timestamptz) AS imported, CAST(NULL AS uuid) AS sid,
         CAST(NULL AS int) AS best, CAST(NULL AS uuid) AS did, CAST(NULL AS text) AS d_status, CAST(NULL AS text) AS d_state,
         CAST(NULL AS uuid) AS d_sid, CAST(NULL AS text) AS d_verdict, CAST(NULL AS timestamptz) AS d_updated,
         CAST(NULL AS text) AS ev, CAST(NULL AS text) AS d_digest
  FROM newest
  UNION ALL
  SELECT canonical_id, identity_key, 'a', NULL, NULL, imported, id, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL FROM applicable
  UNION ALL
  -- ev = reconciliation.evidence_line() (workstream E: pair-specific stale detection)
  SELECT mm.canonical_id, mm.identity_key, 'm', NULL, NULL, NULL, NULL,
         CASE mm.match_class WHEN 'confirmed' THEN 0 WHEN 'probable' THEN 1 ELSE 2 END, NULL, NULL, NULL, NULL, NULL, NULL,
         mm.source || '|' || mm.source_id || '|' || mm.match_class || '|' || coalesce(mm.evaluated_version, '') || '|' || vr.raw_sha256,
         NULL
  FROM sbom_component_vulnerability_matches mm JOIN vuln_source_records vr ON vr.id = mm.source_record_id
  WHERE mm.project_id = :p AND mm.analysis_id = CAST(:aid AS uuid)
    AND (CAST(:cid AS text) IS NULL OR mm.canonical_id = :cid) AND (CAST(:key AS text) IS NULL OR mm.identity_key = :key)
    AND (CAST(:cids AS text[]) IS NULL OR mm.canonical_id = ANY(CAST(:cids AS text[])))
  UNION ALL
  SELECT canonical_id, identity_key, 'd', NULL, NULL, NULL, NULL, NULL, id, status, state, statement_id, statement_verdict, updated_at,
         NULL, evidence_digest
  FROM vex_decisions
  WHERE project_id = :p
    AND (CAST(:cid AS text) IS NULL OR canonical_id = :cid) AND (CAST(:key AS text) IS NULL OR identity_key = :key)
    AND (CAST(:cids AS text[]) IS NULL OR canonical_id = ANY(CAST(:cids AS text[])))
),
per_pair AS (
  SELECT canonical_id, identity_key,
         min(best) AS best,
         count(DISTINCT status) FILTER (WHERE src = 'n') AS n_status,
         min(status) FILTER (WHERE src = 'n') AS one_status,
         coalesce(bool_or(justified) FILTER (WHERE src = 'n'), false) AS any_justified,
         count(*) FILTER (WHERE src = 'a') AS n_statements,
         max(imported) FILTER (WHERE src = 'a') AS max_imported,
         coalesce(array_agg(sid) FILTER (WHERE src = 'a'), CAST('{}' AS uuid[])) AS stmt_ids,
         (array_agg(did) FILTER (WHERE src = 'd'))[1] AS decision_id,          -- at most one decision per pair (unique)
         (array_agg(d_status) FILTER (WHERE src = 'd'))[1] AS d_status,
         (array_agg(d_state) FILTER (WHERE src = 'd'))[1] AS d_state,
         (array_agg(d_sid) FILTER (WHERE src = 'd'))[1] AS d_sid,
         (array_agg(d_verdict) FILTER (WHERE src = 'd'))[1] AS statement_verdict,
         (array_agg(d_updated) FILTER (WHERE src = 'd'))[1] AS d_updated,
         (array_agg(d_digest) FILTER (WHERE src = 'd'))[1] AS d_digest,
         md5(coalesce(string_agg(ev, chr(10) ORDER BY ev COLLATE "C") FILTER (WHERE src = 'm'), '')) AS pair_digest
  FROM sources GROUP BY canonical_id, identity_key
),
joined AS (
  SELECT canonical_id, identity_key, best, n_status, one_status, any_justified, n_statements, decision_id, d_status, d_state,
         statement_verdict, pair_digest,
         (decision_id IS NOT NULL AND (coalesce(max_imported > d_updated, false)
                                       -- legacy decisions (no digest): any later analysis; otherwise only THIS pair's evidence
                                       OR CASE WHEN d_digest IS NULL THEN coalesce(CAST(:acat AS timestamptz) > d_updated, false)
                                               ELSE d_digest <> pair_digest END
                                       OR (d_sid IS NOT NULL AND statement_verdict = 'accepted' AND NOT (d_sid = ANY(stmt_ids))))) AS stale
  FROM per_pair
),
summary AS (
  SELECT canonical_id, identity_key, best, n_statements, pair_digest,
         n_status > 1 AS conflict,
         CASE WHEN n_status = 1 THEN one_status END AS vex_status,
         CASE WHEN decision_id IS NOT NULL AND d_state = 'decided' AND NOT stale THEN d_status END AS effective_status,
         CASE WHEN decision_id IS NOT NULL AND d_state = 'decided' AND NOT stale THEN 'analyst' ELSE 'none' END AS effective_source,
         CASE WHEN decision_id IS NOT NULL THEN
                CASE WHEN d_state = 'reopened' THEN 'reopened' WHEN stale THEN 'stale' ELSE coalesce(statement_verdict, 'decided') END
              WHEN n_status > 1 THEN 'conflicting'
              WHEN n_statements > 0 THEN 'awaiting_review'
              ELSE 'no_statement' END AS review_state,
         ((decision_id IS NULL AND n_statements > 0) OR n_status > 1 OR (n_status = 1 AND one_status = 'not_affected' AND NOT any_justified)
          OR coalesce(d_state = 'reopened', false) OR stale) AS review_required
  FROM joined
)
"""

REVIEW_STATES = ("no_statement", "awaiting_review", "conflicting", "accepted", "rejected", "decided", "stale", "reopened")


def _summary_params(project_id: uuid.UUID, analysis, canonical_id=None, identity_key=None, canonical_ids=None) -> dict[str, Any]:
    return {"p": project_id, "aid": str(analysis.id) if analysis is not None else None,
            "acat": analysis.completed_at if analysis is not None else None, "cid": canonical_id, "key": identity_key,
            "cids": list(canonical_ids) if canonical_ids is not None else None}


def pair_page(db: Session, project_id: uuid.UUID, analysis, *, status: str | None = None, source: str | None = None,
              review_required: bool | None = None, conflict: bool | None = None, review_state: str | None = None,
              q: str | None = None, canonical_id: str | None = None, identity_key: str | None = None,
              canonical_ids: list[str] | None = None, limit: int = 50, offset: int = 0) -> tuple[list[tuple[str, str]], int]:
    """One page of pair keys (review-required first, then conflicts, then id), filtered in SQL, and the filtered total."""
    params = _summary_params(project_id, analysis, canonical_id, identity_key, canonical_ids)
    where = ["true"]
    if status is not None:
        where.append("effective_status = :f_status"); params["f_status"] = status
    if source is not None:
        where.append("effective_source = :f_source"); params["f_source"] = source
    if review_required is not None:
        where.append("review_required = :f_review"); params["f_review"] = review_required
    if conflict is not None:
        where.append("conflict = :f_conflict"); params["f_conflict"] = conflict
    if review_state is not None:
        where.append("review_state = :f_state"); params["f_state"] = review_state
    if q:
        where.append("canonical_id ILIKE :f_q"); params["f_q"] = _like(q)
    params.update(lim=limit, off=offset)
    rows = db.execute(text(_SUMMARY_SQL + f"SELECT canonical_id, identity_key, count(*) OVER () AS total FROM summary WHERE {' AND '.join(where)} "
                           "ORDER BY review_required DESC, conflict DESC, canonical_id, identity_key LIMIT :lim OFFSET :off"), params).all()
    if rows:
        return [(r.canonical_id, r.identity_key) for r in rows], int(rows[0].total)
    if offset:                                     # past the end: still report the filtered total
        total = db.execute(text(_SUMMARY_SQL + f"SELECT count(*) FROM summary WHERE {' AND '.join(where)}"), params).scalar_one()
        return [], int(total)
    return [], 0


def pair_counts(db: Session, project_id: uuid.UUID, analysis) -> dict[str, Any]:
    """Project-wide pair statistics computed by PostgreSQL in ONE statement (the summary CTE is materialised once);
    no pair is loaded into the application."""
    row = db.execute(text(_SUMMARY_SQL + """
        SELECT (SELECT row_to_json(c) FROM (
                  SELECT count(*) AS pairs, count(*) FILTER (WHERE conflict) AS conflicts,
                         count(*) FILTER (WHERE review_required) AS review_required, count(*) FILTER (WHERE n_statements > 0) AS with_statements,
                         count(*) FILTER (WHERE effective_source = 'analyst') AS decided,
                         count(*) FILTER (WHERE best IS NOT NULL AND effective_source = 'none') AS unreviewed_matches,
                         count(*) FILTER (WHERE review_state = 'awaiting_review') AS awaiting_review FROM summary) c) AS counts,
               (SELECT coalesce(json_object_agg(effective_status, n), '{}') FROM (
                  SELECT effective_status, count(DISTINCT identity_key) AS n FROM summary WHERE effective_status IS NOT NULL
                  GROUP BY effective_status) s) AS by_status,
               (SELECT coalesce(json_object_agg(review_state, n), '{}') FROM (
                  SELECT review_state, count(*) AS n FROM summary GROUP BY review_state) r) AS by_state"""),
        _summary_params(project_id, analysis)).one()
    return {**{k: int(v) for k, v in row.counts.items()}, "components_by_status": {k: int(v) for k, v in row.by_status.items()},
            "review_states": {k: int(v) for k, v in row.by_state.items()}}


def pair_summaries(db: Session, project_id: uuid.UUID, analysis, **narrow) -> dict[tuple[str, str], dict[str, Any]]:
    """Full SQL summary rows keyed by pair (tests and bounded internal use: narrow it, e.g. canonical_ids=...)."""
    rows = db.execute(text(_SUMMARY_SQL + "SELECT * FROM summary"), _summary_params(project_id, analysis, **narrow)).mappings().all()
    return {(r["canonical_id"], r["identity_key"]): dict(r) for r in rows}


def pair_evidence_digest(db: Session, project_id: uuid.UUID, analysis, canonical_id: str, identity_key: str) -> str:
    """Digest of the pair's automated match evidence in the latest completed analysis (workstream E); stored on a
    decision when the analyst decides so a later analysis stales it only if THIS pair's evidence changed."""
    if analysis is None:
        return evidence_digest(())
    rows = db.execute(select(M.source, M.source_id, M.match_class, M.evaluated_version, VulnSourceRecord.raw_sha256)
                      .join(VulnSourceRecord, VulnSourceRecord.id == M.source_record_id)
                      .where(M.analysis_id == analysis.id, M.project_id == project_id, M.canonical_id == canonical_id,
                             M.identity_key == identity_key)).all()
    return evidence_digest(evidence_line(*r) for r in rows)


def correlation_stale(db: Session, project_id: uuid.UUID, latest_inventory) -> bool:
    """Any active completed document correlated before the latest SBOM import (one aggregate query, every document)."""
    return db.execute(select(VexDocument.id).where(
        VexDocument.project_id == project_id, VexDocument.import_status == "completed", VexDocument.lifecycle_status == "active",
        or_(VexDocument.correlated_at.is_(None), VexDocument.correlated_at < latest_inventory)).limit(1)).first() is not None


def document_canonical_ids(db: Session, project_id: uuid.UUID, document_id: uuid.UUID) -> list[str]:
    return list(db.scalars(select(VexStatement.canonical_id).distinct().where(VexStatement.project_id == project_id,
                                                                              VexStatement.document_id == document_id)))


def document_correlation(db: Session, project_id: uuid.UUID, document_id: uuid.UUID) -> dict[str, int]:
    rows = db.execute(select(VexStatement.correlation_status, func.count()).where(
        VexStatement.project_id == project_id, VexStatement.document_id == document_id).group_by(VexStatement.correlation_status)).all()
    return {status: int(n) for status, n in rows}


def unresolved_counts(db: Session, project_id: uuid.UUID) -> dict[str, int]:
    rows = db.execute(select(VexStatement.correlation_status, func.count()).join(
        VexDocument, and_(VexDocument.id == VexStatement.document_id, VexDocument.project_id == VexStatement.project_id))
        .where(VexStatement.project_id == project_id, VexDocument.lifecycle_status == "active", VexDocument.import_status == "completed")
        .group_by(VexStatement.correlation_status)).all()
    return {status: int(n) for status, n in rows}


def document_counts(db: Session, project_id: uuid.UUID) -> dict[str, int]:
    rows = db.execute(select(VexDocument.import_status, VexDocument.lifecycle_status, func.count())
                      .where(VexDocument.project_id == project_id).group_by(VexDocument.import_status, VexDocument.lifecycle_status)).all()
    out = {"total": 0, "completed": 0, "failed": 0, "active": 0, "superseded": 0, "withdrawn": 0}
    for imp, life, n in rows:
        out["total"] += n
        out[imp] += n
        if imp == "completed":
            out[life] += n
    return out


def statement_status_counts(db: Session, project_id: uuid.UUID) -> dict[str, int]:
    rows = db.execute(select(VexStatement.status, func.count()).join(
        VexDocument, and_(VexDocument.id == VexStatement.document_id, VexDocument.project_id == VexStatement.project_id))
        .where(VexStatement.project_id == project_id, VexDocument.lifecycle_status == "active").group_by(VexStatement.status)).all()
    return {s: int(n) for s, n in rows}


# ---------------------------------------------------------------- decisions

def decision(db: Session, project_id: uuid.UUID, decision_id: uuid.UUID) -> VexDecision | None:
    return db.execute(select(VexDecision).where(VexDecision.project_id == project_id, VexDecision.id == decision_id)).scalar_one_or_none()


def decision_for(db: Session, project_id: uuid.UUID, canonical_id: str, identity_key: str) -> VexDecision | None:
    return db.execute(select(VexDecision).where(VexDecision.project_id == project_id, VexDecision.canonical_id == canonical_id,
                                                VexDecision.identity_key == identity_key)).scalar_one_or_none()


def history(db: Session, project_id: uuid.UUID, decision_id: uuid.UUID) -> list[VexDecisionEvent]:
    return list(db.scalars(select(VexDecisionEvent).where(VexDecisionEvent.project_id == project_id,
                                                          VexDecisionEvent.decision_id == decision_id).order_by(VexDecisionEvent.version)))


def component_in_project(db: Session, project_id: uuid.UUID, identity_key: str) -> bool:
    return db.execute(select(SbomComponent.id).where(SbomComponent.project_id == project_id,
                                                     SbomComponent.identity_key == identity_key).limit(1)).first() is not None


# ---------------------------------------------------------------- advanced intelligence (existing catalogue, global, read-only)

def intelligence(db: Session, canonical_id: str) -> dict[str, Any]:
    """Identifiers grouped by kind, source records with dates/status/scores, freshness and source disagreements.
    Nothing is invented: absent scores, dates or identifiers stay absent."""
    record_ids = set(db.scalars(select(VulnSourceRecord.id).where(or_(VulnSourceRecord.canonical_id == canonical_id,
                                                                      VulnSourceRecord.source_id == canonical_id))))
    record_ids |= set(db.scalars(select(VulnAlias.record_id).where(VulnAlias.alias == canonical_id)))
    records = list(db.scalars(select(VulnSourceRecord).where(VulnSourceRecord.id.in_(record_ids)).order_by(VulnSourceRecord.source,
                                                                                                         VulnSourceRecord.source_id)))
    aliases = defaultdict(set)
    for rid, alias in db.execute(select(VulnAlias.record_id, VulnAlias.alias).where(VulnAlias.record_id.in_(record_ids))):
        aliases[rid].add(alias)
    scores: dict[uuid.UUID, list[tuple[str | None, float]]] = defaultdict(list)
    for rid, version, score in db.execute(select(VulnSeverity.record_id, VulnSeverity.cvss_version, VulnSeverity.base_score)
                                          .where(VulnSeverity.record_id.in_(record_ids), VulnSeverity.base_score.is_not(None))):
        scores[rid].append((version, float(score)))
    identifiers: dict[str, set[str]] = {"cve": set(), "ghsa": set(), "osv": set(), "other": set()}
    sources = []
    for r in records:
        for ident in {r.source_id, *aliases[r.id]}:
            norm = normalise_identifier(ident)
            if norm:
                kind = norm[1] if norm[1] in ("cve", "ghsa") else ("osv" if norm[1] in ("pysec", "go", "rustsec", "osv") else "other")
                identifiers[kind].add(norm[0])
        best = max((s for _, s in scores[r.id]), default=None)
        sources.append({"source": r.source, "source_id": r.source_id, "status": r.status, "vuln_status": r.vuln_status,
                        "published_at": r.published_at, "modified_at": r.modified_at, "withdrawn_at": r.withdrawn_at,
                        "imported_at": r.imported_at, "max_cvss_score": best})
    conflicts: list[dict[str, Any]] = []
    statuses = {s["status"] for s in sources}
    if len(statuses) > 1:
        conflicts.append({"code": "source_status_disagreement", "detail": sorted(statuses)})
    scored = [s["max_cvss_score"] for s in sources if s["max_cvss_score"] is not None]
    if len(scored) > 1 and max(scored) - min(scored) >= 2.0:
        conflicts.append({"code": "severity_disagreement", "detail": [min(scored), max(scored)]})
    if len(identifiers["cve"]) > 1:
        conflicts.append({"code": "multiple_cve_identifiers", "detail": sorted(identifiers["cve"])})
    snapshot = db.execute(select(func.max(VulnSyncRun.finished_at)).where(VulnSyncRun.status == "completed")).scalar()
    return {"canonical_id": canonical_id, "identifiers": {k: sorted(v) for k, v in identifiers.items()}, "sources": sources,
            "latest_source_import_at": max((s["imported_at"] for s in sources), default=None), "catalogue_snapshot_at": snapshot,
            "conflicts": conflicts}
