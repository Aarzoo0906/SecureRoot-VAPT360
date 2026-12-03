"""Reconciliation of Phase 2A matches, VEX statements and analyst decisions (Phase 2B). Pure and deterministic.

Unit of decision: one (canonical vulnerability id, component identity key) in one project. Inputs are the
project's latest completed analysis (Phase 2A matches), the applicable statements and the decisions.

Applicable statement: from a completed, ACTIVE document (not superseded / withdrawn), correlated
("resolved") with the component, and with an unambiguous vulnerability identity. Statements that are
unresolved or ambiguous never apply (they are listed separately for review).

Rules
1. Per publisher (the document's stated author, case-folded) only the newest statement counts; older ones
   are "superseded_by_newer" (history, not conflict). Newest = statement timestamp, else the document's
   update / issue time, else the import time; ties broken by import time.
2. Conflict: the newest statements of DIFFERENT publishers carry different statuses. A conflict is never
   resolved automatically: the VEX status stays undetermined and the pair requires review.
3. VEX status: the single status when there is no conflict. It is ADVISORY (stated, unverified provenance).
4. Effective status (trust policy, corrective task M1, 2026-12-02): ONLY a current analyst decision (state
   "decided", not stale) is effective (source "analyst"); otherwise there is none (source "none"). An imported
   statement never becomes the effective status by itself, whatever its status or publisher. Accepting a
   statement = an analyst decision that names it with verdict "accepted" and the same status (enforced by the
   service); a rejected statement stays listed for audit and never influences anything. A VEX status never
   changes the Phase 2A match class, and "affected" is never presented as confirmed exploitability.
5. Review required when: statements await review (no decision yet); conflicting statements; a not_affected
   VEX status without justification or impact statement; a reopened decision; a stale decision.
6. Stale decision (documented rule; made pair-specific in the Phase 2 completion, workstream E): a decision is
   stale when (a) an applicable statement for THIS pair was imported after it ("new_intelligence_after_decision");
   or (b) the automated match evidence of THIS pair changed since the analyst decided ("match_evidence_changed"):
   the decision stores `evidence_digest` = evidence_digest() of the pair's matches at decision time (source, source
   id, match class, evaluated version and the source record's content hash), and the latest completed analysis
   gives a different digest - including the pair no longer being matched at all; or (c) it accepted a statement
   that no longer applies (withdrawn, superseded or no longer correlated; "accepted_statement_no_longer_applicable").
   An analysis that leaves this pair's evidence unchanged does NOT make the decision stale. Decisions recorded
   before migration b6d8f0a2c4e6 have no digest and keep the earlier, broader rule: (b') any later completed
   analysis makes them stale ("new_intelligence_after_decision"). A stale decision is not effective until an
   analyst decides again; its history is never rewritten.
7. Review state of a pair, in priority order: reopened, stale, accepted, rejected, decided (analyst decision
   without a statement), conflicting, awaiting_review, no_statement.

The same rules are evaluated in SQL by repository.pair_summaries() for filtering, counting and pagination;
tests/test_sbom_vex_database.py proves both agree on a mixed dataset.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime

EMPTY_EVIDENCE_DIGEST = hashlib.md5(b"", usedforsecurity=False).hexdigest()


def evidence_line(source: str, source_id: str, match_class: str, evaluated_version: str | None, raw_sha256: str) -> str:
    """One match's evidence identity; repository._SUMMARY_SQL builds exactly the same text."""
    return f"{source}|{source_id}|{match_class}|{evaluated_version or ''}|{raw_sha256}"


def evidence_digest(lines) -> str:
    """md5 over the pair's evidence lines in code-point order joined by newlines (SQL: string_agg ... COLLATE "C").
    A change detector only (not a security function); the empty set has its own fixed digest."""
    return hashlib.md5(chr(10).join(sorted(lines)).encode("utf-8"), usedforsecurity=False).hexdigest()


@dataclass(frozen=True)
class MatchView:
    canonical_id: str
    identity_key: str
    match_class: str                   # confirmed | probable | insufficient_information
    sources: tuple[str, ...]
    evidence: tuple[str, ...] = ()     # evidence_line() of every match row of the pair (workstream E)


@dataclass(frozen=True)
class StatementView:
    id: str
    document_id: str
    canonical_id: str
    identity_key: str
    status: str
    justification: str | None
    impact_statement: str | None
    action_statement: str | None
    publisher: str                     # as stated (unverified)
    effective_at: datetime | None      # statement / document time
    imported_at: datetime


@dataclass(frozen=True)
class DecisionView:
    id: str
    canonical_id: str
    identity_key: str
    status: str
    justification: str | None
    state: str                         # decided | reopened
    statement_id: str | None
    statement_verdict: str | None
    updated_at: datetime
    version: int
    evidence_digest: str | None = None  # None: recorded before workstream E (legacy rule 6 b')


@dataclass
class PairResult:
    canonical_id: str
    identity_key: str
    match_class: str | None
    match_sources: tuple[str, ...]
    statements: list[dict] = field(default_factory=list)
    vex_status: str | None = None
    conflict: bool = False
    effective_status: str | None = None
    effective_source: str = "none"
    review_state: str = "no_statement"
    decision: DecisionView | None = None
    review_required: bool = False
    review_reasons: list[str] = field(default_factory=list)
    explanation: str = ""


def _key(s: StatementView):
    return (s.effective_at or s.imported_at, s.imported_at, s.id)


def publisher_key(publisher: str | None) -> str:
    """Case- and spacing-insensitive publisher identity (lower(), as the SQL summary does)."""
    return " ".join((publisher or "").lower().split()) or "unknown"


def _publisher(s: StatementView) -> str:
    return publisher_key(s.publisher)


def reconcile(matches: list[MatchView], statements: list[StatementView], decisions: list[DecisionView],
              analysis_completed_at: datetime | None) -> list[PairResult]:
    pairs: dict[tuple[str, str], PairResult] = {}
    digests: dict[tuple[str, str], str] = {}
    for m in matches:
        pairs[(m.canonical_id, m.identity_key)] = PairResult(m.canonical_id, m.identity_key, m.match_class, m.sources)
        digests[(m.canonical_id, m.identity_key)] = evidence_digest(m.evidence)
    by_pair: dict[tuple[str, str], list[StatementView]] = {}
    for s in statements:
        by_pair.setdefault((s.canonical_id, s.identity_key), []).append(s)
        pairs.setdefault((s.canonical_id, s.identity_key), PairResult(s.canonical_id, s.identity_key, None, ()))
    decided = {(d.canonical_id, d.identity_key): d for d in decisions}
    for key, d in decided.items():
        pairs.setdefault(key, PairResult(d.canonical_id, d.identity_key, None, ()))

    for key, r in pairs.items():
        sts = sorted(by_pair.get(key, []), key=_key, reverse=True)
        newest: dict[str, StatementView] = {}
        for s in sts:
            newest.setdefault(_publisher(s), s)
        current_ids = {s.id for s in newest.values()}
        d = decided.get(key)
        r.statements = [{"id": s.id, "document_id": s.document_id, "status": s.status, "justification": s.justification,
                         "publisher": s.publisher, "effective_at": s.effective_at, "imported_at": s.imported_at,
                         "superseded_by_newer": s.id not in current_ids, "review": "unreviewed"} for s in sts]
        statuses = {s.status for s in newest.values()}
        r.conflict = len(statuses) > 1
        r.vex_status = next(iter(statuses)) if len(statuses) == 1 else None
        if r.conflict:
            r.review_reasons.append("conflicting_statements")
        if r.vex_status == "not_affected" and not any(s.justification or s.impact_statement for s in newest.values()):
            r.review_reasons.append("not_affected_without_justification")

        r.decision = d
        stale = False
        if d is None:
            if sts:
                r.review_reasons.insert(0, "statement_awaiting_review")
        else:
            if d.state == "reopened":
                r.review_reasons.append("decision_reopened")
            legacy = d.evidence_digest is None and bool(analysis_completed_at and analysis_completed_at > d.updated_at)
            if any(s.imported_at > d.updated_at for s in sts) or legacy:
                r.review_reasons.append("new_intelligence_after_decision")
                stale = True
            if d.evidence_digest is not None and d.evidence_digest != digests.get(key, EMPTY_EVIDENCE_DIGEST):
                r.review_reasons.append("match_evidence_changed")
                stale = True
            if d.statement_id and d.statement_verdict == "accepted" and d.statement_id not in {s.id for s in sts}:
                r.review_reasons.append("accepted_statement_no_longer_applicable")
                stale = True
            if d.state == "decided" and not stale:
                r.effective_status, r.effective_source = d.status, "analyst"
                for s in r.statements:                       # the verdict applies to the named statement only
                    if s["id"] == d.statement_id and d.statement_verdict:
                        s["review"] = d.statement_verdict
        r.review_state = review_state(d is not None, d.state if d else None, stale, d.statement_verdict if d else None,
                                      r.conflict, bool(sts))
        r.review_required = bool(r.review_reasons)
        r.explanation = _explain(r, len(newest))
    return sorted(pairs.values(), key=lambda p: (p.canonical_id, p.identity_key))


def review_state(has_decision: bool, state: str | None, stale: bool, verdict: str | None, conflict: bool, has_statements: bool) -> str:
    if has_decision:
        if state == "reopened":
            return "reopened"
        if stale:
            return "stale"
        return verdict or "decided"                            # accepted | rejected | decided
    if conflict:
        return "conflicting"
    return "awaiting_review" if has_statements else "no_statement"


def _explain(r: PairResult, publishers: int) -> str:
    parts: list[str] = []
    if r.match_class:
        parts.append(f"Phase 2A matched this component as {r.match_class.replace('_', ' ')} (automated matching, not a VEX statement).")
    else:
        parts.append("The latest completed analysis did not match this component to this vulnerability.")
    if not r.statements:
        parts.append("No applicable VEX statement.")
    elif r.conflict:
        parts.append(f"{publishers} publishers state different statuses; the conflict is not resolved automatically.")
    else:
        parts.append(f"Stated VEX status: {r.vex_status.replace('_', ' ')} (by {publishers} publisher{'s' if publishers != 1 else ''};"
                     " provenance unverified; advisory until an analyst accepts it).")
    # Whenever "affected" appears anywhere in this pair (a current statement, the decision or the effective status), say what it means.
    if (any(s["status"] == "affected" and not s["superseded_by_newer"] for s in r.statements)
            or r.effective_status == "affected" or (r.decision is not None and r.decision.status == "affected")):
        parts.append("'Affected' means the product is stated to be affected; it does not confirm exploitability.")
    if r.decision:
        parts.append(f"Analyst decision: {r.decision.status.replace('_', ' ')} ({r.decision.state}).")
    if r.effective_source == "analyst":
        parts.append("The analyst decision is the effective status.")
    elif r.statements:
        parts.append("No effective status: imported VEX statements are advisory until an analyst reviews them.")
    else:
        parts.append("No effective status is determined.")
    if r.review_reasons:
        parts.append("Review required: " + ", ".join(x.replace("_", " ") for x in r.review_reasons) + ".")
    return " ".join(parts)
