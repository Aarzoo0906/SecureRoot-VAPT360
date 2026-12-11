"""Phase 2 completion, workstream E: a decision goes stale only when ITS pair's evidence changes (pure, --noconftest).

The SQL mirror (repository._SUMMARY_SQL) is proven equal on PostgreSQL in tests/test_phase2_completion_database.py.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.modules.sbom_vex.reconciliation import (
    EMPTY_EVIDENCE_DIGEST, DecisionView, MatchView, StatementView, evidence_digest, evidence_line, reconcile,
)

T0 = datetime(2026, 12, 3, 9, 0, tzinfo=UTC)
CVE, OTHER = "CVE-2021-23337", "CVE-2020-8203"
KEY, KEY2 = "a" * 64, "b" * 64
LINE = evidence_line("osv", "GHSA-35jh-r3h4-6jhm", "confirmed", "4.17.20", "1" * 64)


def match(cid=CVE, key=KEY, lines=(LINE,), cls="confirmed"):
    return MatchView(cid, key, cls, ("osv",), tuple(lines))


def decision(cid=CVE, key=KEY, digest=evidence_digest([LINE]), updated=T0, state="decided", statement_id=None, verdict=None):
    return DecisionView("d1", cid, key, "not_affected", "vulnerable_code_not_in_execute_path", state, statement_id, verdict,
                        updated, 1, digest)


def pair(results, cid=CVE, key=KEY):
    return next(r for r in results if (r.canonical_id, r.identity_key) == (cid, key))


def test_digest_is_order_independent_and_empty_has_a_fixed_value():
    a, b = evidence_line("osv", "A", "confirmed", None, "2" * 64), LINE
    assert evidence_digest([a, b]) == evidence_digest([b, a]) and evidence_digest([]) == EMPTY_EVIDENCE_DIGEST
    assert evidence_line("nvd", "CVE-1", "probable", None, "f" * 64) == "nvd|CVE-1|probable||" + "f" * 64


def test_a_later_analysis_with_unchanged_evidence_keeps_the_decision_effective():
    r = pair(reconcile([match()], [], [decision()], T0 + timedelta(days=3)))
    assert (r.effective_status, r.effective_source, r.review_state, r.review_reasons) == ("not_affected", "analyst", "decided", [])


def test_unrelated_evidence_changes_do_not_stale_other_pairs():
    other_line = evidence_line("osv", "GHSA-x", "probable", "1.0.0", "9" * 64)
    results = reconcile([match(), match(OTHER, KEY2, [other_line + "-changed"])], [],
                        [decision(), decision(OTHER, KEY2, evidence_digest([other_line]))], T0 + timedelta(hours=1))
    assert pair(results).review_state == "decided"
    assert pair(results, OTHER, KEY2).review_state == "stale"


def test_changed_source_record_or_match_class_or_version_stales_with_an_explicit_reason():
    for changed in (evidence_line("osv", "GHSA-35jh-r3h4-6jhm", "confirmed", "4.17.20", "2" * 64),       # record content
                    evidence_line("osv", "GHSA-35jh-r3h4-6jhm", "probable", "4.17.20", "1" * 64),        # match class
                    evidence_line("osv", "GHSA-35jh-r3h4-6jhm", "confirmed", "4.17.19", "1" * 64)):      # evaluated version
        r = pair(reconcile([match(lines=[changed])], [], [decision()], T0 + timedelta(hours=1)))
        assert r.review_state == "stale" and "match_evidence_changed" in r.review_reasons and r.effective_status is None


def test_an_additional_source_record_stales():
    nvd = evidence_line("nvd", CVE, "probable", None, "3" * 64)
    r = pair(reconcile([match(lines=[LINE, nvd])], [], [decision()], T0))
    assert r.review_state == "stale" and r.review_reasons == ["match_evidence_changed"]


def test_a_pair_no_longer_matched_stales():
    r = pair(reconcile([], [], [decision()], T0 + timedelta(hours=1)))
    assert r.review_state == "stale" and "match_evidence_changed" in r.review_reasons and r.match_class is None


def test_a_decision_made_without_a_match_stays_valid_while_there_is_still_none():
    r = pair(reconcile([], [], [decision(digest=EMPTY_EVIDENCE_DIGEST)], T0 + timedelta(days=1)))
    assert r.review_state == "decided" and r.effective_source == "analyst"


def test_a_newer_statement_for_this_pair_still_stales():
    st = StatementView("s1", "doc", CVE, KEY, "affected", None, None, None, "Vendor", T0, T0 + timedelta(minutes=5))
    r = pair(reconcile([match()], [st], [decision()], None))
    assert r.review_state == "stale" and r.review_reasons[0] == "new_intelligence_after_decision"


def test_legacy_decisions_without_a_digest_keep_the_broader_rule():
    legacy = decision(digest=None)
    assert pair(reconcile([match()], [], [legacy], T0 + timedelta(seconds=1))).review_state == "stale"
    assert pair(reconcile([match()], [], [legacy], T0 - timedelta(seconds=1))).review_state == "decided"


def test_accepted_statement_withdrawn_still_stales_and_history_is_not_rewritten():
    d = decision(statement_id="s-gone", verdict="accepted")
    r = pair(reconcile([match()], [], [d], None))
    assert r.review_state == "stale" and "accepted_statement_no_longer_applicable" in r.review_reasons
    assert r.decision is d and d.status == "not_affected"            # the decision itself is untouched


def test_reopened_decision_stays_reopened_and_auditable():
    r = pair(reconcile([match()], [], [decision(state="reopened")], None))
    assert r.review_state == "reopened" and r.effective_status is None and "decision_reopened" in r.review_reasons
