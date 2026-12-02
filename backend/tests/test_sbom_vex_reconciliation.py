"""VEX correlation and reconciliation rules (Phase 2B). Database-free: run with --noconftest."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.modules.sbom_vex.correlation import Inventory, InventoryRow, resolve_vulnerability
from app.modules.sbom_vex.reconciliation import DecisionView, MatchView, StatementView, reconcile

K1, K2, K3, K4, K5 = ("1" * 64, "2" * 64, "3" * 64, "4" * 64, "5" * 64)
T0 = datetime(2026, 12, 1, tzinfo=UTC)

INVENTORY = Inventory([
    InventoryRow(K1, "pkg:npm/p2a-lodash@4.17.20", None),
    InventoryRow(K2, "pkg:pypi/p2a-py@1.3", None),
    InventoryRow(K3, None, "cpe:2.3:a:p2avendor:lib70:1.0:*:*:*:*:*:*:*"),
    InventoryRow(K4, "pkg:deb/debian/openssl@3.0.11?arch=amd64", None),
    InventoryRow(K5, "pkg:deb/debian/openssl@3.0.11?arch=arm64", None),
])


# ---------------------------------------------------------------- correlation

@pytest.mark.parametrize("purl,cpe,status,reason,keys", [
    ("pkg:npm/p2a-lodash@4.17.20", None, "resolved", None, (K1,)),
    ("pkg:npm/p2a-lodash@4.17.20?foo=bar", None, "not_in_project", "component_not_in_project", ()),   # qualifiers must be present
    ("pkg:pypi/P2a_Py@1.3", None, "resolved", None, (K2,)),                     # PEP 503 name normalisation
    ("pkg:npm/p2a-lodash", None, "unresolved", "product_version_unspecified", ()),
    ("pkg:npm/p2a-lodash@4.17.21", None, "not_in_project", "component_not_in_project", ()),
    ("pkg:npm/lodash@4.17.20", None, "not_in_project", "component_not_in_project", ()),     # a similar name is not a match
    ("pkg:deb/debian/openssl@3.0.11", None, "ambiguous", "multiple_component_identities", (K4, K5)),
    ("pkg:deb/debian/openssl@3.0.11?arch=arm64", None, "resolved", None, (K5,)),
    (None, "cpe:2.3:a:p2avendor:lib70:1.0:*:*:*:*:*:*:*", "resolved", None, (K3,)),
    (None, "cpe:2.3:a:p2avendor:lib70:*:*:*:*:*:*:*:*", "unresolved", "cpe_not_specific", ()),
    (None, "cpe:2.3:a:p2avendor:lib70:1.0:sp1:*:*:*:*:*:*", "not_in_project", "component_not_in_project", ()),
    (None, None, "unresolved", "no_product_identifier", ()),
])
def test_exact_identity_correlation(purl, cpe, status, reason, keys):
    r = INVENTORY.correlate(purl, cpe)
    assert (r.status, r.reason, r.identity_keys) == (status, reason, keys)


def test_a_purl_miss_falls_back_to_the_cpe_and_parse_time_problems_are_kept():
    assert INVENTORY.correlate("pkg:npm/absent@1.0.0", "cpe:2.3:a:p2avendor:lib70:1.0:*:*:*:*:*:*:*").identity_keys == (K3,)
    r = INVENTORY.correlate("pkg:npm/p2a-lodash@4.17.20", None, "bom_link_not_supported")
    assert (r.status, r.reason, r.identity_keys) == ("unresolved", "bom_link_not_supported", ())


def test_another_projects_inventory_never_matches():
    other_project = Inventory([InventoryRow("9" * 64, "pkg:npm/somewhere-else@1.0.0", None)])
    assert other_project.correlate("pkg:npm/p2a-lodash@4.17.20", None).status == "not_in_project"


@pytest.mark.parametrize("vid,aliases,catalogue,expected", [
    ("CVE-2099-0001", [], {}, ("CVE-2099-0001", "identifier")),
    ("GHSA-2345-6789-cfgh", ["CVE-2099-0001"], {}, ("CVE-2099-0001", "identifier")),
    ("GHSA-2345-6789-cfgh", [], {"GHSA-2345-6789-cfgh": "CVE-2099-0001"}, ("CVE-2099-0001", "catalogue")),
    ("GHSA-cfgh-jmpq-rvwx", [], {"GHSA-cfgh-jmpq-rvwx": "GHSA-cfgh-jmpq-rvwx"}, ("GHSA-cfgh-jmpq-rvwx", "catalogue")),
    ("GHSA-2345-6789-cfgh", ["CVE-2099-0001", "CVE-2099-0002"], {}, ("GHSA-2345-6789-cfgh", "ambiguous")),
    ("OSV-2099-1", [], {}, ("OSV-2099-1", "not_in_catalogue")),
])
def test_vulnerability_identity_follows_the_phase_2a_canonical_rule(vid, aliases, catalogue, expected):
    assert resolve_vulnerability(vid, aliases, catalogue) == expected


# ---------------------------------------------------------------- reconciliation (trust policy M1, 2026-12-02)

def st(id_, status, publisher="Vendor", at=T0, imported=T0, justification="vulnerable_code_not_present", key=K1, cid="CVE-2099-0001", impact=None):
    return StatementView(id_, f"doc-{id_}", cid, key, status, justification, impact, None, publisher, at, imported)


def dec(status="not_affected", state="decided", updated=T0 + timedelta(days=1), statement_id=None, verdict=None, key=K1):
    return DecisionView("d1", "CVE-2099-0001", key, status, "component_not_present", state, statement_id, verdict, updated, 1)


MATCH = MatchView("CVE-2099-0001", K1, "confirmed", ("osv",))


def one(matches, statements, decisions=(), analysis_at=None):
    results = reconcile(list(matches), list(statements), list(decisions), analysis_at)
    assert len(results) == 1
    return results[0]


def test_no_statement_keeps_the_phase_2a_result_unreviewed_and_undecided():
    r = one([MATCH], [])
    assert (r.match_class, r.vex_status, r.effective_status, r.effective_source, r.review_required, r.review_state) == \
        ("confirmed", None, None, "none", False, "no_statement")
    assert "automated matching" in r.explanation and "No applicable VEX statement" in r.explanation


@pytest.mark.parametrize("status", ["not_affected", "fixed", "affected", "under_investigation"])
def test_an_unreviewed_statement_never_becomes_the_effective_status(status):
    """M1 regression: an imported (unverified) statement is advisory; it cannot suppress or set the effective status."""
    r = one([MATCH], [st("s1", status, justification="vulnerable_code_not_present" if status == "not_affected" else None)])
    assert (r.match_class, r.vex_status, r.effective_status, r.effective_source) == ("confirmed", status, None, "none")
    assert (r.review_state, r.review_required) == ("awaiting_review", True) and r.review_reasons[0] == "statement_awaiting_review"
    assert [x["review"] for x in r.statements] == ["unreviewed"]
    assert "advisory" in r.explanation and "provenance unverified" in r.explanation


def test_a_justified_not_affected_from_any_publisher_still_needs_an_analyst():
    r = one([MATCH], [st("a", "not_affected", publisher="Trusted Looking Vendor Inc."), st("b", "not_affected", publisher="Another")])
    assert r.conflict is False and r.vex_status == "not_affected" and r.effective_source == "none" and r.review_state == "awaiting_review"


def test_accepting_a_statement_makes_the_analyst_decision_effective():
    r = one([MATCH], [st("s1", "not_affected")], [dec("not_affected", statement_id="s1", verdict="accepted")])
    assert (r.effective_status, r.effective_source, r.review_state, r.review_required) == ("not_affected", "analyst", "accepted", False)
    assert [x["review"] for x in r.statements] == ["accepted"]
    assert "analyst decision is the effective status" in r.explanation


def test_a_rejected_statement_stays_listed_and_only_the_analyst_status_counts():
    r = one([MATCH], [st("s1", "not_affected")], [dec("affected", statement_id="s1", verdict="rejected")])
    assert (r.effective_status, r.effective_source, r.review_state) == ("affected", "analyst", "rejected")
    assert [(x["id"], x["review"]) for x in r.statements] == [("s1", "rejected")]


def test_affected_is_never_presented_as_exploitability():
    assert "does not confirm exploitability" in one([MATCH], [st("s1", "affected", justification=None)]).explanation
    r = one([MATCH], [st("a", "not_affected"), st("b", "affected", publisher="Other", justification=None)])
    assert r.conflict and "does not confirm exploitability" in r.explanation
    assert "does not confirm exploitability" in one([MATCH], [], [dec("affected")]).explanation
    assert "exploitability" not in one([MATCH], [st("a", "fixed", justification=None)]).explanation


def test_the_newest_statement_of_a_publisher_supersedes_its_older_ones():
    r = one([MATCH], [st("old", "affected", at=T0, justification=None), st("new", "fixed", at=T0 + timedelta(days=2), justification=None)])
    assert (r.vex_status, r.conflict, r.effective_source) == ("fixed", False, "none")
    assert {x["id"]: x["superseded_by_newer"] for x in r.statements} == {"new": False, "old": True}


def test_ties_are_broken_deterministically_by_import_time_then_id():
    r = one([MATCH], [st("s-a", "affected", justification=None), st("s-b", "fixed", justification=None)])
    assert r.vex_status == "fixed" and {x["id"]: x["superseded_by_newer"] for x in r.statements} == {"s-b": False, "s-a": True}


def test_publishers_are_compared_case_and_space_insensitively():
    r = one([MATCH], [st("a", "affected", publisher="Example  Corp", justification=None),
                      st("b", "fixed", publisher="example corp", at=T0 + timedelta(hours=1), justification=None)])
    assert r.conflict is False and r.vex_status == "fixed"


def test_different_publishers_disagreeing_is_a_conflict_that_is_never_resolved_automatically():
    r = one([MATCH], [st("a", "not_affected", publisher="Vendor"), st("b", "affected", publisher="Third party", justification=None)])
    assert (r.conflict, r.vex_status, r.effective_status, r.effective_source, r.review_state) == (True, None, None, "none", "conflicting")
    assert r.review_required and "conflicting_statements" in r.review_reasons


def test_not_affected_without_justification_requires_review():
    r = one([MATCH], [st("a", "not_affected", justification=None)])
    assert r.review_reasons == ["statement_awaiting_review", "not_affected_without_justification"]
    decided = one([MATCH], [st("a", "not_affected", justification=None)], [dec("affected")])
    assert decided.review_reasons == ["not_affected_without_justification"]
    assert one([MATCH], [st("a", "not_affected", justification=None, impact="not reachable")], [dec("affected")]).review_required is False


def test_a_current_analyst_decision_wins_and_is_explained():
    r = one([MATCH], [st("a", "affected", justification=None)], [dec("not_affected")])
    assert (r.effective_status, r.effective_source, r.review_required, r.review_state) == ("not_affected", "analyst", False, "decided")
    assert "analyst decision is the effective status" in r.explanation


def test_a_decision_overrides_a_conflict_for_the_project_but_the_conflict_stays_visible():
    r = one([MATCH], [st("a", "not_affected"), st("b", "affected", publisher="Other", justification=None)], [dec("affected")])
    assert r.conflict is True and r.effective_source == "analyst" and "conflicting_statements" in r.review_reasons


def test_new_intelligence_after_a_decision_makes_it_stale_and_not_effective():
    later = T0 + timedelta(days=5)
    r = one([MATCH], [st("a", "affected", imported=later, justification=None)], [dec("not_affected")])
    assert "new_intelligence_after_decision" in r.review_reasons and (r.effective_source, r.review_state) == ("none", "stale")
    r = one([MATCH], [], [dec("not_affected")], analysis_at=later)
    assert "new_intelligence_after_decision" in r.review_reasons and (r.effective_source, r.review_state) == ("none", "stale")


def test_a_reopened_decision_is_not_effective_and_requires_review():
    r = one([MATCH], [st("a", "fixed", justification=None)], [dec("fixed", state="reopened")])
    assert r.review_reasons == ["decision_reopened"] and (r.effective_source, r.review_state) == ("none", "reopened")


def test_an_accepted_statement_that_no_longer_applies_makes_the_decision_stale():
    r = one([MATCH], [], [dec("not_affected", statement_id="gone", verdict="accepted")])
    assert "accepted_statement_no_longer_applicable" in r.review_reasons and (r.effective_source, r.review_state) == ("none", "stale")


def test_statements_without_a_phase_2a_match_are_reported_not_hidden():
    r = one([], [st("a", "affected", justification=None, key=K2)])
    assert r.match_class is None and r.vex_status == "affected" and "did not match" in r.explanation


def test_pairs_are_independent_per_component():
    results = reconcile([MATCH, MatchView("CVE-2099-0001", K2, "probable", ("nvd",))], [st("a", "not_affected", key=K1)],
                        [dec("fixed", key=K2)], None)
    assert {(r.identity_key, r.effective_status, r.review_state) for r in results} == {(K1, None, "awaiting_review"),
                                                                                    (K2, "fixed", "decided")}


@pytest.mark.parametrize("args,expected", [
    ((False, None, False, None, False, False), "no_statement"), ((False, None, False, None, False, True), "awaiting_review"),
    ((False, None, False, None, True, True), "conflicting"), ((True, "decided", False, "accepted", True, True), "accepted"),
    ((True, "decided", False, "rejected", False, True), "rejected"), ((True, "decided", False, None, False, False), "decided"),
    ((True, "decided", True, "accepted", False, True), "stale"), ((True, "reopened", True, None, True, True), "reopened"),
])
def test_review_state_priority(args, expected):
    from app.modules.sbom_vex.reconciliation import review_state
    assert review_state(*args) == expected
