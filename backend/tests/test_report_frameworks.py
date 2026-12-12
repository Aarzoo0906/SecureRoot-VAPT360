"""Indicative framework and compliance mapping in the PDF report (2026-12-12).

The mapping logic is tested against a small synthetic table so the tests do not depend on the reviewed reference
data; the shipped data file is checked separately for structure and for the promises the report makes about it.
"""
from __future__ import annotations

import copy

import pytest
from pydantic import ValidationError

from app.reports import frameworks
from app.schemas.report import ReportRequest

SAMPLE = {
    "researched_on": "2026-01-01",
    "frameworks": [
        {"key": "fw_a", "name": "Framework A", "group": "compliance", "applicability_note": "Only in scope X.",
         "baseline": [{"id": "A.1", "title": "Manage vulnerabilities"}]},
        {"key": "fw_b", "name": "Framework B", "group": "security", "baseline": []},
    ],
    "fallbacks": {"network": "exposure", "sbom": "components", "cve": "components"},
    "themes": [
        {"key": "injection", "label": "Injection", "cwe_ids": [89, 78],
         "controls": {"fw_a": [{"id": "A.5", "title": "Secure coding"}], "fw_b": [{"id": "B-1", "title": "Input validation"}]}},
        {"key": "exposure", "label": "Network exposure", "cwe_ids": [],
         "controls": {"fw_a": [{"id": "A.7", "title": "Network security"}], "fw_b": []}},
        {"key": "components", "label": "Vulnerable components", "cwe_ids": [1104],
         "controls": {"fw_a": [{"id": "A.5", "title": "Secure coding"}], "fw_b": []}},
        {"key": "general", "label": "General", "cwe_ids": [], "controls": {"fw_a": [], "fw_b": []}},
    ],
    "taxonomies": [
        {"key": "tax_web", "name": "Web Top Ten", "short": "Web", "applies_to": ["web", "api"],
         "categories": [{"id": "W1", "name": "Injection", "cwe_ids": [89]}, {"id": "W2", "name": "Other", "cwe_ids": [200]}]},
        {"key": "tax_all", "name": "Top Weaknesses", "short": "Top", "categories": [{"id": "1", "name": "SQL injection", "cwe_ids": [89]}]},
    ],
    "methodologies": [{"key": "meth", "name": "Method M", "version": "1", "statement": "Covers discovery only.",
                       "elements": [{"name": "Exploitation", "coverage": "No", "note": "Not performed."}]}],
    "sources": ["https://example.test/source"],
}


@pytest.fixture
def sample(monkeypatch):
    data = copy.deepcopy(SAMPLE)
    frameworks.validate(data)
    monkeypatch.setattr(frameworks, "load", lambda: data)
    return data


def item(ref, cwe=None, category="web", cves=()):
    return {"ref": ref, "title": f"Finding {ref}", "cwe": cwe, "cves": list(cves), "category_key": category}


@pytest.mark.parametrize("value, expected", [("CWE-79", 79), ("cwe-79", 79), ("79", 79), (" CWE-1021 ", 1021),
                                             (None, None), ("", None), ("CWE-", None), ("CWE-7x", None), ("OWASP-A1", None)])
def test_cwe_number_never_guesses(value, expected):
    assert frameworks.cwe_number(value) == expected


def test_finding_maps_by_cwe_to_theme_controls_and_published_categories(sample):
    items = [item("F-001", "CWE-89"), item("F-002", "CWE-78")]
    out = frameworks.build(items, selected=None)
    assert items[0]["mapping"] == {"theme": "Injection", "basis": "CWE-89",
                                   "categories": [{"taxonomy": "Web", "label": "W1 Injection"}, {"taxonomy": "Top", "label": "1 SQL injection"}]}
    # CWE-78 is in the theme but in no published category list: the theme's controls apply, no category is invented.
    assert items[1]["mapping"]["categories"] == []
    fw_a = out["frameworks"][0]
    assert fw_a["name"] == "Framework A" and fw_a["baseline"] == [{"id": "A.1", "title": "Manage vulnerabilities"}]
    assert fw_a["controls"] == [{"id": "A.5", "title": "Secure coding", "refs": ["F-001", "F-002"], "count": 2, "more": 0}]
    assert out["security_frameworks"][0]["controls"][0]["id"] == "B-1"
    assert out["with_cwe"] == 2 and out["unmapped"] == 0 and out["finding_total"] == 2


def test_taxonomy_applies_only_to_its_assessment_categories(sample):
    items = [item("F-001", "CWE-89", category="mobile")]
    frameworks.build(items, selected=None)
    assert items[0]["mapping"]["categories"] == [{"taxonomy": "Top", "label": "1 SQL injection"}]


def test_finding_without_cwe_gets_baseline_only_or_a_named_fallback(sample):
    items = [item("F-001"), item("F-002", category="network"), item("F-003", cves=["CVE-2024-0001"]),
             item("F-004", "CWE-99999")]
    out = frameworks.build(items, selected=None)
    assert [i["mapping"]["theme"] for i in items] == ["General", "Network exposure", "Vulnerable components", "General"]
    assert [i["mapping"]["basis"] for i in items] == ["no CWE supplied", "assessment category", "CVE identifier", "no CWE mapping"]
    assert all(i["mapping"]["categories"] == [] for i in items)
    assert out["unmapped"] == 2 and out["with_cwe"] == 1
    controls = {c["id"]: c["refs"] for c in out["frameworks"][0]["controls"]}
    assert controls == {"A.7": ["F-002"], "A.5": ["F-003"]}


def test_selection_restricts_what_is_shown(sample):
    out = frameworks.build([item("F-001", "CWE-89")], selected=["fw_b", "tax_all"])
    assert out["frameworks"] == [] and [f["key"] for f in out["security_frameworks"]] == ["fw_b"]
    assert [t["key"] for t in out["taxonomies"]] == ["tax_all"] and out["methodologies"] == []


def test_long_reference_lists_are_truncated_and_counted(sample, monkeypatch):
    monkeypatch.setattr(frameworks, "MAX_REFS_PER_CONTROL", 3)
    out = frameworks.build([item(f"F-{n:03d}", "CWE-89") for n in range(1, 8)], selected=None)
    c = out["frameworks"][0]["controls"][0]
    assert c["count"] == 7 and len(c["refs"]) == 3 and c["more"] == 4


def test_no_findings_is_an_empty_mapping_not_an_error(sample):
    out = frameworks.build([], selected=None)
    assert out["findings"] == [] and out["frameworks"][0]["controls"] == [] and out["taxonomies"][0]["categories"] == []


@pytest.mark.parametrize("mutate, message", [
    (lambda d: d["themes"][2]["cwe_ids"].append(89), "two themes"),
    (lambda d: d["themes"][0]["controls"].update(nope=[]), "unknown framework"),
    (lambda d: d["themes"][0]["controls"]["fw_a"].append({"id": "", "title": "x"}), "without id or title"),
    (lambda d: d["themes"].pop(), "missing theme general"),
    (lambda d: d["methodologies"][0].update(statement=""), "no statement"),
    (lambda d: d["taxonomies"][0]["categories"][0]["cwe_ids"].append("89"), "bad category"),
])
def test_data_file_mistakes_fail_loudly(mutate, message):
    data = copy.deepcopy(SAMPLE)
    mutate(data)
    with pytest.raises(ValueError, match=message):
        frameworks.validate(data)


# --------------------------------------------------------------------------
# The shipped reference data
# --------------------------------------------------------------------------
def test_shipped_data_is_valid_and_every_theme_covers_every_framework():
    frameworks.load.cache_clear()
    data = frameworks.load()
    keys = {f["key"] for f in data["frameworks"]}
    for theme in data["themes"]:
        assert set(theme["controls"]) == keys, theme["key"]
    for f in data["frameworks"]:
        assert f["baseline"] or f.get("applicability_note"), f["key"]
    assert data["sources"], "the report cites its sources"
    catalogue = frameworks.catalogue()
    assert len({c["key"] for c in catalogue}) == len(catalogue) == len(frameworks.selectable_keys())


def test_shipped_statements_never_claim_certification_or_compliance():
    """The owner's rule: no compliance or certification claims. Alignment statements may say what is covered."""
    data = frameworks.load()
    text = " ".join([m["statement"] for m in data["methodologies"]]
                    + [f.get("applicability_note") or "" for f in data["frameworks"]]).lower()
    for phrase in ("is compliant", "are compliant", "is certified", "certified by", "fully compliant", "guarantee"):
        assert phrase not in text, phrase


def test_request_accepts_known_framework_keys_only():
    known = frameworks.selectable_keys()
    assert ReportRequest(frameworks=known[:2] + known[:1]).frameworks == known[:2]  # de-duplicated
    assert ReportRequest().include_framework_mapping is True and ReportRequest().frameworks is None
    with pytest.raises(ValidationError):
        ReportRequest(frameworks=["not-a-framework"])
    with pytest.raises(ValidationError):
        ReportRequest(frameworks=[])


def test_shipped_web_top_ten_lists_also_cover_mobile_findings():
    """A mobile finding is placed in the OWASP web lists by its CWE, as a cross-reference; the API list stays API-only."""
    finding = {"ref": "F-001", "title": "t", "cwe": "CWE-489", "category_key": "mobile", "cve": None}
    result = frameworks.build([finding], selected=None)
    labels = {c["taxonomy"]: c["label"] for c in finding["mapping"]["categories"]}
    assert labels.get("OWASP Top 10:2025", "").startswith("A02:2025")
    assert not any(t.startswith("OWASP API") for t in labels)
    assert result["finding_total"] == 1
