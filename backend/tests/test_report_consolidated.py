"""Consolidated project PDF (Phase 3, 2026-12-10). Database-free:
`pytest --noconftest -p no:cacheprovider tests/test_report_consolidated.py`.

Covers the category mapping (supply chain = SBOM + container image scanning), the never-silent exclusion count's
scanner classification, the executive posture and observations rules, the component coverage buckets, and the
template: every new section renders from a synthetic context, untrusted text stays escaped, and a report without the
supply chain category keeps the original section numbering.
"""
from __future__ import annotations

import re
from collections import Counter
from types import SimpleNamespace

import pytest

from app.models.enums import ScanModule, Severity
from app.reports import context, renderer, supply_chain
from app.schemas.report import ReportRequest


# ---------------------------------------------------------------- categories
@pytest.mark.parametrize("scanner,category", [
    ("zap-baseline", "web"), ("nuclei-api", "api"), ("openapi-checks", "api"), ("mobsf-static", "mobile"),
    ("nmap-discovery", "network"), ("sbom-analysis", "sbom"), ("syft-image", "sbom"), ("no-such-scanner", "uncategorised"),
])
def test_scanner_category(scanner, category):
    assert context.scanner_category(scanner) == category


def test_supply_chain_jobs_include_container_scans():
    assert context._job_modules([ScanModule.SBOM]) == [ScanModule.SBOM, ScanModule.CONTAINER]
    assert context._job_modules([ScanModule.WEB, ScanModule.API]) == [ScanModule.WEB, ScanModule.API]


def test_every_report_category_has_a_label():
    from app.schemas.report import REPORT_CATEGORIES
    assert set(context.CATEGORY_LABEL) == set(REPORT_CATEGORIES)
    assert context._category_label("nope") == "Uncategorised scanner"


def test_preview_schema_reports_exclusions():
    from app.schemas.report import ReportScopePreview
    assert ReportScopePreview.model_fields["excluded_by_category"].default == 0


# ---------------------------------------------------------------- posture and observations
def test_posture_is_highest_active_severity():
    assert context._posture(Counter({Severity.HIGH: 2, Severity.LOW: 1}), None)["label"] == "High"
    assert context._posture(Counter({Severity.CRITICAL: 1}), None)["key"] == "critical"
    none = context._posture(Counter(), None)
    assert none["label"] == "No active findings" and "not evidence that the assets are secure" in none["text"]


def test_posture_reports_supply_chain_beside_findings_not_in_them():
    supply = supply_context()
    p = context._posture(Counter(), supply)
    assert p["label"] == "No active findings"           # matches are not findings
    assert "3 vulnerability intelligence record(s) (2 SBOM, 1 container image)" in p["supply_chain"]
    assert "highest contextual risk level high" in p["supply_chain"] and "not formal findings" in p["supply_chain"]


def test_observations_state_untested_and_excluded_categories():
    rows = [{"label": "Web application", "state": "Assessed"}, {"label": "Network", "state": "Not tested"},
            {"label": "API", "state": "Attempted: no completed scan (results unavailable)"}]
    obs = context._observations(3, Counter(), Counter({Severity.HIGH: 2}), rows, {"web": 4}, None, 2, 1)
    text = " ".join(obs)
    assert "3 finding(s)" in text and "2 are critical or high" in text
    assert "Not tested in this project: Network" in text and "Attempted without a completed scan" in text
    assert "4 finding(s) matching the other options are outside the selected categories" in text


# ---------------------------------------------------------------- coverage buckets
def cr(status="identified", eco="npm", reason=None, matched=0):
    return SimpleNamespace(identification_status=status, ecosystem=eco, reason_code=reason, confirmed_count=matched,
                           probable_count=0, insufficient_count=0)


@pytest.mark.parametrize("row,expected", [
    (cr(matched=1), "matched"),
    (cr(), "no_known_advisory"),
    (cr(eco="Alpine:v3.20"), "ecosystem_not_loaded"),
    (cr(status="unidentified", eco=None, reason="no_package_identifier"), "unidentified"),
    (cr(status="unidentified", eco=None, reason="unsupported_ecosystem"), "unsupported"),
    (cr(eco=None, reason="unsupported_ecosystem"), "unsupported"),
])
def test_coverage_buckets_never_call_unassessed_safe(row, expected):
    assert supply_chain._coverage_key(row, {"npm", "Packagist", "RubyGems"}) == expected


# ---------------------------------------------------------------- template
def _sev_rows():
    return [{"key": k, "label": k.capitalize(), "count": 0, "pct": 0} for k in ("critical", "high", "medium", "low", "informational")]


def base_context(supply=None, categories=()):
    return {
        "report": {"id": "VAPT-20261210-ABCDEF", "generated_at": "2026-12-10T12:00:00+00:00", "generated_by": "Tester",
                   "classification": "Confidential"},
        "client": {"name": "Client <b>", "industry": None}, "organization": {"name": "SecureRoot"},
        "categories": list(categories),
        "project": {"name": "P", "description": None, "status": "active", "start_date": None, "end_date": None},
        "filters": {"severities": [], "all_severities": True, "statuses": [], "all_statuses": True, "assets": "All project assets",
                    "detected_from": None, "detected_to": None, "include_evidence": True, "include_comments": True,
                    "include_status_history": True},
        "scope": {"assets": [], "assets_in_project": 0, "assets_selected": 0, "authorized_count": 0, "assessed_count": 0,
                  "with_findings_count": 0, "authorizations": [], "modules": [], "scanners": [], "completed_jobs": 0,
                  "other_jobs": 0, "period_start": None, "period_end": None},
        "summary": {"total": 0, "severity_rows": _sev_rows(), "status_rows": [], "active": 0},
        "findings": [], "remediation_groups": [], "limits": {"comments": 20, "history": 30},
        "category_rows": [{"key": "web", "label": "Web application", "selected": True, "state": "Not tested", "completed": 0,
                           "failed": 0, "other": 0, "findings": 0, "excluded": 0}],
        "excluded": {"total": 2, "rows": [{"label": "Software supply chain (SBOM, VEX, container images)", "count": 2}]},
        "posture": context._posture(Counter(), supply), "observations": ["Observation <script>x</script>"],
        "supply_chain": supply, "supply_chain_selected": supply is not None,
        "scan_jobs": {"rows": [{"category": "Web application", "selected": True, "scanner": "OWASP ZAP (baseline)", "status": "failed",
                                "asset": "app", "queued_at": "2026-12-10T09:00:00+00:00", "started_at": None, "finished_at": None,
                                "error": "timeout"}], "total": 1, "truncated": False},
        "assessment_period": {"start": None, "end": None},
    }


def vuln(id_="GHSA-xxxx", sev="high", score=7.5, level="high", *, findings=("F-001",), image=None, kev=False,
         package="lodash", version="4.17.20", fixed=("4.17.21",)):
    return {"id": id_, "summary": "Prototype <img src=x> pollution", "match_key": "confirmed", "match": "Confirmed", "components": 1,
            "score": score, "score_origin": "source", "severity": sev, "risk_level": level,
            "risk_label": supply_chain.RISK_LABEL[level], "risk_score": None, "provisional": level not in ("undetermined",),
            "kev": kev, "epss": 0.0123, "vex": None, "stale": False,
            "components_list": [{"package": package, "version": version, "ecosystem": "npm", "purl": f"pkg:npm/{package}@{version}",
                                 "match": "Confirmed", "fixed": list(fixed)}],
            "components_more": 0, "advisories": [f"OSV {id_}"], "fixed": list(fixed), "details": "Long advisory details <b>x</b>",
            "findings": list(findings), "decisions": [], "image": image}


def record_set(rows, *, total=None, excluded=0, documents=1):
    counts = supply_chain._set_counts(rows, {f"k{i}" for i in range(len(rows))})
    return {"total": len(rows) + excluded if total is None else total, "rows": rows, "excluded_by_severity": excluded,
            "truncated": False, "counts": counts, "documents": documents}


def image(name="node", rows=None, **over):
    rows = [vuln("CVE-2024-1111", image=name, findings=(), package="openssl", version="3.3.2-r0", fixed=("3.3.2-r1",))] if rows is None else rows
    out = {"name": name, "reference": "docker.io/library/node:22", "registry": {"host": "docker.io", "name": "Docker Hub",
                                                                                "auth_mode": "anonymous", "enabled": True},
           "repository": "library/node", "tag": "22", "pinned_digest": None, "resolved_digest": "sha256:" + "c" * 64,
           "index_digest": None, "manifest_digest": "sha256:" + "d" * 64, "config_digest": "sha256:" + "e" * 64,
           "media_type": "application/vnd.oci.image.manifest.v1+json", "platform": "linux/amd64", "os": "Alpine 3.20", "layers": 4,
           "compressed": "52.5 MiB", "uncompressed": "150.0 MiB", "scanner": "syft", "scanner_version": "1.57.2",
           "sbom_format": "cyclonedx-json", "sbom_sha256": "f" * 64, "sbom_size": 1000, "import_status": "imported",
           "imported_at": "2026-12-10T10:01:00+00:00", "scanned_at": "2026-12-10T10:00:00+00:00", "criticality": None, "exposure": None,
           "component_count": 3, "coverage": [{"key": k, "label": label, "count": 1} for k, label, _e in supply_chain.COVERAGE],
           "ecosystems": [{"ecosystem": "npm", "count": 2, "assessed": True}, {"ecosystem": "Alpine:v3.20", "count": 1, "assessed": False}],
           "set": record_set(rows), "promoted": [],
           "history": [{"at": "2026-12-10T10:00:00+00:00", "digest": "sha256:" + "c" * 64, "platform": "linux/amd64",
                        "import_status": "imported", "error": None}],
           "jobs": [{"queued_at": "2026-12-10T09:58:00+00:00", "started_at": "2026-12-10T09:58:05+00:00", "finished_at": None,
                     "status": "failed", "scanner": "syft-image", "error": "destination refused"},
                    {"queued_at": "2026-12-10T09:59:00+00:00", "started_at": "2026-12-10T09:59:05+00:00",
                     "finished_at": "2026-12-10T10:00:00+00:00", "status": "completed", "scanner": "syft-image", "error": None}],
           "jobs_completed": 1, "jobs_failed": 1, "state": "Scanned and analysed"}
    out.update(over)
    return out


def combined(sbom_set, images):
    sets = ([sbom_set] if sbom_set else []) + [i["set"] for i in images if i["set"]]
    ids = {r["id"] for s in sets for r in s["rows"]}
    records = sum(s["total"] for s in sets)
    return {"records": records, "distinct": len(ids), "overlap": records - len(ids),
            "sbom": sbom_set["total"] if sbom_set else 0, "container": sum(i["set"]["total"] for i in images if i["set"]),
            "included": sum(len(s["rows"]) for s in sets), "affected_components": sum(s["counts"]["affected_components"] for s in sets),
            "kev": len({r["id"] for s in sets for r in s["rows"] if r["kev"]})}


def supply_context(sbom_rows=None, images=None, *, analysis=True, decisions=None):
    sbom_rows = [vuln(), vuln("OSV-unscored", "unscored", None, "undetermined", findings=())] if sbom_rows is None else sbom_rows
    images = [image()] if images is None else images
    sbom_set = record_set(sbom_rows) if analysis else None
    sets = ([sbom_set] if sbom_set else []) + [i["set"] for i in images if i["set"]]
    for s in sets:
        s["all_rows"] = s["rows"]
    recs = supply_chain._recommendations(sets)
    for s in sets:
        s.pop("all_rows")
    decisions = [{"canonical_id": "CVE-2022-0002", "component": "rack 2.2.3", "status": "Not affected",
                  "justification": "vulnerable_code_not_in_execute_path", "state": "decided", "comment": "Analyst rationale",
                  "remediation": None, "by": "Ana Lyst", "created_at": "2026-12-09T10:00:00+00:00", "at": "2026-12-10T10:00:00+00:00",
                  "version": 2, "events": 2, "statement_verdict": None, "evidence_refs": 0, "stale": True, "in_analysis": True,
                  "review_state": "decided",
                  "history": [{"version": 1, "action": "created", "status": "Under investigation", "justification": None, "state": "draft",
                               "at": "2026-12-09T10:00:00+00:00", "by": "Ana Lyst"},
                              {"version": 2, "action": "updated", "status": "Not affected", "justification": "vulnerable_code_not_in_execute_path",
                               "state": "decided", "at": "2026-12-10T10:00:00+00:00", "by": "Ana Lyst"}]}] if decisions is None else decisions
    return {
        "options": {"all_assets": True, "all_severities": True, "severities": []},
        "limits": {"components": 3000, "dependencies": 1000, "vulnerabilities": 2000, "components_per_vulnerability": 12,
                   "vex_statements": 500, "vex_decisions": 500},
        "documents": [{"name": "app.cdx.json", "format": "CycloneDX", "spec": "1.6", "serialization": "json", "status": "completed",
                       "validation": "valid", "errors": 0, "warnings": 0, "components": 2, "dependencies": 1,
                       "imported_at": "2026-12-10T10:00:00+00:00", "archived": False, "sha256": "a" * 64, "origin": "Uploaded"},
                      {"name": "bad.json", "format": None, "spec": None, "serialization": None, "status": "failed",
                       "validation": "invalid", "errors": 2, "warnings": 0, "components": 0, "dependencies": 0,
                       "imported_at": "2026-12-10T10:00:00+00:00", "archived": False, "sha256": "b" * 64, "origin": "Uploaded"}],
        "document_counts": {"total": 2, "active": 1, "uploaded_active": 1, "image_active": 0, "failed": 1, "archived": 0,
                            "excluded_by_assets": 0},
        "analysis": {"completed_at": "2026-12-10T11:00:00+00:00", "catalogue_snapshot_at": "2026-12-10T09:00:00+00:00",
                     "catalogue_records": 21468, "documents": 1, "components": 2, "identified": 1, "unidentified": 1,
                     "stale": False} if analysis else None,
        "analysis_pending": False,
        "components": [{"document": "app.cdx.json", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20",
                        "type": "library", "ecosystem": "npm", "coverage_key": "matched", "coverage": "Vulnerabilities matched"},
                       {"document": "app.cdx.json", "name": "busybox", "version": "1.36", "purl": None, "type": "file",
                        "ecosystem": None, "coverage_key": "unidentified", "coverage": "Not identifiable: no package identifier"}],
        "components_total": 2, "components_truncated": False,
        "coverage": [{"key": k, "label": label, "explanation": e, "count": 1} for k, label, e in supply_chain.COVERAGE],
        "coverage_identities": 5, "not_assessed_total": 3,
        "ecosystems": [{"ecosystem": "npm", "total": 1, "matched": 1, "assessed": True, "status": "Assessed"},
                       {"ecosystem": "Alpine:v3.20", "total": 16, "matched": 0, "assessed": False,
                        "status": "Not evaluated: no catalogue data"}],
        "dependencies": [{"document": "app.cdx.json", "source": "app 1.0", "target": "lodash 4.17.20", "type": "depends on",
                          "resolution": "resolved"}],
        "dependencies_total": 1, "dependencies_truncated": False,
        "vex_enabled": True, "exploit_data": {"kev": True, "epss": True},
        "promoted": [{"ref": "F-001", "canonical_id": "GHSA-xxxx", "title": "GHSA-xxxx in lodash", "severity": {"key": "high", "label": "High"},
                      "status": "New", "asset": "app", "asset_type": "web application", "purl": "pkg:npm/lodash@4.17.20",
                      "document_id": None, "asset_id": None}] if any(r["findings"] for r in sbom_rows) else [],
        "sbom_set": sbom_set,
        "containers": {"image_total": len(images), "images_truncated": False, "images": images},
        "combined": combined(sbom_set, images),
        "recommendations": recs,
        "unassessed_recommendations": supply_chain._unassessed_recommendations(Counter({("ecosystem_not_loaded", "Alpine:v3.20"): 16,
                                                                                        ("unidentified", "(no identifier)"): 1})),
        "vex": {"enabled": True,
                "documents": [{"name": "supplier.openvex.json", "format": "OpenVEX", "spec": "0.2.0", "status": "completed",
                               "lifecycle": "active", "author": "Supplier Inc", "role": None, "publisher": None, "provenance": "unverified",
                               "issued_at": None, "statements": 1, "error": None, "imported_at": "2026-12-10T09:00:00+00:00"}],
                "document_counts": {"total": 1}, "statement_total": 1, "statements_truncated": False,
                "statements": [{"vulnerability": "CVE-2022-0001", "canonical_id": "CVE-2022-0001", "product": "pkg:gem/rack@2.2.3",
                                "status": "Not affected", "justification": "component_not_present", "impact": "Supplier says <i>no</i>",
                                "action": None, "timestamp": "2026-12-01T00:00:00+00:00", "document": "supplier.openvex.json",
                                "author": "Supplier Inc", "provenance": "unverified", "lifecycle": "active", "correlation": "resolved",
                                "correlation_reason": None, "components": ["rack 2.2.3"]}],
                "decision_total": len(decisions), "decisions_truncated": False, "decisions": decisions,
                "review": {"pairs": 3, "decided": 1, "with_statements": 1, "conflicts": 0, "review_required": 0,
                           "awaiting_review": 0, "unreviewed": 1}},
    }


def text_of(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def test_template_without_supply_chain_keeps_formal_findings_only():
    """Scenario 1: only formal findings (supply chain category not selected)."""
    html = renderer.render_html(base_context())
    t = text_of(html)
    assert "5. Coverage and scan history" in t and "6. Remediation summary" in t and "7. Scope notes and limitations" in t
    assert "SBOM inventory" not in t and 'id="sbom"' not in html and "vulnerability matches" not in t.lower()
    assert "Formal findings" in t and "Combined vulnerability records" not in t
    assert "Overall risk posture" in t and "Coverage by assessment category" in t and "Key observations" in t
    assert "<script>x" not in html and "&lt;script&gt;x" in html            # observations are escaped
    assert "CVE-" not in t                                                  # nothing invented
    assert "OWASP ZAP (baseline)" in t and "timeout" in t                  # scan history incl. failed job


def test_template_with_supply_chain_renders_every_section():
    """Scenario 4: findings, SBOM and container intelligence together, in their own sections."""
    html = renderer.render_html(base_context(supply_context()))
    t = text_of(html)
    for expected in ("5. Software supply chain: SBOM inventory", "6. SBOM vulnerability intelligence",
                     "7. VEX statements and analyst decisions", "8. Container image security",
                     "9. Container vulnerability intelligence", "10. Coverage and scan history",
                     "11. Remediation summary and recommendations", "12. Scope notes and limitations",
                     "app.cdx.json", "CycloneDX 1.6", "Failed", "pkg:npm/lodash@4.17.20", "Not identifiable: no package identifier",
                     "Not evaluated: no catalogue data", "lodash 4.17.20", "GHSA-xxxx", "Undetermined", "No CVSS score",
                     "Supplier VEX statements", "Analyst VEX decisions", "Supplier Inc", "Ana Lyst", "vulnerable_code_not_in_execute_path",
                     "docker.io", "sha256:" + "c" * 64, "linux/amd64", "Alpine 3.20", "syft 1.57.2", "destination refused",
                     "Software supply chain recommendations", "4.17.21", "F-001", "CVE-2024-1111", "openssl 3.3.2-r0", "3.3.2-r1",
                     "Advisory source(s): OSV GHSA-xxxx", "Components not assessed", "Import the advisory feed"):
        assert expected in t, expected
    assert "<img src=x>" not in html and "<i>no</i>" not in html and "<b>x</b>" not in html   # untrusted text escaped
    assert t.index("Supplier VEX statements") < t.index("Analyst VEX decisions")


def test_at_a_glance_keeps_findings_and_matches_apart():
    """Scenario 5: formal findings, SBOM matches and container matches are separate counts; the combined figure is a
    labelled record count with its distinct-identifier count."""
    ctx = base_context(supply_context())
    ctx["summary"]["total"] = 2
    t = text_of(renderer.render_html(ctx))
    assert re.search(r"Formal findings 2 ", t)
    assert re.search(r"SBOM vulnerability matches 2 ", t) and re.search(r"Container vulnerability matches 1 ", t)
    assert re.search(r"Combined vulnerability records 3 Record count", t)
    assert "not a count of unique vulnerabilities" in t and "3 distinct identifier(s)" in t
    assert "never added into a single" in t


def test_sbom_intelligence_without_promoted_findings():
    """Scenario 2: every SBOM record is listed although none is a finding."""
    rows = [vuln(f"CVE-2024-{n:04d}", findings=()) for n in range(5)]
    t = text_of(renderer.render_html(base_context(supply_context(sbom_rows=rows, images=[]))))
    for n in range(5):
        assert f"CVE-2024-{n:04d}" in t
    assert "Not promoted" in t and "No vulnerability match has been promoted to a finding" in t
    assert "No container image assets are in this report's asset selection" in t


def test_container_intelligence_without_promoted_findings():
    """Scenario 3: every container record is listed, with its image, and none is a finding."""
    rows = [vuln(f"CVE-2023-{n:04d}", findings=(), image="node", package="busybox", version="1.36.1-r29") for n in range(7)]
    ctx = supply_context(sbom_rows=[], images=[image(rows=rows)])
    t = text_of(renderer.render_html(base_context(ctx)))
    for n in range(7):
        assert f"CVE-2023-{n:04d}" in t
    assert "Image: node" in t and "busybox 1.36.1-r29" in t
    assert re.search(r"Container vulnerability matches 7 ", t) and re.search(r"SBOM vulnerability matches 0 ", t)


def test_overlap_between_sets_is_computed_not_assumed():
    shared = vuln("CVE-2024-9999", findings=())
    ctx = supply_context(sbom_rows=[shared], images=[image(rows=[dict(shared, image="node")])])
    assert ctx["combined"] == {**ctx["combined"], "records": 2, "distinct": 1, "overlap": 1}
    t = text_of(renderer.render_html(base_context(ctx)))
    assert "1 distinct identifier(s), 1 appearing in more than one set" in t


def test_vex_keeps_supplier_statements_and_analyst_decisions_apart():
    """Scenario 6: statements and decisions in separate tables; decision timestamps, history and staleness shown."""
    t = text_of(renderer.render_html(base_context(supply_context())))
    st, dec = t.index("7.2 Supplier VEX statements"), t.index("7.3 Analyst VEX decisions")
    assert "component_not_present" in t[st:dec] and "Ana Lyst" not in t[st:dec]
    assert "vulnerable_code_not_in_execute_path" in t[dec:]
    assert "Decision history" in t and "v1 · 09 Dec 2026 10:00 UTC · created · Under investigation" in t
    assert "Stale: the match changed after the decision" in t and "decided 09 Dec 2026" in t and "updated 10 Dec 2026" in t
    assert "stated 01 Dec 2026" in t


def test_severity_exclusions_are_stated():
    """Scenario 8: records outside the selected severities are counted, not silently dropped."""
    ctx = supply_context()
    ctx["sbom_set"] = record_set([vuln()], excluded=1)
    t = text_of(renderer.render_html(base_context(ctx)))
    assert "1 record(s) are outside the selected severities and are counted above but not listed below" in t


def test_options_apply_severity_bands_and_assets():
    """Scenarios 7-9 (unit): unscored records only when every severity is selected; documents by their asset."""
    all_req = ReportRequest()
    opts = supply_chain._Options(all_req, [], True)
    assert all(opts.band_included(b) for b in supply_chain.SEVERITY_BANDS)
    high = supply_chain._Options(ReportRequest(severities=[Severity.HIGH, Severity.CRITICAL]), [], True)
    assert high.band_included("high") and not high.band_included("medium") and not high.band_included("unscored")
    a1, a2 = SimpleNamespace(id="a1"), SimpleNamespace(id="a2")
    picked = supply_chain._Options(all_req, [a1], False)
    assert picked.document_included(SimpleNamespace(asset_id="a1"))
    assert not picked.document_included(SimpleNamespace(asset_id="a2")) and not picked.document_included(SimpleNamespace(asset_id=None))
    assert supply_chain._Options(all_req, [a1, a2], True).document_included(SimpleNamespace(asset_id=None))


def test_empty_and_unanalysed_projects_draw_no_conclusion():
    """Scenario 12: no analysis and no images: nothing is reported as safe."""
    ctx = supply_context(sbom_rows=[], images=[], analysis=False, decisions=[])
    t = text_of(renderer.render_html(base_context(ctx)))
    assert "This is not evidence that the components are free of vulnerabilities" in t
    assert "No container image assets are in this report's asset selection" in t


def test_image_without_completed_scan_is_not_assessed():
    img = image(set=None, component_count=0, jobs=[{"queued_at": "2026-12-10T09:58:00+00:00", "started_at": None, "finished_at": None,
                                                    "status": "failed", "scanner": "syft-image", "error": "registry unreachable"}],
                jobs_completed=0, jobs_failed=1, history=[], state="Scan attempted; no completed scan", scanner=None,
                sbom_format=None, manifest_digest=None)
    t = text_of(renderer.render_html(base_context(supply_context(images=[img]))))
    assert "Not assessed: no completed scan produced an SBOM for this image" in t and "registry unreachable" in t
    assert "not evidence that the image is free of vulnerabilities" in t


def test_missing_cvss_is_undetermined_not_low():
    """Scenario 13."""
    rows = [vuln("OSV-NOSCORE", "unscored", None, "undetermined", findings=())]
    t = text_of(renderer.render_html(base_context(supply_context(sbom_rows=rows, images=[]))))
    i = t.index("OSV-NOSCORE")
    assert "Undetermined" in t[i:i + 300] and "No CVSS score" in t[i:i + 300]
    counts = supply_chain._set_counts(rows, set())
    assert counts["undetermined_risk"] == 1 and {r["key"]: r["count"] for r in counts["severity_rows"]}["unscored"] == 1


def test_large_record_sets_list_every_record():
    """Scenario 15: a large set is paginated by the renderer, never shortened."""
    rows = [vuln(f"CVE-2025-{n:05d}", "medium", 5.0, "medium", findings=()) for n in range(1500)]
    html = renderer.render_html(base_context(supply_context(sbom_rows=rows, images=[])))
    assert all(f"CVE-2025-{n:05d}" in html for n in range(0, 1500, 7)) and html.count('class="record"') == 1500


def test_version_key_is_natural():
    assert sorted(["7.15.1", "7.4.3", "10.0.0", "7.4.10"], key=supply_chain.version_key) == ["7.4.3", "7.4.10", "7.15.1", "10.0.0"]


def test_recommendations_prioritise_and_quote_fixed_versions():
    sets = [{"all_rows": [vuln("A", "critical", 9.8, "critical", findings=("F-002",), fixed=("2.0.10", "2.0.9")),
                          vuln("B", "low", 2.0, "low", findings=(), package="zlib", version="1.3", fixed=()),
                          vuln("C", "high", 7.0, "not_affected", findings=(), package="ignored")]}]
    recs = supply_chain._recommendations(sets)
    assert [r["package"] for r in recs] == ["lodash", "zlib"]            # VEX-closed record omitted
    assert recs[0]["priority"] == "Priority 1" and recs[0]["fixed"] == ["2.0.9", "2.0.10"] and recs[0]["findings"] == ["F-002"]
    assert recs[1]["priority"] == "Priority 3" and "No fixed version is published" in recs[1]["action"]


def test_rendered_pdf_is_valid_when_weasyprint_is_available():
    try:
        pdf = renderer.render_pdf(renderer.render_html(base_context(supply_context())))
    except renderer.RendererUnavailable:
        pytest.skip("WeasyPrint not available")
    assert pdf.startswith(b"%PDF") and len(pdf) > 10_000
