"""Report categories and promoted SBOM findings (2026-12-10). Database-free:
`pytest --noconftest -p no:cacheprovider tests/test_report_sbom_category.py`.

Before: unticking any of web/api/mobile/network turned the category filter into a scanner list built from the
scanning adapters only, so promoted SBOM / container findings (scanner "sbom-analysis") disappeared silently.
Now "sbom" is a category of its own: included while it is selected, excluded only when the user leaves it out.
"""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.models.enums import ScanModule
from app.reports import context
from app.schemas.report import REPORT_CATEGORIES, ReportRequest


def test_sbom_is_a_report_category():
    assert ScanModule.SBOM in REPORT_CATEGORIES
    assert ReportRequest(modules=["sbom"]).modules == [ScanModule.SBOM]
    assert ReportRequest(modules=["web", "api", "mobile", "network", "sbom"]).modules is not None


@pytest.mark.parametrize("bad", [["public_cloud"], ["private_cloud"], ["container"], ["web", "nope"]])
def test_other_modules_are_still_refused(bad):
    with pytest.raises(ValidationError):
        ReportRequest(modules=bad)


def test_no_filter_means_every_finding():
    assert context._module_scanners(ReportRequest()) is None


def test_web_only_excludes_promoted_sbom_findings_explicitly():
    scanners = context._module_scanners(ReportRequest(modules=["web"]))
    assert "zap-baseline" in scanners and "sbom-analysis" not in scanners


def test_unticking_web_keeps_promoted_sbom_findings():
    scanners = context._module_scanners(ReportRequest(modules=["api", "mobile", "network", "sbom"]))
    assert "sbom-analysis" in scanners
    assert "zap-baseline" not in scanners


def test_sbom_only_selects_supply_chain_scanners_only():
    # Phase 3: the supply chain category also covers container image scanning (it produces SBOMs, never other findings)
    scanners = context._module_scanners(ReportRequest(modules=["sbom"]))
    assert set(scanners) == {"sbom-analysis", "syft-image"}


def test_scanner_label_for_promoted_findings():
    assert context._scanner("sbom-analysis") == "SBOM vulnerability analysis"


def test_scanner_id_matches_the_promotion_module():
    from app.modules.sbom_vulnerabilities.finding_link import SCANNER_ID
    assert context.CATEGORY_EXTRA_SCANNERS[ScanModule.SBOM] == (SCANNER_ID,)
