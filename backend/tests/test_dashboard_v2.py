"""Dashboard APIs (2026-11-23): real values, filters, organisation scope."""
import pytest

from app.models.enums import UserRole
from tests.conftest import _login
from tests.test_findings_api import seeded  # noqa: F401  (fixture)
from tests.test_multitenancy import MARK, tenant_b  # noqa: F401  (fixture)

D = "/api/v1/dashboard"


def test_summary_counts_match_the_data_and_follow_the_project_filter(client, seeded, project_a, project_b, analyst_headers):  # noqa: F811
    all_ = client.get(f"{D}/summary", headers=analyst_headers).json()
    a = client.get(f"{D}/summary", params={"project_id": str(project_a.id)}, headers=analyst_headers).json()
    b = client.get(f"{D}/summary", params={"project_id": str(project_b.id)}, headers=analyst_headers).json()
    # seeded: project A = 4 findings (1 high, 1 medium, 1 low, 1 info); project B = 1 critical
    assert a["findings_active"] == 4 and a["findings_active_by_severity"]["high"] == 1
    assert b["findings_active_critical"] == 1
    assert all_["findings_active"] == a["findings_active"] + b["findings_active"]
    assert a["projects"] == 1 and all_["projects"] == 2
    assert b["security_score"] == 90.0                      # 100 - 10 * 1 critical
    assert a["scans_total"] >= 3 and isinstance(a["recent_jobs"], list)


def test_filters_by_category_and_severity(client, seeded, project_a, analyst_headers):  # noqa: F811
    api = client.get(f"{D}/summary", params={"project_id": str(project_a.id), "module": "api"}, headers=analyst_headers).json()
    assert api["findings_active"] == 1                       # only the Nuclei finding
    high = client.get(f"{D}/summary", params={"severity": "high"}, headers=analyst_headers).json()
    assert high["findings_active"] == high["findings_active_by_severity"]["high"] == 1
    assert client.get(f"{D}/summary", params={"module": "public_cloud"}, headers=analyst_headers).status_code == 422
    assert client.get(f"{D}/summary", params={"date_from": "2026-12-01", "date_to": "2026-11-01"},
                      headers=analyst_headers).status_code == 422


def test_heatmap_projects_top_vulnerabilities(client, seeded, project_a, analyst_headers):  # noqa: F811
    heat = client.get(f"{D}/asset-severity", headers=analyst_headers).json()
    assert heat[0]["counts"]["critical"] == 1                # riskiest asset first (project B's)
    assert sum(sum(r["counts"].values()) for r in heat) == 5
    projects = client.get(f"{D}/projects", headers=analyst_headers).json()
    assert {p["project_id"] for p in projects} >= {str(project_a.id)}
    top = client.get(f"{D}/top-vulnerabilities", headers=analyst_headers).json()
    assert top[0]["severity"] == "critical" and top[0]["affected_assets"] == 1


def test_activity_trends_and_scanner_health(client, seeded, analyst_headers, viewer_headers):  # noqa: F811
    act = client.get(f"{D}/scan-activity", params={"days": 7}, headers=analyst_headers).json()
    assert len(act["days"]) == 7 and sum(d["completed"] + d["failed"] + d["other"] for d in act["days"]) >= 4
    assert {s["scanner"] for s in act["by_scanner"]} >= {"zap-baseline", "nuclei-api"}
    # Task 4 (2026-11-25): viewer members read scan activity of their projects
    assert client.get(f"{D}/scan-activity", headers=viewer_headers).status_code == 200
    trend = client.get(f"{D}/finding-trends", params={"days": 7}, headers=analyst_headers).json()
    assert len(trend) == 7 and sum(t["new"] for t in trend) == 5 and trend[-1]["open"] == 5
    health = {h["scanner"]: h for h in client.get(f"{D}/scanner-health", headers=analyst_headers).json()}
    assert set(health) == {"zap-baseline", "nuclei-api", "openapi-checks", "mobsf-static", "nmap-discovery", "greenbone-import"}
    assert health["zap-baseline"]["last_status"] is not None and health["mobsf-static"]["last_run_at"] is None


def test_dashboards_never_cross_organisations(client, seeded, tenant_b, project_a, analyst_headers):  # noqa: F811
    hb = _login(client, tenant_b["users"][UserRole.ADMIN].email)
    for path in ("summary", "asset-severity", "scan-activity", "finding-trends", "projects", "top-vulnerabilities",
                 "scanner-health", "recent-activity"):
        r = client.get(f"{D}/{path}", headers=hb)
        assert r.status_code == 200, (path, r.text[:200])
        assert client.get(f"{D}/{path}", params={"project_id": str(project_a.id)}, headers=hb).status_code == 404
    b = client.get(f"{D}/summary", headers=hb).json()
    assert b["findings_active"] == 1 and b["projects"] == 1   # only org B's own finding
    a = client.get(f"{D}/summary", headers=analyst_headers).json()
    assert a["findings_active"] == 5                           # org A unaffected by org B's data
    assert MARK not in client.get(f"{D}/top-vulnerabilities", headers=analyst_headers).text
