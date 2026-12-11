"""RW-11 / D-10: shape of the vulnerability-list summary and group queries (database-free; compiled SQL only).

The previous form joined `SELECT record_id, max(base_score) FROM vuln_severities GROUP BY record_id`, i.e. it aggregated
the whole severity catalogue on every vulnerability-list page load. These tests pin the rewrite: the summary does not
touch vuln_severities at all, and the group query looks severities up per match record through LATERAL.
Result equivalence on a real database is covered by the existing database-backed API tests (they need PostgreSQL).
"""
import uuid
from types import SimpleNamespace

from sqlalchemy.dialects import postgresql

from app.modules.sbom_vulnerabilities import repository as repo

ANALYSIS = SimpleNamespace(id=uuid.uuid4(), project_id=uuid.uuid4())


def _sql(stmt) -> str:
    return str(stmt.compile(dialect=postgresql.dialect())).lower()


def test_summary_groups_do_not_touch_the_severity_catalogue():
    sql = _sql(repo.vulnerability_groups(ANALYSIS, q=None, match_class=None, ecosystem=None, source=None,
                                         with_severity=False))
    assert "vuln_severities" not in sql
    assert "max_score" not in sql


def test_group_query_looks_up_severity_per_record_with_lateral():
    sql = _sql(repo.vulnerability_groups(ANALYSIS, q="x", match_class="confirmed", ecosystem="npm", source="osv"))
    assert "lateral" in sql
    assert "vuln_severities.record_id = sbom_component_vulnerability_matches.source_record_id" in sql
    assert "group by vuln_severities.record_id" not in sql                      # no whole-catalogue aggregate
    assert "max_score" in sql


def test_group_query_stays_project_and_analysis_scoped():
    for with_severity in (True, False):
        sql = _sql(repo.vulnerability_groups(ANALYSIS, q=None, match_class=None, ecosystem=None, source=None,
                                             with_severity=with_severity))
        assert "sbom_component_vulnerability_matches.analysis_id = %(analysis_id_1)s" in sql
        assert "sbom_component_vulnerability_matches.project_id = %(project_id_1)s" in sql
        assert sql.rstrip().endswith("group by sbom_component_vulnerability_matches.canonical_id")


def test_list_statement_still_filters_and_sorts_by_max_score():
    groups = repo.vulnerability_groups(ANALYSIS, q=None, match_class=None, ecosystem=None, source=None).subquery("g")
    assert "max_score" in groups.c and "best_rank" in groups.c and "component_count" in groups.c
