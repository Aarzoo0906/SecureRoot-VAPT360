"""What migration b6d8f0a2c4e6 (Phase 2 completion) adds to or changes in tables created by EARLIER migrations.

The earlier migrations' offline tests compare their CREATE TABLE output with today's models. Today's models include
the Phase 2 completion columns and constraints, so those tests compare against the model "as of" their own revision:
today's model minus exactly the items listed here (and with the listed changed CHECK texts restored). Nothing else
is excluded, so any other drift still fails. tests/test_phase2_completion_migration.py proves b6d8f0a2c4e6 adds/changes
exactly these items.
"""
from __future__ import annotations

from typing import Any

LATER: dict[str, dict[str, Any]] = {
    "vuln_severities": {
        "columns": {"calculated_base_score", "calculation_code"},
        "checks_added": {"ck_vuln_severities_calculated_score_range", "ck_vuln_severities_calculation_code_format",
                         "ck_vuln_severities_calculated_has_code"},
    },
    "vuln_sync_runs": {
        "checks_changed": {"ck_vuln_sync_runs_source_values": "source IN ('osv', 'nvd')"},
    },
    "vex_documents": {
        "columns": {"processing_started_at", "processing_finished_at", "error_code", "reimport_of_id"},
        "checks_added": {"ck_vex_documents_error_code_format"},
        "checks_changed": {"ck_vex_documents_import_status_values": "import_status IN ('completed', 'failed')",
                           "ck_vex_documents_failed_keeps_no_content": "import_status = 'completed' OR content IS NULL"},
        "fks_added": {"fk_vex_documents_reimport_of_project"},
        "indexes_replaced": {"uq_vex_documents_project_sha256_live":
                             ("uq_vex_documents_project_sha256_completed", "import_status = 'completed'")},
    },
    "vex_decisions": {
        "columns": {"evidence_digest"},
        "checks_added": {"ck_vex_decisions_evidence_digest_format"},
    },
    "vex_decision_events": {"columns": {"evidence_digest"}},
}


def _key(name: str, table: str, kind: str) -> str:
    """Model constraint names may be stored short ("status_values") or full ("ck_<table>_status_values")."""
    return name if name.startswith(f"{kind}_") else f"{kind}_{table}_{name}"


def columns_before(table: str, spec: dict[str, Any]) -> dict[str, Any]:
    drop = LATER.get(table, {}).get("columns", set())
    return {k: v for k, v in spec.items() if k not in drop}


def constraints_before(table: str, spec: dict[str, Any]) -> dict[str, Any]:
    later = LATER.get(table, {})
    out = {**spec, "fks": dict(spec["fks"]), "checks": dict(spec["checks"])}
    out["fks"] = {k: v for k, v in out["fks"].items() if _key(k, table, "fk") not in later.get("fks_added", set())}
    checks = {}
    for name, text in out["checks"].items():
        full = _key(name, table, "ck")
        if full in later.get("checks_added", set()):
            continue
        checks[name] = later.get("checks_changed", {}).get(full, text)
    out["checks"] = checks
    return out


def indexes_before(expected: dict[str, Any]) -> dict[str, Any]:
    out = dict(expected)
    for table, later in LATER.items():
        for new_name, (old_name, old_where) in later.get("indexes_replaced", {}).items():
            if new_name in out:
                tbl, cols, unique, _ = out.pop(new_name)
                out[old_name] = (tbl, cols, unique, old_where)
    return out
