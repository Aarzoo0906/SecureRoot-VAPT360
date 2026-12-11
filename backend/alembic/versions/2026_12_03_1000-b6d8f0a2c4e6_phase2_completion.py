"""Phase 2 completion: finding links, risk context, calculated CVSS, KEV/EPSS, async VEX, re-import, stale evidence

Revision ID: b6d8f0a2c4e6
Revises: a4c6e8f0b2d1
Create Date: 2026-12-03 10:00:00

Additive, non-destructive changes (no existing row is rewritten; every new column is nullable or defaulted):

* scan_jobs / scan_profiles: the scan_module CHECK accepts 'sbom' (evidence-only jobs that carry promoted SBOM
  findings, created COMPLETED with profile_id NULL like report imports; never claimable by a worker).
* assets: nullable `criticality` and `exposure` (analyst-managed contextual-risk inputs; NULL = unknown).
* vuln_severities: nullable `calculated_base_score` / `calculation_code` (CVSS calculated from the stored vector,
  kept apart from the source's base_score). Existing rows stay NULL until `python -m app.cli rescore-cvss` runs.
* vuln_sync_runs: source CHECK also accepts 'kev' and 'epss'.
* NEW global tables vuln_kev_entries, vuln_epss_scores (public data, no RLS; vapt360_app SELECT only, writes by
  the operator CLI as table owner - the Phase 2A catalogue convention).
* NEW tenant table sbom_finding_links (RLS tenant_isolation, same expression as the SBOM/VEX tables;
  vapt360_app SELECT/INSERT/DELETE; vapt360_worker and PUBLIC nothing).
* vex_documents: import statuses 'queued' and 'processing' (asynchronous import), processing timestamps,
  error_code, reimport_of_id (composite FK to the same project); content may be held while queued/processing;
  the unique index on (project_id, document_sha256) now covers live (queued/processing/completed) documents
  that are not withdrawn (replaces uq_vex_documents_project_sha256_completed).
* vex_decisions / vex_decision_events: nullable `evidence_digest` (stale-decision accuracy).

Downgrade: reverses each change. It REFUSES (raises) if rows exist that the old schema cannot hold - scan jobs in
module 'sbom', VEX documents in queued/processing state, KEV/EPSS sync runs, or two live documents with the same
bytes (a re-import) - instead of deleting data silently. Dropped columns/tables lose their data (KEV/EPSS rows can
be re-imported from the operator's files; asset criticality/exposure and finding links cannot).
NOT applied to vapt360 or vapt360_test by this change.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'b6d8f0a2c4e6'
down_revision: Union[str, Sequence[str], None] = 'a4c6e8f0b2d1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

APP = "vapt360_app"
WORKER = "vapt360_worker"
TENANT = ("app_current_scope() = 'tenant' AND organization_id = app_current_org() AND project_id IN "
          "(SELECT p.id FROM projects p WHERE p.organization_id = app_current_org())")
MODULES_OLD = "'web', 'api', 'mobile', 'network', 'public_cloud', 'private_cloud'"
MODULES_NEW = MODULES_OLD + ", 'sbom'"
LIVE_OLD = "import_status = 'completed'"
LIVE_NEW = "import_status IN ('queued', 'processing', 'completed') AND lifecycle_status <> 'withdrawn'"


def _if_role(role: str, sql: str) -> str:
    return f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN {sql}; END IF; END $$"


def _refuse_if(sql_exists: str, message: str) -> None:
    op.execute(f"DO $$ BEGIN IF EXISTS ({sql_exists}) THEN RAISE EXCEPTION '{message}'; END IF; END $$")


def upgrade() -> None:
    # ---- scan module 'sbom'
    for table in ("scan_jobs", "scan_profiles"):
        op.drop_constraint(op.f(f"ck_{table}_scan_module"), table, type_="check")
        op.create_check_constraint(op.f(f"ck_{table}_scan_module"), table, f"module IN ({MODULES_NEW})")

    # ---- asset risk context
    op.add_column("assets", sa.Column("criticality", sa.String(length=10), nullable=True))
    op.add_column("assets", sa.Column("exposure", sa.String(length=16), nullable=True))
    op.create_check_constraint(op.f("ck_assets_criticality_values"), "assets",
                               "criticality IS NULL OR criticality IN ('critical', 'high', 'medium', 'low')")
    op.create_check_constraint(op.f("ck_assets_exposure_values"), "assets",
                               "exposure IS NULL OR exposure IN ('internet_facing', 'internal', 'isolated')")

    # ---- calculated CVSS
    op.add_column("vuln_severities", sa.Column("calculated_base_score", sa.Numeric(precision=3, scale=1), nullable=True))
    op.add_column("vuln_severities", sa.Column("calculation_code", sa.String(length=40), nullable=True))
    op.create_check_constraint(op.f("ck_vuln_severities_calculated_score_range"), "vuln_severities",
                               "calculated_base_score IS NULL OR (calculated_base_score >= 0 AND calculated_base_score <= 10)")
    op.create_check_constraint(op.f("ck_vuln_severities_calculation_code_format"), "vuln_severities",
                               "calculation_code IS NULL OR calculation_code ~ '^[a-z0-9_]{1,40}$'")
    op.create_check_constraint(op.f("ck_vuln_severities_calculated_has_code"), "vuln_severities",
                               "calculated_base_score IS NULL OR calculation_code = 'calculated'")

    # ---- KEV / EPSS
    op.drop_constraint(op.f("ck_vuln_sync_runs_source_values"), "vuln_sync_runs", type_="check")
    op.create_check_constraint(op.f("ck_vuln_sync_runs_source_values"), "vuln_sync_runs", "source IN ('osv', 'nvd', 'kev', 'epss')")
    common = [
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
    ]
    op.create_table("vuln_kev_entries",
        sa.Column("cve_id", sa.String(length=30), nullable=False),
        sa.Column("vendor_project", sa.String(length=200), nullable=True),
        sa.Column("product", sa.String(length=200), nullable=True),
        sa.Column("vulnerability_name", sa.String(length=500), nullable=True),
        sa.Column("date_added", sa.Date(), nullable=False),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("known_ransomware", sa.String(length=10), nullable=True),
        sa.Column("catalog_version", sa.String(length=50), nullable=True),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sync_run_id", sa.UUID(), nullable=True),
        *[c.copy() for c in common],
        sa.CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'", name=op.f("ck_vuln_kev_entries_cve_id_format")),
        sa.CheckConstraint("known_ransomware IS NULL OR known_ransomware IN ('known', 'unknown')",
                           name=op.f("ck_vuln_kev_entries_ransomware_values")),
        sa.ForeignKeyConstraint(["sync_run_id"], ["vuln_sync_runs.id"], name=op.f("fk_vuln_kev_entries_sync_run_id_vuln_sync_runs"),
                                ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vuln_kev_entries")),
        sa.UniqueConstraint("cve_id", name=op.f("uq_vuln_kev_entries_cve_id")))
    op.create_table("vuln_epss_scores",
        sa.Column("cve_id", sa.String(length=30), nullable=False),
        sa.Column("epss", sa.Numeric(precision=6, scale=5), nullable=False),
        sa.Column("percentile", sa.Numeric(precision=6, scale=5), nullable=False),
        sa.Column("score_date", sa.Date(), nullable=False),
        sa.Column("model_version", sa.String(length=50), nullable=True),
        sa.Column("sync_run_id", sa.UUID(), nullable=True),
        *[c.copy() for c in common],
        sa.CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'", name=op.f("ck_vuln_epss_scores_cve_id_format")),
        sa.CheckConstraint("epss >= 0 AND epss <= 1 AND percentile >= 0 AND percentile <= 1",
                           name=op.f("ck_vuln_epss_scores_probability_range")),
        sa.ForeignKeyConstraint(["sync_run_id"], ["vuln_sync_runs.id"], name=op.f("fk_vuln_epss_scores_sync_run_id_vuln_sync_runs"),
                                ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vuln_epss_scores")),
        sa.UniqueConstraint("cve_id", name=op.f("uq_vuln_epss_scores_cve_id")))
    for table in ("vuln_kev_entries", "vuln_epss_scores"):            # global public data: no RLS (catalogue convention)
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
        op.execute(_if_role(WORKER, f"REVOKE ALL ON {table} FROM {WORKER}"))
        op.execute(_if_role(APP, f"REVOKE ALL ON {table} FROM {APP}"))
        op.execute(_if_role(APP, f"GRANT SELECT ON {table} TO {APP}"))

    # ---- SBOM -> Finding Management links (tenant data)
    op.create_table("sbom_finding_links",
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("asset_id", sa.UUID(), nullable=False),
        sa.Column("canonical_id", sa.String(length=100), nullable=False),
        sa.Column("identity_key", sa.String(length=64), nullable=False),
        sa.Column("link_kind", sa.String(length=10), nullable=False),
        sa.Column("match_class", sa.String(length=30), nullable=True),
        sa.Column("purl", sa.String(length=2000), nullable=True),
        sa.Column("component_version", sa.String(length=200), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("analysis_id", sa.UUID(), nullable=True),
        sa.Column("sbom_document_id", sa.UUID(), nullable=True),
        sa.Column("scan_job_id", sa.UUID(), nullable=True),
        sa.Column("created_by_id", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.CheckConstraint("link_kind IN ('promoted', 'linked')", name=op.f("ck_sbom_finding_links_link_kind_values")),
        sa.CheckConstraint("match_class IS NULL OR match_class IN ('confirmed', 'probable', 'insufficient_information')",
                           name=op.f("ck_sbom_finding_links_match_class_values")),
        sa.CheckConstraint("identity_key ~ '^[0-9a-f]{64}$' AND canonical_id ~ '^[A-Za-z0-9:_.-]{1,100}$'",
                           name=op.f("ck_sbom_finding_links_key_formats")),
        sa.CheckConstraint("reason IS NULL OR char_length(reason) <= 1000", name=op.f("ck_sbom_finding_links_reason_length")),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], name=op.f("fk_sbom_finding_links_organization"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], name=op.f("fk_sbom_finding_links_project"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["finding_id", "asset_id"], ["findings.id", "findings.asset_id"],
                                name=op.f("fk_sbom_finding_links_finding_asset"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id", "project_id"], ["assets.id", "assets.project_id"],
                                name=op.f("fk_sbom_finding_links_asset_project"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["analysis_id"], ["sbom_vulnerability_analyses.id"], name=op.f("fk_sbom_finding_links_analysis"),
                                ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["sbom_document_id"], ["sbom_documents.id"], name=op.f("fk_sbom_finding_links_document"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], name=op.f("fk_sbom_finding_links_scan_job"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], name=op.f("fk_sbom_finding_links_created_by"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sbom_finding_links")),
        sa.UniqueConstraint("project_id", "asset_id", "canonical_id", "identity_key", name=op.f("uq_sbom_finding_links_pair_asset")))
    op.create_index("ix_sbom_finding_links_finding_id", "sbom_finding_links", ["finding_id"])
    op.create_index("ix_sbom_finding_links_project_pair", "sbom_finding_links", ["project_id", "canonical_id", "identity_key"])
    op.create_index("ix_sbom_finding_links_organization_id", "sbom_finding_links", ["organization_id"])
    op.execute("ALTER TABLE sbom_finding_links ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_isolation ON sbom_finding_links USING ({TENANT}) WITH CHECK ({TENANT})")
    op.execute("REVOKE ALL ON sbom_finding_links FROM PUBLIC")
    op.execute(_if_role(WORKER, f"REVOKE ALL ON sbom_finding_links FROM {WORKER}"))
    op.execute(_if_role(APP, f"REVOKE ALL ON sbom_finding_links FROM {APP}"))
    op.execute(_if_role(APP, f"GRANT SELECT, INSERT, DELETE ON sbom_finding_links TO {APP}"))

    # ---- VEX: asynchronous import, re-import, error code
    op.add_column("vex_documents", sa.Column("processing_started_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("vex_documents", sa.Column("processing_finished_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("vex_documents", sa.Column("error_code", sa.String(length=60), nullable=True))
    op.add_column("vex_documents", sa.Column("reimport_of_id", sa.UUID(), nullable=True))
    op.drop_constraint(op.f("ck_vex_documents_import_status_values"), "vex_documents", type_="check")
    op.create_check_constraint(op.f("ck_vex_documents_import_status_values"), "vex_documents",
                               "import_status IN ('queued', 'processing', 'completed', 'failed')")
    op.drop_constraint(op.f("ck_vex_documents_failed_keeps_no_content"), "vex_documents", type_="check")
    op.create_check_constraint(op.f("ck_vex_documents_failed_keeps_no_content"), "vex_documents",
                               "import_status IN ('queued', 'processing', 'completed') OR content IS NULL")
    op.create_check_constraint(op.f("ck_vex_documents_error_code_format"), "vex_documents",
                               "error_code IS NULL OR error_code ~ '^[a-z0-9_]{1,60}$'")
    op.create_foreign_key(op.f("fk_vex_documents_reimport_of_project"), "vex_documents", "vex_documents",
                          ["reimport_of_id", "project_id"], ["id", "project_id"], ondelete="SET NULL (reimport_of_id)")
    op.drop_index("uq_vex_documents_project_sha256_completed", table_name=op.f("vex_documents"),
                  postgresql_where=sa.text(LIVE_OLD))
    op.create_index("uq_vex_documents_project_sha256_live", "vex_documents", ["project_id", "document_sha256"], unique=True,
                    postgresql_where=sa.text(LIVE_NEW))

    # ---- VEX decisions: evidence digest
    for table in ("vex_decisions", "vex_decision_events"):
        op.add_column(table, sa.Column("evidence_digest", sa.String(length=32), nullable=True))
    op.create_check_constraint(op.f("ck_vex_decisions_evidence_digest_format"), "vex_decisions",
                               "evidence_digest IS NULL OR evidence_digest ~ '^[0-9a-f]{32}$'")


def downgrade() -> None:
    _refuse_if("SELECT 1 FROM scan_jobs WHERE module = 'sbom' UNION ALL SELECT 1 FROM scan_profiles WHERE module = 'sbom'",
               "downgrade refused: scan jobs in module sbom exist (promoted SBOM findings)")
    _refuse_if("SELECT 1 FROM vex_documents WHERE import_status IN ('queued', 'processing')",
               "downgrade refused: VEX documents are queued or processing")
    _refuse_if("SELECT 1 FROM vuln_sync_runs WHERE source IN ('kev', 'epss')",
               "downgrade refused: KEV/EPSS import runs exist")
    _refuse_if("SELECT 1 FROM vex_documents WHERE import_status = 'completed' "
               "GROUP BY project_id, document_sha256 HAVING count(*) > 1",
               "downgrade refused: a withdrawn VEX document was re-imported (same bytes twice)")

    op.drop_constraint(op.f("ck_vex_decisions_evidence_digest_format"), "vex_decisions", type_="check")
    for table in ("vex_decision_events", "vex_decisions"):
        op.drop_column(table, "evidence_digest")

    op.drop_index("uq_vex_documents_project_sha256_live", table_name=op.f("vex_documents"), postgresql_where=sa.text(LIVE_NEW))
    op.create_index("uq_vex_documents_project_sha256_completed", "vex_documents", ["project_id", "document_sha256"], unique=True,
                    postgresql_where=sa.text(LIVE_OLD))
    op.drop_constraint(op.f("fk_vex_documents_reimport_of_project"), "vex_documents", type_="foreignkey")
    op.drop_constraint(op.f("ck_vex_documents_error_code_format"), "vex_documents", type_="check")
    op.drop_constraint(op.f("ck_vex_documents_failed_keeps_no_content"), "vex_documents", type_="check")
    op.create_check_constraint(op.f("ck_vex_documents_failed_keeps_no_content"), "vex_documents",
                               "import_status = 'completed' OR content IS NULL")
    op.drop_constraint(op.f("ck_vex_documents_import_status_values"), "vex_documents", type_="check")
    op.create_check_constraint(op.f("ck_vex_documents_import_status_values"), "vex_documents",
                               "import_status IN ('completed', 'failed')")
    for column in ("reimport_of_id", "error_code", "processing_finished_at", "processing_started_at"):
        op.drop_column("vex_documents", column)

    op.drop_index("ix_sbom_finding_links_organization_id", table_name=op.f("sbom_finding_links"))
    op.drop_index("ix_sbom_finding_links_project_pair", table_name=op.f("sbom_finding_links"))
    op.drop_index("ix_sbom_finding_links_finding_id", table_name=op.f("sbom_finding_links"))
    op.drop_table("sbom_finding_links")
    op.drop_table("vuln_epss_scores")
    op.drop_table("vuln_kev_entries")
    op.drop_constraint(op.f("ck_vuln_sync_runs_source_values"), "vuln_sync_runs", type_="check")
    op.create_check_constraint(op.f("ck_vuln_sync_runs_source_values"), "vuln_sync_runs", "source IN ('osv', 'nvd')")

    for name in ("calculated_has_code", "calculation_code_format", "calculated_score_range"):
        op.drop_constraint(op.f(f"ck_vuln_severities_{name}"), "vuln_severities", type_="check")
    op.drop_column("vuln_severities", "calculation_code")
    op.drop_column("vuln_severities", "calculated_base_score")

    op.drop_constraint(op.f("ck_assets_exposure_values"), "assets", type_="check")
    op.drop_constraint(op.f("ck_assets_criticality_values"), "assets", type_="check")
    op.drop_column("assets", "exposure")
    op.drop_column("assets", "criticality")

    for table in ("scan_profiles", "scan_jobs"):
        op.drop_constraint(op.f(f"ck_{table}_scan_module"), table, type_="check")
        op.create_check_constraint(op.f(f"ck_{table}_scan_module"), table, f"module IN ({MODULES_OLD})")
