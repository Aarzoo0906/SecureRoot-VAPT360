"""Phase 2B: VEX documents, statements, correlations and analyst decisions (tenant data, RLS).

Revision ID: a4c6e8f0b2d1
Revises: e3b5d7f9a1c4
Create Date: 2026-12-02 10:00:00

Five tenant tables (app/models/sbom_vex.py). Every row carries organization_id and project_id; the
policy `tenant_isolation` (same expression as the Phase 1 SBOM and Phase 2A analysis tables) limits each
row to the caller's organisation and to a project of that organisation, for reads and writes. Children
reference parents through composite (id, project_id) keys, so nothing can point into another project.

Privileges (least privilege): vapt360_app may SELECT/INSERT documents, statements, correlations,
decisions and history; it may UPDATE documents (lifecycle, correlation time), statements (correlation
fields) and decisions; it may DELETE only correlation rows (re-correlation replaces them). History is
append-only (no UPDATE/DELETE). vapt360_worker and PUBLIC get nothing.

Reversible: downgrade() drops the five tables (and their data) in dependency order.
NOT applied to vapt360 or vapt360_test by this change.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = 'a4c6e8f0b2d1'
down_revision: Union[str, Sequence[str], None] = 'e3b5d7f9a1c4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLES = ("vex_documents", "vex_statements", "vex_statement_components", "vex_decisions", "vex_decision_events")
APP = "vapt360_app"
WORKER = "vapt360_worker"
APP_GRANTS = {
    "vex_documents": "SELECT, INSERT, UPDATE",
    "vex_statements": "SELECT, INSERT, UPDATE",
    "vex_statement_components": "SELECT, INSERT, DELETE",
    "vex_decisions": "SELECT, INSERT, UPDATE",
    "vex_decision_events": "SELECT, INSERT",
}
TENANT = ("app_current_scope() = 'tenant' AND organization_id = app_current_org() AND project_id IN "
          "(SELECT p.id FROM projects p WHERE p.organization_id = app_current_org())")


def _if_role(role: str, sql: str) -> str:
    return f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN {sql}; END IF; END $$"


def upgrade() -> None:
    op.create_table('vex_documents',
    sa.Column('organization_id', sa.UUID(), nullable=False),
    sa.Column('project_id', sa.UUID(), nullable=False),
    sa.Column('uploaded_by_id', sa.UUID(), nullable=True),
    sa.Column('file_name', sa.String(length=255), nullable=False),
    sa.Column('media_type', sa.String(length=100), nullable=True),
    sa.Column('file_size', sa.BigInteger(), nullable=False),
    sa.Column('document_sha256', sa.String(length=64), nullable=False),
    sa.Column('import_status', sa.String(length=12), nullable=False),
    sa.Column('format', sa.String(length=12), nullable=True),
    sa.Column('spec_version', sa.String(length=20), nullable=True),
    sa.Column('source_document_id', sa.String(length=500), nullable=True),
    sa.Column('source_version', sa.Integer(), nullable=True),
    sa.Column('author', sa.String(length=500), nullable=True),
    sa.Column('author_role', sa.String(length=200), nullable=True),
    sa.Column('publisher', sa.String(length=500), nullable=True),
    sa.Column('issued_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('source_updated_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('provenance', sa.String(length=12), server_default='unverified', nullable=False),
    sa.Column('lifecycle_status', sa.String(length=12), server_default='active', nullable=False),
    sa.Column('superseded_by_id', sa.UUID(), nullable=True),
    sa.Column('withdrawn_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('withdrawn_by_id', sa.UUID(), nullable=True),
    sa.Column('withdrawal_reason', sa.String(length=500), nullable=True),
    sa.Column('statement_count', sa.Integer(), server_default='0', nullable=False),
    sa.Column('correlated_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('validation_errors', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('validation_warnings', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('content', sa.LargeBinary(), nullable=True),
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("(lifecycle_status = 'withdrawn') = (withdrawn_at IS NOT NULL)", name=op.f('ck_vex_documents_withdrawn_at_matches')),
    sa.CheckConstraint("document_sha256 ~ '^[0-9a-f]{64}$'", name=op.f('ck_vex_documents_sha256_format')),
    sa.CheckConstraint("format IS NULL OR format IN ('cyclonedx', 'openvex')", name=op.f('ck_vex_documents_format_values')),
    sa.CheckConstraint("import_status <> 'completed' OR (format IS NOT NULL AND content IS NOT NULL)", name=op.f('ck_vex_documents_completed_has_content')),
    sa.CheckConstraint("import_status = 'completed' OR content IS NULL", name=op.f('ck_vex_documents_failed_keeps_no_content')),
    sa.CheckConstraint("import_status IN ('completed', 'failed')", name=op.f('ck_vex_documents_import_status_values')),
    sa.CheckConstraint("jsonb_typeof(validation_errors) = 'array' AND jsonb_typeof(validation_warnings) = 'array'", name=op.f('ck_vex_documents_issues_are_arrays')),
    sa.CheckConstraint("lifecycle_status IN ('active', 'superseded', 'withdrawn')", name=op.f('ck_vex_documents_lifecycle_values')),
    sa.CheckConstraint("provenance = 'unverified'", name=op.f('ck_vex_documents_provenance_values')),
    sa.CheckConstraint('file_size >= 0 AND file_size <= 5242880 AND statement_count >= 0', name=op.f('ck_vex_documents_sizes_bounded')),
    sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], name=op.f('fk_vex_documents_organization_id_organizations'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_vex_documents_project_id_projects'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['superseded_by_id', 'project_id'], ['vex_documents.id', 'vex_documents.project_id'], name='fk_vex_documents_superseded_by_project', ondelete='SET NULL (superseded_by_id)'),
    sa.ForeignKeyConstraint(['uploaded_by_id'], ['users.id'], name=op.f('fk_vex_documents_uploaded_by_id_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['withdrawn_by_id'], ['users.id'], name=op.f('fk_vex_documents_withdrawn_by_id_users'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_vex_documents')),
    sa.UniqueConstraint('id', 'project_id', name='uq_vex_documents_id_project_id')
    )
    op.create_index('ix_vex_documents_organization_id', 'vex_documents', ['organization_id'], unique=False)
    op.create_index('ix_vex_documents_project_imported', 'vex_documents', ['project_id', 'created_at'], unique=False)
    op.create_index('ix_vex_documents_project_source_id', 'vex_documents', ['project_id', 'source_document_id'], unique=False)
    op.create_index('uq_vex_documents_project_sha256_completed', 'vex_documents', ['project_id', 'document_sha256'], unique=True, postgresql_where=sa.text("import_status = 'completed'"))
    op.create_table('vex_statements',
    sa.Column('organization_id', sa.UUID(), nullable=False),
    sa.Column('project_id', sa.UUID(), nullable=False),
    sa.Column('document_id', sa.UUID(), nullable=False),
    sa.Column('ordinal', sa.Integer(), nullable=False),
    sa.Column('vulnerability_id', sa.String(length=100), nullable=False),
    sa.Column('vulnerability_aliases', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('canonical_id', sa.String(length=100), nullable=False),
    sa.Column('vulnerability_resolution', sa.String(length=20), nullable=False),
    sa.Column('product_ref', sa.String(length=2000), nullable=False),
    sa.Column('product_purl', sa.String(length=2000), nullable=True),
    sa.Column('product_cpe', sa.String(length=1000), nullable=True),
    sa.Column('status', sa.String(length=24), nullable=False),
    sa.Column('status_source', sa.String(length=40), nullable=False),
    sa.Column('justification', sa.String(length=60), nullable=True),
    sa.Column('justification_source', sa.String(length=80), nullable=True),
    sa.Column('impact_statement', sa.Text(), nullable=True),
    sa.Column('action_statement', sa.Text(), nullable=True),
    sa.Column('detail', sa.Text(), nullable=True),
    sa.Column('responses', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('statement_timestamp', sa.DateTime(timezone=True), nullable=True),
    sa.Column('correlation_status', sa.String(length=16), nullable=False),
    sa.Column('correlation_reason', sa.String(length=60), nullable=True),
    sa.Column('source_statement', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.CheckConstraint("correlation_reason IS NULL OR correlation_reason ~ '^[a-z0-9_]{1,60}$'", name=op.f('ck_vex_statements_correlation_reason_format')),
    sa.CheckConstraint("correlation_status IN ('resolved', 'unresolved', 'ambiguous', 'not_in_project')", name=op.f('ck_vex_statements_correlation_values')),
    sa.CheckConstraint("jsonb_typeof(vulnerability_aliases) = 'array' AND jsonb_typeof(responses) = 'array'", name=op.f('ck_vex_statements_lists_are_arrays')),
    sa.CheckConstraint("justification IS NULL OR justification IN ('component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path', 'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist', 'requires_configuration', 'requires_dependency', 'requires_environment', 'protected_by_compiler', 'protected_at_runtime', 'protected_at_perimeter', 'protected_by_mitigating_control')", name=op.f('ck_vex_statements_justification_values')),
    sa.CheckConstraint("status IN ('affected', 'not_affected', 'fixed', 'under_investigation')", name=op.f('ck_vex_statements_status_values')),
    sa.CheckConstraint("vulnerability_id ~ '^[A-Za-z0-9:_.-]{1,100}$' AND canonical_id ~ '^[A-Za-z0-9:_.-]{1,100}$'", name=op.f('ck_vex_statements_vulnerability_id_format')),
    sa.CheckConstraint("vulnerability_resolution IN ('catalogue', 'identifier', 'not_in_catalogue', 'ambiguous')", name=op.f('ck_vex_statements_vulnerability_resolution_values')),
    sa.CheckConstraint('octet_length(source_statement::text) <= 16384', name=op.f('ck_vex_statements_source_bounded')),
    sa.CheckConstraint('ordinal >= 0', name=op.f('ck_vex_statements_ordinal_non_negative')),
    sa.ForeignKeyConstraint(['document_id', 'project_id'], ['vex_documents.id', 'vex_documents.project_id'], name='fk_vex_statements_document_project', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], name='fk_vex_statements_organization', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_vex_statements')),
    sa.UniqueConstraint('document_id', 'ordinal', name='uq_vex_statements_document_ordinal'),
    sa.UniqueConstraint('id', 'project_id', name='uq_vex_statements_id_project_id')
    )
    op.create_index('ix_vex_statements_document_id', 'vex_statements', ['document_id'], unique=False)
    op.create_index('ix_vex_statements_project_canonical', 'vex_statements', ['project_id', 'canonical_id'], unique=False)
    op.create_table('vex_statement_components',
    sa.Column('organization_id', sa.UUID(), nullable=False),
    sa.Column('project_id', sa.UUID(), nullable=False),
    sa.Column('statement_id', sa.UUID(), nullable=False),
    sa.Column('identity_key', sa.String(length=64), nullable=False),
    sa.Column('match_method', sa.String(length=8), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.CheckConstraint("identity_key ~ '^[0-9a-f]{64}$'", name=op.f('ck_vex_statement_components_identity_key_format')),
    sa.CheckConstraint("match_method IN ('purl', 'cpe')", name=op.f('ck_vex_statement_components_match_method_values')),
    sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], name='fk_vex_statement_components_organization', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['statement_id', 'project_id'], ['vex_statements.id', 'vex_statements.project_id'], name='fk_vex_statement_components_statement_project', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_vex_statement_components')),
    sa.UniqueConstraint('statement_id', 'identity_key', name='uq_vex_statement_components_statement_identity')
    )
    op.create_index('ix_vex_statement_components_project_identity', 'vex_statement_components', ['project_id', 'identity_key'], unique=False)
    op.create_table('vex_decisions',
    sa.Column('organization_id', sa.UUID(), nullable=False),
    sa.Column('project_id', sa.UUID(), nullable=False),
    sa.Column('canonical_id', sa.String(length=100), nullable=False),
    sa.Column('identity_key', sa.String(length=64), nullable=False),
    sa.Column('status', sa.String(length=24), nullable=False),
    sa.Column('justification', sa.String(length=60), nullable=True),
    sa.Column('state', sa.String(length=12), nullable=False),
    sa.Column('comment', sa.Text(), nullable=True),
    sa.Column('evidence_refs', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('remediation', sa.Text(), nullable=True),
    sa.Column('statement_id', sa.UUID(), nullable=True),
    sa.Column('statement_verdict', sa.String(length=10), nullable=True),
    sa.Column('decided_by_id', sa.UUID(), nullable=True),
    sa.Column('version', sa.Integer(), server_default='1', nullable=False),
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("identity_key ~ '^[0-9a-f]{64}$' AND canonical_id ~ '^[A-Za-z0-9:_.-]{1,100}$'", name=op.f('ck_vex_decisions_key_formats')),
    sa.CheckConstraint("jsonb_typeof(evidence_refs) = 'array'", name=op.f('ck_vex_decisions_evidence_is_array')),
    sa.CheckConstraint("justification IS NULL OR justification IN ('component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path', 'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist', 'requires_configuration', 'requires_dependency', 'requires_environment', 'protected_by_compiler', 'protected_at_runtime', 'protected_at_perimeter', 'protected_by_mitigating_control')", name=op.f('ck_vex_decisions_justification_values')),
    sa.CheckConstraint("state IN ('decided', 'reopened')", name=op.f('ck_vex_decisions_state_values')),
    sa.CheckConstraint("statement_verdict IS NULL OR statement_verdict IN ('accepted', 'rejected')", name=op.f('ck_vex_decisions_verdict_values')),
    sa.CheckConstraint("status IN ('affected', 'not_affected', 'fixed', 'under_investigation')", name=op.f('ck_vex_decisions_status_values')),
    sa.CheckConstraint('version >= 1', name=op.f('ck_vex_decisions_version_positive')),
    sa.ForeignKeyConstraint(['decided_by_id'], ['users.id'], name=op.f('fk_vex_decisions_decided_by_id_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], name=op.f('fk_vex_decisions_organization_id_organizations'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_vex_decisions_project_id_projects'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['statement_id', 'project_id'], ['vex_statements.id', 'vex_statements.project_id'], name='fk_vex_decisions_statement_project', ondelete='SET NULL (statement_id)'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_vex_decisions')),
    sa.UniqueConstraint('id', 'project_id', name='uq_vex_decisions_id_project_id'),
    sa.UniqueConstraint('project_id', 'canonical_id', 'identity_key', name='uq_vex_decisions_project_vulnerability_component')
    )
    op.create_index('ix_vex_decisions_organization_id', 'vex_decisions', ['organization_id'], unique=False)
    op.create_table('vex_decision_events',
    sa.Column('organization_id', sa.UUID(), nullable=False),
    sa.Column('project_id', sa.UUID(), nullable=False),
    sa.Column('decision_id', sa.UUID(), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('action', sa.String(length=10), nullable=False),
    sa.Column('status', sa.String(length=24), nullable=False),
    sa.Column('justification', sa.String(length=60), nullable=True),
    sa.Column('state', sa.String(length=12), nullable=False),
    sa.Column('comment', sa.Text(), nullable=True),
    sa.Column('evidence_refs', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('remediation', sa.Text(), nullable=True),
    sa.Column('statement_id', sa.UUID(), nullable=True),
    sa.Column('statement_verdict', sa.String(length=10), nullable=True),
    sa.Column('actor_id', sa.UUID(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.CheckConstraint("action IN ('created', 'updated', 'reopened')", name=op.f('ck_vex_decision_events_action_values')),
    sa.CheckConstraint("jsonb_typeof(evidence_refs) = 'array'", name=op.f('ck_vex_decision_events_evidence_is_array')),
    sa.CheckConstraint("state IN ('decided', 'reopened')", name=op.f('ck_vex_decision_events_state_values')),
    sa.CheckConstraint("status IN ('affected', 'not_affected', 'fixed', 'under_investigation')", name=op.f('ck_vex_decision_events_status_values')),
    sa.CheckConstraint('version >= 1', name=op.f('ck_vex_decision_events_version_positive')),
    sa.ForeignKeyConstraint(['actor_id'], ['users.id'], name=op.f('fk_vex_decision_events_actor_id_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['decision_id', 'project_id'], ['vex_decisions.id', 'vex_decisions.project_id'], name='fk_vex_decision_events_decision_project', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], name='fk_vex_decision_events_organization', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_vex_decision_events')),
    sa.UniqueConstraint('decision_id', 'version', name='uq_vex_decision_events_decision_version')
    )
    op.create_index('ix_vex_decision_events_project_id', 'vex_decision_events', ['project_id'], unique=False)

    # ------------------------------------------------------------ RLS and privileges
    for table in TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {table} USING ({TENANT}) WITH CHECK ({TENANT})")
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
        op.execute(_if_role(WORKER, f"REVOKE ALL ON {table} FROM {WORKER}"))
        op.execute(_if_role(APP, f"REVOKE ALL ON {table} FROM {APP}"))
        op.execute(_if_role(APP, f"GRANT {APP_GRANTS[table]} ON {table} TO {APP}"))


def downgrade() -> None:
    op.drop_index('ix_vex_decision_events_project_id', table_name='vex_decision_events')
    op.drop_table('vex_decision_events')
    op.drop_index('ix_vex_decisions_organization_id', table_name='vex_decisions')
    op.drop_table('vex_decisions')
    op.drop_index('ix_vex_statement_components_project_identity', table_name='vex_statement_components')
    op.drop_table('vex_statement_components')
    op.drop_index('ix_vex_statements_project_canonical', table_name='vex_statements')
    op.drop_index('ix_vex_statements_document_id', table_name='vex_statements')
    op.drop_table('vex_statements')
    op.drop_index('uq_vex_documents_project_sha256_completed', table_name='vex_documents', postgresql_where=sa.text("import_status = 'completed'"))
    op.drop_index('ix_vex_documents_project_source_id', table_name='vex_documents')
    op.drop_index('ix_vex_documents_project_imported', table_name='vex_documents')
    op.drop_index('ix_vex_documents_organization_id', table_name='vex_documents')
    op.drop_table('vex_documents')
