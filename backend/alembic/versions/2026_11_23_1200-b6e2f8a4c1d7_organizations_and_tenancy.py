"""organizations (multi-tenancy), super_admin role, tenant columns, audit integrity

Revision ID: b6e2f8a4c1d7
Revises: a1d4c7e2b9f3
Create Date: 2026-11-23 12:00:00.000000

Forward-only data handling, no row is deleted:

1. organizations: new table; ONE default organisation "SecureRoot" (slug
   `secureroot`) is inserted. Every pre-tenancy row is assigned to it (the
   platform had exactly one operator before this revision).
2. users.organization_id (FK RESTRICT): every existing user -> default org.
   Role CHECK gains `super_admin`; CHECK ck_users_org_matches_role makes
   "super_admin <=> no organisation". Existing `admin` users stay `admin`,
   which now means Organisation Admin of the default organisation (their
   access is unchanged). No account is promoted to super_admin by migration.
3. clients.organization_id NOT NULL; client names become unique PER
   organisation (was platform-wide); UNIQUE(id, organization_id) for the FK below.
4. projects.organization_id NOT NULL, backfilled from the client; composite FK
   (client_id, organization_id) -> clients(id, organization_id) so a project can
   never sit under another organisation's client; project codes become unique
   per organisation (was platform-wide).
5. audit_events.organization_id (nullable: platform events), backfilled from
   the project, else from the actor. FKs to users / projects / scan_jobs change
   from SET NULL to RESTRICT (history can no longer be detached). asset_id stays
   SET NULL (assets without assessment history remain deletable; the event
   keeps project, organisation, actor and metadata).
6. Audit integrity: a trigger rejects UPDATE and DELETE on audit_events and a
   statement trigger rejects TRUNCATE. The only UPDATE allowed is the FK action
   that nulls asset_id (nothing else may change in that statement). A
   maintenance escape exists only for a superuser session that sets
   `app.audit_maintenance = 'on'` (test-suite cleanup); the application role
   (migration c3f9a7d2e5b8) is not a superuser.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'b6e2f8a4c1d7'
down_revision: Union[str, Sequence[str], None] = 'a1d4c7e2b9f3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

DEFAULT_ORG_ID = "5ec00700-0000-4000-8000-000000000001"

AUDIT_GUARD = """
CREATE OR REPLACE FUNCTION audit_events_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE su boolean;
BEGIN
  SELECT rolsuper INTO su FROM pg_roles WHERE rolname = session_user;
  IF coalesce(su, false) AND current_setting('app.audit_maintenance', true) = 'on' THEN
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
  END IF;
  IF TG_OP = 'UPDATE'
     AND NEW.asset_id IS NULL AND OLD.asset_id IS NOT NULL
     AND (to_jsonb(NEW) - 'asset_id') = (to_jsonb(OLD) - 'asset_id') THEN
    RETURN NEW;   -- ON DELETE SET NULL from assets: the only permitted change
  END IF;
  RAISE EXCEPTION 'audit_events is append-only (% refused)', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END $$;
"""

AUDIT_TRUNCATE_GUARD = """
CREATE OR REPLACE FUNCTION audit_events_no_truncate() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE su boolean;
BEGIN
  SELECT rolsuper INTO su FROM pg_roles WHERE rolname = session_user;
  IF coalesce(su, false) AND current_setting('app.audit_maintenance', true) = 'on' THEN
    RETURN NULL;
  END IF;
  RAISE EXCEPTION 'audit_events is append-only (TRUNCATE refused)' USING ERRCODE = 'insufficient_privilege';
END $$;
"""


def upgrade() -> None:
    bind = op.get_bind()

    # 1. organizations
    op.create_table(
        'organizations',
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('slug', sa.String(length=63), nullable=False),
        sa.Column('status', sa.String(length=32), server_default=sa.text("'active'"), nullable=False),
        sa.Column('contact_email', sa.String(length=255), nullable=True),
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint("status IN ('active', 'suspended')", name=op.f('ck_organizations_organization_status')),
        sa.CheckConstraint("slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'", name=op.f('ck_organizations_slug_format')),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_organizations')),
    )
    op.create_index(op.f('ix_organizations_slug'), 'organizations', ['slug'], unique=True)
    bind.execute(sa.text(
        "INSERT INTO organizations (id, name, slug, status) VALUES (CAST(:id AS uuid), 'SecureRoot', 'secureroot', 'active')"
    ), {"id": DEFAULT_ORG_ID})

    # 2. users
    op.add_column('users', sa.Column('organization_id', sa.UUID(), nullable=True))
    bind.execute(sa.text("UPDATE users SET organization_id = CAST(:id AS uuid)"), {"id": DEFAULT_ORG_ID})
    op.create_foreign_key(op.f('fk_users_organization_id_organizations'), 'users', 'organizations',
                          ['organization_id'], ['id'], ondelete='RESTRICT')
    op.create_index(op.f('ix_users_organization_id'), 'users', ['organization_id'])
    op.drop_constraint(op.f('ck_users_user_role'), 'users', type_='check')
    op.create_check_constraint(op.f('ck_users_user_role'), 'users', "role IN ('super_admin', 'admin', 'analyst', 'viewer')")
    op.create_check_constraint(op.f('ck_users_org_matches_role'), 'users',
                               "(role = 'super_admin') = (organization_id IS NULL)")

    # 3. clients
    op.add_column('clients', sa.Column('organization_id', sa.UUID(), nullable=True))
    bind.execute(sa.text("UPDATE clients SET organization_id = CAST(:id AS uuid)"), {"id": DEFAULT_ORG_ID})
    op.alter_column('clients', 'organization_id', nullable=False)
    op.create_foreign_key(op.f('fk_clients_organization_id_organizations'), 'clients', 'organizations',
                          ['organization_id'], ['id'], ondelete='RESTRICT')
    op.create_index(op.f('ix_clients_organization_id'), 'clients', ['organization_id'])
    op.drop_index('ix_clients_name', table_name='clients')
    op.create_index('ix_clients_name', 'clients', ['name'])
    op.create_unique_constraint('uq_clients_organization_id_name', 'clients', ['organization_id', 'name'])
    op.create_unique_constraint('uq_clients_id_organization_id', 'clients', ['id', 'organization_id'])

    # 4. projects
    op.add_column('projects', sa.Column('organization_id', sa.UUID(), nullable=True))
    bind.execute(sa.text(
        "UPDATE projects p SET organization_id = c.organization_id FROM clients c WHERE c.id = p.client_id"
    ))
    op.alter_column('projects', 'organization_id', nullable=False)
    op.create_foreign_key(op.f('fk_projects_organization_id_organizations'), 'projects', 'organizations',
                          ['organization_id'], ['id'], ondelete='RESTRICT')
    op.create_index(op.f('ix_projects_organization_id'), 'projects', ['organization_id'])
    op.create_foreign_key('fk_projects_client_org_clients', 'projects', 'clients',
                          ['client_id', 'organization_id'], ['id', 'organization_id'], ondelete='CASCADE')
    op.drop_constraint('uq_projects_code', 'projects', type_='unique')
    op.create_unique_constraint('uq_projects_organization_id_code', 'projects', ['organization_id', 'code'])

    # 5. audit_events
    op.add_column('audit_events', sa.Column('organization_id', sa.UUID(), nullable=True))
    bind.execute(sa.text(
        "UPDATE audit_events a SET organization_id = p.organization_id FROM projects p WHERE p.id = a.project_id"
    ))
    bind.execute(sa.text(
        "UPDATE audit_events a SET organization_id = u.organization_id FROM users u "
        "WHERE a.organization_id IS NULL AND u.id = a.actor_id"
    ))
    op.create_foreign_key(op.f('fk_audit_events_organization_id_organizations'), 'audit_events', 'organizations',
                          ['organization_id'], ['id'], ondelete='RESTRICT')
    op.create_index(op.f('ix_audit_events_organization_id'), 'audit_events', ['organization_id'])
    for col, table in (('actor_id', 'users'), ('project_id', 'projects'), ('scan_job_id', 'scan_jobs')):
        name = f'fk_audit_events_{col}_{table}'
        op.drop_constraint(name, 'audit_events', type_='foreignkey')
        op.create_foreign_key(name, 'audit_events', table, [col], ['id'], ondelete='RESTRICT')

    # 6. audit integrity triggers (installed last: the backfill above is an UPDATE)
    bind.execute(sa.text(AUDIT_GUARD))
    bind.execute(sa.text(AUDIT_TRUNCATE_GUARD))
    bind.execute(sa.text(
        "CREATE TRIGGER trg_audit_events_immutable BEFORE UPDATE OR DELETE ON audit_events "
        "FOR EACH ROW EXECUTE FUNCTION audit_events_immutable()"
    ))
    bind.execute(sa.text(
        "CREATE TRIGGER trg_audit_events_no_truncate BEFORE TRUNCATE ON audit_events "
        "FOR EACH STATEMENT EXECUTE FUNCTION audit_events_no_truncate()"
    ))


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("DROP TRIGGER IF EXISTS trg_audit_events_no_truncate ON audit_events"))
    bind.execute(sa.text("DROP TRIGGER IF EXISTS trg_audit_events_immutable ON audit_events"))
    bind.execute(sa.text("DROP FUNCTION IF EXISTS audit_events_no_truncate()"))
    bind.execute(sa.text("DROP FUNCTION IF EXISTS audit_events_immutable()"))

    for col, table in (('actor_id', 'users'), ('project_id', 'projects'), ('scan_job_id', 'scan_jobs')):
        name = f'fk_audit_events_{col}_{table}'
        op.drop_constraint(name, 'audit_events', type_='foreignkey')
        op.create_foreign_key(name, 'audit_events', table, [col], ['id'], ondelete='SET NULL')
    op.drop_index(op.f('ix_audit_events_organization_id'), table_name='audit_events')
    op.drop_constraint(op.f('fk_audit_events_organization_id_organizations'), 'audit_events', type_='foreignkey')
    op.drop_column('audit_events', 'organization_id')

    # Refuses (unique violation) if two organisations now share a project code
    # or client name: downgrading would merge tenants and must not be silent.
    op.drop_constraint('uq_projects_organization_id_code', 'projects', type_='unique')
    op.create_unique_constraint('uq_projects_code', 'projects', ['code'])
    op.drop_constraint('fk_projects_client_org_clients', 'projects', type_='foreignkey')
    op.drop_index(op.f('ix_projects_organization_id'), table_name='projects')
    op.drop_constraint(op.f('fk_projects_organization_id_organizations'), 'projects', type_='foreignkey')
    op.drop_column('projects', 'organization_id')

    op.drop_constraint('uq_clients_id_organization_id', 'clients', type_='unique')
    op.drop_constraint('uq_clients_organization_id_name', 'clients', type_='unique')
    op.drop_index('ix_clients_name', table_name='clients')
    op.create_index('ix_clients_name', 'clients', ['name'], unique=True)
    op.drop_index(op.f('ix_clients_organization_id'), table_name='clients')
    op.drop_constraint(op.f('fk_clients_organization_id_organizations'), 'clients', type_='foreignkey')
    op.drop_column('clients', 'organization_id')

    # super_admin accounts cannot exist in the old schema: refuse rather than delete them.
    n = bind.execute(sa.text("SELECT count(*) FROM users WHERE role = 'super_admin'")).scalar()
    if n:
        raise RuntimeError(f"{n} super_admin account(s) exist; reassign or remove them before downgrading")
    op.drop_constraint(op.f('ck_users_org_matches_role'), 'users', type_='check')
    op.drop_constraint(op.f('ck_users_user_role'), 'users', type_='check')
    op.create_check_constraint(op.f('ck_users_user_role'), 'users', "role IN ('admin', 'analyst', 'viewer')")
    op.drop_index(op.f('ix_users_organization_id'), table_name='users')
    op.drop_constraint(op.f('fk_users_organization_id_organizations'), 'users', type_='foreignkey')
    op.drop_column('users', 'organization_id')

    op.drop_index(op.f('ix_organizations_slug'), table_name='organizations')
    op.drop_table('organizations')
