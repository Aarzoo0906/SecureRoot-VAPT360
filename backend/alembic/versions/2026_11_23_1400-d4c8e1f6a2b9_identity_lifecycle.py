"""identity lifecycle: invitations, password resets, refresh tokens, access-token revocation

Revision ID: d4c8e1f6a2b9
Revises: c3f9a7d2e5b8
Create Date: 2026-11-23 14:00:00.000000

Additive only. Only SHA-256 hashes of tokens are stored. Row-level security
(same functions as c3f9a7d2e5b8): invitations are organisation-scoped; the
user-bound token tables are readable in the 'auth' scope (sign-in, refresh,
reset and token resolution happen before a tenant context exists) and
otherwise only for users of the current organisation.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = 'd4c8e1f6a2b9'
down_revision: Union[str, Sequence[str], None] = 'c3f9a7d2e5b8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ROLES = ("vapt360_app", "vapt360_worker")
USER_IN_ORG = "user_id IN (SELECT u.id FROM users u WHERE u.organization_id = app_current_org())"
POLICIES = {
    "invitations": ("organization_id = app_current_org() OR app_current_scope() IN ('platform', 'auth')",
                    "organization_id = app_current_org() OR app_current_scope() IN ('platform', 'auth')"),
    "password_reset_tokens": (f"app_current_scope() = 'auth' OR {USER_IN_ORG}", f"app_current_scope() = 'auth' OR {USER_IN_ORG}"),
    "refresh_tokens": (f"app_current_scope() IN ('auth', 'platform') OR {USER_IN_ORG}",
                       f"app_current_scope() IN ('auth', 'platform') OR {USER_IN_ORG}"),
    "revoked_access_tokens": (f"app_current_scope() IN ('auth', 'platform') OR {USER_IN_ORG}",
                              f"app_current_scope() IN ('auth', 'platform') OR {USER_IN_ORG}"),
}


def _ts(name, nullable=True, default=False):
    kw = {"server_default": sa.text('now()')} if default else {}
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable, **kw)


def upgrade() -> None:
    op.create_table(
        'invitations',
        sa.Column('organization_id', sa.UUID(), nullable=False),
        sa.Column('email', sa.String(length=255), nullable=False),
        sa.Column('role', sa.String(length=32), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('invited_by_id', sa.UUID(), nullable=True),
        _ts('created_at', False, True), _ts('expires_at', False), _ts('accepted_at'),
        sa.Column('accepted_user_id', sa.UUID(), nullable=True),
        _ts('revoked_at'),
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.CheckConstraint("role IN ('admin', 'analyst', 'viewer')", name=op.f('ck_invitations_invitation_role')),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], name=op.f('fk_invitations_organization_id_organizations'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['invited_by_id'], ['users.id'], name=op.f('fk_invitations_invited_by_id_users'), ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['accepted_user_id'], ['users.id'], name=op.f('fk_invitations_accepted_user_id_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_invitations')),
        sa.UniqueConstraint('token_hash', name=op.f('uq_invitations_token_hash')),
    )
    op.create_index(op.f('ix_invitations_organization_id'), 'invitations', ['organization_id'])
    op.create_index(op.f('ix_invitations_email'), 'invitations', ['email'])
    # One OPEN invitation per (organisation, email): duplicate-invitation guard.
    op.create_index('uq_invitations_open_per_email', 'invitations', ['organization_id', 'email'], unique=True,
                    postgresql_where=sa.text('accepted_at IS NULL AND revoked_at IS NULL'))

    op.create_table(
        'password_reset_tokens',
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        _ts('created_at', False, True), _ts('expires_at', False), _ts('used_at'),
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_password_reset_tokens_user_id_users'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_password_reset_tokens')),
        sa.UniqueConstraint('token_hash', name=op.f('uq_password_reset_tokens_token_hash')),
    )
    op.create_index(op.f('ix_password_reset_tokens_user_id'), 'password_reset_tokens', ['user_id'])

    op.create_table(
        'refresh_tokens',
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('family_id', sa.UUID(), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        _ts('created_at', False, True), _ts('expires_at', False), _ts('rotated_at'), _ts('revoked_at'),
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_refresh_tokens_user_id_users'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_refresh_tokens')),
        sa.UniqueConstraint('token_hash', name=op.f('uq_refresh_tokens_token_hash')),
    )
    op.create_index(op.f('ix_refresh_tokens_user_id'), 'refresh_tokens', ['user_id'])
    op.create_index(op.f('ix_refresh_tokens_family_id'), 'refresh_tokens', ['family_id'])

    op.create_table(
        'revoked_access_tokens',
        sa.Column('jti', sa.String(length=64), nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=True),
        _ts('revoked_at', False, True), _ts('expires_at', False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_revoked_access_tokens_user_id_users'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('jti', name=op.f('pk_revoked_access_tokens')),
    )
    op.create_index(op.f('ix_revoked_access_tokens_user_id'), 'revoked_access_tokens', ['user_id'])
    op.create_index(op.f('ix_revoked_access_tokens_expires_at'), 'revoked_access_tokens', ['expires_at'])

    bind = op.get_bind()
    for role in ROLES:
        bind.execute(sa.text(
            f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN "
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON invitations, password_reset_tokens, refresh_tokens, "
            f"revoked_access_tokens TO {role}; END IF; END $$"))
    for table, (using, check) in POLICIES.items():
        bind.execute(sa.text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
        bind.execute(sa.text(f"CREATE POLICY tenant_isolation ON {table} USING ({using}) WITH CHECK ({check})"))


def downgrade() -> None:
    op.drop_table('revoked_access_tokens')
    op.drop_table('refresh_tokens')
    op.drop_table('password_reset_tokens')
    op.drop_index('uq_invitations_open_per_email', table_name='invitations')
    op.drop_table('invitations')
