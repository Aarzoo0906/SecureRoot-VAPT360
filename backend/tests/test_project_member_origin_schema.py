"""Regression (2026-12-11): every membership origin the database accepts must serialise in the API response.

Before the fix, GET /projects/{id}/members returned HTTP 500 for members created from an invitation
(origin='invitation', allowed by the origin_values CHECK constraint since migration e6a8c0b2d4f7).
"""
import re
import typing
from pathlib import Path

from app.models.project_member import MEMBER_ORIGINS, ProjectMember
from app.schemas.project_member import ProjectMemberResponse


def _constraint_origins() -> set[str]:
    for constraint in ProjectMember.__table__.constraints:
        if getattr(constraint, "name", "") and "origin_values" in str(constraint.name):
            return set(re.findall(r"'([a-z_]+)'", str(constraint.sqltext)))
    raise AssertionError("origin_values constraint not found")


def test_response_schema_accepts_every_database_origin():
    allowed = set(typing.get_args(ProjectMemberResponse.model_fields["origin"].annotation))
    assert _constraint_origins() == allowed == set(MEMBER_ORIGINS)
    assert "invitation" in allowed


def test_latest_migration_constraint_matches_model():
    text = (Path(__file__).parents[1] / "alembic" / "versions"
            / "2026_11_26_1000-e6a8c0b2d4f7_invitation_project_access_and_last_login.py").read_text(encoding="utf-8")
    assert "origin IN ('backfill', 'manual', 'invitation')" in text
