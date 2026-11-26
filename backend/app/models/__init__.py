"""Import every model so `Base.metadata` is fully populated for Alembic."""
from app.db.base import Base
from app.models.api_specification import ApiSpecification
from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.authorization import Authorization
from app.models.client import Client
from app.models.enums import (
    AssetType,
    AuthorizationStatus,
    Confidence,
    FindingStatus,
    ProjectStatus,
    ScanModule,
    ScanStatus,
    ScopeDecision,
    Severity,
    UserRole,
)
from app.models.finding import Finding
from app.models.finding_comment import FindingComment
from app.models.finding_occurrence import FindingOccurrence
from app.models.finding_status_change import FindingStatusChange
from app.models.identity import Invitation, InvitationProjectGrant, PasswordResetToken, RefreshToken, RevokedAccessToken
from app.models.mobile_artifact import MobileArtifact
from app.models.organization import Organization, OrganizationStatus
from app.models.project import Project
from app.models.report import Report
from app.models.project_member import ProjectMember
from app.models.scan_job import ScanJob
from app.models.scan_profile import ScanProfile
from app.models.scope import ScopeApproval, ScopeEntry
from app.models.user import User
from app.models.worker_instance import WorkerInstance

__all__ = [
    "Base",
    "Organization",
    "OrganizationStatus",
    "User",
    "WorkerInstance",
    "Client",
    "Project",
    "ProjectMember",
    "Asset",
    "ApiSpecification",
    "MobileArtifact",
    "ScanJob",
    "ScanProfile",
    "AuditEvent",
    "Finding",
    "FindingComment",
    "FindingOccurrence",
    "FindingStatusChange",
    "Authorization",
    "ScopeEntry",
    "ScopeApproval",
    "AuthorizationStatus",
    "ScopeDecision",
    "UserRole",
    "ProjectStatus",
    "AssetType",
    "ScanModule",
    "ScanStatus",
    "Severity",
    "Confidence",
    "FindingStatus",
]
