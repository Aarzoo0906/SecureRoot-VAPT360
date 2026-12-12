"""Import every model so `Base.metadata` is fully populated for Alembic."""
from app.db.base import Base
from app.models.api_specification import ApiSpecification
from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.authorization import Authorization
from app.models.client import Client
from app.models.container import (   # Phase 3 container image scanning (2026-12-04)
    ContainerImage, ContainerImageScanResult, ContainerRegistry,
)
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
from app.models.notification import NotificationChannel, NotificationDelivery   # outbound notifications (2026-12-12)
from app.models.organization import Organization, OrganizationStatus
from app.models.project import Project
from app.models.report import Report
from app.models.project_member import ProjectMember
from app.models.sbom import SbomComponent, SbomDependency, SbomDocument   # Phase 1 SBOM (2026-11-27)
from app.models.sbom_finding_link import SbomFindingLink   # Phase 2 completion: SBOM -> Finding Management (2026-12-03)
from app.models.sbom_vulnerability import (   # Phase 2A project-level analysis (2026-12-01)
    SbomComponentVulnerabilityMatch, SbomVulnerabilityAnalysis, SbomVulnerabilityComponentResult,
)
from app.models.sbom_vex import (   # Phase 2B VEX and analyst decisions (2026-12-02)
    VexDecision, VexDecisionEvent, VexDocument, VexStatement, VexStatementComponent,
)
from app.models.scan_job import ScanJob
from app.models.scan_profile import ScanProfile
from app.models.scope import ScopeApproval, ScopeEntry
from app.models.user import User
from app.models.vulnerability import (   # Phase 2A vulnerability catalogue (2026-12-01)
    VulnAffectedPackage, VulnAlias, VulnEpssScore, VulnKevEntry, VulnReference, VulnSeverity, VulnSourceRecord, VulnSyncRun,
)
from app.models.worker_instance import WorkerInstance

__all__ = [
    "NotificationChannel",
    "NotificationDelivery",
    "ContainerImage",
    "ContainerImageScanResult",
    "ContainerRegistry",
    "Base",
    "VexDocument",
    "VexStatement",
    "VexStatementComponent",
    "VexDecision",
    "VexDecisionEvent",
    "VulnSyncRun",
    "VulnKevEntry",
    "VulnEpssScore",
    "SbomFindingLink",
    "VulnSourceRecord",
    "VulnAlias",
    "VulnAffectedPackage",
    "VulnSeverity",
    "VulnReference",
    "SbomVulnerabilityAnalysis",
    "SbomVulnerabilityComponentResult",
    "SbomComponentVulnerabilityMatch",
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
    "SbomDocument",
    "SbomComponent",
    "SbomDependency",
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
