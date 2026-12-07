"""Controlled vocabularies stored as VARCHAR + CHECK constraint.

Non-native enums were chosen deliberately: PostgreSQL ENUM types need
`ALTER TYPE` migrations every time a value is added, whereas a string column
with a CHECK constraint is altered like any other constraint.
"""
import enum

from sqlalchemy import Enum


class ClientStatus(str, enum.Enum):
    """Relationship state of a client organisation (informational only)."""
    ACTIVE = "active"
    PROSPECT = "prospect"
    INACTIVE = "inactive"


class UserRole(str, enum.Enum):
    # Platform operator (2026-11-23): manages organisations; belongs to none and
    # has NO access to tenant assessment data.
    SUPER_ADMIN = "super_admin"
    # "admin" is the Organisation Admin: full control inside ONE organisation.
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


# Roles that belong to an organisation (everything except the platform operator).
TENANT_ROLES: frozenset["UserRole"] = frozenset({UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER})


class ProjectStatus(str, enum.Enum):
    PLANNING = "planning"
    ACTIVE = "active"
    ON_HOLD = "on_hold"
    COMPLETED = "completed"
    ARCHIVED = "archived"


class ProjectType(str, enum.Enum):
    """Kind of security assessment a project delivers."""
    WEB_APPLICATION = "web_application"
    API = "api"
    NETWORK = "network"
    MOBILE_APPLICATION = "mobile_application"
    CLOUD = "cloud"  # DEPRECATED 2026-11-23: kept so historical rows load; not selectable
    INFRASTRUCTURE = "infrastructure"
    OTHER = "other"


class ProjectPriority(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AssetType(str, enum.Enum):
    # Roadmap categories registrable through the API (Day 6; web_application
    # added on Day 12 for the ZAP baseline adapter):
    DOMAIN = "domain"                  # DOMAIN
    IP_ADDRESS = "ip_address"          # IP_ADDRESS
    NETWORK_RANGE = "network_range"    # CIDR
    API = "api"                        # API
    MOBILE_APPLICATION = "mobile_application"  # MOBILE
    # Phase 3 (2026-12-04): a container image named by its registry reference (target = canonical reference,
    # e.g. "ghcr.io/org/app:1.2" or "...@sha256:<digest>"). Registrable only while container scanning is enabled.
    CONTAINER_IMAGE = "container_image"
    CLOUD_ACCOUNT = "cloud_account"    # DEPRECATED 2026-11-23 (cloud removed); historical rows only
    # Reserved for later modules; not creatable via the API yet:
    WEB_APPLICATION = "web_application"
    HOST = "host"
    KUBERNETES_CLUSTER = "kubernetes_cluster"  # DEPRECATED 2026-11-23; historical rows only
    OTHER = "other"


# The subset of AssetType that the inventory API accepts today.
REGISTRABLE_ASSET_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.DOMAIN,
        AssetType.IP_ADDRESS,
        AssetType.NETWORK_RANGE,
        AssetType.API,
        AssetType.MOBILE_APPLICATION,
        AssetType.WEB_APPLICATION,
        AssetType.CONTAINER_IMAGE,   # Phase 3; refused by the asset service while the feature flag is off
    }
)

# Project types a new or edited project may use (CLOUD is retired).
SELECTABLE_PROJECT_TYPES: frozenset[ProjectType] = frozenset(set(ProjectType) - {ProjectType.CLOUD})


class AuthorizationStatus(str, enum.Enum):
    """Stored lifecycle of a written authorization. "expired" is never stored:
    it is derived from valid_until at evaluation time so a stale status can
    never keep a target approved."""

    DRAFT = "draft"
    ACTIVE = "active"
    REVOKED = "revoked"


class ScopeDecision(str, enum.Enum):
    INCLUDED = "included"
    EXCLUDED = "excluded"


class ScanModule(str, enum.Enum):
    WEB = "web"
    API = "api"
    MOBILE = "mobile"
    NETWORK = "network"
    # DEPRECATED 2026-11-23: public/private cloud removed from the product.
    # Kept only so historical scan_jobs/scan_profiles rows still load.
    PUBLIC_CLOUD = "public_cloud"
    PRIVATE_CLOUD = "private_cloud"
    # Phase 2 completion (2026-12-03): evidence-only scan jobs that carry SBOM vulnerability findings promoted
    # into Finding Management. Never selectable, never in a scan profile, never queued or claimed by a worker
    # (created COMPLETED with profile_id NULL, exactly like report imports).
    SBOM = "sbom"
    # Phase 3 (2026-12-04): container image scanning. A job pulls the image (digest-verified), generates its SBOM
    # in the isolated worker and hands it to SBOM import and vulnerability analysis; it creates no findings itself.
    CONTAINER = "container"


# The four assessment categories the product always offers.
ACTIVE_SCAN_MODULES: tuple[ScanModule, ...] = (ScanModule.WEB, ScanModule.API, ScanModule.MOBILE, ScanModule.NETWORK)


def active_scan_modules() -> tuple[ScanModule, ...]:
    """ACTIVE_SCAN_MODULES plus Phase 3 container scanning while it is enabled (FEATURE_CONTAINER_SCANNING_ENABLED with
    SBOM and SBOM vulnerabilities). With the flag off, nothing that lists modules changes."""
    from app.core.config import get_settings
    s = get_settings()
    if s.feature_sbom_enabled and s.feature_sbom_vulnerabilities_enabled and s.feature_container_scanning_enabled:
        return ACTIVE_SCAN_MODULES + (ScanModule.CONTAINER,)
    return ACTIVE_SCAN_MODULES


class ScanStatus(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Confidence(str, enum.Enum):
    """How sure the scanner is. Stored with a finding; an analyst's verdict
    is the finding's status, not this."""

    CONFIRMED = "confirmed"
    FIRM = "firm"
    TENTATIVE = "tentative"
    UNKNOWN = "unknown"


class FindingStatus(str, enum.Enum):
    # "open" is what the UI calls New: reported by a scanner, not triaged.
    OPEN = "open"
    CONFIRMED = "confirmed"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


def db_enum(enum_cls: type[enum.Enum], name: str) -> Enum:
    """SQLAlchemy Enum column type backed by VARCHAR(32) with a named CHECK."""
    return Enum(
        enum_cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        values_callable=lambda e: [m.value for m in e],
        length=32,
    )
