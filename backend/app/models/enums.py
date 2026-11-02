"""Controlled vocabularies stored as VARCHAR + CHECK constraint.

Non-native enums were chosen deliberately: PostgreSQL ENUM types need
`ALTER TYPE` migrations every time a value is added, whereas a string column
with a CHECK constraint is altered like any other constraint.
"""
import enum

from sqlalchemy import Enum


class UserRole(str, enum.Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class ProjectStatus(str, enum.Enum):
    PLANNING = "planning"
    ACTIVE = "active"
    ON_HOLD = "on_hold"
    COMPLETED = "completed"
    ARCHIVED = "archived"


class AssetType(str, enum.Enum):
    # Roadmap categories registrable through the API (Day 6):
    DOMAIN = "domain"                  # DOMAIN
    IP_ADDRESS = "ip_address"          # IP_ADDRESS
    NETWORK_RANGE = "network_range"    # CIDR
    API = "api"                        # API
    MOBILE_APPLICATION = "mobile_application"  # MOBILE
    CLOUD_ACCOUNT = "cloud_account"    # CLOUD
    # Reserved for later modules; not creatable via the API yet:
    WEB_APPLICATION = "web_application"
    HOST = "host"
    KUBERNETES_CLUSTER = "kubernetes_cluster"
    OTHER = "other"


# The subset of AssetType that the inventory API accepts today.
REGISTRABLE_ASSET_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.DOMAIN,
        AssetType.IP_ADDRESS,
        AssetType.NETWORK_RANGE,
        AssetType.API,
        AssetType.MOBILE_APPLICATION,
        AssetType.CLOUD_ACCOUNT,
    }
)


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
    PUBLIC_CLOUD = "public_cloud"
    PRIVATE_CLOUD = "private_cloud"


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


class FindingStatus(str, enum.Enum):
    OPEN = "open"
    IN_REVIEW = "in_review"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"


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
