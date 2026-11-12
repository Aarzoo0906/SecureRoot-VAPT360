"""Asset inventory schemas.

`target` and `attributes` are validated per asset type. Validation is purely
syntactic: nothing here resolves DNS, opens sockets or reads files, and a
valid target is never an approved scan target (`is_in_scope` is owned by the
authorisation workflow, Day 7).

Target rules
------------
domain              Bare hostname (`shop.example.com`). No scheme, path, port,
                    userinfo or wildcard. Lower-cased. IDNA labels allowed.
ip_address          IPv4 or IPv6 literal, normalised (`2001:db8::1`).
network_range       CIDR, strict: host bits must be zero (`10.0.0.0/24`,
                    not `10.0.0.1/24`). Never expanded.
api                 Absolute http(s) URL. HTTP is permitted because internal
                    lab targets often lack TLS; HTTPS is preferred. No
                    userinfo or fragment.
mobile_application  Reverse-DNS application id (`com.example.app`).
cloud_account       Provider-specific account id (AWS 12 digits, Azure
                    subscription GUID, GCP project id).

Attributes
----------
Bounded JSON object (<= 20 keys, scalar values, <= 4 KiB serialised). Keys
suggesting credentials are rejected. Per-type keys:
api                 spec_url (http(s) URL), optional
mobile_application  platform (android|ios) required; file_name (safe
                    `name.apk`/`name.ipa`, no path) and version optional
cloud_account       provider (aws|azure|gcp) required; region optional
"""
import ipaddress
import json
import re
import uuid
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.enums import REGISTRABLE_ASSET_TYPES, AssetType

MAX_ATTRIBUTE_KEYS = 20
MAX_ATTRIBUTE_VALUE_LENGTH = 500
MAX_ATTRIBUTES_BYTES = 4096
SECRET_KEY_MARKERS = ("secret", "password", "passwd", "token", "credential", "private", "apikey", "api_key")

CLOUD_PROVIDERS = ("aws", "azure", "gcp")
MOBILE_PLATFORMS = ("android", "ios")

_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_ANDROID_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")
_SAFE_FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.(apk|ipa)$")
_AWS_ACCOUNT = re.compile(r"^\d{12}$")
_AZURE_SUBSCRIPTION = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_GCP_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_CLOUD_REGION = re.compile(r"^[a-z0-9-]{2,40}$")
_VERSION = re.compile(r"^[A-Za-z0-9._+-]{1,50}$")


# --- target validators --------------------------------------------------------


def _domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if "://" in value or "/" in value or ":" in value or "@" in value or "*" in value:
        raise ValueError("domain must be a bare hostname: no scheme, path, port, userinfo or wildcard")
    if not value or len(value) > 253:
        raise ValueError("domain must be between 1 and 253 characters")
    try:
        ascii_value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("domain contains invalid characters") from exc
    labels = ascii_value.split(".")
    if len(labels) < 2 or any(not _HOST_LABEL.match(label) for label in labels):
        raise ValueError("domain is not a valid hostname (e.g. shop.example.com)")
    if labels[-1].isdigit():
        raise ValueError("domain top-level label must not be numeric; use ip_address for IPs")
    return ascii_value


def _ip_address(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError("ip_address must be a valid IPv4 or IPv6 address") from exc


def _network_range(value: str) -> str:
    value = value.strip()
    if "/" not in value:
        raise ValueError("network_range must include a prefix length (e.g. 10.0.0.0/24); use ip_address for a single host")
    try:
        return str(ipaddress.ip_network(value, strict=True))
    except ValueError as exc:
        raise ValueError(
            "network_range must be a valid CIDR with host bits zero (e.g. 10.0.0.0/24)"
        ) from exc


def _http_url(value: str, *, what: str) -> str:
    value = value.strip()
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"{what} must use http or https")
    if not parts.hostname:
        raise ValueError(f"{what} must include a host")
    if parts.username or parts.password:
        raise ValueError(f"{what} must not contain credentials")
    if parts.fragment:
        raise ValueError(f"{what} must not contain a fragment")
    if any(ch.isspace() for ch in value):
        raise ValueError(f"{what} must not contain whitespace")
    try:
        parts.port  # raises if the port is not an int in range
    except ValueError as exc:
        raise ValueError(f"{what} has an invalid port") from exc
    return value


def _mobile_id(value: str) -> str:
    value = value.strip()
    if not _ANDROID_ID.match(value) or len(value) > 255:
        raise ValueError("mobile_application target must be a reverse-DNS id (e.g. com.example.app)")
    return value


def _cloud_account(value: str, provider: str | None) -> str:
    value = value.strip()
    rules = {
        "aws": (_AWS_ACCOUNT, "AWS account id must be 12 digits"),
        "azure": (_AZURE_SUBSCRIPTION, "Azure subscription id must be a GUID"),
        "gcp": (_GCP_PROJECT, "GCP project id must be 6-30 lowercase letters, digits or hyphens"),
    }
    if provider not in rules:
        raise ValueError(f"attributes.provider is required and must be one of {', '.join(CLOUD_PROVIDERS)}")
    pattern, message = rules[provider]
    if provider == "azure":
        value = value.lower()
    if not pattern.match(value):
        raise ValueError(message)
    return value


# --- attribute validators -----------------------------------------------------


def _check_attribute_shape(attributes: dict[str, Any]) -> None:
    if len(attributes) > MAX_ATTRIBUTE_KEYS:
        raise ValueError(f"attributes may have at most {MAX_ATTRIBUTE_KEYS} keys")
    for key, value in attributes.items():
        if not isinstance(key, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,49}", key):
            raise ValueError("attribute keys must be snake_case identifiers")
        if any(marker in key for marker in SECRET_KEY_MARKERS):
            raise ValueError(f"attributes must not contain credentials (key '{key}')")
        if value is not None and not isinstance(value, (str, int, float, bool)):
            raise ValueError(f"attribute '{key}' must be a scalar value")
        if isinstance(value, str) and len(value) > MAX_ATTRIBUTE_VALUE_LENGTH:
            raise ValueError(f"attribute '{key}' exceeds {MAX_ATTRIBUTE_VALUE_LENGTH} characters")
    if len(json.dumps(attributes)) > MAX_ATTRIBUTES_BYTES:
        raise ValueError(f"attributes exceed {MAX_ATTRIBUTES_BYTES} bytes")


def _require_choice(attributes: dict[str, Any], key: str, choices: tuple[str, ...]) -> str:
    value = attributes.get(key)
    if not isinstance(value, str) or value.lower() not in choices:
        raise ValueError(f"attributes.{key} is required and must be one of {', '.join(choices)}")
    attributes[key] = value.lower()
    return attributes[key]


def _optional_pattern(attributes: dict[str, Any], key: str, pattern: re.Pattern[str], message: str) -> None:
    value = attributes.get(key)
    if value is None:
        attributes.pop(key, None)
        return
    if not isinstance(value, str) or not pattern.match(value):
        raise ValueError(message)


def validate_target_and_attributes(
    asset_type: AssetType, target: str, attributes: dict[str, Any]
) -> tuple[str, dict[str, Any]]:
    """Return (normalised_target, cleaned_attributes) or raise ValueError."""
    _check_attribute_shape(attributes)
    attributes = dict(attributes)

    if asset_type is AssetType.DOMAIN:
        return _domain(target), attributes
    if asset_type is AssetType.IP_ADDRESS:
        return _ip_address(target), attributes
    if asset_type is AssetType.NETWORK_RANGE:
        return _network_range(target), attributes
    if asset_type is AssetType.WEB_APPLICATION:
        # A browsable origin plus optional path: https://shop.example.com/app
        return _http_url(target, what="web_application target"), attributes
    if asset_type is AssetType.API:
        if "spec_url" in attributes and attributes["spec_url"] is not None:
            attributes["spec_url"] = _http_url(str(attributes["spec_url"]), what="attributes.spec_url")
        return _http_url(target, what="api target"), attributes
    if asset_type is AssetType.MOBILE_APPLICATION:
        _require_choice(attributes, "platform", MOBILE_PLATFORMS)
        _optional_pattern(
            attributes, "file_name", _SAFE_FILE_NAME,
            "attributes.file_name must be a plain file name ending in .apk or .ipa (no path)",
        )
        _optional_pattern(attributes, "version", _VERSION, "attributes.version contains invalid characters")
        return _mobile_id(target), attributes
    if asset_type is AssetType.CLOUD_ACCOUNT:
        provider = _require_choice(attributes, "provider", CLOUD_PROVIDERS)
        _optional_pattern(attributes, "region", _CLOUD_REGION, "attributes.region is not a valid region name")
        return _cloud_account(target, provider), attributes

    raise ValueError(
        f"asset_type '{asset_type.value}' cannot be registered yet; allowed: "
        + ", ".join(sorted(t.value for t in REGISTRABLE_ASSET_TYPES))
    )


# --- schemas ------------------------------------------------------------------


class AssetCreate(BaseModel):
    """Body for POST /projects/{project_id}/assets. The parent project comes
    from the URL only; project_id, ids, timestamps and is_in_scope are not
    accepted (extra=forbid)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    asset_type: AssetType
    target: str = Field(min_length=1, max_length=500)
    description: str | None = Field(default=None, max_length=10_000)
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("description")
    @classmethod
    def _strip_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip() or None

    @model_validator(mode="after")
    def _validate_by_type(self) -> "AssetCreate":
        self.target, self.attributes = validate_target_and_attributes(
            self.asset_type, self.target, self.attributes
        )
        return self


class AssetUpdate(BaseModel):
    """PATCH semantics. `asset_type` cannot change (it would invalidate the
    target); `target` and `attributes` are re-validated by the service against
    the stored type. `is_in_scope` is not writable here."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    target: str | None = Field(default=None, min_length=1, max_length=500)
    description: str | None = Field(default=None, max_length=10_000)
    attributes: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("description")
    @classmethod
    def _strip_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip() or None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> "AssetUpdate":
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        if "attributes" in self.model_fields_set and self.attributes is None:
            raise ValueError("attributes must be an object; send {} to clear")
        return self


class AssetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    name: str
    asset_type: AssetType
    target: str
    description: str | None
    attributes: dict[str, Any]
    is_in_scope: bool
    created_at: datetime
    updated_at: datetime
