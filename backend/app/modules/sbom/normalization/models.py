"""Canonical SBOM representation (Phase 1, checkpoint 3A).

Every format-specific parser produces exactly these models, so storage and
later analysis never see format differences. Optional information that a
document does not provide stays None / empty: nothing is invented, and
identifiers are never generated in place of source identifiers (`ordinal`
is a position, not an identifier).

The shapes line up with the sbom_* tables (app/models/sbom.py):
CanonicalComponent -> sbom_components, CanonicalDependency ->
sbom_dependencies, DocumentMetadata + ValidationResult -> sbom_documents.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SbomFormat = Literal["cyclonedx", "spdx"]
Serialization = Literal["json", "xml", "tag_value"]
ValidationStatus = Literal["valid", "valid_with_warnings", "invalid", "unsupported"]
ResolutionStatus = Literal["resolved", "unresolved_target", "unresolved_source", "unresolved"]
LicenseKind = Literal["id", "name", "expression", "none", "noassertion"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Issue(_Model):
    code: str                  # machine-readable, e.g. "duplicate_reference"
    message: str               # safe to show; never contains document content
    path: str | None = None    # JSON-pointer-like location, or "line N" for tag-value


class Party(_Model):
    """A person or organisation named by the document (author, supplier, creator)."""

    name: str | None = None
    email: str | None = None
    url: str | None = None
    kind: Literal["person", "organization"] | None = None


class Tool(_Model):
    name: str | None = None
    version: str | None = None
    vendor: str | None = None


class Checksum(_Model):
    algorithm: str               # canonical spelling, e.g. "SHA-256", "SHA3-512", "BLAKE2B-256"
    value: str                   # lowercase
    original_algorithm: str      # exactly as written in the document


class License(_Model):
    kind: LicenseKind
    value: str                   # SPDX id, licence name, expression, or NONE / NOASSERTION
    source: Literal["declared", "concluded", "info_from_files", "unspecified"] = "unspecified"
    url: str | None = None


class ExternalReference(_Model):
    type: str                    # e.g. "vcs", "website", "purl", "cpe23Type" (as in the document)
    locator: str                 # URL or identifier; never fetched
    category: str | None = None  # SPDX referenceCategory, normalised (PACKAGE-MANAGER, SECURITY, ...)
    comment: str | None = None


class DocumentMetadata(_Model):
    original_format: SbomFormat
    serialization: Serialization
    specification_version: str               # "1.6", "2.3", ...
    document_name: str | None = None
    document_namespace: str | None = None    # SPDX documentNamespace
    document_serial_number: str | None = None   # CycloneDX serialNumber
    document_version: int | None = None      # CycloneDX version
    source_created_at: datetime | None = None
    authors: list[Party] = Field(default_factory=list)
    tools: list[Tool] = Field(default_factory=list)
    suppliers: list[Party] = Field(default_factory=list)
    # Everything else worth keeping (data licence, creators, primary component,
    # compositions, external document references, sections not imported, ...).
    provenance: dict[str, Any] = Field(default_factory=dict)


class CanonicalComponent(_Model):
    ordinal: int                              # position in the document (pre-order for nested components)
    source_reference: str | None = None       # CycloneDX bom-ref / SPDX SPDXID; never generated
    identity_key: str                         # see normalization/components.py: identity_key()
    name: str
    version: str | None = None
    group: str | None = None
    component_type: str | None = None
    purl: str | None = None
    cpe: str | None = None
    supplier: str | None = None
    publisher: str | None = None
    description: str | None = None
    licenses: list[License] = Field(default_factory=list)
    checksums: list[Checksum] = Field(default_factory=list)
    external_references: list[ExternalReference] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class CanonicalDependency(_Model):
    source_reference: str
    target_reference: str
    relationship_type: str                    # normalised: depends_on, contains, describes, ...
    resolution_status: ResolutionStatus
    metadata: dict[str, Any] = Field(default_factory=dict)   # original_type, endpoint kinds, comment, ...


class CanonicalSbom(_Model):
    metadata: DocumentMetadata
    components: list[CanonicalComponent]
    dependencies: list[CanonicalDependency]


class ValidationResult(_Model):
    status: ValidationStatus
    errors: list[Issue] = Field(default_factory=list)
    warnings: list[Issue] = Field(default_factory=list)
    detected_format: SbomFormat | None = None
    serialization: Serialization | None = None
    specification_version: str | None = None
    component_count: int = 0
    dependency_count: int = 0
    unresolved_reference_count: int = 0

    @property
    def is_valid(self) -> bool:
        return self.status in ("valid", "valid_with_warnings")

    @property
    def has_unresolved_references(self) -> bool:
        return self.unresolved_reference_count > 0


class ParseOutcome(_Model):
    """What `parse_sbom` returns: always a result; the SBOM only when valid."""

    result: ValidationResult
    sbom: CanonicalSbom | None = None
