"""Central parser limits (Phase 1, checkpoint 3A).

Every limit is enforced before the corresponding work can grow without
bound: the byte size before decoding, JSON/XML depth and node counts while
or immediately after the safe loader runs (the XML loader stops inside the
parser callback), component and dependency counts as rows are produced, and
field sizes as each value is read.

Field lengths mirror the sbom_* columns (app/models/sbom.py), so a parsed
document can always be stored; tests/test_sbom_parser_normalization.py checks
that they stay in step with the models.
"""
from __future__ import annotations

from dataclasses import dataclass

MIB = 1024 * 1024
DEFAULT_MAX_DOCUMENT_BYTES = 20 * MIB
ABSOLUTE_MAX_DOCUMENT_BYTES = 50 * MIB


@dataclass(frozen=True)
class ParserLimits:
    max_document_bytes: int = DEFAULT_MAX_DOCUMENT_BYTES
    max_json_depth: int = 100           # CycloneDX nests components; ~2 levels per nesting step
    max_xml_depth: int = 100
    max_nodes: int = 3_000_000          # JSON containers + scalars (checked before and after loading)
    max_xml_elements: int = 1_000_000   # enforced inside the XML parser callback
    max_components: int = 50_000
    max_dependencies: int = 200_000
    max_reference_bytes: int = 1_000    # = app.models.sbom.MAX_REFERENCE_BYTES
    max_text_field_bytes: int = 64 * 1024            # descriptions, comments, copyright texts
    max_component_metadata_bytes: int = 256 * 1024   # licences + checksums + references + metadata, as JSON
    max_document_metadata_bytes: int = 1 * MIB       # provenance, as JSON
    max_issues: int = 200                            # per kind (errors, warnings); the rest are counted

    def __post_init__(self) -> None:
        if not 1 <= self.max_document_bytes <= ABSOLUTE_MAX_DOCUMENT_BYTES:
            raise ValueError(f"max_document_bytes must be between 1 and {ABSOLUTE_MAX_DOCUMENT_BYTES}")
        for name in ("max_json_depth", "max_xml_depth", "max_nodes", "max_xml_elements", "max_components", "max_dependencies",
                     "max_reference_bytes", "max_text_field_bytes", "max_component_metadata_bytes",
                     "max_document_metadata_bytes", "max_issues"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be positive")


DEFAULT_LIMITS = ParserLimits()

# Column sizes of the sbom_* tables (characters), see app/models/sbom.py.
FIELD_MAX_CHARS = {
    "document_name": 500,
    "document_serial_number": 255,
    "document_namespace": 2000,
    "specification_version": 20,
    "name": 500,
    "version": 200,
    "group": 500,
    "component_type": 40,
    "purl": 2000,
    "cpe": 1000,
    "supplier": 500,
    "publisher": 500,
    "relationship_type": 64,
}
