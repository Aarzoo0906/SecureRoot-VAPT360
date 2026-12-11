"""Relationship normalisation shared by all formats (Phase 1, checkpoint 3A).

* Names become snake_case (CycloneDX dependsOn -> depends_on, SPDX
  DEPENDS_ON -> depends_on); the original spelling is always kept in
  `metadata["original_type"]`. A type outside the specification's vocabulary
  is kept as written (normalised spelling, `recognised: false`, a warning);
  it is never mapped to a different, "standard" relationship.
* Every relationship of the document is kept, resolved or not. An endpoint
  is `resolved` when it names a component of the same document. Other
  endpoints are classified in metadata (`source_kind` / `target_kind`):
  document, external_document, service, snippet, none, noassertion, or
  unknown. Only `unknown` endpoints are reported as unresolved references:
  the others are legitimate document-level relationships.
* Two cases cannot be stored (sbom_dependencies constraints) and are
  reported, never dropped silently: a self-reference, and an exact duplicate
  (same source, target and type; the first one is kept).
"""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from app.modules.sbom.normalization.models import CanonicalDependency
from app.modules.sbom.normalization.values import FieldReader
from app.modules.sbom.validation.errors import LimitExceeded, quote

# SPDX 2.3 relationship types (spdx-spec v2.3.1, table 68), as written there.
SPDX_RELATIONSHIP_TYPES = frozenset({
    "DESCRIBES", "DESCRIBED_BY", "CONTAINS", "CONTAINED_BY", "DEPENDS_ON", "DEPENDENCY_OF",
    "DEPENDENCY_MANIFEST_OF", "BUILD_DEPENDENCY_OF", "DEV_DEPENDENCY_OF", "OPTIONAL_DEPENDENCY_OF",
    "PROVIDED_DEPENDENCY_OF", "TEST_DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF", "EXAMPLE_OF", "GENERATES",
    "GENERATED_FROM", "ANCESTOR_OF", "DESCENDANT_OF", "VARIANT_OF", "DISTRIBUTION_ARTIFACT", "PATCH_FOR",
    "PATCH_APPLIED", "COPY_OF", "FILE_ADDED", "FILE_DELETED", "FILE_MODIFIED", "EXPANDED_FROM_ARCHIVE",
    "DYNAMIC_LINK", "STATIC_LINK", "DATA_FILE_OF", "TEST_CASE_OF", "BUILD_TOOL_OF", "DEV_TOOL_OF", "TEST_OF",
    "TEST_TOOL_OF", "DOCUMENTATION_OF", "OPTIONAL_COMPONENT_OF", "METAFILE_OF", "PACKAGE_OF", "AMENDS",
    "PREREQUISITE_FOR", "HAS_PREREQUISITE", "REQUIREMENT_DESCRIPTION_FOR", "SPECIFICATION_FOR", "OTHER",
})
# CycloneDX dependency-entry relationships (dependencies[].dependsOn / provides).
CYCLONEDX_RELATIONSHIP_TYPES = frozenset({"dependsOn", "provides"})

EXPECTED_UNRESOLVED_KINDS = frozenset({"document", "external_document", "service", "snippet", "none", "noassertion"})
_TOKEN = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_NORMALISED = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def normalise_relationship_name(raw: str) -> str | None:
    """'dependsOn' -> 'depends_on', 'DEPENDS_ON' -> 'depends_on'; None if not a plain token."""
    if not _TOKEN.match(raw):
        return None
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", raw) if not raw.isupper() else raw
    value = snake.lower().replace("-", "_")
    return value if _NORMALISED.match(value) else None


class DependencyAccumulator:
    def __init__(self, reader: FieldReader, classify: Callable[[str], str]) -> None:
        """`classify(ref)` returns "component" for a component of this
        document, or one of the other endpoint kinds."""
        self.reader = reader
        self.classify = classify
        self.dependencies: list[CanonicalDependency] = []
        self._seen: set[tuple[str, str, str]] = set()
        self.unresolved_references = 0
        self.skipped: list[dict[str, Any]] = []

    def add(self, *, source: str | None, target: str | None, original_type: str, vocabulary: frozenset[str],
            path: str, metadata: dict[str, Any] | None = None) -> None:
        issues, limits = self.reader.issues, self.reader.limits
        self.reader.deadline.check()
        if source is None or target is None:
            issues.error("incomplete_relationship", "relationship without a source or a target", path)
            return
        name = normalise_relationship_name(original_type)
        if name is None:
            issues.error("invalid_relationship_type", f"relationship type {quote(original_type)} is not a valid token", path)
            return
        recognised = original_type in vocabulary
        if not recognised:
            issues.warning("unrecognised_relationship_type",
                           f"relationship type {quote(original_type)} is not in the specification; kept as {name!r}", path)
        if source == target:
            issues.warning("self_relationship", "relationship from an element to itself; not stored", path)
            self._skip(source, target, original_type, "self_reference")
            return
        key = (source, target, name)
        if key in self._seen:
            issues.warning("duplicate_relationship", "the same relationship is stated more than once; kept once", path)
            return
        if len(self.dependencies) >= limits.max_dependencies:
            raise LimitExceeded("too_many_dependencies", f"the document has more than {limits.max_dependencies} relationships", path)
        self._seen.add(key)
        source_kind, target_kind = self.classify(source), self.classify(target)
        status = {(True, True): "resolved", (True, False): "unresolved_target", (False, True): "unresolved_source",
                  (False, False): "unresolved"}[(source_kind == "component", target_kind == "component")]
        for kind, ref in ((source_kind, source), (target_kind, target)):
            if kind == "unknown":
                self.unresolved_references += 1
                issues.warning("unresolved_reference", f"reference {quote(ref)} does not match any element of the document", path)
        meta: dict[str, Any] = {"original_type": original_type, "recognised": recognised}
        if source_kind != "component":
            meta["source_kind"] = source_kind
        if target_kind != "component":
            meta["target_kind"] = target_kind
        meta.update(metadata or {})
        self.dependencies.append(CanonicalDependency(
            source_reference=source, target_reference=target, relationship_type=name,
            resolution_status=status, metadata=meta,  # type: ignore[arg-type]
        ))

    def _skip(self, source: str, target: str, original_type: str, reason: str) -> None:
        if len(self.skipped) < 100:
            self.skipped.append({"source": source, "target": target, "type": original_type, "reason": reason})
