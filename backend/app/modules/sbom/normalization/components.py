"""Component normalisation shared by all formats (Phase 1, checkpoint 3A).

Rules (deliberately conservative: normalise spelling, never meaning):

* component types: lowercase with hyphens. CycloneDX types are kept; SPDX
  primaryPackagePurpose values map 1:1 (OPERATING-SYSTEM -> operating-system).
  A type outside the vocabulary is kept if it is a plain token, with a
  warning; nothing is mapped to a "closest" type.
* checksums: algorithm spelling unified (SHA256 / SHA-256 -> SHA-256), value
  lowercased; the original algorithm name is kept on every checksum.
* package URLs: the scheme and type are lowercased and qualifiers sorted
  (both case- and order-insensitive in the purl specification); namespace,
  name, version and subpath are kept exactly. An unusable purl is not stored
  as a purl; the original text stays in the component metadata.
* identity key: SHA-256 of a versioned, explicit basis, so it is
  deterministic and recognisably derived (never a source identifier):
  the canonical purl when there is one, else type/group/name/version.
  64 lowercase hex characters = sbom_components.identity_key.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from app.modules.sbom.normalization.models import CanonicalComponent, Checksum, ExternalReference, License
from app.modules.sbom.normalization.values import FieldReader
from app.modules.sbom.validation.errors import LimitExceeded, quote

IDENTITY_KEY_VERSION = "sbom-identity-v1"

# CycloneDX 1.6 component.type (cyclonedx.org/docs/1.6); 1.4 and 1.5 use subsets.
CYCLONEDX_COMPONENT_TYPES = frozenset({
    "application", "framework", "library", "container", "platform", "operating-system", "device",
    "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset",
})
# SPDX 2.3 primaryPackagePurpose (spdx-spec v2.3.1, 7.24), normalised.
SPDX_PACKAGE_PURPOSES = frozenset({
    "application", "framework", "library", "container", "operating-system", "device", "firmware",
    "source", "archive", "file", "install", "other",
})
_TYPE_TOKEN = re.compile(r"^[a-z][a-z0-9-]{0,39}$")

# Canonical algorithm names; keys are the spelling with case, '-', '_' and spaces removed.
_ALGORITHMS = {
    "MD2": "MD2", "MD4": "MD4", "MD5": "MD5", "MD6": "MD6",
    "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
    "SHA3256": "SHA3-256", "SHA3384": "SHA3-384", "SHA3512": "SHA3-512",
    "BLAKE2B256": "BLAKE2B-256", "BLAKE2B384": "BLAKE2B-384", "BLAKE2B512": "BLAKE2B-512", "BLAKE3": "BLAKE3",
    "ADLER32": "ADLER32",
}
_HEX_LENGTHS = {
    "MD2": 32, "MD4": 32, "MD5": 32, "SHA-1": 40, "SHA-224": 56, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128,
    "SHA3-256": 64, "SHA3-384": 96, "SHA3-512": 128, "BLAKE2B-256": 64, "BLAKE2B-384": 96, "BLAKE2B-512": 128,
    "ADLER32": 8,
}
_HEX = re.compile(r"^[0-9a-fA-F]+$")

_PURL = re.compile(r"^pkg:/*(?P<type>[A-Za-z.+-][A-Za-z0-9.+-]*)/(?P<rest>[!-~]+)$")
_CPE = re.compile(r"^cpe:(2\.3:[aho*-]:|/[aho]?:?)", re.I)
_SPDX_ID = re.compile(r"^[A-Za-z0-9.+-]+$")


# ---------------------------------------------------------------- types

def normalise_component_type(raw: str | None, vocabulary: frozenset[str], reader: FieldReader,
                             path: str) -> tuple[str | None, str | None]:
    """(normalised type or None, original if it differs)."""
    if raw is None:
        return None, None
    value = raw.strip().lower().replace("_", "-")
    if value in vocabulary:
        return value, (raw if raw != value else None)
    if _TYPE_TOKEN.match(value):
        reader.issues.warning("unrecognised_component_type", f"component type {quote(raw)} is not in the specification; kept", path)
        return value, (raw if raw != value else None)
    reader.issues.warning("invalid_component_type", f"component type {quote(raw)} is not a valid token; not stored as a type", path)
    return None, raw


# ---------------------------------------------------------------- checksums

def normalise_checksum(algorithm: str | None, value: str | None, reader: FieldReader, path: str) -> Checksum | None:
    if algorithm is None or value is None:
        reader.issues.warning("incomplete_checksum", "checksum without an algorithm or a value; ignored", path)
        return None
    key = re.sub(r"[\s_-]", "", algorithm).upper()
    canonical = _ALGORITHMS.get(key)
    if canonical is None:
        reader.issues.warning("unrecognised_checksum_algorithm", f"checksum algorithm {quote(algorithm)} is not recognised; kept", path)
        canonical = algorithm.strip().upper()
    digest = value.strip()
    if _HEX.match(digest):
        digest = digest.lower()
        expected = _HEX_LENGTHS.get(canonical)
        if expected is not None and len(digest) != expected:
            reader.issues.warning("checksum_length", f"{canonical} value should have {expected} hex digits", path)
    else:
        reader.issues.warning("checksum_not_hex", f"{canonical} value is not hexadecimal; kept as written", path)
    return Checksum(algorithm=canonical, value=digest, original_algorithm=algorithm)


def unique_checksums(checksums: list[Checksum | None]) -> list[Checksum]:
    seen: set[tuple[str, str]] = set()
    out = []
    for c in checksums:
        if c is not None and (c.algorithm, c.value) not in seen:
            seen.add((c.algorithm, c.value))
            out.append(c)
    return out


# ---------------------------------------------------------------- licences

def spdx_license(expression: str | None, source: str) -> License | None:
    """An SPDX licence field: NONE / NOASSERTION, a single id, or an expression."""
    if expression is None:
        return None
    value = expression.strip()
    if value == "NONE":
        return License(kind="none", value=value, source=source)  # type: ignore[arg-type]
    if value == "NOASSERTION":
        return License(kind="noassertion", value=value, source=source)  # type: ignore[arg-type]
    kind = "id" if _SPDX_ID.match(value) else "expression"
    return License(kind=kind, value=value, source=source)  # type: ignore[arg-type]


# ---------------------------------------------------------------- identifiers

def normalise_purl(raw: str | None) -> str | None:
    """The canonical purl, or None if `raw` is not a usable package URL."""
    if raw is None:
        return None
    text = raw.strip()
    if text[:4].lower() == "pkg:":
        text = "pkg:" + text[4:]
    match = _PURL.match(text)
    if match is None or len(text) > 2000:
        return None
    rest, subpath = (match.group("rest").split("#", 1) + [None])[:2]
    rest, qualifiers = (rest.split("?", 1) + [None])[:2]
    rest = rest.strip("/")
    if not rest:
        return None
    out = f"pkg:{match.group('type').lower()}/{rest}"
    if qualifiers:
        pairs = []
        for item in qualifiers.split("&"):
            if item:
                key, sep, val = item.partition("=")
                pairs.append(f"{key.lower()}{sep}{val}")
        if pairs:
            out += "?" + "&".join(sorted(pairs))
    if subpath:
        out += "#" + subpath.strip("/")
    return out if len(out) <= 2000 else None


def is_cpe(value: str) -> bool:
    return bool(_CPE.match(value))


def identity_key(*, purl: str | None, component_type: str | None, group: str | None, name: str,
                 version: str | None) -> str:
    basis: list[str] = ["purl", purl] if purl else ["fields", component_type or "", group or "", name, version or ""]
    payload = json.dumps([IDENTITY_KEY_VERSION, *basis], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- accumulation

class ComponentAccumulator:
    """Collects the components of one document in order, enforcing the count
    limit, unique source references and the per-component size limit."""

    def __init__(self, reader: FieldReader) -> None:
        self.reader = reader
        self.components: list[CanonicalComponent] = []
        self.references: set[str] = set()

    def add(self, *, path: str, name: str | None, source_reference: str | None = None, version: str | None = None,
            group: str | None = None, component_type: str | None = None, purl: str | None = None,
            cpe: str | None = None, supplier: str | None = None, publisher: str | None = None,
            description: str | None = None, licenses: list[License] | None = None,
            checksums: list[Checksum] | None = None, external_references: list[ExternalReference] | None = None,
            metadata: dict[str, Any] | None = None) -> CanonicalComponent | None:
        limits = self.reader.limits
        self.reader.deadline.check()
        if len(self.components) >= limits.max_components:
            raise LimitExceeded("too_many_components", f"the document has more than {limits.max_components} components", path)
        if name is None:
            self.reader.issues.error("component_without_name", "component has no name", path)
            return None
        if source_reference is not None:
            if source_reference in self.references:
                self.reader.issues.error("duplicate_reference",
                                         f"component reference {quote(source_reference)} is used more than once", path)
                return None
            self.references.add(source_reference)
        licenses, checksums, refs, metadata = licenses or [], checksums or [], external_references or [], metadata or {}
        bulky = {"licenses": [x.model_dump() for x in licenses], "checksums": [x.model_dump() for x in checksums],
                 "external_references": [x.model_dump() for x in refs], "metadata": metadata}
        if not self.reader.json_size_ok(bulky, limits.max_component_metadata_bytes, path, "component metadata"):
            return None
        component = CanonicalComponent(
            ordinal=len(self.components), source_reference=source_reference,
            identity_key=identity_key(purl=purl, component_type=component_type, group=group, name=name, version=version),
            name=name, version=version, group=group, component_type=component_type, purl=purl, cpe=cpe,
            supplier=supplier, publisher=publisher, description=description, licenses=licenses, checksums=checksums,
            external_references=refs, metadata=metadata,
        )
        self.components.append(component)
        return component
