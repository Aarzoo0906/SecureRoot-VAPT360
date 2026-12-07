"""Pure evaluation glue between the catalogue and the 2A.2 matching engine.

No database access: the repository hands over plain rows, this module builds
the engine's records, runs `identify_component` / `match_osv` / `match_nvd`,
and returns the rows to store. Rules kept from the engine:

* NO_MATCH results are COUNTED per component, never stored per record.
* CONFIRMED only ever comes from the engine's OSV path; NVD/CPE results are
  PROBABLE at most (also enforced by a CHECK constraint).
* Fixed versions are stored only for OSV (from `fixed` events); NVD never has
  one (an exclusive end bound is not a fix).
* Every stored evidence object is bounded (<= MAX_EVIDENCE_BYTES).
* A component matched by several source records (e.g. a GHSA and its CVE in
  NVD) keeps one row per record; within one record there is one row.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.models.sbom_vulnerability import MAX_EVIDENCE_BYTES
from app.modules.sbom.vulnerabilities.classification import MatchClass
from app.modules.sbom.vulnerabilities.matching import (
    ComponentInput, Identification, MatchResult, NvdConfiguration, NvdCpeMatch, NvdNode, NvdRecord, OsvRecord,
    identify_component, match_nvd, match_osv,
)
from app.modules.sbom.vulnerabilities.ranges import NvdBounds, OsvAffected, OsvRange

COLUMN_LIMITS = {"ecosystem": 100, "package_name": 1000, "package_name_original": 1000, "evaluated_version": 200,
                 "purl": 2000, "cpe": 1000, "matched_identifier": 1000, "comparator": 30}


# ---------------------------------------------------------------- catalogue rows -> engine records

@dataclass(frozen=True)
class ComponentRow:
    identity_key: str
    purl: str | None
    cpe: str | None
    version: str | None


def osv_record(source_id: str, aliases: list[str], withdrawn: bool, affected_rows: list[dict[str, Any]]) -> OsvRecord:
    """affected_rows: {ecosystem, package_name_original, ranges, versions, versions_truncated} as stored."""
    affected = []
    for row in affected_rows:
        ranges = tuple(
            OsvRange(r.get("type", ""), tuple((k, v) for ev in r.get("events", []) for k, v in ev.items()), r.get("repo"))
            for r in (row.get("ranges") or []))
        affected.append(OsvAffected(row["ecosystem"], row["package_name_original"], ranges, tuple(row.get("versions") or ()),
                                    bool(row.get("versions_truncated"))))
    return OsvRecord(source_id, tuple(affected), tuple(aliases), withdrawn)


def nvd_record(source_id: str, rejected: bool, configurations: list[dict[str, Any]] | None) -> NvdRecord:
    """The stored configuration tree, unflattened (operators and negation kept)."""
    configs = []
    for config in configurations or []:
        nodes = []
        for node in config.get("nodes", []):
            matches = tuple(NvdCpeMatch(bool(m.get("vulnerable")), m.get("criteria", ""),
                                        NvdBounds(m.get("versionStartIncluding"), m.get("versionStartExcluding"),
                                                  m.get("versionEndIncluding"), m.get("versionEndExcluding")),
                                        m.get("matchCriteriaId"))
                            for m in node.get("cpeMatch", []))
            nodes.append(NvdNode(matches, node.get("operator", "OR"), bool(node.get("negate", False))))
        configs.append(NvdConfiguration(tuple(nodes), config.get("operator"), bool(config.get("negate", False))))
    return NvdRecord(source_id, tuple(configs), rejected)


# ---------------------------------------------------------------- one component

def _cut(value: str | None, column: str) -> str | None:
    return None if value is None else value[:COLUMN_LIMITS[column]]


def bounded_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
    """The engine already bounds evidence; this guarantees the column limit whatever the source data."""
    if len(json.dumps(evidence, ensure_ascii=False).encode()) <= MAX_EVIDENCE_BYTES:
        return evidence
    trimmed = dict(evidence)
    matched = trimmed.get("matched")
    if isinstance(matched, dict):
        matched = dict(matched)
        if isinstance(matched.get("events"), list):
            matched["events"] = matched["events"][:10]
        if isinstance(matched.get("configuration"), dict):
            matched["configuration"] = {k: v for k, v in matched["configuration"].items() if k != "nodes"}
        trimmed["matched"] = matched
    trimmed["fixed_versions"] = list(trimmed.get("fixed_versions") or [])[:10]
    trimmed["notes"] = list(trimmed.get("notes") or [])[:2] + ["evidence trimmed to the storage limit"]
    if len(json.dumps(trimmed, ensure_ascii=False).encode()) > MAX_EVIDENCE_BYTES:
        trimmed = {k: trimmed[k] for k in ("evidence_version", "source", "source_id", "canonical_id", "component",
                                           "identifier_used", "matched_identity", "evaluated_version", "comparator",
                                           "match_class", "reasons")} | {"notes": ["evidence reduced to the storage limit"]}
    return trimmed


@dataclass
class ComponentOutcome:
    result: dict[str, Any]
    matches: list[dict[str, Any]] = field(default_factory=list)


def _identifier_kind(ident: Identification) -> str:
    has_purl, has_cpe = ident.package is not None, ident.cpe_usable
    return "purl_cpe" if has_purl and has_cpe else "purl" if has_purl else "cpe" if has_cpe else "none"


def _matched_identifier(m: MatchResult) -> str | None:
    identity = m.evidence.get("matched_identity") or {}
    if m.source == "osv":
        return f"{identity.get('ecosystem')} {identity.get('name')}"
    return f"{identity.get('part')}:{identity.get('vendor')}:{identity.get('product')}"


def evaluate_component(row: ComponentRow, osv_candidates: list[tuple[uuid.UUID, OsvRecord]],
                       nvd_candidates: list[tuple[uuid.UUID, NvdRecord]], *, analysis_id: uuid.UUID,
                       organization_id: uuid.UUID, project_id: uuid.UUID,
                       canonical_ids: dict[uuid.UUID, str] | None = None,
                       ident: Identification | None = None) -> ComponentOutcome:
    if ident is None:
        ident = identify_component(ComponentInput(row.identity_key, purl=row.purl, cpe=row.cpe, version=row.version))
    counts = {MatchClass.CONFIRMED: 0, MatchClass.PROBABLE: 0, MatchClass.INSUFFICIENT_INFORMATION: 0, MatchClass.NO_MATCH: 0}
    matches: dict[uuid.UUID, dict[str, Any]] = {}
    evaluated = [(rid, match_osv(ident, rec)) for rid, rec in osv_candidates]
    evaluated += [(rid, match_nvd(ident, rec)) for rid, rec in nvd_candidates]
    for record_id, m in evaluated:
        if m is None or record_id in matches:
            continue
        if m.match_class is MatchClass.CONFIRMED and m.source != "osv":
            raise AssertionError("only the OSV path may confirm")             # engine invariant; never stored otherwise
        counts[m.match_class] += 1
        if m.match_class is MatchClass.NO_MATCH:
            continue
        evidence = bounded_evidence(m.evidence)
        matches[record_id] = {
            "analysis_id": analysis_id, "organization_id": organization_id, "project_id": project_id,
            "identity_key": row.identity_key, "source_record_id": record_id, "source": m.source, "source_id": m.source_id,
            "canonical_id": (canonical_ids or {}).get(record_id, m.canonical_id), "match_class": m.match_class.value,
            "matched_identifier": _cut(_matched_identifier(m), "matched_identifier"),
            "evaluated_version": _cut(m.evidence.get("evaluated_version"), "evaluated_version"),
            "comparator": _cut(m.evidence.get("comparator"), "comparator"),
            "matched_range": evidence.get("matched"),
            "fixed_versions": list(evidence.get("fixed_versions") or []) if m.source == "osv" else [],
            "reasons": [r.value for r in m.reasons], "evidence": evidence,
        }
    package = ident.package
    result = {
        "analysis_id": analysis_id, "organization_id": organization_id, "project_id": project_id,
        "identity_key": row.identity_key,
        "identification_status": "identified" if ident.identified else "unidentified",
        "identifier_kind": _identifier_kind(ident),
        "ecosystem": _cut(package.ecosystem if package else None, "ecosystem"),
        "package_name": _cut(package.name if package else None, "package_name"),
        "package_name_original": _cut(package.original_name if package else None, "package_name_original"),
        "evaluated_version": _cut(ident.version, "evaluated_version"),
        "version_source": ident.version_source, "purl": _cut(row.purl, "purl"), "cpe": _cut(row.cpe, "cpe"),
        "reason_code": ident.reasons[0].value if ident.reasons else None,
        "confirmed_count": counts[MatchClass.CONFIRMED], "probable_count": counts[MatchClass.PROBABLE],
        "insufficient_count": counts[MatchClass.INSUFFICIENT_INFORMATION], "no_match_count": counts[MatchClass.NO_MATCH],
    }
    return ComponentOutcome(result, list(matches.values()))


def identities_for_lookup(rows: list[ComponentRow]) -> tuple[set[tuple[str, str]], set[tuple[str, str]], dict[str, Identification]]:
    """(OSV (ecosystem, name) pairs, NVD (vendor, product) pairs, identification per key) for one chunk."""
    packages: set[tuple[str, str]] = set()
    cpes: set[tuple[str, str]] = set()
    idents: dict[str, Identification] = {}
    for row in rows:
        ident = identify_component(ComponentInput(row.identity_key, purl=row.purl, cpe=row.cpe, version=row.version))
        idents[row.identity_key] = ident
        if ident.package is not None:
            packages.add((ident.package.ecosystem, ident.package.name))
            packages.update((ident.package.ecosystem, alt) for alt in ident.package.alt_names)   # Phase 3: source names
        if ident.cpe_usable and ident.cpe is not None:
            cpes.add((ident.cpe.vendor.folded()[:500], ident.cpe.product.folded()[:500]))
    return packages, cpes, idents


# ---------------------------------------------------------------- summary and staleness

@dataclass
class Summary:
    component_count: int = 0
    identified_component_count: int = 0
    unidentified_component_count: int = 0
    confirmed_match_count: int = 0
    probable_match_count: int = 0
    insufficient_match_count: int = 0
    no_match_count: int = 0

    def add(self, outcome: ComponentOutcome) -> None:
        r = outcome.result
        self.component_count += 1
        if r["identification_status"] == "identified":
            self.identified_component_count += 1
        else:
            self.unidentified_component_count += 1
        self.confirmed_match_count += r["confirmed_count"]
        self.probable_match_count += r["probable_count"]
        self.insufficient_match_count += r["insufficient_count"]
        self.no_match_count += r["no_match_count"]

    def as_dict(self) -> dict[str, int]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class Freshness:
    stale: bool                      # the SBOM inventory changed since the analysis
    stale_reasons: tuple[str, ...]
    newer_intelligence: bool         # the catalogue was updated after the analysis' snapshot


def freshness(*, analysis_document_count: int, analysis_latest_import: datetime | None,
              analysis_catalogue_snapshot: datetime | None, current_document_count: int,
              current_latest_import: datetime | None, current_catalogue_snapshot: datetime | None) -> Freshness:
    reasons = []
    if current_document_count != analysis_document_count:
        reasons.append("document_count_changed")
    if current_latest_import != analysis_latest_import:
        reasons.append("new_document_imported" if (current_latest_import and (analysis_latest_import is None
                                                                               or current_latest_import > analysis_latest_import))
                       else "documents_changed")
    newer = current_catalogue_snapshot is not None and (analysis_catalogue_snapshot is None
                                                        or current_catalogue_snapshot > analysis_catalogue_snapshot)
    return Freshness(bool(reasons), tuple(dict.fromkeys(reasons)), newer)
