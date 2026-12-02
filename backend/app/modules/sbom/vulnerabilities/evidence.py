"""Structured evidence stored with every match result (checkpoint 2A.2).

The evidence says what was compared and why the class was chosen, using only
values that were actually present: nothing is filled in. It is a small,
JSON-serialisable dict with a fixed set of keys (bounded: at most 50 range
events; explicit version lists are never copied, only the listed version that
matched).
"""
from __future__ import annotations

from typing import Any

EVIDENCE_VERSION = 1


def build_evidence(*, source: str, source_id: str, canonical_id: str, component: dict[str, Any],
                   identifier_used: str | None, matched_identity: dict[str, str] | None,
                   evaluated_version: str | None, version_source: str | None, comparator: str | None,
                   matched: dict[str, Any] | None, fixed_in: str | None, fixed_versions: list[str],
                   match_class: str, reasons: list[str], notes: list[str] | None = None) -> dict[str, Any]:
    return {
        "evidence_version": EVIDENCE_VERSION,
        "source": source,
        "source_id": source_id,
        "canonical_id": canonical_id,
        "component": {k: component.get(k) for k in ("identity_key", "purl", "cpe", "version")},
        "identifier_used": identifier_used,
        "matched_identity": matched_identity,
        "evaluated_version": evaluated_version,
        "version_source": version_source,
        "comparator": comparator,
        "matched": matched,
        "fixed_in": fixed_in,
        "fixed_versions": list(fixed_versions)[:50],
        "match_class": match_class,
        "reasons": list(reasons),
        "notes": list(notes or [])[:10],
    }
