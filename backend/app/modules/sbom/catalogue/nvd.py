"""NVD CVE item -> CatalogueRecord (checkpoint 2A.3).

Reference: NIST "JSON Schema for NVD Vulnerability Data API version 2.2.4"
(https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema) and the
CVSS 2.0 / 3.0 / 3.1 / 4.0 cvssData schemas it references (checked
2026-12-01). Each `vulnerabilities[]` item is {"cve": {...}}.

* Required by the schema and enforced: id (^CVE-[0-9]{4}-[0-9]{4,}$),
  published, lastModified, descriptions (lang, value), references.
* vulnStatus is a free string in the schema; it is stored verbatim and a
  value of "Rejected" (case-insensitive) marks the record rejected (kept, never
  matched).
* metrics: cvssMetricV40 / V31 / V30 / V2, each entry {source, type
  Primary|Secondary, cvssData{version, vectorString, baseScore, baseSeverity}};
  for V2, baseSeverity is on the metric, not in cvssData. Stored exactly as
  supplied (the cvssData version must agree with its key).
* configurations: [{operator AND|OR, negate, nodes:[{operator, negate,
  cpeMatch:[{vulnerable, criteria, matchCriteriaId, versionStart/End
  Including/Excluding}]}]}] is kept WHOLE (validated, bounded, unknown keys
  dropped) on the record, so AND/OR and negation are never flattened. Each
  vulnerable cpeMatch whose criteria parses as a CPE with a literal vendor and
  product also gets one indexed affected row pointing back into the tree.
* An exclusive end bound is never turned into a fixed version.

Malformed-element policy (RW-16, 2026-12-09):
* a malformed CVSS metric entry (shape, version mismatch, vector, score) is
  skipped with a warning; the rest of the CVE is imported;
* a vulnerable cpeMatch whose criteria does not parse as a CPE but whose
  part/vendor/product are literal (cpe.lenient_identity) is indexed by that
  identity, so the matcher sees it and reports insufficient information
  (nvd_match_criteria_unparseable) instead of silently never matching;
* the configuration TREE is still validated as a whole: dropping one cpeMatch
  would change the AND/OR meaning, so a structurally malformed tree still
  rejects the record (counted in the import summary).
Warnings: fixed codes plus "nvd_record_partial" when anything was skipped.

Not imported (documented): weaknesses, cveTags, evaluator*, cisa*, vendorComments,
affected, ssvcV203, exploitability/impact sub-scores.
"""
from __future__ import annotations

import re
from typing import Any

from app.modules.sbom.catalogue.limits import ImportLimits
from app.modules.sbom.catalogue.records import (
    AffectedRow, CatalogueRecord, RecordRejected, ReferenceRow, SeverityRow, bounded_text, canonical_sha256,
    parse_timestamp, safe_url,
)
from app.modules.sbom.vulnerabilities.cpe import CpeError, Kind, lenient_identity, parse_cpe

_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
_METRICS = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))
_BOUNDS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
_UUIDISH = re.compile(r"^[0-9A-Fa-f-]{1,64}$")


def _need(cond: bool, code: str) -> None:
    if not cond:
        raise RecordRejected(code)


def _metrics(metrics: object, limits: ImportLimits, warnings: list[str]) -> list[SeverityRow]:
    if metrics is None:
        return []
    if not isinstance(metrics, dict):
        warnings += ["nvd_invalid_metrics_skipped", "nvd_record_partial"]
        return []
    rows: list[SeverityRow] = []
    for key, version in _METRICS:
        entries = metrics.get(key) or []
        if not isinstance(entries, list):
            warnings += ["nvd_invalid_metrics_skipped", "nvd_record_partial"]
            continue
        _need(len(entries) <= limits.max_severities * 4, "nvd_too_many_metrics")       # resource bound
        for entry in entries:
            try:
                _need(isinstance(entry, dict) and isinstance(entry.get("cvssData"), dict), "nvd_invalid_metrics")
                data = entry["cvssData"]
                _need(data.get("version") == version, "nvd_metric_version_mismatch")
                vector, score = data.get("vectorString"), data.get("baseScore")
                _need(isinstance(vector, str) and 0 < len(vector) <= 300, "nvd_invalid_cvss_vector")
                _need(isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10,
                      "nvd_invalid_base_score")
            except RecordRejected as exc:
                warnings += [f"{exc.code}_skipped", "nvd_record_partial"]
                continue
            severity = entry.get("baseSeverity") if version == "2.0" else data.get("baseSeverity")
            metric_type = entry.get("type") if entry.get("type") in ("Primary", "Secondary") else None
            source = entry.get("source") if isinstance(entry.get("source"), str) else None
            rows.append(SeverityRow(len(rows), "cvss", version, vector, float(score),
                                    severity[:30] if isinstance(severity, str) and severity else None,
                                    source[:200] if source else None, metric_type))
            _need(len(rows) <= limits.max_severities, "nvd_too_many_metrics")
    return rows


def _configurations(raw: object, limits: ImportLimits, warnings: list[str]) -> tuple[list[dict], list[AffectedRow]]:
    if raw is None:
        return [], []
    _need(isinstance(raw, list) and len(raw) <= limits.max_configurations, "nvd_invalid_configurations")
    tree: list[dict] = []
    affected: list[AffectedRow] = []
    total = 0
    for ci, config in enumerate(raw):
        _need(isinstance(config, dict) and isinstance(config.get("nodes"), list), "nvd_invalid_configurations")
        op_ = config.get("operator")
        _need(op_ in (None, "AND", "OR") and isinstance(config.get("negate", False), bool), "nvd_invalid_configurations")
        nodes = config["nodes"]
        _need(0 < len(nodes) <= limits.max_nodes, "nvd_invalid_configurations")
        out_nodes = []
        for ni, node in enumerate(nodes):
            _need(isinstance(node, dict) and node.get("operator") in ("AND", "OR") and isinstance(node.get("cpeMatch"), list)
                  and isinstance(node.get("negate", False), bool), "nvd_invalid_configuration_node")
            matches = []
            for mi, m in enumerate(node["cpeMatch"]):
                total += 1
                _need(total <= limits.max_cpe_matches, "nvd_too_many_cpe_matches")
                _need(isinstance(m, dict) and isinstance(m.get("vulnerable"), bool) and isinstance(m.get("criteria"), str)
                      and 0 < len(m["criteria"]) <= 1000 and isinstance(m.get("matchCriteriaId"), str)
                      and _UUIDISH.match(m["matchCriteriaId"]), "nvd_invalid_cpe_match")
                kept = {"vulnerable": m["vulnerable"], "criteria": m["criteria"], "matchCriteriaId": m["matchCriteriaId"]}
                for b in _BOUNDS:
                    if m.get(b) is not None:
                        _need(isinstance(m[b], str) and 0 < len(m[b]) <= 200, "nvd_invalid_cpe_match")
                        kept[b] = m[b]
                matches.append(kept)
                if not m["vulnerable"]:
                    continue
                try:
                    cpe = parse_cpe(m["criteria"])
                except CpeError:
                    warnings.append("nvd_unparseable_criteria_kept_in_tree")
                    identity = lenient_identity(m["criteria"])
                    if identity is not None:            # RW-16: visible to matching as insufficient information
                        warnings.append("nvd_unparseable_criteria_indexed_by_identity")
                        affected.append(AffectedRow(
                            len(affected), "nvd", cpe_criteria=m["criteria"], cpe_part=identity[0],
                            cpe_vendor=identity[1][:500], cpe_product=identity[2][:500], vulnerable=True,
                            configuration_ref=f"{ci}.{ni}.{mi}",
                            ranges=[{"matchCriteriaId": m["matchCriteriaId"], **{b: kept[b] for b in _BOUNDS if b in kept}}]))
                    continue
                if cpe.vendor.kind is not Kind.VALUE or cpe.product.kind is not Kind.VALUE or cpe.part.kind is not Kind.VALUE:
                    warnings.append("nvd_criteria_without_literal_identity_kept_in_tree")
                    continue
                affected.append(AffectedRow(
                    len(affected), "nvd", cpe_criteria=m["criteria"], cpe_part=cpe.part.folded(),
                    cpe_vendor=cpe.vendor.folded()[:500], cpe_product=cpe.product.folded()[:500], vulnerable=True,
                    configuration_ref=f"{ci}.{ni}.{mi}",
                    ranges=[{"matchCriteriaId": m["matchCriteriaId"], **{b: kept[b] for b in _BOUNDS if b in kept}}]))
            out_nodes.append({"operator": node["operator"], "negate": node.get("negate", False), "cpeMatch": matches})
        entry: dict[str, Any] = {"nodes": out_nodes, "negate": config.get("negate", False)}
        if op_ is not None:
            entry["operator"] = op_
        tree.append(entry)
    return tree, affected


def parse_nvd_item(item: object, limits: ImportLimits, *, feed_version: str | None = None) -> CatalogueRecord:
    _need(isinstance(item, dict) and isinstance(item.get("cve"), dict), "nvd_not_a_cve_item")
    cve = item["cve"]
    raw_sha = canonical_sha256(cve)
    cve_id = cve.get("id")
    _need(isinstance(cve_id, str) and bool(_CVE.match(cve_id)), "nvd_invalid_id")
    published = parse_timestamp(cve.get("published"), "nvd_invalid_published")
    modified = parse_timestamp(cve.get("lastModified"), "nvd_invalid_last_modified")
    status_raw = cve.get("vulnStatus")
    _need(status_raw is None or (isinstance(status_raw, str) and len(status_raw) <= 50), "nvd_invalid_vuln_status")
    rejected = isinstance(status_raw, str) and status_raw.strip().lower() == "rejected"

    descriptions = cve.get("descriptions")
    _need(isinstance(descriptions, list) and descriptions, "nvd_invalid_descriptions")
    for d in descriptions:
        _need(isinstance(d, dict) and isinstance(d.get("lang"), str) and isinstance(d.get("value"), str), "nvd_invalid_descriptions")
    english = next((d["value"] for d in descriptions if d["lang"].lower().startswith("en")), descriptions[0]["value"])

    references_raw = cve.get("references")
    _need(isinstance(references_raw, list), "nvd_invalid_references")
    warnings: list[str] = []
    references: list[ReferenceRow] = []
    for ref in references_raw:
        if len(references) >= limits.max_references:
            warnings.append("nvd_references_truncated")
            break
        if not isinstance(ref, dict):
            warnings += ["nvd_invalid_reference_skipped", "nvd_record_partial"]
            continue
        url = safe_url(ref.get("url"))
        if url is None:
            warnings.append("nvd_reference_url_skipped")
            continue
        tags = [t[:50] for t in (ref.get("tags") or []) if isinstance(t, str)][:20] if isinstance(ref.get("tags"), list) else []
        source = ref.get("source") if isinstance(ref.get("source"), str) else None
        references.append(ReferenceRow(len(references), url, None, source[:200] if source else None, tags))

    severities = _metrics(cve.get("metrics"), limits, warnings)
    tree, affected = _configurations(cve.get("configurations"), limits, warnings)
    source_identifier = cve.get("sourceIdentifier")
    return CatalogueRecord(
        source="nvd", source_id=cve_id, canonical_id=cve_id, status="rejected" if rejected else "active",
        modified_at=modified, raw_sha256=raw_sha, schema_version=feed_version,
        source_identifier=source_identifier[:200] if isinstance(source_identifier, str) else None,
        vuln_status=status_raw, published_at=published, details=bounded_text(english, limits.max_details_chars),
        configurations=tree, affected=affected, severities=severities, references=references,
        warnings=sorted(set(warnings)))
