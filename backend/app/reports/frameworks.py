"""Indicative framework and compliance mapping for the PDF report (2026-12-12).

A finding is mapped by its CWE identifier (as supplied by the scanner) to:

* a weakness *theme* (injection, access control, ...) and, through the theme, to the controls of each compliance
  framework that the weakness is commonly associated with;
* the categories of the OWASP and CWE Top 25 *taxonomies* whose published CWE lists contain that identifier.

Everything printed comes from the reviewed data file ``data/framework_mappings.json``: control identifiers and short
titles, the published CWE lists, and the wording of every alignment statement. Nothing is generated at run time and
no control is ever inferred from a finding's title or description. A finding without a CWE is mapped to the
vulnerability-management baseline only (plus a category fallback that the data file names explicitly).

The mapping is a cross-reference to help an auditor locate the relevant control. It is not an audit opinion, a
statement of compliance or non-compliance, or a certification, and the report says so wherever it is shown.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

DATA_FILE = Path(__file__).parent / "data" / "framework_mappings.json"

_CWE = re.compile(r"^(?:CWE-)?(\d{1,5})$", re.IGNORECASE)
MAX_REFS_PER_CONTROL = 40  # finding references listed beside one control before "and N more"


def cwe_number(value: Any) -> int | None:
    """``"CWE-79"`` or ``"79"`` -> 79; anything else -> None (never guessed)."""
    if value is None:
        return None
    m = _CWE.match(str(value).strip())
    return int(m.group(1)) if m else None


@lru_cache(maxsize=1)
def load() -> dict[str, Any]:
    data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    validate(data)
    return data


def validate(data: dict[str, Any]) -> None:
    """Structural checks, so a bad edit of the data file fails loudly instead of printing a broken mapping."""
    keys = [f["key"] for f in data["frameworks"]]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate framework key")
    for f in data["frameworks"]:
        if f["group"] not in ("compliance", "security"):
            raise ValueError(f"framework {f['key']}: unknown group")
        for c in f.get("baseline", []):
            if not c.get("id") or not c.get("title"):
                raise ValueError(f"framework {f['key']}: baseline control without id or title")
    theme_keys = set()
    seen_cwe: dict[int, str] = {}
    for t in data["themes"]:
        if t["key"] in theme_keys:
            raise ValueError(f"duplicate theme {t['key']}")
        theme_keys.add(t["key"])
        for n in t["cwe_ids"]:
            if not isinstance(n, int):
                raise ValueError(f"theme {t['key']}: CWE ids must be integers")
            if n in seen_cwe:
                raise ValueError(f"CWE-{n} is in two themes: {seen_cwe[n]} and {t['key']}")
            seen_cwe[n] = t["key"]
        for fw, controls in t["controls"].items():
            if fw not in keys:
                raise ValueError(f"theme {t['key']}: unknown framework {fw}")
            for c in controls:
                if not c.get("id") or not c.get("title"):
                    raise ValueError(f"theme {t['key']} / {fw}: control without id or title")
    for name in ("general", *data.get("fallbacks", {}).values()):
        if name not in theme_keys:
            raise ValueError(f"missing theme {name}")
    tax_keys = set()
    for x in data["taxonomies"]:
        if x["key"] in tax_keys or x["key"] in keys:
            raise ValueError(f"duplicate key {x['key']}")
        tax_keys.add(x["key"])
        for c in x["categories"]:
            if not c.get("id") or not c.get("name") or any(not isinstance(n, int) for n in c["cwe_ids"]):
                raise ValueError(f"taxonomy {x['key']}: bad category")
    for m in data["methodologies"]:
        if not m.get("statement"):
            raise ValueError(f"methodology {m['key']}: no statement")


def selectable_keys() -> list[str]:
    """Every key a report request may name: compliance frameworks, taxonomies and methodologies."""
    d = load()
    return [x["key"] for x in (*d["frameworks"], *d["taxonomies"], *d["methodologies"])]


def catalogue() -> list[dict[str, str]]:
    """What the Reports page offers, in display order."""
    d = load()
    rows = [{"key": x["key"], "name": x["name"], "group": "taxonomy"} for x in d["taxonomies"]]
    rows += [{"key": x["key"], "name": x["name"], "group": "methodology"} for x in d["methodologies"]]
    rows += [{"key": x["key"], "name": x["name"], "group": x["group"]} for x in d["frameworks"]]
    return rows


def _theme_for(data: dict[str, Any], cwe: int | None, category: str, has_cve: bool) -> tuple[dict[str, Any], str]:
    """(theme, basis). The basis is printed, so a reader can see why a finding landed where it did."""
    themes = {t["key"]: t for t in data["themes"]}
    if cwe is not None:
        for t in data["themes"]:
            if cwe in t["cwe_ids"]:
                return t, f"CWE-{cwe}"
    fallbacks = data.get("fallbacks", {})
    if category in fallbacks:
        return themes[fallbacks[category]], "assessment category"
    if has_cve and "cve" in fallbacks:
        return themes[fallbacks["cve"]], "CVE identifier"
    return themes["general"], "no CWE mapping" if cwe is not None else "no CWE supplied"


def build(findings: list[dict[str, Any]], *, selected: list[str] | None) -> dict[str, Any]:
    """The report's mapping section.

    ``findings`` are the report's finding items (``ref``, ``title``, ``cwe``, ``cves``, ``category_key``);
    ``selected`` restricts the frameworks shown (None = all). Returns plain data for the template; also sets
    ``mapping`` on each finding item (its theme and taxonomy categories) for the per-finding row.
    """
    data = load()
    want = set(selected) if selected is not None else None
    on = lambda key: want is None or key in want  # noqa: E731
    frameworks = [f for f in data["frameworks"] if on(f["key"])]
    taxonomies = [x for x in data["taxonomies"] if on(x["key"])]
    methodologies = [m for m in data["methodologies"] if on(m["key"])]

    by_control: dict[str, dict[str, dict[str, Any]]] = {f["key"]: {} for f in frameworks}
    by_category: dict[str, dict[str, dict[str, Any]]] = {x["key"]: {} for x in taxonomies}
    theme_counts: dict[str, int] = {}
    rows = []
    unmapped = 0

    for item in findings:
        cwe = cwe_number(item.get("cwe"))
        category = item.get("category_key") or ""
        theme, basis = _theme_for(data, cwe, category, bool(item.get("cves")))
        theme_counts[theme["label"]] = theme_counts.get(theme["label"], 0) + 1
        if theme["key"] == "general":
            unmapped += 1
        for f in frameworks:
            for c in theme["controls"].get(f["key"], []):
                slot = by_control[f["key"]].setdefault(c["id"], {"id": c["id"], "title": c["title"], "refs": []})
                slot["refs"].append(item["ref"])
        cats = []
        for x in taxonomies:
            applies = x.get("applies_to")
            if cwe is None or (applies and category not in applies):
                continue
            for c in x["categories"]:
                if cwe in c["cwe_ids"]:
                    label = f"{c['id']} {c['name']}" if x.get("show_id", True) else c["name"]
                    cats.append({"taxonomy": x["short"], "label": label})
                    slot = by_category[x["key"]].setdefault(c["id"], {"id": c["id"], "name": c["name"], "refs": []})
                    slot["refs"].append(item["ref"])
        item["mapping"] = {"theme": theme["label"], "basis": basis, "categories": cats}
        rows.append({"ref": item["ref"], "title": item["title"], "cwe": item.get("cwe"), "theme": theme["label"],
                     "basis": basis, "categories": cats})

    def _trim(slot: dict[str, Any]) -> dict[str, Any]:
        refs = slot["refs"]
        return {**slot, "count": len(refs), "refs": refs[:MAX_REFS_PER_CONTROL], "more": max(0, len(refs) - MAX_REFS_PER_CONTROL)}

    framework_rows = []
    for f in frameworks:
        order = [c["id"] for t in data["themes"] for c in t["controls"].get(f["key"], [])]
        controls = sorted(by_control[f["key"]].values(), key=lambda s: order.index(s["id"]))
        framework_rows.append({
            "key": f["key"], "name": f["name"], "group": f["group"], "note": f.get("applicability_note"),
            "edition_note": f.get("edition_note"), "baseline": f.get("baseline", []),
            "controls": [_trim(s) for s in controls]})
    taxonomy_rows = []
    for x in taxonomies:
        hits = by_category[x["key"]]
        taxonomy_rows.append({
            "key": x["key"], "name": x["name"], "note": x.get("note"), "applies_to": x.get("applies_to") or [],
            "categories": [_trim(hits[c["id"]]) for c in x["categories"] if c["id"] in hits],
            "category_total": len(x["categories"]), "manual": bool(x.get("manual")),
            "all_categories": [{"id": c["id"], "name": c["name"]} for c in x["categories"]]})

    return {
        "researched_on": data["researched_on"],
        "findings": rows, "finding_total": len(rows), "unmapped": unmapped,
        "with_cwe": sum(1 for i in findings if cwe_number(i.get("cwe")) is not None),
        "themes": sorted(theme_counts.items(), key=lambda kv: (-kv[1], kv[0])),
        "taxonomies": taxonomy_rows,
        "methodologies": [{"name": m["name"], "version": m.get("version"), "statement": m["statement"],
                           "elements": m.get("elements", [])} for m in methodologies],
        "frameworks": [r for r in framework_rows if r["group"] == "compliance"],
        "security_frameworks": [r for r in framework_rows if r["group"] == "security"],
        "sources": data.get("sources", []),
    }
