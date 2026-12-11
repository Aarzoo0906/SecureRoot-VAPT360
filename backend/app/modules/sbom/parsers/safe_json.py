"""Hardened JSON loading for SBOM documents.

* Python's json module only builds dicts, lists, strings, numbers, booleans
  and None: there is no object deserialisation of any kind.
* Duplicate keys are refused (`object_pairs_hook`): which value wins is
  undefined by RFC 8259, and a duplicate can hide a field from one reader.
* NaN / Infinity and numbers that overflow to infinity are refused; integer
  and float literals are length-capped (no multi-megabyte numbers).
* Size: an upper bound on the node count (brackets + commas, counted at C
  speed) is checked BEFORE parsing, so a document of millions of tiny nodes
  is refused without materialising them; nesting beyond the interpreter's
  recursion guard is refused; then depth and node count are checked exactly
  with an iterative walk, which also refuses strings with unpaired
  surrogates (\\ud800 escapes) or NUL characters (not storable as text).
"""
from __future__ import annotations

import json
import math
from typing import Any

from app.modules.sbom.validation.errors import LimitExceeded, SbomParseError, quote
from app.modules.sbom.validation.limits import ParseDeadline, ParserLimits

_MAX_NUMBER_CHARS = 64


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise SbomParseError("duplicate_key", f"duplicate JSON key {quote(key)}")
        out[key] = value
    return out


def _constant(name: str) -> Any:
    raise SbomParseError("non_finite_number", f"{name} is not a valid JSON number")


def _int(literal: str) -> int:
    if len(literal) > _MAX_NUMBER_CHARS:
        raise SbomParseError("number_too_long", f"integer literal longer than {_MAX_NUMBER_CHARS} digits")
    return int(literal)


def _float(literal: str) -> float:
    if len(literal) > _MAX_NUMBER_CHARS:
        raise SbomParseError("number_too_long", f"number literal longer than {_MAX_NUMBER_CHARS} characters")
    value = float(literal)
    if not math.isfinite(value):
        raise SbomParseError("non_finite_number", "number overflows to infinity")
    return value


def load_json(text: str, limits: ParserLimits, deadline: ParseDeadline | None = None) -> Any:
    deadline = deadline if deadline is not None else ParseDeadline.unlimited()
    upper_bound = text.count("{") + text.count("[") + text.count(",") + 1
    if upper_bound > limits.max_nodes:
        raise LimitExceeded("too_many_nodes", f"the JSON document has more than {limits.max_nodes} values")
    try:
        data = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant, parse_int=_int, parse_float=_float)
    except RecursionError:
        raise LimitExceeded("too_deep", f"the JSON document nests deeper than {limits.max_json_depth} levels") from None
    except json.JSONDecodeError as exc:
        raise SbomParseError("malformed_json", f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from None
    deadline.check_now()
    _check_structure(data, limits, deadline)
    return data


def _check_structure(data: Any, limits: ParserLimits, deadline: ParseDeadline) -> None:
    nodes = 0
    stack: list[tuple[Any, int]] = [(data, 1)]
    while stack:
        deadline.check()
        node, depth = stack.pop()
        nodes += 1
        if nodes > limits.max_nodes:
            raise LimitExceeded("too_many_nodes", f"the JSON document has more than {limits.max_nodes} values")
        if depth > limits.max_json_depth:
            raise LimitExceeded("too_deep", f"the JSON document nests deeper than {limits.max_json_depth} levels")
        if isinstance(node, dict):
            for key, value in node.items():
                _check_string(key)
                stack.append((value, depth + 1))
        elif isinstance(node, list):
            stack.extend((value, depth + 1) for value in node)
        elif isinstance(node, str):
            _check_string(node)


def _check_string(value: str) -> None:
    if "\x00" in value:
        raise SbomParseError("invalid_unicode", "a string contains a NUL character")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise SbomParseError("invalid_unicode", "a string contains an unpaired surrogate (invalid Unicode)") from None
