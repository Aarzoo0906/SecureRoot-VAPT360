"""Parser resource limits and linear-time parsing (P1-1, 2026-12-11).

Database-free: run with --noconftest. Covers the quadratic <text>
accumulation of the SPDX tag-value parser, the backtracking regexes (SPDX
actor, PackageVerificationCode, YAML probe), the line / identifier / count /
depth limits and the cooperative wall-clock budget. Every regex that was
replaced is checked for identical results against the former pattern on a
large set of generated inputs.
"""
from __future__ import annotations

import json
import random
import re
import time
from types import SimpleNamespace

import pytest

from app.modules.sbom.normalization.values import parse_spdx_actor
from app.modules.sbom.parsers import engine
from app.modules.sbom.parsers.detector import _YAML_SBOM, iter_lines
from app.modules.sbom.parsers.spdx import tag_value_parser
from app.modules.sbom.parsers.spdx.tag_value_parser import _verification_code
from app.modules.sbom.validation.errors import quote
from app.modules.sbom.validation.limits import DEFAULT_LIMITS, ParseDeadline, ParserLimits, count_lines
from tests.sbom_parser_support import as_json, codes, cyclonedx, isolated_parse, spdx, tag_value

# The former patterns, kept here only as the reference for equivalence tests.
OLD_ACTOR = re.compile(r"^(Person|Organization|Tool)\s*:\s*(.*?)\s*(?:\(([^()]*)\))?\s*$", re.S)
OLD_VERIFICATION = re.compile(r"^\s*(\S+)(?:\s*\(\s*excludes\s*:\s*(.*?)\s*\))?\s*$", re.I | re.S)
OLD_YAML = re.compile(r"(?m)^\s*['\"]?(spdxVersion|bomFormat|specVersion)['\"]?\s*:\s*\S")

FAST = 3.0   # seconds; generous for a slow machine, far below the former minutes


def _timed(fn, *args, **kwargs):
    start = time.perf_counter()
    result = fn(*args, **kwargs)
    return result, time.perf_counter() - start


def _package(i: int, ref: str | None = None) -> str:
    return (f"PackageName: pkg-{i}\nSPDXID: {ref or f'SPDXRef-P{i}'}\nPackageVersion: 1.{i}\n"
            f"PackageDownloadLocation: NOASSERTION\nPackageSupplier: Organization: Example {i} (dev{i}@example.org)\n"
            f"ExternalRef: PACKAGE-MANAGER purl pkg:pypi/pkg-{i}@1.{i}\n")


def _unterminated(lines: int) -> bytes:
    return tag_value("PackageName: a\nSPDXID: SPDXRef-A\nPackageDownloadLocation: NOASSERTION\n"
                     "PackageComment: <text>start\n" + "filler line of the never closed text value\n" * lines)


def _components(outcome):
    return {c.name: c for c in outcome.sbom.components}


# ---------------------------------------------------------------- tag-value: valid input and <text> semantics

def test_small_valid_tag_value():
    outcome = isolated_parse(tag_value(_package(1) + _package(2) + "Relationship: SPDXRef-P1 DEPENDS_ON SPDXRef-P2\n"))
    assert outcome.result.status == "valid", outcome.result.errors
    assert outcome.result.component_count == 2 and outcome.result.dependency_count == 1
    pkg = _components(outcome)["pkg-1"]
    assert pkg.supplier == "Example 1" and pkg.purl == "pkg:pypi/pkg-1@1.1"


def test_large_valid_tag_value_is_fast():
    body = "".join(_package(i) for i in range(5_000))
    body += "".join(f"Relationship: SPDXRef-P{i} DEPENDS_ON SPDXRef-P{i + 1}\n" for i in range(4_999))
    outcome, elapsed = _timed(isolated_parse, tag_value(body))
    assert outcome.result.status == "valid", outcome.result.errors[:3]
    assert outcome.result.component_count == 5_000 and outcome.result.dependency_count == 4_999
    assert elapsed < 30


@pytest.mark.parametrize("comment, expected", [
    ("<text>same line</text>", "same line"),                                   # opens and closes on one line
    ("<text>first\nsecond\nthird</text>", "first\nsecond\nthird"),             # spans lines
    ("<text>\nbody\n</text>", "body"),                                         # stripped like before
    ("<text>a</text b\nc</text>", "a</text b\nc"),                            # partial marker is content
    ("  <text>indented</text>", "indented"),
    ("<text></text>", None),                                                   # empty value
])
def test_text_block_semantics(comment, expected):
    outcome = isolated_parse(tag_value(f"PackageName: a\nSPDXID: SPDXRef-A\nPackageDownloadLocation: NOASSERTION\n"
                                       f"PackageComment: {comment}\n"))
    assert outcome.result.status in ("valid", "valid_with_warnings"), outcome.result.errors
    assert _components(outcome)["a"].metadata.get("comment") == expected


def test_multiple_text_blocks_and_crlf():
    body = ("PackageName: a\r\nSPDXID: SPDXRef-A\r\nPackageDownloadLocation: NOASSERTION\r\n"
            "PackageDescription: <text>line one\r\nline two</text>\r\n"
            "PackageComment: <text>c1\r\n\r\nc3\r\n</text>\r\n"
            "PackageCopyrightText: <text>NOASSERTION</text>\r\n")
    outcome = isolated_parse(tag_value(body, header=tag_value_parser_header_crlf()))
    assert outcome.result.status in ("valid", "valid_with_warnings"), outcome.result.errors
    pkg = _components(outcome)["a"]
    assert pkg.description == "line one\nline two"
    assert pkg.metadata["comment"] == "c1\n\nc3"
    assert pkg.metadata["copyrightText"] == "NOASSERTION"


def tag_value_parser_header_crlf() -> str:
    from tests.sbom_parser_support import TAG_VALUE_HEADER
    return TAG_VALUE_HEADER.replace("\n", "\r\n")


def test_content_after_closing_text_is_reported():
    outcome = isolated_parse(tag_value("PackageName: a\nSPDXID: SPDXRef-A\nPackageDownloadLocation: NOASSERTION\n"
                                       "PackageComment: <text>x\ny</text> trailing\n"))
    assert "malformed_line" in codes(outcome)


def test_unterminated_text_is_an_error_and_linear():
    outcome, elapsed = _timed(isolated_parse, _unterminated(100_000))
    assert outcome.result.status == "invalid" and "unterminated_text" in codes(outcome)
    assert outcome.sbom is None
    assert elapsed < FAST


def test_unterminated_text_scaling_is_near_linear():
    """20k / 40k / 80k lines of the audit's pathological input. The former
    loop was quadratic (20k: 0.71 s, 40k: 5.81 s); linear work gives a ratio
    of ~4 between 80k and 20k, quadratic ~16+."""
    timings = {}
    for lines in (20_000, 40_000, 80_000):
        content = _unterminated(lines)
        timings[lines] = min(_timed(isolated_parse, content)[1] for _ in range(3))
    assert timings[80_000] < FAST
    assert timings[80_000] <= 8 * max(timings[20_000], 0.01), timings


# ---------------------------------------------------------------- line limits

def test_too_many_lines_is_refused_before_parsing():
    outcome = isolated_parse(tag_value("# comment\n" * 2_000), limits=ParserLimits(max_lines=1_000))
    assert codes(outcome) == ["too_many_lines"] and outcome.result.status == "invalid"


def test_overlong_line_is_refused_before_parsing():
    outcome = isolated_parse(tag_value("PackageName: " + "x" * 5_000 + "\n"), limits=ParserLimits(max_line_chars=4_096))
    assert codes(outcome) == ["line_too_long"] and outcome.sbom is None


def test_extremely_long_line_within_limit_is_fast():
    # 2 MB of whitespace inside one value line, the worst case of the former regexes
    line = "PackageSupplier: Person: x" + " " * 900_000 + "y\n"
    outcome, elapsed = _timed(isolated_parse, tag_value("PackageName: a\nSPDXID: SPDXRef-A\n" + line))
    assert outcome.result.status in ("valid", "valid_with_warnings", "invalid")
    assert elapsed < FAST


@pytest.mark.parametrize("text", ["", "a", "a\n", "a\r\nb", "\r\r\n", "\n\n", "a\x0bb\x0c", "x\x1cy\x1dz\x1e",
                                  "a\x85b c ", "\r", "line\r\n\r\nend\r\n", "é́\n"])
def test_count_lines_and_iter_lines_match_splitlines(text):
    assert count_lines(text) == len(text.splitlines())
    assert list(iter_lines(text)) == text.splitlines()


def test_count_lines_matches_splitlines_on_random_text():
    rng = random.Random(1211)
    alphabet = ["a", " ", "\n", "\r", "\r\n", "\x0b", "\x0c", "\x1c", "\x85", " ", " ", "é"]
    for _ in range(2_000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
        assert count_lines(text) == len(text.splitlines()), repr(text)
        assert list(iter_lines(text)) == text.splitlines(), repr(text)


# ---------------------------------------------------------------- formerly backtracking patterns

@pytest.mark.parametrize("value", [
    "Person: x" + " " * 200_000 + "y",
    "Organization: " + "a " * 100_000 + "(",
    "Tool: " + "(" * 200_000,
    "Person: " + "(a" * 100_000 + ")",
    "Person: " + " \t" * 100_000,
])
def test_actor_parsing_is_linear(value):
    _, elapsed = _timed(parse_spdx_actor, value)
    assert elapsed < 1.0


@pytest.mark.parametrize("value", [
    "x (excludes:" + " " * 200_000 + "y",
    "x (excludes:" + " a" * 100_000 + ")",
    "x" + "(" * 200_000 + " (excludes: a)",
    "x" + "(excludes:" * 20_000 + ")",
    "a" * 200_000 + " b",
])
def test_verification_code_parsing_is_linear(value):
    _, elapsed = _timed(_verification_code, value)
    assert elapsed < 1.0


def test_actor_and_verification_in_documents_are_fast():
    spaces = " " * 300_000
    tv = tag_value("Creator: Person: c" + spaces + "d\nPackageName: a\nSPDXID: SPDXRef-A\nPackageDownloadLocation: NOASSERTION\n"
                   "PackageSupplier: Organization: o" + spaces + "p\nPackageOriginator: Person: q" + spaces + "r\n"
                   "PackageVerificationCode: abc (excludes:" + spaces + "z\n")
    outcome, elapsed = _timed(isolated_parse, tv)
    assert elapsed < FAST and outcome.result.status == "invalid"          # the verification code is malformed
    doc = spdx(packages=[{"SPDXID": "SPDXRef-A", "name": "a", "downloadLocation": "NOASSERTION",
                          "supplier": "Person: s" + spaces + "t", "originator": "Organization: u" + spaces + "v"}])
    doc["creationInfo"]["creators"].append("Person: w" + spaces + "x")
    outcome, elapsed = _timed(isolated_parse, as_json(doc))
    assert elapsed < FAST and outcome.result.status in ("valid", "valid_with_warnings", "invalid")


def test_yaml_probe_is_linear():
    content = ("x\n" + "\n" * 65_000 + " " * 1_000).encode()
    outcome, elapsed = _timed(isolated_parse, content)
    assert codes(outcome) == ["unrecognised_format"] and elapsed < FAST
    outcome = isolated_parse(b"# sbom\n\n\n   \n  spdxVersion: SPDX-2.3\n")
    assert codes(outcome) == ["unsupported_serialization"]


def test_line_regex_on_long_whitespace_is_fast():
    outcome, elapsed = _timed(isolated_parse, tag_value(" " * 500_000 + "1\n" + "\t" * 500_000 + "Tag\n"))
    assert "malformed_line" in codes(outcome) and elapsed < FAST


def _random_text(rng: random.Random, pieces: list[str], size: int) -> str:
    return "".join(rng.choice(pieces) for _ in range(rng.randint(0, size)))


def test_actor_matches_former_regex():
    rng = random.Random(42)
    pieces = ["Person", "Organization", "Tool", ":", " ", "\t", "\n", "(", ")", "a", "b@c", "é", " ", "\x1c"]
    for _ in range(20_000):
        value = _random_text(rng, pieces, 10)
        match = OLD_ACTOR.match(value)
        old = (None, None, None) if match is None else (
            {"Person": "person", "Organization": "organization", "Tool": "tool"}[match.group(1)],
            match.group(2).strip() or None, (match.group(3) or "").strip() or None)
        assert parse_spdx_actor(value) == old, repr(value)


def test_verification_code_matches_former_regex():
    rng = random.Random(7)
    pieces = ["abc", "(", ")", " ", "\n", "\t", "excludes", "EXCLUDES", "excludeſ", ":", ",", "f.txt", "x", " "]
    for _ in range(20_000):
        value = _random_text(rng, pieces, 9).strip()     # the parser always passes a stripped value
        match = OLD_VERIFICATION.match(value)
        old = None if match is None else (match.group(1), match.group(2))
        new = _verification_code(value)
        assert (old is None) == (new is None), repr(value)
        if old is not None:
            assert new[0] == old[0] and (new[1] or None) == (old[1] or None), repr(value)


def test_yaml_probe_matches_former_regex():
    rng = random.Random(3)
    pieces = ["spdxVersion", "bomFormat", "specVersion", ":", " ", "\t", "\n", "\r", "'", '"', "x", "\x0b", "-"]
    for _ in range(20_000):
        text = _random_text(rng, pieces, 10)
        assert bool(_YAML_SBOM.search(text)) == bool(OLD_YAML.search(text)), repr(text)


def test_quote_is_bounded_and_unchanged():
    assert quote("short") == "'short'"
    assert quote("a\x00b") == "'a?b'"
    long = "x" * 5_000_000
    result, elapsed = _timed(quote, long)
    assert result == repr("x" * 80 + "…") and elapsed < 0.5


# ---------------------------------------------------------------- identifiers, counts, relationships

def test_repeated_identifiers_are_reported_and_fast():
    body = "".join(_package(i, ref="SPDXRef-SAME") for i in range(20_000))
    outcome, elapsed = _timed(isolated_parse, tag_value(body))
    assert "duplicate_reference" in codes(outcome) and outcome.sbom is None
    assert len(outcome.result.errors) <= DEFAULT_LIMITS.max_issues + 1        # capped, with a summary entry
    assert elapsed < 30


def test_overlong_identifier_is_an_error():
    outcome = isolated_parse(tag_value(f"PackageName: a\nSPDXID: SPDXRef-{'x' * 2_000}\nPackageDownloadLocation: NOASSERTION\n"))
    assert "reference_too_long" in codes(outcome)


def test_large_relationship_graph():
    n = 2_000
    body = "".join(_package(i) for i in range(n))
    rels = [f"Relationship: SPDXRef-P{i} DEPENDS_ON SPDXRef-P{(i + k) % n}\n" for i in range(n) for k in range(1, 11)]
    outcome, elapsed = _timed(isolated_parse, tag_value(body + "".join(rels)))
    assert outcome.result.status in ("valid", "valid_with_warnings"), outcome.result.errors[:3]
    assert outcome.result.dependency_count == n * 10 and elapsed < 30
    # the same graph over a lower relationship limit is refused as a whole
    limited = isolated_parse(tag_value(body + "".join(rels)), limits=ParserLimits(max_dependencies=1_000))
    assert codes(limited)[0] == "too_many_dependencies" and limited.sbom is None


def test_too_many_components_in_tag_value():
    outcome = isolated_parse(tag_value("".join(_package(i) for i in range(50))), limits=ParserLimits(max_components=10))
    assert codes(outcome)[0] == "too_many_components" and outcome.result.status == "invalid"


# ---------------------------------------------------------------- truncated input and unicode

@pytest.mark.parametrize("content, code", [
    (tag_value(_package(1))[:-30], None),                                # tag-value cut inside a line
    (as_json(cyclonedx())[:-7], "malformed_json"),
    (b'<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><components>', "malformed_xml"),
])
def test_truncated_input(content, code):
    outcome = isolated_parse(content)
    if code is not None:
        assert codes(outcome)[0] == code
    assert outcome.result.status in ("valid", "valid_with_warnings", "invalid")


def test_unicode_edge_cases():
    bom = isolated_parse(b"\xef\xbb\xbf" + tag_value(_package(1)))
    assert bom.result.status in ("valid", "valid_with_warnings"), bom.result.errors
    combining = isolated_parse(tag_value("PackageName: café́́\nSPDXID: SPDXRef-A\nPackageDownloadLocation: NOASSERTION\n"))
    assert "café́́" in _components(combining)
    assert codes(isolated_parse(tag_value(_package(1)) + b"\x00"))[0] == "unsupported_encoding"
    assert codes(isolated_parse(tag_value(_package(1)) + b"\xed\xa0\x80"))[0] == "invalid_encoding"   # lone surrogate
    # U+2028 is a line break for the parser (str.splitlines); it never joins or hides lines
    separated = isolated_parse(tag_value("PackageName: a SPDXID: SPDXRef-A PackageDownloadLocation: NOASSERTION\n"))
    assert separated.result.component_count == 1 or separated.result.status == "invalid"


# ---------------------------------------------------------------- CycloneDX nesting

def _nested_cdx(depth: int) -> dict:
    component = {"type": "library", "bom-ref": f"c{depth}", "name": f"n{depth}"}
    for level in range(depth - 1, 0, -1):
        component = {"type": "library", "bom-ref": f"c{level}", "name": f"n{level}", "components": [component]}
    return cyclonedx(components=[component], dependencies=[])


def test_cyclonedx_deep_nesting_within_limit():
    outcome = isolated_parse(as_json(_nested_cdx(40)))
    assert outcome.result.status in ("valid", "valid_with_warnings") and outcome.result.component_count == 40


def test_cyclonedx_deep_nesting_over_limit():
    assert codes(isolated_parse(as_json(_nested_cdx(80))))[0] == "too_deep"
    assert codes(isolated_parse(as_json(_nested_cdx(20)), limits=ParserLimits(max_json_depth=16)))[0] == "too_deep"


def test_cyclonedx_xml_deep_nesting_over_limit():
    inner = ""
    for level in range(80, 0, -1):
        inner = f'<component type="library" bom-ref="c{level}"><name>n{level}</name>' + (f"<components>{inner}</components>" if inner else "") + "</component>"
    content = (f'<?xml version="1.0" encoding="UTF-8"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">'
               f"<components>{inner}</components></bom>").encode()
    assert codes(isolated_parse(content))[0] == "too_deep"


def test_json_nesting_beyond_recursion_is_refused():
    outcome = isolated_parse(b'{"bomFormat": "CycloneDX", "x": ' + b"[" * 100_000 + b"]" * 100_000 + b"}")
    assert codes(outcome)[0] == "too_deep"


# ---------------------------------------------------------------- wall-clock budget

class _FakeClock:
    """Advances one second per reading."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        self.now += 1.0
        return self.now


def _with_fake_clock(monkeypatch, seconds: float = 5.0) -> None:
    real = engine.ParseDeadline
    monkeypatch.setattr(engine, "ParseDeadline", lambda _s: real(seconds, clock=_FakeClock()))


def test_deadline_stops_tag_value_parsing(monkeypatch):
    fed = []
    original = tag_value_parser._Builder.feed
    monkeypatch.setattr(tag_value_parser._Builder, "feed", lambda self, *a: (fed.append(1), original(self, *a))[1])
    _with_fake_clock(monkeypatch)
    content = tag_value("".join(_package(i) for i in range(5_000)))       # ~30 000 entries
    outcome = isolated_parse(content)
    assert codes(outcome) == ["parse_time_exceeded"] and outcome.result.status == "invalid" and outcome.sbom is None
    assert 0 < len(fed) < 5_000            # stopped early: most entries were never processed


def test_deadline_stops_xml_parsing(monkeypatch):
    _with_fake_clock(monkeypatch)
    body = "<components>" + "".join(f'<component type="library"><name>n{i}</name></component>' for i in range(20_000)) + "</components>"
    content = (f'<?xml version="1.0" encoding="UTF-8"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">'
               f"{body}</bom>").encode()
    assert codes(isolated_parse(content)) == ["parse_time_exceeded"]


def test_deadline_stops_json_mapping(monkeypatch):
    _with_fake_clock(monkeypatch)
    comps = [{"type": "library", "bom-ref": f"r{i}", "name": f"n{i}"} for i in range(5_000)]
    assert codes(isolated_parse(as_json(cyclonedx(components=comps, dependencies=[])))) == ["parse_time_exceeded"]


def test_real_clock_budget_gives_clean_error():
    content = tag_value("".join(_package(i) for i in range(3_000)))
    outcome, elapsed = _timed(isolated_parse, content, limits=ParserLimits(max_parse_seconds=1e-6))
    assert codes(outcome) == ["parse_time_exceeded"] and outcome.sbom is None
    assert "seconds" in outcome.result.errors[0].message and elapsed < FAST


def test_deadline_object():
    clock = _FakeClock()
    deadline = ParseDeadline(2.5, clock=clock)
    for _ in range(511):
        deadline.check()                       # amortised: the clock is not read yet
    assert clock.now == 1.0
    with pytest.raises(Exception) as info:
        for _ in range(5 * 512):
            deadline.check()
    assert info.value.issue.code == "parse_time_exceeded"
    ParseDeadline.unlimited().check_now()


# ---------------------------------------------------------------- configuration

@pytest.mark.parametrize("kwargs", [{"max_lines": 0}, {"max_line_chars": 0}, {"max_parse_seconds": 0},
                                    {"max_parse_seconds": float("inf")}, {"max_parse_seconds": float("nan")}])
def test_invalid_limits_are_refused(kwargs):
    with pytest.raises(ValueError):
        ParserLimits(**kwargs)


def test_settings_defaults_match_parser_defaults():
    from app.core.config import Settings

    fields = Settings.model_fields
    assert fields["sbom_max_lines"].default == DEFAULT_LIMITS.max_lines
    assert fields["sbom_max_line_chars"].default == DEFAULT_LIMITS.max_line_chars
    assert fields["sbom_max_components"].default == DEFAULT_LIMITS.max_components
    assert fields["sbom_max_relationships"].default == DEFAULT_LIMITS.max_dependencies
    assert fields["sbom_max_identifier_bytes"].default == DEFAULT_LIMITS.max_reference_bytes
    assert fields["sbom_max_nesting_depth"].default == DEFAULT_LIMITS.max_json_depth == DEFAULT_LIMITS.max_xml_depth
    assert fields["sbom_parse_timeout_seconds"].default == DEFAULT_LIMITS.max_parse_seconds


def test_limits_from_settings(monkeypatch):
    import app.core.config as config
    from app.modules.sbom.validation.limits import limits_from_settings

    fake = SimpleNamespace(sbom_upload_max_bytes=1024 * 1024, sbom_max_nesting_depth=50, sbom_max_components=123,
                           sbom_max_relationships=456, sbom_max_identifier_bytes=200, sbom_max_lines=7_000,
                           sbom_max_line_chars=9_000, sbom_parse_timeout_seconds=12)
    monkeypatch.setattr(config, "get_settings", lambda: fake)
    limits = limits_from_settings(2048)
    assert (limits.max_document_bytes, limits.max_json_depth, limits.max_xml_depth, limits.max_components,
            limits.max_dependencies, limits.max_reference_bytes, limits.max_lines, limits.max_line_chars,
            limits.max_parse_seconds) == (2048, 50, 50, 123, 456, 200, 7_000, 9_000, 12.0)
    assert limits_from_settings().max_document_bytes == 1024 * 1024


def test_limit_errors_are_clean_and_never_partial():
    """A limit stops the whole document: status invalid, no canonical SBOM
    (so the import path stores a failed row only, answered with 422)."""
    for content, limits in ((tag_value("# c\n" * 50), ParserLimits(max_lines=10)),
                            (tag_value("".join(_package(i) for i in range(20))), ParserLimits(max_components=5)),
                            (as_json(_nested_cdx(30)), ParserLimits(max_json_depth=10))):
        outcome = isolated_parse(content, limits=limits)
        assert outcome.result.status == "invalid" and outcome.sbom is None
        assert outcome.result.errors[0].message and len(outcome.result.errors[0].message) < 200
        json.dumps(outcome.result.model_dump(mode="json"))       # serialisable for the API response
