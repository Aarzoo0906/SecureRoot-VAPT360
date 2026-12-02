"""CPE 2.3 parsing, CPE 2.2 conversion and attribute comparison (checkpoint 2A.2). Database-free: --noconftest."""
from __future__ import annotations

import pytest

from app.modules.sbom.vulnerabilities.cpe import (
    ANY, ATTRIBUTES, NA, AttrValue, Comparison, CpeError, Kind, compare_attribute, parse_cpe,
)


def test_cpe23_formatted_string_has_eleven_attributes_and_keeps_the_original():
    text = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"
    c = parse_cpe(text)
    assert c.as_dict() == {"part": "a", "vendor": "apache", "product": "log4j", "version": "2.14.1", "update": "*",
                           "edition": "*", "language": "*", "sw_edition": "*", "target_sw": "*", "target_hw": "*", "other": "*"}
    assert c.original == text and c.binding == "2.3"
    assert c.version == AttrValue(Kind.VALUE, "2.14.1") and c.update is ANY


def test_any_na_and_escapes():
    c = parse_cpe(r"cpe:2.3:a:the\!vendor:prod\:uct:-:*:*:*:*:node\.js:*:*")
    assert c.vendor.value == "the!vendor" and c.product.value == "prod:uct"
    assert c.version is NA and c.target_sw.value == "node.js"


def test_unescaped_wildcards_inside_a_value_are_patterns_not_literals():
    c = parse_cpe("cpe:2.3:a:vendor:prod*:1.?:*:*:*:*:*:*:*")
    assert c.product.kind is Kind.PATTERN and c.version.kind is Kind.PATTERN
    assert parse_cpe(r"cpe:2.3:a:vendor:prod\*:1.0:*:*:*:*:*:*:*").product == AttrValue(Kind.VALUE, "prod*")


@pytest.mark.parametrize("bad", [
    "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*",                 # 10 attributes
    "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*:*",             # 12
    "cpe:2.3:x:apache:log4j:2.14.1:*:*:*:*:*:*:*",               # bad part
    "cpe:2.3:-:apache:log4j:2.14.1:*:*:*:*:*:*:*",               # NA part
    "cpe:2.3:a::log4j:2.14.1:*:*:*:*:*:*:*",                     # empty attribute
    "cpe:2.3:a:apa!che:log4j:2.14.1:*:*:*:*:*:*:*",              # unescaped punctuation
    "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:abc\\",           # dangling escape
    "cpe:2.2:a:apache:log4j",                                    # unknown binding
    "cpe:2.3:a:apache:log 4j:2.14.1:*:*:*:*:*:*:*",              # whitespace
    "apache log4j 2.14.1", "", "cpe:/", "cpe:/x:apache", "cpe:/a:b:c:d:e:f:g:h", None,
    "cpe:2.3:a:" + "v" * 1000 + ":p:1:*:*:*:*:*:*:*",
])
def test_invalid_cpes_are_rejected(bad):
    with pytest.raises(CpeError):
        parse_cpe(bad)


def test_cpe22_uri_is_converted_through_the_uri_mapping():
    c = parse_cpe("cpe:/a:apache:log4j:2.14.1")
    assert c.binding == "2.2" and c.version.value == "2.14.1" and c.update is ANY and c.other is ANY
    c = parse_cpe("cpe:/a:microsoft:internet_explorer:8.0.6001:beta:-")
    assert c.update.value == "beta" and c.edition is NA
    c = parse_cpe("cpe:/a:vendor:product:1.0::~~legacy~win~x64~")
    assert c.update is ANY and c.sw_edition.value == "legacy" and c.target_sw.value == "win" and c.target_hw.value == "x64"
    assert c.edition is ANY and c.other is ANY
    c = parse_cpe("cpe:/a:foo%7ebar:baz")
    assert c.vendor.value == "foo~bar" and c.version is ANY
    assert parse_cpe("cpe:/a:vendor:product:1.%01").version.kind is Kind.PATTERN


def test_attribute_comparison_is_three_valued_and_case_insensitive():
    v = lambda s: AttrValue(Kind.VALUE, s)  # noqa: E731
    p = AttrValue(Kind.PATTERN, "prod*")
    table = [
        (ANY, v("x"), Comparison.MATCH), (ANY, NA, Comparison.MATCH), (ANY, ANY, Comparison.MATCH),
        (NA, NA, Comparison.MATCH), (NA, v("x"), Comparison.MISMATCH), (NA, ANY, Comparison.UNDETERMINED),
        (v("Apache"), v("apache"), Comparison.MATCH), (v("apache"), v("apach"), Comparison.MISMATCH),
        (v("sp1"), ANY, Comparison.UNDETERMINED), (v("sp1"), NA, Comparison.MISMATCH),
        (p, v("product"), Comparison.UNDETERMINED), (v("product"), p, Comparison.UNDETERMINED),
    ]
    for criteria, component, expected in table:
        assert compare_attribute(criteria, component) is expected, (criteria, component)


def test_attribute_names_are_the_eleven_of_the_specification():
    assert ATTRIBUTES == ("part", "vendor", "product", "version", "update", "edition", "language", "sw_edition",
                          "target_sw", "target_hw", "other")
