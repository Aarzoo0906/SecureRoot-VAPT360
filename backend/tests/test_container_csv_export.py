"""RW-12 (2026-12-09): container vulnerability CSV export and spreadsheet formula injection.

Database-free: run with --noconftest.
"""
from __future__ import annotations

import csv
import io

import pytest

from app.modules.container.service import _csv_cell, to_csv


@pytest.mark.parametrize("value", [
    "=SUM(A1:A2)", "+CMD(\"x\")", "-1+1", "@formula", "=HYPERLINK(\"http://x\")",
    " =SUM(A1)", "   +1", "\t=1", "\t", "\r=1", "\n=1", "\n@x", " =1", "　=1",   # leading blanks before a trigger
    "＝SUM(A1)", "＋1", "－1", "＠x",                                         # full-width triggers
    "\x00x", "\x1bx", "\x7fx",                                                                   # leading control characters
])
def test_cells_that_a_spreadsheet_could_evaluate_are_prefixed(value):
    assert _csv_cell(value) == "'" + value


@pytest.mark.parametrize("value", [
    "openssl", "1.0.2", "CVE-2024-0001", "libc6 (2.36-9+deb12u4)", "a=b", "x+y", "a-b", "user@example.com",
    "Zürich – naïve café", "日本語", "comma, separated", "a \"quoted\" word", " leading space", "",
])
def test_ordinary_values_are_unchanged(value):
    assert _csv_cell(value) == value


def test_none_becomes_an_empty_cell_and_numbers_are_text():
    assert _csv_cell(None) == "" and _csv_cell(3) == "3" and _csv_cell(-3) == "'-3"


def test_round_trip_through_a_csv_reader_keeps_commas_quotes_and_unicode():
    out = to_csv([{"vulnerability": "CVE-2024-0001", "package": "a, \"b\"", "summary": " =1+1", "version": "Zürich"}])
    header, row = list(csv.reader(io.StringIO(out)))
    cells = dict(zip(header, row))
    assert (cells["vulnerability"], cells["package"], cells["summary"], cells["version"]) == (
        "CVE-2024-0001", "a, \"b\"", "' =1+1", "Zürich")
