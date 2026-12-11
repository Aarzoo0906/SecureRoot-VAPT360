"""CONT-1 (2026-12-09): which image SBOMs an import archives, by result age. Database-free: run with --noconftest.

The database path (finish_import under the project lock) is covered in tests/test_container_scanning.py.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta, timezone

from app.modules.container.service import documents_to_archive, result_order

T0 = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)
R_OLD, R_NEW, R_MID = (uuid.UUID(f"00000000-0000-4000-8000-00000000000{i}") for i in (1, 2, 3))
D_OLD, D_NEW, D_MID = (uuid.UUID(f"10000000-0000-4000-8000-00000000000{i}") for i in (1, 2, 3))


def test_newer_result_imported_after_older_archives_the_older_sbom():
    archive, superseded = documents_to_archive((R_NEW, T0 + timedelta(hours=1)), D_NEW, [(R_OLD, T0, D_OLD)])
    assert (archive, superseded) == ([D_OLD], False)


def test_older_result_imported_after_newer_never_archives_the_newer_sbom():
    archive, superseded = documents_to_archive((R_OLD, T0), D_OLD, [(R_NEW, T0 + timedelta(hours=1), D_NEW)])
    assert D_NEW not in archive
    assert (archive, superseded) == ([D_OLD], True)        # kept as archived history, not a second active SBOM


def test_a_middle_result_archives_only_itself_while_a_newer_one_exists():
    others = [(R_OLD, T0, D_OLD), (R_NEW, T0 + timedelta(hours=2), D_NEW)]
    archive, superseded = documents_to_archive((R_MID, T0 + timedelta(hours=1)), D_MID, others)
    assert (archive, superseded) == ([D_MID], True)


def test_a_shared_identical_sbom_is_never_archived_by_the_older_import():
    # duplicate detection hands the older import the newer result's (identical) document
    archive, superseded = documents_to_archive((R_OLD, T0), D_NEW, [(R_NEW, T0 + timedelta(hours=1), D_NEW)])
    assert (archive, superseded) == ([], True)


def test_equal_timestamps_are_ordered_deterministically_by_result_id():
    a = documents_to_archive((R_NEW, T0), D_NEW, [(R_OLD, T0, D_OLD)])
    b = documents_to_archive((R_OLD, T0), D_OLD, [(R_NEW, T0, D_NEW)])
    assert a == ([D_OLD], False) and b == ([D_OLD], True)  # the same result (higher id) wins either way


def test_a_missing_timestamp_never_supersedes_a_dated_result():
    assert documents_to_archive((R_NEW, None), D_NEW, [(R_OLD, T0, D_OLD)]) == ([D_NEW], True)
    assert documents_to_archive((R_NEW, T0), D_NEW, [(R_OLD, None, D_OLD)]) == ([D_OLD], False)


def test_naive_and_offset_timestamps_compare_as_utc():
    naive_later = datetime(2026, 12, 9, 11, 0)                                        # read as UTC
    ist_earlier = datetime(2026, 12, 9, 15, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))   # 09:30 UTC
    assert result_order(naive_later, R_OLD) > result_order(T0, R_NEW)
    assert result_order(ist_earlier, R_NEW) < result_order(T0, R_OLD)


def test_a_repeated_import_of_the_only_result_archives_nothing():
    assert documents_to_archive((R_NEW, T0), D_NEW, []) == ([], False)


def test_the_imported_document_is_never_archived_when_it_is_the_newest():
    archive, _ = documents_to_archive((R_NEW, T0 + timedelta(hours=1)), D_NEW, [(R_OLD, T0, D_NEW), (R_MID, T0, D_MID)])
    assert archive == [D_MID]
