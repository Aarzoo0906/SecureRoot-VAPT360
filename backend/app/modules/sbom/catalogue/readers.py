"""Bounded readers for operator-supplied files (checkpoint 2A.3). Standard library only.

OSV: one advisory as `.json`, or a `.zip` of advisory `.json` files (the
osv.dev per-ecosystem / full `all.zip` layout: one JSON document per
advisory). For a ZIP, before anything is decompressed: entry count, each
entry's declared size and compression ratio, the running declared total, no
encrypted entries. While reading, the ACTUAL decompressed bytes are bounded
again (declared sizes can lie). Nothing is ever extracted to disk.

NVD: a CVE API 2.0 document (`.json`) or the same gzip-compressed
(`.json.gz`): {resultsPerPage, startIndex, totalResults, format, version,
timestamp, vulnerabilities:[...]}. It is read as a STREAM: the top-level
header values are decoded one by one (each bounded) and the `vulnerabilities`
array is yielded item by item with a bounded buffer, so a feed is never held
in memory. The header must come before the array and must declare
format "NVD_CVE" and a 2.x version.

Errors carry fixed codes; positions are reported as indexes, never as
paths or file content.
"""
from __future__ import annotations

import codecs
import gzip
import json
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from app.modules.sbom.catalogue.limits import ImportLimits
from app.modules.sbom.catalogue.records import FileRejected, RecordRejected

OSV_SUFFIXES = (".json", ".zip")
NVD_SUFFIXES = (".json", ".json.gz")


def check_input_file(path: Path, suffixes: tuple[str, ...], limits: ImportLimits) -> int:
    """Size of a readable regular file with an allowed suffix; FileRejected otherwise."""
    name = path.name.lower()
    if not any(name.endswith(s) for s in suffixes):
        raise FileRejected("unsupported_file_type")
    try:
        if path.is_symlink() or not path.is_file():
            raise FileRejected("not_a_regular_file")
        size = path.stat().st_size
    except OSError:
        raise FileRejected("file_not_readable") from None
    if size == 0:
        raise FileRejected("empty_file")
    if size > limits.max_file_bytes:
        raise FileRejected("file_too_large")
    return size


def _decode_json(data: bytes) -> Any:
    try:
        return json.loads(data.decode("utf-8-sig"))
    except UnicodeDecodeError:
        raise RecordRejected("not_utf8") from None
    except (json.JSONDecodeError, RecursionError):
        raise RecordRejected("malformed_json") from None


@dataclass
class Item:
    """One document from a file: its position (an index, never a path) and the parsed JSON or the rejection."""
    position: str
    value: Any = None
    rejected: str | None = None


def iter_osv_documents(path: Path, limits: ImportLimits) -> Iterator[Item]:
    check_input_file(path, OSV_SUFFIXES, limits)
    if path.name.lower().endswith(".json"):
        with path.open("rb") as fh:
            data = fh.read(limits.max_entry_bytes + 1)
        if len(data) > limits.max_entry_bytes:
            raise FileRejected("entry_too_large")
        try:
            yield Item("0", _decode_json(data))
        except RecordRejected as exc:
            yield Item("0", rejected=exc.code)
        return

    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError):
        raise FileRejected("malformed_zip") from None
    with archive:
        entries = archive.infolist()
        if len(entries) > limits.max_archive_entries:
            raise FileRejected("too_many_archive_entries")
        declared_total = 0
        for entry in entries:
            declared_total += entry.file_size
            if declared_total > limits.max_total_uncompressed_bytes:
                raise FileRejected("archive_too_large_uncompressed")
        actual_total = 0
        records = 0
        for index, entry in enumerate(entries):
            position = f"entry {index}"
            if entry.is_dir():
                continue
            if entry.flag_bits & 0x1:
                yield Item(position, rejected="encrypted_entry")
                continue
            if not entry.filename.lower().endswith(".json"):
                yield Item(position, rejected="non_json_entry")
                continue
            if entry.file_size > limits.max_entry_bytes:
                yield Item(position, rejected="entry_too_large")
                continue
            if entry.file_size > 0 and (entry.compress_size == 0 or
                                        entry.file_size / entry.compress_size > limits.max_compression_ratio):
                raise FileRejected("compression_ratio_exceeded")
            records += 1
            if records > limits.max_records:
                raise FileRejected("too_many_records")
            try:
                with archive.open(entry) as fh:
                    data = fh.read(limits.max_entry_bytes + 1)
            except (zipfile.BadZipFile, OSError, RuntimeError, EOFError):
                yield Item(position, rejected="unreadable_entry")
                continue
            if len(data) > limits.max_entry_bytes:
                yield Item(position, rejected="entry_too_large")            # the declared size was wrong
                continue
            actual_total += len(data)
            if actual_total > limits.max_total_uncompressed_bytes:
                raise FileRejected("archive_too_large_uncompressed")
            try:
                yield Item(position, _decode_json(data))
            except RecordRejected as exc:
                yield Item(position, rejected=exc.code)


# ---------------------------------------------------------------- NVD streaming

class _JsonStream:
    """Incremental reader over a text stream: decodes one JSON value at a time from a bounded buffer."""

    def __init__(self, text: IO[str], limits: ImportLimits) -> None:
        self.text, self.limits = text, limits
        self.buf, self.pos, self.eof = "", 0, False
        self.total = 0
        self.decoder = json.JSONDecoder()

    def _fill(self) -> bool:
        if self.eof:
            return False
        try:
            chunk = self.text.read(self.limits.read_chunk_chars)
        except UnicodeDecodeError:
            raise FileRejected("not_utf8") from None
        except (OSError, EOFError, gzip.BadGzipFile, zlib.error):
            raise FileRejected("unreadable_or_corrupt_stream") from None
        if not chunk:
            self.eof = True
            return False
        self.total += len(chunk)
        if self.total > self.limits.max_total_uncompressed_bytes:
            raise FileRejected("stream_too_large_uncompressed")
        if self.pos:
            self.buf, self.pos = self.buf[self.pos:], 0        # drop what was consumed: the buffer stays bounded
        self.buf += chunk
        return True

    def peek(self) -> str:
        while True:
            while self.pos < len(self.buf) and self.buf[self.pos] in " \t\r\n":
                self.pos += 1
            if self.pos < len(self.buf):
                return self.buf[self.pos]
            if not self._fill():
                return ""

    def expect(self, char: str, code: str) -> None:
        if self.peek() != char:
            raise FileRejected(code)
        self.pos += 1

    def value(self, max_chars: int, too_large: str) -> Any:
        self.peek()
        while True:
            try:
                value, end = self.decoder.raw_decode(self.buf, self.pos)
                if end < len(self.buf) or self.eof:            # a number could continue in the next chunk
                    if end - self.pos > max_chars:             # the limit holds even when the item fit in one read
                        raise RecordRejected(too_large)
                    self.pos = end
                    return value
            except json.JSONDecodeError:
                if self.eof:
                    raise FileRejected("malformed_json") from None
            except RecursionError:
                raise FileRejected("malformed_json") from None
            if len(self.buf) - self.pos > max_chars:
                raise RecordRejected(too_large)
            if not self._fill() and self.eof:
                continue                                       # one more decode attempt with everything read


def _open_text(path: Path) -> IO[str]:
    binary = gzip.open(path, "rb") if path.name.lower().endswith(".gz") else path.open("rb")
    return codecs.getreader("utf-8-sig")(binary, errors="strict")


@dataclass
class NvdHeader:
    format: str
    version: str


def iter_nvd_items(path: Path, limits: ImportLimits) -> Iterator[Item | NvdHeader]:
    """Yields the validated header once, then one Item per vulnerabilities[] element."""
    check_input_file(path, NVD_SUFFIXES, limits)
    with _open_text(path) as text:
        s = _JsonStream(text, limits)
        s.expect("{", "not_an_nvd_document")
        header: dict[str, Any] = {}
        seen_array = False
        count = 0
        first_member = True
        while True:
            c = s.peek()
            if c == "}":                                   # "{}" or the end after the last member
                s.pos += 1
                break
            if not first_member:                           # members are separated by exactly one ","
                if c != ",":
                    raise FileRejected("malformed_json")
                s.pos += 1
                c = s.peek()
            first_member = False
            if c != '"':
                raise FileRejected("malformed_json")
            try:
                key = s.value(1000, "header_key_too_large")
            except RecordRejected as exc:
                raise FileRejected(exc.code) from None
            if not isinstance(key, str):
                raise FileRejected("malformed_json")
            s.expect(":", "malformed_json")
            if key != "vulnerabilities":
                try:
                    value = s.value(limits.max_header_value_bytes, "header_value_too_large")
                except RecordRejected:
                    raise FileRejected("header_value_too_large") from None
                if isinstance(value, (str, int, float, bool)) or value is None:
                    header[key] = value
                continue
            if seen_array:
                raise FileRejected("duplicate_vulnerabilities_array")
            seen_array = True
            if header.get("format") != "NVD_CVE" or not isinstance(header.get("version"), str) \
                    or not header["version"].startswith("2."):
                raise FileRejected("unsupported_nvd_document")
            yield NvdHeader(header["format"], header["version"])
            s.expect("[", "malformed_json")
            first_item = True
            while True:
                c = s.peek()
                if c == "]":
                    s.pos += 1
                    break
                if not first_item:                         # items are separated by exactly one ","
                    if c != ",":
                        raise FileRejected("malformed_json")
                    s.pos += 1
                    c = s.peek()
                first_item = False
                if c in ("", "]", ","):
                    raise FileRejected("malformed_json")
                count += 1
                if count > limits.max_records:
                    raise FileRejected("too_many_records")
                position = f"item {count - 1}"
                try:
                    yield Item(position, s.value(limits.max_item_bytes, "item_too_large"))
                except RecordRejected as exc:
                    raise FileRejected(exc.code) from None      # an over-long item cannot be skipped safely mid-stream
        if s.peek() != "":
            raise FileRejected("trailing_content")
        if not seen_array:
            raise FileRejected("unsupported_nvd_document")
