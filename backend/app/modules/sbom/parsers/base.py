"""Shared parser plumbing: byte-level intake and the mapping context.

`decode_document` is the first thing every document goes through: size
limit before anything else, then strict UTF-8 (all supported serializations
are UTF-8 in practice; other encodings and binary data are refused rather
than guessed), no NUL bytes.
"""
from __future__ import annotations

import codecs
from dataclasses import dataclass, field

from app.modules.sbom.normalization.models import Serialization
from app.modules.sbom.normalization.values import FieldReader
from app.modules.sbom.validation.errors import LimitExceeded, SbomParseError
from app.modules.sbom.validation.limits import ParseDeadline, ParserLimits

_OTHER_BOMS = (codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)


def decode_document(content: bytes, limits: ParserLimits) -> str:
    if not isinstance(content, (bytes, bytearray, memoryview)):
        raise TypeError("SBOM content must be bytes")
    size = len(content)
    if size > limits.max_document_bytes:
        raise LimitExceeded("document_too_large", f"the document is larger than {limits.max_document_bytes} bytes")
    if size == 0:
        raise SbomParseError("empty_document", "the document is empty")
    body = bytes(content)
    if body.startswith(_OTHER_BOMS):
        raise SbomParseError("unsupported_encoding", "only UTF-8 encoded documents are accepted (UTF-16/UTF-32 byte-order mark found)")
    if body.startswith(codecs.BOM_UTF8):
        body = body[len(codecs.BOM_UTF8):]
    if b"\x00" in body:
        raise SbomParseError("unsupported_encoding", "the document contains NUL bytes (binary data, or UTF-16/UTF-32 without a byte-order mark)")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SbomParseError("invalid_encoding", f"the document is not valid UTF-8 (byte offset {exc.start})") from None
    if not text.strip():
        raise SbomParseError("empty_document", "the document is empty")
    return text


@dataclass
class MappingContext:
    """What a format mapper needs besides the document itself."""

    reader: FieldReader
    serialization: Serialization
    specification_version: str
    # Tag-value only: JSON-pointer prefix of an element -> "line N", so issues
    # found while mapping point at the source line.
    locations: dict[str, int] = field(default_factory=dict)
    # Provenance a serialization parser adds itself (tag-value: unrecognised
    # tags, annotations). Never filled from document content keys.
    extra_provenance: dict = field(default_factory=dict)

    @property
    def issues(self):
        return self.reader.issues

    @property
    def limits(self) -> ParserLimits:
        return self.reader.limits

    @property
    def deadline(self) -> ParseDeadline:
        return self.reader.deadline

    def at(self, path: str) -> str:
        if not self.locations:
            return path
        prefix = path
        while prefix:
            line = self.locations.get(prefix)
            if line is not None:
                return f"line {line} ({path})"
            prefix = prefix.rsplit("/", 1)[0]
        return path
