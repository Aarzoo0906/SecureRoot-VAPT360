"""Helpers for the SBOM parser tests (Phase 1, checkpoint 3A).

The parser suite is database-free and runs without tests/conftest.py:

    pytest --noconftest tests/test_sbom_parser_*.py

`isolated_parse` runs the parser with file, socket and subprocess access
forbidden, so every test also proves the parser does no I/O of its own.
"""
from __future__ import annotations

import builtins
import copy
import io
import json
import os
import socket
import subprocess
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any
from unittest import mock

from app.modules.sbom.normalization.models import ParseOutcome
from app.modules.sbom.parsers import parse_sbom

FIXTURES = Path(__file__).parent / "fixtures" / "sbom"


class ForbiddenIO(AssertionError):
    pass


def _forbidden(*_args, **_kwargs):
    raise ForbiddenIO("the SBOM parser attempted file, network or process access")


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


@contextmanager
def no_io():
    """Forbid file opening, sockets and process creation inside the block."""
    with ExitStack() as stack:
        for target in (builtins, io):
            stack.enter_context(mock.patch.object(target, "open", _forbidden))
        for name in ("connect", "connect_ex", "bind", "sendto"):
            stack.enter_context(mock.patch.object(socket.socket, name, _forbidden))
        stack.enter_context(mock.patch.object(socket, "create_connection", _forbidden))
        stack.enter_context(mock.patch.object(socket, "getaddrinfo", _forbidden))
        stack.enter_context(mock.patch.object(subprocess, "Popen", _forbidden))
        stack.enter_context(mock.patch.object(os, "system", _forbidden))
        yield


def isolated_parse(content: bytes, **kwargs: Any) -> ParseOutcome:
    with no_io():
        return parse_sbom(content, **kwargs)


def codes(outcome: ParseOutcome, kind: str = "errors") -> list[str]:
    return [issue.code for issue in getattr(outcome.result, kind)]


def as_json(doc: dict[str, Any]) -> bytes:
    return json.dumps(doc).encode("utf-8")


# ---------------------------------------------------------------- builders (synthetic documents)

_CDX: dict[str, Any] = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "components": [{"type": "library", "bom-ref": "a", "name": "alpha", "version": "1.0", "purl": "pkg:pypi/alpha@1.0"},
                   {"type": "library", "bom-ref": "b", "name": "beta"}],
    "dependencies": [{"ref": "a", "dependsOn": ["b"]}],
}

_SPDX: dict[str, Any] = {
    "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "doc",
    "documentNamespace": "https://example.org/spdx/doc-1",
    "creationInfo": {"created": "2024-05-01T10:00:00Z", "creators": ["Tool: example-1.0"]},
    "packages": [{"SPDXID": "SPDXRef-A", "name": "alpha", "versionInfo": "1.0", "downloadLocation": "NOASSERTION"},
                 {"SPDXID": "SPDXRef-B", "name": "beta", "downloadLocation": "NOASSERTION"}],
    "relationships": [{"spdxElementId": "SPDXRef-A", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-B"}],
}

TAG_VALUE_HEADER = """SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: doc
DocumentNamespace: https://example.org/spdx/doc-1
Creator: Tool: example-1.0
Created: 2024-05-01T10:00:00Z
"""


def cyclonedx(**overrides: Any) -> dict[str, Any]:
    doc = copy.deepcopy(_CDX)
    doc.update(overrides)
    return doc


def spdx(**overrides: Any) -> dict[str, Any]:
    doc = copy.deepcopy(_SPDX)
    doc.update(overrides)
    return doc


def tag_value(body: str = "", header: str = TAG_VALUE_HEADER) -> bytes:
    return (header + body).encode("utf-8")


def cdx_xml(body: str, version: str = "1.6", attributes: str = 'version="1"') -> bytes:
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<bom xmlns="http://cyclonedx.org/schema/bom/{version}" {attributes}>{body}</bom>').encode("utf-8")
