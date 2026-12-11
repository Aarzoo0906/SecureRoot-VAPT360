"""PyPI versions: PEP 440 through `packaging.version` (already a dependency).

Epochs ("1!2.0"), pre-releases (a/b/rc), post-releases, dev releases and
local versions ("+ubuntu1") are ordered exactly as PEP 440 defines. Legacy
non-PEP-440 strings are rejected (packaging >= 22 has no LegacyVersion).
"""
from __future__ import annotations

from dataclasses import dataclass

from packaging.version import InvalidVersion as _PackagingInvalid
from packaging.version import Version

from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, check_text


@dataclass(frozen=True)
class _Pep440Scheme:
    name: str = "pep440"

    def parse(self, text: str) -> Version:
        value = check_text(text, self.name)
        try:
            return Version(value)
        except _PackagingInvalid:
            raise InvalidVersion("pep440: not a PEP 440 version") from None


PYPI = _Pep440Scheme()
