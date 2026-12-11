"""Go module versions (golang.org/ref/mod#versions).

Go versions are SemVer 2.0 with a "v" prefix ("v1.8.0"); OSV writes the same
versions without it ("1.8.0"), so one leading "v" is optional here.

* Pseudo-versions ("v0.0.0-20191109021931-daa7c04131f5",
  "v1.2.4-0.20191109021931-daa7c04131f5") are ordinary SemVer pre-releases
  and are ordered by SemVer precedence, which is how Go designed them.
* "+incompatible" is build metadata and does not affect precedence.
* Go's shorthand forms ("v1", "v1.2") are not module versions and are rejected.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.modules.sbom.vulnerabilities.versions.semver import SemVer, parse_semver


@dataclass(frozen=True)
class _GoScheme:
    name: str = "go-semver"

    def parse(self, text: str) -> SemVer:
        return parse_semver(text, prefixes="v", scheme=self.name)


GO = _GoScheme()


def is_pseudo_version(version: SemVer) -> bool:
    """vX.0.0-yyyymmddhhmmss-abcdef123456 and the two derived forms."""
    if not version.prerelease:
        return False
    # The last pre-release identifier is "<14-digit UTC timestamp>-<12-character revision>".
    parts = str(version.prerelease[-1]).split("-")
    return len(parts) == 2 and len(parts[0]) == 14 and parts[0].isdigit() and len(parts[1]) == 12
