"""Version comparators (checkpoint 2A.2).

Each scheme parses a version string into an object that orders correctly
for that scheme; nothing is ever compared as a plain string. A string the
scheme cannot parse raises InvalidVersion, and callers turn that into a
non-confirmed result instead of guessing.

Supported:
  npm      SemVer 2.0 (node-semver strict: a single leading "v" or "=" is allowed)
  semver   SemVer 2.0 for OSV "SEMVER" ranges (leading "v" allowed)
  pypi     PEP 440 through `packaging` (already a dependency)
  maven    Maven ComparableVersion ordering (Maven 3 algorithm)
  go       Go module versions (SemVer with optional "v"; pseudo-versions; +incompatible)
  cargo    crates.io: SemVer 2.0, no prefix (Phase 2 completion, workstream G)
  rubygems Gem::Version ordering (workstream G)
  nuget    NuGet.Versioning ordering, case-insensitive pre-release labels (workstream G)
  composer Composer VersionParser normalisation and stability order (workstream G)

Every other ecosystem has no comparator: only an explicit version list can be
consulted, and such results are never CONFIRMED.
"""
from __future__ import annotations

from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, VersionScheme
from app.modules.sbom.vulnerabilities.versions.composer import COMPOSER
from app.modules.sbom.vulnerabilities.versions.golang import GO
from app.modules.sbom.vulnerabilities.versions.maven import MAVEN
from app.modules.sbom.vulnerabilities.versions.nuget import NUGET
from app.modules.sbom.vulnerabilities.versions.pypi import PYPI
from app.modules.sbom.vulnerabilities.versions.rubygems import RUBYGEMS
from app.modules.sbom.vulnerabilities.versions.semver import CARGO, NPM, SEMVER

# OSV ecosystem name -> comparator for its ECOSYSTEM ranges.
ECOSYSTEM_SCHEMES: dict[str, VersionScheme] = {"npm": NPM, "PyPI": PYPI, "Maven": MAVEN, "Go": GO,
                                               "crates.io": CARGO, "RubyGems": RUBYGEMS, "NuGet": NUGET,
                                               "Packagist": COMPOSER}


def scheme_for_ecosystem(ecosystem: str | None) -> VersionScheme | None:
    """The comparator for an OSV ecosystem, or None when it is not supported."""
    return ECOSYSTEM_SCHEMES.get(ecosystem or "")


__all__ = ["CARGO", "COMPOSER", "ECOSYSTEM_SCHEMES", "GO", "InvalidVersion", "MAVEN", "NPM", "NUGET", "PYPI", "RUBYGEMS",
           "SEMVER", "VersionScheme", "scheme_for_ecosystem"]
