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
  dpkg     Debian package versions: epoch, upstream, revision (Phase 3; OSV "Debian:*", "Ubuntu:*")
  rpm      rpmvercmp ordering of epoch:version-release (Phase 3; OSV "Rocky Linux:*", "AlmaLinux:*")
  apk      apk-tools ordering of Alpine package versions (Phase 3; OSV "Alpine:*")

Distribution ecosystems carry their release after a colon ("Debian:12", "Alpine:v3.19"); the comparator is chosen
by the part before the first colon.

Every other ecosystem has no comparator: only an explicit version list can be
consulted, and such results are never CONFIRMED.
"""
from __future__ import annotations

from app.modules.sbom.vulnerabilities.versions.apk import APK
from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, VersionScheme
from app.modules.sbom.vulnerabilities.versions.composer import COMPOSER
from app.modules.sbom.vulnerabilities.versions.dpkg import DPKG
from app.modules.sbom.vulnerabilities.versions.golang import GO
from app.modules.sbom.vulnerabilities.versions.maven import MAVEN
from app.modules.sbom.vulnerabilities.versions.nuget import NUGET
from app.modules.sbom.vulnerabilities.versions.pypi import PYPI
from app.modules.sbom.vulnerabilities.versions.rpm import RPM
from app.modules.sbom.vulnerabilities.versions.rubygems import RUBYGEMS
from app.modules.sbom.vulnerabilities.versions.semver import CARGO, NPM, SEMVER

# OSV ecosystem name -> comparator for its ECOSYSTEM ranges.
ECOSYSTEM_SCHEMES: dict[str, VersionScheme] = {"npm": NPM, "PyPI": PYPI, "Maven": MAVEN, "Go": GO,
                                               "crates.io": CARGO, "RubyGems": RUBYGEMS, "NuGet": NUGET,
                                               "Packagist": COMPOSER}
# OSV distribution ecosystem FAMILY (the part before the first ":") -> comparator (Phase 3).
DISTRIBUTION_SCHEMES: dict[str, VersionScheme] = {"Debian": DPKG, "Ubuntu": DPKG, "Alpine": APK,
                                                  "Rocky Linux": RPM, "AlmaLinux": RPM}


def scheme_for_ecosystem(ecosystem: str | None) -> VersionScheme | None:
    """The comparator for an OSV ecosystem, or None when it is not supported. A distribution ecosystem is only
    supported WITH its release ("Debian:12"); the bare family ("Debian") names no release and gets no comparator."""
    value = ecosystem or ""
    if value in ECOSYSTEM_SCHEMES:
        return ECOSYSTEM_SCHEMES[value]
    family, colon, release = value.partition(":")
    return DISTRIBUTION_SCHEMES.get(family) if colon and release else None


__all__ = ["APK", "CARGO", "COMPOSER", "DISTRIBUTION_SCHEMES", "DPKG", "ECOSYSTEM_SCHEMES", "GO", "InvalidVersion", "MAVEN",
           "NPM", "NUGET", "PYPI", "RPM", "RUBYGEMS", "SEMVER", "VersionScheme", "scheme_for_ecosystem"]
