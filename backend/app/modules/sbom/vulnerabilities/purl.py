"""Package URL parsing (github.com/package-url/purl-spec) and package identity.

`parse_purl` follows the specification's parsing order: "#" subpath, "?"
qualifiers, "pkg:" scheme, type, "@" version, then namespace and name.
Percent-encoding is decoded strictly (a "%" must be followed by two hex
digits and the bytes must be UTF-8); control characters are refused. The
original text is always kept.

`package_identity` turns a parsed purl into the (OSV ecosystem, normalised
name) pair the matcher compares on. Normalisation is limited to what each
ecosystem itself defines; nothing is guessed:

  npm     "@scope/name" when scoped (the scope must start with "@"), case kept
  pypi    PEP 503 normalised name: lower-case, runs of "-", "_" and "." -> "-"
  maven   "groupId:artifactId" (exactly one namespace segment), case kept
  golang  full module path "namespace/name", case kept
  cargo, gem, nuget, composer   name as stated ("namespace/name" for composer), case kept; these four
          gained version comparators in the Phase 2 completion (workstream G), so their range matches
          can be CONFIRMED. The identity keeps the name as stated (displayed and stored unchanged).

Comparison (P1-6 B): `comparison_key` is what an SBOM name and a catalogue name are compared on. It adds
only the case rules the ecosystems define: NuGet package IDs are case-insensitive and Composer/Packagist
names are lower-case by definition (purl-spec: both case-insensitive), so those two are lower-cased for
the comparison only. npm (new names lower-case, legacy mixed-case names are distinct), RubyGems, Maven,
Go, crates.io and the distributions are compared exactly; PyPI uses its PEP 503 name.

Other known types map to their OSV ecosystem for explicit-version-list
lookups only (never CONFIRMED).

Distribution types (Phase 3, container images): the OSV ecosystem is the distribution AND its release, taken from
the purl's `distro` qualifier; without a recognisable release no identity is formed (reason
`distribution_release_unknown`), so such a package can never be matched against the wrong release.

  deb  namespace debian -> "Debian:<major>"       (distro=debian-12 / debian-12.4)
       namespace ubuntu -> "Ubuntu:<YY.MM>[:LTS]" (distro=ubuntu-22.04; even-year .04 releases are LTS)
  apk  namespace alpine -> "Alpine:v<major>.<minor>" (distro=alpine-3.19.1)
  rpm  namespace rocky -> "Rocky Linux:<major>", almalinux -> "AlmaLinux:<major>" (distro=rocky-9.3)
  Other distributions (Red Hat, Fedora, SUSE, Wolfi, ...) -> `unsupported_distribution`.

Distribution advisories name SOURCE packages (Debian source, Alpine origin, RPM source RPM); the binary name stays the
primary identity and the source name from the `upstream` qualifier is an alternative name (`alt_names`).
The RPM `epoch` qualifier is applied to the version by the matcher (matching.identify_component).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_PURL_LENGTH = 2000                  # = sbom_components.purl

_TYPE = re.compile(r"^[A-Za-z.+-][A-Za-z0-9.+-]*$")
_QUALIFIER_KEY = re.compile(r"^[A-Za-z.\-_][A-Za-z0-9.\-_]*$")
_PEP503 = re.compile(r"[-_.]+")


class PurlError(ValueError):
    """Not a valid package URL."""


@dataclass(frozen=True)
class PackageURL:
    type: str
    namespace: tuple[str, ...]
    name: str
    version: str | None
    qualifiers: tuple[tuple[str, str], ...]
    subpath: str | None
    original: str = field(compare=False)

    def qualifier(self, key: str) -> str | None:
        return dict(self.qualifiers).get(key)


@dataclass(frozen=True)
class PackageIdentity:
    """What the matcher compares: an OSV ecosystem and a normalised package name."""
    ecosystem: str
    name: str
    comparable: bool                     # the ecosystem has a version comparator
    original_name: str
    alt_names: tuple[str, ...] = ()      # Phase 3: distribution source package names (purl `upstream`)


def _decode(segment: str, what: str) -> str:
    out = bytearray()
    i = 0
    raw = segment.encode("utf-8")
    while i < len(raw):
        b = raw[i]
        if b == 0x25:                    # "%"
            hex_ = raw[i + 1:i + 3]
            if len(hex_) != 2 or not all(c in b"0123456789abcdefABCDEF" for c in hex_):
                raise PurlError(f"invalid percent-encoding in {what}")
            out.append(int(hex_, 16))
            i += 3
        else:
            out.append(b)
            i += 1
    try:
        text = out.decode("utf-8")
    except UnicodeDecodeError:
        raise PurlError(f"{what} is not valid UTF-8 after decoding") from None
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        raise PurlError(f"{what} contains control characters")
    return text


def parse_purl(text: object) -> PackageURL:
    if not isinstance(text, str):
        raise PurlError("not a string")
    original = text
    value = text.strip()
    if not value or len(value) > MAX_PURL_LENGTH or any(c.isspace() for c in value):
        raise PurlError("empty, too long or contains whitespace")

    subpath = None
    if "#" in value:                     # split once from the right (purl-spec)
        value, _, subpath_raw = value.rpartition("#")
        parts = [_decode(s, "subpath") for s in subpath_raw.strip("/").split("/") if s not in ("", ".", "..")]
        subpath = "/".join(parts) or None

    qualifiers: dict[str, str] = {}
    if "?" in value:
        value, _, qualifiers_raw = value.rpartition("?")
        for item in qualifiers_raw.split("&"):
            if not item:
                continue
            key, eq, val = item.partition("=")
            if not eq or not _QUALIFIER_KEY.match(key):
                raise PurlError("invalid qualifier")
            key = key.lower()
            if key in qualifiers:
                raise PurlError(f"duplicate qualifier {key}")
            decoded = _decode(val, "qualifier value")
            if decoded:
                qualifiers[key] = decoded

    scheme, colon, rest = value.partition(":")
    if not colon or scheme.lower() != "pkg":
        raise PurlError("scheme must be 'pkg'")
    rest = rest.lstrip("/")
    type_, slash, rest = rest.partition("/")
    if not slash or not _TYPE.match(type_):
        raise PurlError("missing or invalid type")
    type_ = type_.lower()

    rest = rest.strip("/")
    at = rest.rfind("@")
    version = None
    if at > rest.rfind("/"):             # an "@" after the last "/" separates the version
        version = _decode(rest[at + 1:], "version") or None
        rest = rest[:at]
    segments = [s for s in rest.split("/") if s]
    if not segments:
        raise PurlError("missing name")
    name = _decode(segments[-1], "name")
    namespace = tuple(_decode(s, "namespace") for s in segments[:-1])
    if not name or any(not s for s in namespace):
        raise PurlError("empty name or namespace segment")
    return PackageURL(type_, namespace, name, version, tuple(sorted(qualifiers.items())), subpath, original)


# purl type -> OSV ecosystem. The four with comparators, then list-only ones.
COMPARABLE_TYPES = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go"}
# Comparable since the Phase 2 completion (workstream G); identity rule unchanged ("/".join(namespace, name)).
COMPARABLE_NAMED_TYPES = {"cargo": "crates.io", "gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist"}
LIST_ONLY_TYPES = {"hex": "Hex", "pub": "Pub", "hackage": "Hackage", "cran": "CRAN", "swift": "SwiftURL"}
UNSUPPORTED_DISTRIBUTION_TYPES = frozenset({"alpm", "qpkg", "oci", "docker"})
DISTRIBUTION_TYPES = frozenset({"deb", "rpm", "apk"})            # Phase 3
_DISTRO = re.compile(r"^(?P<id>[a-z][a-z0-9_]*)-(?P<release>[0-9]+(?:\.[0-9]+)*)$")
_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._~-]{0,199}$")


class IdentityError(ValueError):
    """The purl is valid but names no package identity this engine supports."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def normalise_name(ecosystem: str, name: str) -> str:
    """The name as the ecosystem compares it (used for source records too)."""
    if ecosystem == "PyPI":
        return _PEP503.sub("-", name).lower()
    return name


# Ecosystems whose package names are case-insensitive by their own definition (P1-6 B).
CASE_INSENSITIVE_ECOSYSTEMS = frozenset({"NuGet", "Packagist"})


def comparison_key(ecosystem: str | None, name: str | None) -> str | None:
    """The form two names of one ecosystem are compared in: normalise_name plus the ecosystem's case rule.
    Used on BOTH sides (SBOM component and catalogue record); never stored or displayed."""
    if name is None:
        return None
    normalised = normalise_name(ecosystem or "", name)
    return normalised.lower() if ecosystem in CASE_INSENSITIVE_ECOSYSTEMS else normalised


def package_identity(purl: PackageURL) -> PackageIdentity:
    t = purl.type
    if t == "npm":
        if purl.namespace:
            if len(purl.namespace) != 1 or not purl.namespace[0].startswith("@") or len(purl.namespace[0]) < 2:
                raise IdentityError("invalid_purl", "npm namespace must be a single '@scope'")
            name = f"{purl.namespace[0]}/{purl.name}"
        else:
            name = purl.name
        return PackageIdentity("npm", name, True, name)
    if t == "pypi":
        if purl.namespace:
            raise IdentityError("invalid_purl", "pypi purls have no namespace")
        return PackageIdentity("PyPI", normalise_name("PyPI", purl.name), True, purl.name)
    if t == "maven":
        if len(purl.namespace) != 1:
            raise IdentityError("invalid_purl", "maven purls need exactly one namespace (groupId)")
        name = f"{purl.namespace[0]}:{purl.name}"
        return PackageIdentity("Maven", name, True, name)
    if t == "golang":
        if not purl.namespace:
            raise IdentityError("invalid_purl", "golang purls need a module path namespace")
        name = "/".join((*purl.namespace, purl.name))
        return PackageIdentity("Go", name, True, name)
    if t in COMPARABLE_NAMED_TYPES:
        name = "/".join((*purl.namespace, purl.name))
        return PackageIdentity(COMPARABLE_NAMED_TYPES[t], name, True, name)
    if t in LIST_ONLY_TYPES:
        name = "/".join((*purl.namespace, purl.name))
        return PackageIdentity(LIST_ONLY_TYPES[t], name, False, name)
    if t in DISTRIBUTION_TYPES:
        return distribution_identity(purl)
    raise IdentityError("unsupported_ecosystem", f"purl type {t!r} is not supported for vulnerability matching")


def distribution_ecosystem(purl: PackageURL) -> str:
    """The release-qualified OSV ecosystem of a deb/rpm/apk purl (raises IdentityError)."""
    namespace = purl.namespace[0].lower() if len(purl.namespace) == 1 else None
    supported = {("deb", "debian"), ("deb", "ubuntu"), ("apk", "alpine"), ("rpm", "rocky"), ("rpm", "almalinux")}
    if (purl.type, namespace) not in supported:
        raise IdentityError("unsupported_distribution",
                            f"{purl.type} packages of {namespace or 'an unnamed distribution'} are not supported")
    m = _DISTRO.match((purl.qualifier("distro") or "").lower())
    if not m or m.group("id") != namespace:
        raise IdentityError("distribution_release_unknown", "the purl has no recognisable distro=<name>-<release> qualifier")
    parts = m.group("release").split(".")
    if namespace == "debian":
        return f"Debian:{parts[0]}"
    if namespace == "ubuntu":
        if len(parts) < 2:
            raise IdentityError("distribution_release_unknown", "an Ubuntu release needs YY.MM")
        release = f"{parts[0]}.{parts[1].zfill(2)}"
        lts = parts[1] == "04" and parts[0].isdigit() and int(parts[0]) % 2 == 0
        return f"Ubuntu:{release}:LTS" if lts else f"Ubuntu:{release}"
    if namespace == "alpine":
        if len(parts) < 2:
            raise IdentityError("distribution_release_unknown", "an Alpine release needs major.minor")
        return f"Alpine:v{parts[0]}.{parts[1]}"
    return f"{'Rocky Linux' if namespace == 'rocky' else 'AlmaLinux'}:{parts[0]}"


def _source_name(purl: PackageURL) -> str | None:
    """The source package named by the `upstream` qualifier, or None."""
    upstream = (purl.qualifier("upstream") or "").strip()
    if not upstream:
        return None
    if purl.type == "rpm":                       # "openssl-3.0.7-25.el9_3.src.rpm" -> "openssl"
        base = upstream[:-len(".src.rpm")] if upstream.endswith(".src.rpm") else upstream
        pieces = base.rsplit("-", 2)
        name = pieces[0] if len(pieces) == 3 else None
    else:                                        # deb "openssl" or "openssl@3.0.11-1"; apk origin "openssl"
        name = upstream.split("@", 1)[0]
    return name if name and _PACKAGE_NAME.match(name) else None


def deb_source(purl: PackageURL) -> tuple[str | None, str | None, bool]:
    """A deb purl's source package as Syft states it: (source name, stated source version, malformed).

    Syft copies the dpkg `Source:` field into the `upstream` qualifier: `upstream=util-linux` when the source version
    equals the binary version (dpkg omits it then), `upstream=util-linux@2.38.1-5+deb12u3` when it differs (epochs,
    binNMUs). No qualifier means the source package has the binary's name and version. Nothing is guessed: a name that
    is not a valid package name, or an "@" without a version, is reported as malformed. The stated version is returned
    as written; the caller validates it with the dpkg comparator.
    """
    upstream = (purl.qualifier("upstream") or "").strip()
    if not upstream:
        return None, None, False
    name, at, version = upstream.partition("@")
    valid_name = name if name and _PACKAGE_NAME.match(name) else None
    if at:
        version = version.strip()
        return valid_name, version or None, valid_name is None or not version
    return valid_name, None, valid_name is None


def distribution_identity(purl: PackageURL) -> PackageIdentity:
    if len(purl.namespace) != 1:
        raise IdentityError("invalid_purl", f"{purl.type} purls need exactly one namespace (the distribution)")
    ecosystem = distribution_ecosystem(purl)
    if not _PACKAGE_NAME.match(purl.name):
        raise IdentityError("invalid_purl", "invalid distribution package name")
    source = _source_name(purl)
    alt = (source,) if source and source != purl.name else ()
    return PackageIdentity(ecosystem, purl.name, True, purl.name, alt)
