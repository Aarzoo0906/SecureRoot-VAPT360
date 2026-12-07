"""Container image references (Phase 3).

A reference is parsed with the grammar of the OCI distribution reference
(github.com/distribution/reference), restricted further:

* only a registry *name* (DNS name, optional port) is accepted as the domain;
  IP literals, ``localhost`` and private suffixes are refused (the registry
  must also be on the operator allowlist and enabled for the organisation);
* repositories are lowercase path components;
* the only digest algorithm accepted is sha256 (64 lowercase hex digits);
* no scheme, credentials, whitespace or query parts: a reference is a name,
  never a URL.

The canonical form always names the registry (``docker.io/library/alpine:3.19``,
``ghcr.io/org/app@sha256:...``); it is what an asset stores as its target and
what the worker resolves. A reference without tag or digest means ``:latest``.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

MAX_REFERENCE_LENGTH = 500          # the assets.target column
MAX_REPOSITORY_LENGTH = 255

DOCKER_HUB = "docker.io"
DOCKER_HUB_API_HOST = "registry-1.docker.io"
_DOCKER_HUB_ALIASES = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"})

_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_REPOSITORY = re.compile(rf"^{_COMPONENT}(?:/{_COMPONENT})*$")
_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
_LABEL = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
_HOST = re.compile(rf"^{_LABEL}(?:\.{_LABEL})+$")
_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".arpa", ".corp", ".intranet")
_FORBIDDEN = re.compile(r"[\s\\?#;&|`$<>'\"]")


class InvalidReference(ValueError):
    """Client-safe message; the offending reference is never echoed back in full."""


@dataclass(frozen=True)
class ImageReference:
    registry: str                 # canonical registry name, e.g. "docker.io", "ghcr.io", "registry.example.com:5000"
    repository: str               # e.g. "library/alpine"
    tag: str | None
    digest: str | None            # "sha256:<64 hex>" when pinned

    @property
    def api_host(self) -> str:
        """Where the distribution API lives (Docker Hub's name differs from its API host)."""
        return DOCKER_HUB_API_HOST if self.registry == DOCKER_HUB else self.registry

    @property
    def registry_host(self) -> str:
        """The registry name without port (what the allowlist and registry records name)."""
        return self.registry

    @property
    def name(self) -> str:
        return f"{self.registry}/{self.repository}"

    @property
    def manifest_reference(self) -> str:
        """What the registry is asked for: the digest when pinned (immutable), otherwise the tag."""
        return self.digest or self.tag or "latest"

    @property
    def canonical(self) -> str:
        out = self.name
        if self.tag:
            out += f":{self.tag}"
        if self.digest:
            out += f"@{self.digest}"
        return out

    def with_digest(self, digest: str) -> "ImageReference":
        if not DIGEST.match(digest):
            raise InvalidReference("digest must be sha256:<64 lowercase hex digits>")
        return ImageReference(self.registry, self.repository, self.tag, digest)


def normalise_registry(host: str) -> str:
    """Lowercased registry name with Docker Hub aliases folded into "docker.io"; raises InvalidReference."""
    host = host.strip().lower()
    name, _, port = host.partition(":")
    if name in _DOCKER_HUB_ALIASES and not port:
        return DOCKER_HUB
    if port and (not port.isdigit() or not 1 <= int(port) <= 65535 or port.startswith("0")):
        raise InvalidReference("registry port must be 1-65535")
    try:
        ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        pass
    else:
        raise InvalidReference("registries are named by DNS name, not by IP address")
    if name == "localhost" or name.endswith(_PRIVATE_SUFFIXES) or not _HOST.match(name) or len(name) > 253:
        raise InvalidReference("registry must be a public DNS name such as ghcr.io or registry.example.com")
    return f"{name}:{port}" if port else name


def parse_reference(value: str) -> ImageReference:
    """Parse and canonicalise an image reference; raises InvalidReference with a fixed, safe message."""
    if not isinstance(value, str):
        raise InvalidReference("image reference must be a string")
    text = value.strip()
    if not text or len(text) > MAX_REFERENCE_LENGTH:
        raise InvalidReference(f"image reference must be 1-{MAX_REFERENCE_LENGTH} characters")
    if "://" in text or _FORBIDDEN.search(text) or any(ord(c) < 32 for c in text):
        raise InvalidReference("image reference must be a name such as ghcr.io/org/app:1.2 (no scheme, spaces or URL parts)")
    remainder, at, digest = text.partition("@")
    if at:
        digest = digest.lower() if digest.startswith("sha256:") else digest
        if not DIGEST.match(digest):
            raise InvalidReference("only sha256 digests are accepted (sha256:<64 lowercase hex digits>)")
    else:
        digest = None
    first, slash, rest = remainder.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        registry = normalise_registry(first)
        path = rest
    else:
        registry, path = DOCKER_HUB, remainder
    tag = None
    last = path.rsplit("/", 1)[-1]
    if ":" in last:
        path, _, tag = path.rpartition(":")
        if not _TAG.match(tag):
            raise InvalidReference("tag must be 1-128 characters of letters, digits, '_', '.' and '-'")
    if "@" in path or ":" in path:
        raise InvalidReference("malformed image reference")
    if registry == DOCKER_HUB and "/" not in path:
        path = f"library/{path}"
    if not path or len(path) > MAX_REPOSITORY_LENGTH or not _REPOSITORY.match(path):
        raise InvalidReference("repository must be lowercase path components such as org/app")
    if tag is None and digest is None:
        tag = "latest"
    ref = ImageReference(registry, path, tag, digest)
    if len(ref.canonical) > MAX_REFERENCE_LENGTH:
        raise InvalidReference(f"image reference must be at most {MAX_REFERENCE_LENGTH} characters")
    return ref


def parse_host_list(value: str) -> frozenset[str]:
    """Operator setting "ghcr.io, registry.example.com:5000" -> canonical names (invalid entries raise)."""
    hosts = set()
    for item in filter(None, (p.strip() for p in (value or "").split(","))):
        hosts.add(normalise_registry(item))
    return frozenset(hosts)
