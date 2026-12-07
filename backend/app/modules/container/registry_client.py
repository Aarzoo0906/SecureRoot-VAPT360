"""Minimal OCI distribution client for the container scanner (Phase 3).

The worker pulls an image itself, *before* any scanner runs, so that every
security decision is made here and not inside a third-party tool:

* Destinations: only ``https``; the registry's API host must be on the
  operator allowlist, and a token realm or blob redirect may only go to the
  registry itself or to an operator-listed auxiliary host (token service,
  CDN). All traffic goes through the scanner egress proxy (fail closed: no
  proxy, no pull), which additionally refuses private address space.
* Credentials: sent only to the registry host and its token realm, never to a
  redirect target (blob CDNs get no Authorization header).
* Integrity: the manifest digest is computed from the bytes received; a
  pinned reference must match it exactly (tag immutability: a tag is resolved
  once, and from then on only the digest is used). Every blob is verified
  against its descriptor's sha256 and exact size while it streams; a mismatch
  aborts the pull.
* Limits checked *before* any layer is downloaded: manifest and config size,
  layer count, total compressed size, allowed media types (gzip or plain tar
  layers only; zstd and foreign/non-distributable layers are refused). While
  streaming, gzip layers are decompressed in memory only to *count* their
  uncompressed size against a total cap: nothing is extracted to disk here.
* Time: one overall deadline for the pull plus a per-request timeout; the
  caller's ``should_stop`` (worker cancellation) is polled between chunks.

The result is an OCI image layout directory (oci-layout, index.json,
blobs/sha256/...) that the scanner reads offline. Nothing in the image is
ever executed or unpacked by this module.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from app.modules.container.credentials import RegistryCredentials
from app.modules.container.reference import DIGEST, ImageReference

OCI_INDEX = "application/vnd.oci.image.index.v1+json"
DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
INDEX_TYPES = frozenset({OCI_INDEX, DOCKER_LIST})
MANIFEST_TYPES = frozenset({OCI_MANIFEST, DOCKER_MANIFEST})
CONFIG_TYPES = frozenset({"application/vnd.docker.container.image.v1+json", "application/vnd.oci.image.config.v1+json"})
GZIP_LAYERS = frozenset({"application/vnd.docker.image.rootfs.diff.tar.gzip", "application/vnd.oci.image.layer.v1.tar+gzip"})
TAR_LAYERS = frozenset({"application/vnd.oci.image.layer.v1.tar"})
ACCEPT = ", ".join([OCI_INDEX, DOCKER_LIST, OCI_MANIFEST, DOCKER_MANIFEST])

PLATFORMS = {"linux/amd64": ("linux", "amd64", None), "linux/arm64": ("linux", "arm64", "v8")}
_CHALLENGE_PARAM = re.compile(r'(\w+)="([^"]*)"')
_CHUNK = 64 * 1024


class RegistryError(Exception):
    """A refused or failed pull. `code` is a fixed identifier; `detail` is safe to store and show
    (never a credential, token, header value or response body)."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class PullStopped(Exception):
    """The caller asked to stop (worker shutdown or user cancellation)."""


@dataclass(frozen=True)
class PullLimits:
    max_manifest_bytes: int = 4 * 1024 * 1024
    max_config_bytes: int = 8 * 1024 * 1024
    max_layers: int = 128
    max_compressed_bytes: int = 512 * 1024 * 1024
    max_uncompressed_bytes: int = 2 * 1024 * 1024 * 1024
    deadline_seconds: int = 900
    request_timeout_seconds: int = 60
    max_redirects: int = 3
    max_token_bytes: int = 64 * 1024


@dataclass
class PulledImage:
    reference: ImageReference                  # the requested reference with the resolved manifest digest
    manifest_digest: str
    manifest_media_type: str
    index_digest: str | None                   # when the reference named a multi-platform index
    platform: str
    config_digest: str
    layer_count: int
    compressed_bytes: int
    uncompressed_bytes: int
    layout_dir: Path
    downloaded_bytes: int = 0
    notes: list[str] = field(default_factory=list)


def _url_host(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    return f"{host}:{parts.port}" if parts.port and parts.port != 443 else host


def _sha256_hex(digest: str) -> str:
    return digest.split(":", 1)[1]


def _descriptor(obj: Any, what: str, allowed_types: frozenset[str] | None) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise RegistryError("invalid_manifest", f"{what} is not an object")
    digest, size, media_type = obj.get("digest"), obj.get("size"), obj.get("mediaType")
    if not isinstance(digest, str) or not DIGEST.match(digest):
        raise RegistryError("unsupported_digest", f"{what} digest is not sha256")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise RegistryError("invalid_manifest", f"{what} size is invalid")
    if obj.get("urls"):
        raise RegistryError("foreign_layer_refused", f"{what} points to external URLs (non-distributable layer)")
    if allowed_types is not None and media_type not in allowed_types:
        raise RegistryError("unsupported_media_type", f"{what} media type is not supported")
    return obj


class GzipSizeCounter:
    """Counts the uncompressed size of a gzip stream fed in chunks, discarding the output. Output is produced in
    bounded steps (never a whole layer in memory); multi-member streams are followed; going past `budget` aborts
    (decompression-bomb guard)."""

    def __init__(self) -> None:
        self._d = zlib.decompressobj(31)
        self.complete = False

    def feed(self, data: bytes, budget: int) -> int:
        produced, pending = 0, data
        while pending:
            if self._d.eof:                                  # a further gzip member follows
                self._d = zlib.decompressobj(31)
            try:
                out = self._d.decompress(pending, _CHUNK * 16)
            except zlib.error:
                raise RegistryError("invalid_layer", "a gzip layer is corrupt") from None
            produced += len(out)
            if produced > budget:
                raise RegistryError("size_limit_exceeded", "the image's uncompressed size exceeds the limit")
            pending = self._d.unconsumed_tail or (self._d.unused_data if self._d.eof else b"")
            if self._d.eof and not self._d.unconsumed_tail and not pending.strip(bytes(1)):
                pending = b""                                # trailing zero padding after the last member
            if not out and not self._d.unconsumed_tail and not self._d.eof:
                break
        self.complete = self._d.eof
        return produced


class RegistryClient:
    def __init__(self, *, registry_host: str, auxiliary_hosts: frozenset[str], proxy_url: str | None,
                 credentials: RegistryCredentials | None = None, limits: PullLimits | None = None,
                 transport: httpx.BaseTransport | None = None, should_stop: Callable[[], bool] | None = None) -> None:
        if transport is None and not proxy_url:
            # Fail closed: the worker has no other route out, and nothing here may bypass the egress policy.
            raise RegistryError("egress_proxy_not_configured", "the scanner egress proxy is not configured")
        self.registry_host = registry_host
        self.auxiliary_hosts = auxiliary_hosts
        self.credentials = credentials
        self.limits = limits or PullLimits()
        self._should_stop = should_stop or (lambda: False)
        self._token: str | None = None
        self._basic = False
        self._deadline = 0.0
        self._downloaded = 0
        self._client = httpx.Client(
            transport=transport, proxy=None if transport is not None else proxy_url, trust_env=False,
            follow_redirects=False, timeout=httpx.Timeout(self.limits.request_timeout_seconds, connect=15.0),
            headers={"User-Agent": "vapt360-container-scanner"})

    def close(self) -> None:
        self._client.close()

    # ---------------------------------------------------------------- request plumbing

    def _check_time(self) -> None:
        if self._should_stop():
            raise PullStopped()
        if time.monotonic() > self._deadline:
            raise RegistryError("pull_timeout", f"the pull exceeded {self.limits.deadline_seconds} s")

    def _check_url(self, url: str, *, registry_only: bool = False) -> str:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.username or parts.password or not parts.hostname:
            raise RegistryError("destination_refused", "registry endpoints must be https URLs without credentials")
        host = _url_host(url)
        if host == self.registry_host:
            return host
        if registry_only or host not in self.auxiliary_hosts:
            raise RegistryError("destination_refused", f"host {host[:100]} is not an allowed registry or auxiliary host")
        return host

    def _auth_headers(self, host: str) -> dict[str, str]:
        if host != self.registry_host:
            return {}                                   # never forward credentials or tokens to another host
        if self._token:
            return {"Authorization": f"Bearer {self._token}"}
        if self._basic and self.credentials:
            raw = f"{self.credentials.username}:{self.credentials.password}".encode()
            return {"Authorization": "Basic " + base64.b64encode(raw).decode()}
        return {}

    def _send(self, method: str, url: str, headers: dict[str, str], *, stream: bool) -> httpx.Response:
        self._check_time()
        try:
            request = self._client.build_request(method, url, headers=headers)
            return self._client.send(request, stream=stream)
        except httpx.TimeoutException:
            raise RegistryError("registry_timeout", "the registry did not answer in time") from None
        except httpx.HTTPError as exc:
            raise RegistryError("registry_unreachable", f"registry request failed ({type(exc).__name__})") from None

    def _request(self, url: str, accept: str | None, *, stream: bool, repository: str) -> httpx.Response:
        """GET with authentication (one challenge round) and bounded, host-checked redirects."""
        for attempt in range(2):
            current, redirects = url, 0
            while True:
                host = self._check_url(current, registry_only=(current == url))
                headers = {"Accept": accept} if accept else {}
                headers.update(self._auth_headers(host))
                response = self._send("GET", current, headers, stream=stream)
                if response.status_code in (301, 302, 303, 307, 308):
                    location = response.headers.get("location")
                    response.close()
                    redirects += 1
                    if not location or redirects > self.limits.max_redirects:
                        raise RegistryError("redirect_refused", "too many or invalid redirects")
                    current = urljoin(current, location)
                    continue
                break
            if response.status_code == 401 and attempt == 0 and host == self.registry_host:
                challenge = response.headers.get("www-authenticate", "")
                response.close()
                self._authenticate(challenge, repository)
                continue
            return response
        raise RegistryError("authentication_failed", "the registry refused the credentials")   # pragma: no cover

    def _authenticate(self, challenge: str, repository: str) -> None:
        scheme, _, params = challenge.partition(" ")
        if scheme.lower() == "basic":
            if not self.credentials:
                raise RegistryError("authentication_required", "the registry requires credentials; none are configured")
            self._basic = True
            return
        if scheme.lower() != "bearer":
            raise RegistryError("authentication_unsupported", "the registry uses an unsupported authentication scheme")
        values = dict(_CHALLENGE_PARAM.findall(params))
        realm = values.get("realm", "")
        self._check_url(realm)                                    # registry or an operator-listed token service
        query = {"scope": f"repository:{repository}:pull"}
        if values.get("service"):
            query["service"] = values["service"]
        headers: dict[str, str] = {}
        if self.credentials:
            raw = f"{self.credentials.username}:{self.credentials.password}".encode()
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
        sep = "&" if urlsplit(realm).query else "?"
        response = self._send("GET", f"{realm}{sep}{urlencode(query)}", headers, stream=True)
        try:
            if response.status_code in (401, 403):
                raise RegistryError("authentication_failed", "the registry token service refused the request")
            if response.status_code != 200:
                raise RegistryError("authentication_failed", f"token service answered HTTP {response.status_code}")
            body = self._read_capped(response, self.limits.max_token_bytes, "token response")
        finally:
            response.close()
        try:
            data = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise RegistryError("authentication_failed", "the token response is not JSON") from None
        token = data.get("token") or data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not 0 < len(token) <= 16384 or any(c in token for c in "\r\n "):
            raise RegistryError("authentication_failed", "the token response has no usable token")
        self._token = token

    def _read_capped(self, response: httpx.Response, limit: int, what: str) -> bytes:
        chunks, total = [], 0
        for chunk in response.iter_bytes(_CHUNK):
            self._check_time()
            total += len(chunk)
            if total > limit:
                raise RegistryError("size_limit_exceeded", f"{what} is larger than {limit} bytes")
            chunks.append(chunk)
        self._downloaded += total
        return b"".join(chunks)

    # ---------------------------------------------------------------- manifests

    def _manifest(self, ref: ImageReference, reference: str, expect_digest: str | None,
                  expect_size: int | None = None) -> tuple[bytes, str, str, dict[str, Any]]:
        url = f"https://{ref.api_host}/v2/{ref.repository}/manifests/{reference}"
        response = self._request(url, ACCEPT, stream=True, repository=ref.repository)
        try:
            if response.status_code == 404:
                raise RegistryError("image_not_found", "the registry has no such image, tag or digest")
            if response.status_code in (401, 403):
                raise RegistryError("access_denied", "the registry denied access to this repository")
            if response.status_code == 429:
                raise RegistryError("registry_rate_limited", "the registry rate limit was reached; retry later")
            if response.status_code != 200:
                raise RegistryError("registry_error", f"manifest request answered HTTP {response.status_code}")
            body = self._read_capped(response, self.limits.max_manifest_bytes, "manifest")
            header_type = (response.headers.get("content-type") or "").split(";")[0].strip()
            header_digest = response.headers.get("docker-content-digest")
        finally:
            response.close()
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        if expect_digest is not None and digest != expect_digest:
            raise RegistryError("digest_mismatch", "the manifest received does not match the requested digest")
        if expect_size is not None and len(body) != expect_size:
            raise RegistryError("digest_mismatch", "the manifest size does not match its descriptor")
        if header_digest and DIGEST.match(header_digest) and header_digest != digest:
            raise RegistryError("digest_mismatch", "the registry's Docker-Content-Digest does not match the manifest bytes")
        try:
            doc = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise RegistryError("invalid_manifest", "the manifest is not JSON") from None
        if not isinstance(doc, dict) or doc.get("schemaVersion") != 2:
            raise RegistryError("unsupported_manifest", "only schema version 2 manifests are supported")
        media_type = doc.get("mediaType") or header_type
        if media_type not in INDEX_TYPES | MANIFEST_TYPES:
            raise RegistryError("unsupported_manifest", "the manifest media type is not supported")
        return body, digest, media_type, doc

    @staticmethod
    def _select_platform(index: dict[str, Any], platform: str) -> dict[str, Any]:
        os_name, arch, variant = PLATFORMS[platform]
        entries = index.get("manifests")
        if not isinstance(entries, list) or not entries:
            raise RegistryError("invalid_manifest", "the image index lists no manifests")
        for entry in entries[:256]:
            if not isinstance(entry, dict):
                continue
            plat = entry.get("platform") or {}
            if plat.get("os") != os_name or plat.get("architecture") != arch:
                continue
            if variant and plat.get("variant") not in (None, variant):
                continue
            return _descriptor(entry, "platform manifest", MANIFEST_TYPES)
        raise RegistryError("platform_not_found", f"the image has no {platform} variant")

    # ---------------------------------------------------------------- blobs

    def _blob(self, ref: ImageReference, desc: dict[str, Any], dest: Path, *, count_uncompressed: bool,
              uncompressed_budget: int) -> int:
        """Stream one blob to dest with exact size and sha256 verification; returns the uncompressed size counted."""
        digest, size = desc["digest"], desc["size"]
        url = f"https://{ref.api_host}/v2/{ref.repository}/blobs/{digest}"
        response = self._request(url, None, stream=True, repository=ref.repository)
        tmp = dest.with_suffix(".part")
        hasher, received, uncompressed = hashlib.sha256(), 0, 0
        inflater = GzipSizeCounter() if count_uncompressed else None
        try:
            if response.status_code != 200:
                raise RegistryError("registry_error", f"blob request answered HTTP {response.status_code}")
            with open(tmp, "xb") as out:
                for chunk in response.iter_bytes(_CHUNK):
                    self._check_time()
                    received += len(chunk)
                    if received > size:
                        raise RegistryError("digest_mismatch", "a blob is larger than its descriptor says")
                    hasher.update(chunk)
                    out.write(chunk)
                    if inflater is not None:
                        uncompressed += inflater.feed(chunk, uncompressed_budget - uncompressed)
        finally:
            response.close()
        self._downloaded += received
        if received != size or "sha256:" + hasher.hexdigest() != digest:
            tmp.unlink(missing_ok=True)
            raise RegistryError("digest_mismatch", "a blob does not match its descriptor digest")
        if inflater is not None and not inflater.complete:
            tmp.unlink(missing_ok=True)
            raise RegistryError("invalid_layer", "a gzip layer is truncated")
        os.replace(tmp, dest)
        return uncompressed if inflater is not None else size

    # ---------------------------------------------------------------- pull

    def pull(self, ref: ImageReference, layout_dir: Path, *, platform: str = "linux/amd64") -> PulledImage:
        if platform not in PLATFORMS:
            raise RegistryError("platform_not_supported", "platform must be linux/amd64 or linux/arm64")
        self._deadline = time.monotonic() + self.limits.deadline_seconds
        limits = self.limits
        body, digest, media_type, doc = self._manifest(ref, ref.manifest_reference, ref.digest)
        index_digest = None
        if media_type in INDEX_TYPES:
            index_digest = digest
            chosen = self._select_platform(doc, platform)
            body, digest, media_type, doc = self._manifest(ref, chosen["digest"], chosen["digest"], chosen["size"])
            if media_type not in MANIFEST_TYPES:
                raise RegistryError("unsupported_manifest", "a platform entry must be an image manifest")
        config = _descriptor(doc.get("config"), "config", CONFIG_TYPES)
        layers_raw = doc.get("layers")
        if not isinstance(layers_raw, list) or not layers_raw:
            raise RegistryError("invalid_manifest", "the manifest lists no layers")
        if len(layers_raw) > limits.max_layers:
            raise RegistryError("layer_limit_exceeded", f"the image has more than {limits.max_layers} layers")
        layers = [_descriptor(item, f"layer {i + 1}", GZIP_LAYERS | TAR_LAYERS) for i, item in enumerate(layers_raw)]
        if config["size"] > limits.max_config_bytes:
            raise RegistryError("size_limit_exceeded", "the image configuration is too large")
        compressed = sum(item["size"] for item in layers)
        if compressed > limits.max_compressed_bytes:
            raise RegistryError("size_limit_exceeded",
                                f"the image is {compressed} bytes compressed; the limit is {limits.max_compressed_bytes}")
        blobs = layout_dir / "blobs" / "sha256"
        blobs.mkdir(parents=True, exist_ok=False)
        (blobs / _sha256_hex(digest)).write_bytes(body)
        self._blob(ref, config, blobs / _sha256_hex(config["digest"]), count_uncompressed=False, uncompressed_budget=0)
        uncompressed, seen = 0, set()
        for item in layers:
            if item["digest"] in seen:
                continue
            seen.add(item["digest"])
            uncompressed += self._blob(ref, item, blobs / _sha256_hex(item["digest"]),
                                       count_uncompressed=item["mediaType"] in GZIP_LAYERS,
                                       uncompressed_budget=limits.max_uncompressed_bytes - uncompressed)
            if uncompressed > limits.max_uncompressed_bytes:
                raise RegistryError("size_limit_exceeded", "the image's uncompressed size exceeds the limit")
        (layout_dir / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}), encoding="utf-8")
        (layout_dir / "index.json").write_text(json.dumps({
            "schemaVersion": 2, "mediaType": OCI_INDEX,
            "manifests": [{"mediaType": media_type, "digest": digest, "size": len(body),
                           "annotations": {"org.opencontainers.image.ref.name": "scan"}}]}), encoding="utf-8")
        resolved = ref.with_digest(index_digest or digest)
        return PulledImage(reference=resolved, manifest_digest=digest, manifest_media_type=media_type,
                           index_digest=index_digest, platform=platform, config_digest=config["digest"],
                           layer_count=len(layers), compressed_bytes=compressed, uncompressed_bytes=uncompressed,
                           layout_dir=layout_dir, downloaded_bytes=self._downloaded)
