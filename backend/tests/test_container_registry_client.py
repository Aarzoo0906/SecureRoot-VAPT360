"""Phase 3: image references, registry credentials, the OCI pull client and the syft-image adapter.

No database and no network: the registry is an in-process fake behind httpx.MockTransport, Syft is a fake
ProcessRunner that records argv/env and writes an SBOM where the real one would. (Real registry + real Syft are
verified separately in the live worker check, see docs.)
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import uuid
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from app.models.enums import AssetType
from app.modules.container.credentials import CredentialUnavailable, credential_present, load_credentials
from app.modules.container.reference import InvalidReference, normalise_registry, parse_host_list, parse_reference
from app.modules.container.registry_client import (
    DOCKER_MANIFEST, OCI_INDEX, OCI_MANIFEST, PullLimits, PullStopped, RegistryClient, RegistryError,
)
from app.scanners.container.syft_image import SyftImageAdapter, build_syft_arguments
from app.scanners.schemas import ExecutionStatus, ScanTarget
from app.workers.execution import ProcessResult


# ---------------------------------------------------------------- references

@pytest.mark.parametrize("text,canonical", [
    ("alpine", "docker.io/library/alpine:latest"),
    ("alpine:3.19", "docker.io/library/alpine:3.19"),
    ("library/alpine:3.19", "docker.io/library/alpine:3.19"),
    ("docker.io/library/alpine:3.19", "docker.io/library/alpine:3.19"),
    ("index.docker.io/bitnami/nginx:1.25", "docker.io/bitnami/nginx:1.25"),
    ("ghcr.io/org/team/app:v1.2.3", "ghcr.io/org/team/app:v1.2.3"),
    ("registry.example.com:5000/app@sha256:" + "a" * 64, "registry.example.com:5000/app@sha256:" + "a" * 64),
    ("GHCR.io/org/app:1.0@sha256:" + "B" * 64, "ghcr.io/org/app:1.0@sha256:" + "b" * 64),
    ("  quay.io/org/app_x.y-z:2  ", "quay.io/org/app_x.y-z:2"),
])
def test_references_are_canonicalised(text, canonical):
    assert parse_reference(text).canonical == canonical


@pytest.mark.parametrize("text", [
    "", "https://ghcr.io/org/app:1", "ghcr.io/org/app:1;rm -rf /", "ghcr.io/org/app:$(id)", "ghcr.io/Org/App:1",
    "10.0.0.5/app:1", "[::1]:5000/app:1", "localhost:5000/app:1", "registry.internal/app:1", "ghcr.io/org/app@md5:abc",
    "ghcr.io/org/app@sha256:" + "a" * 63, "ghcr.io/org/app:" + "x" * 129, "ghcr.io/org/app:1 2", "ghcr.io/org//app:1",
    "user:pass@ghcr.io/app:1", "ghcr.io/org/app:1?x=y", "ghcr.io:0/app:1", "ghcr.io/org/app\n:1", "a" * 501,
])
def test_unsafe_or_malformed_references_are_refused(text):
    with pytest.raises(InvalidReference):
        parse_reference(text)


def test_reference_properties():
    ref = parse_reference("alpine:3.19")
    assert (ref.registry, ref.api_host, ref.repository, ref.tag, ref.digest, ref.manifest_reference) == (
        "docker.io", "registry-1.docker.io", "library/alpine", "3.19", None, "3.19")
    pinned = ref.with_digest("sha256:" + "c" * 64)
    assert pinned.manifest_reference == "sha256:" + "c" * 64 and pinned.canonical.endswith("@sha256:" + "c" * 64)
    assert normalise_registry("registry-1.docker.io") == "docker.io"
    assert parse_host_list(" ghcr.io, docker.io ,,") == frozenset({"ghcr.io", "docker.io"})
    with pytest.raises(InvalidReference):
        parse_host_list("ghcr.io,127.0.0.1")


# ---------------------------------------------------------------- credentials

ORG_A = uuid.UUID("aaaaaaaa-0000-4000-8000-00000000000a")
ORG_B = uuid.UUID("bbbbbbbb-0000-4000-8000-00000000000b")


def _secret(base, org, ref, registry="ghcr.io", username="bot", password="s3cr3t-token", **extra):
    """Write <base>/<org>/<ref>.json (synthetic test material only, never a real credential)."""
    directory = base / str(org)
    directory.mkdir(exist_ok=True)
    body = {"username": username, "password": password, **extra}
    if registry is not None:
        body["registry"] = registry
    (directory / f"{ref}.json").write_text(json.dumps(body))


def _load(base, ref, org=ORG_A, registry="ghcr.io"):
    return load_credentials(None if base is None else str(base), ref, organization_id=org, registry=registry)


def test_credentials_come_only_from_regular_secret_files(tmp_path):
    _secret(tmp_path, ORG_A, "ghcr-acme")
    creds = _load(tmp_path, "ghcr-acme")
    assert (creds.username, creds.password) == ("bot", "s3cr3t-token")
    assert "s3cr3t" not in repr(creds) and "bot" not in repr(creds)
    assert credential_present(str(tmp_path), "ghcr-acme", organization_id=ORG_A)
    assert not credential_present(str(tmp_path), "other", organization_id=ORG_A)
    (tmp_path / str(ORG_A) / "bad.json").write_text("not json")
    _secret(tmp_path, ORG_A, "shape", username="a:b", password="x")
    for directory, ref, code in ((None, "ghcr-acme", "registry_secrets_not_configured"),
                                 ("relative/dir", "ghcr-acme", "registry_secrets_not_configured"),
                                 (tmp_path, "../ghcr-acme", "invalid_credential_ref"),
                                 (tmp_path, "Upper", "invalid_credential_ref"),
                                 (tmp_path, "missing", "credential_not_found"),
                                 (tmp_path, "bad", "credential_unreadable"),
                                 (tmp_path, "shape", "credential_unreadable")):
        with pytest.raises(CredentialUnavailable) as err:
            _load(directory, ref)
        assert err.value.code == code and "s3cr3t" not in str(err.value)


def test_a_symlinked_secret_is_refused(tmp_path):
    (tmp_path / str(ORG_A)).mkdir()
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"registry": "ghcr.io", "username": "u", "password": "p"}))
    try:
        os.symlink(target, tmp_path / str(ORG_A) / "link.json")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this host")
    with pytest.raises(CredentialUnavailable) as err:
        _load(tmp_path, "link")
    assert err.value.code == "credential_unreadable"


# ---------------------------------------------------------------- SEC-1 (2026-12-09): organisation- and host-bound

def test_sec1_each_organisation_resolves_only_its_own_secret(tmp_path):
    _secret(tmp_path, ORG_A, "ghcr-acme", password="token-of-a")
    _secret(tmp_path, ORG_B, "ghcr-beta", password="token-of-b")
    assert _load(tmp_path, "ghcr-acme", org=ORG_A).password == "token-of-a"        # own credential: allowed
    for org, ref in ((ORG_A, "ghcr-beta"), (ORG_B, "ghcr-acme")):                  # the other tenant's name: refused
        with pytest.raises(CredentialUnavailable) as err:
            _load(tmp_path, ref, org=org)
        assert err.value.code == "credential_not_found" and "token-of" not in str(err.value)
    assert not credential_present(str(tmp_path), "ghcr-beta", organization_id=ORG_A)


def test_sec1_the_same_name_in_two_organisations_never_crosses(tmp_path):
    _secret(tmp_path, ORG_A, "ghcr", password="token-of-a")
    _secret(tmp_path, ORG_B, "ghcr", password="token-of-b")
    assert _load(tmp_path, "ghcr", org=ORG_A).password == "token-of-a"
    assert _load(tmp_path, "ghcr", org=ORG_B).password == "token-of-b"


def test_sec1_a_flat_legacy_secret_outside_any_organisation_is_not_used(tmp_path):
    (tmp_path / "ghcr-acme.json").write_text(json.dumps({"registry": "ghcr.io", "username": "u", "password": "p"}))
    with pytest.raises(CredentialUnavailable) as err:
        _load(tmp_path, "ghcr-acme")
    assert err.value.code == "credential_not_found"


@pytest.mark.parametrize("org", [None, "", "..", "../bbbbbbbb-0000-4000-8000-00000000000b", "not-a-uuid",
                                 "bbbbbbbb-0000-4000-8000-00000000000b/../x"])
def test_sec1_the_organisation_must_be_a_uuid(tmp_path, org):
    _secret(tmp_path, ORG_B, "ghcr-acme")
    with pytest.raises(CredentialUnavailable) as err:
        _load(tmp_path, "ghcr-acme", org=org)
    assert err.value.code == "invalid_organization"


def test_sec1_a_secret_is_bound_to_its_registry_host(tmp_path):
    _secret(tmp_path, ORG_A, "ghcr-acme", registry="ghcr.io")
    with pytest.raises(CredentialUnavailable) as err:
        _load(tmp_path, "ghcr-acme", registry="docker.io")                         # correct secret, wrong host
    assert err.value.code == "credential_registry_mismatch"
    _secret(tmp_path, ORG_A, "hub", registry="index.docker.io")                     # Docker Hub aliases fold together
    assert _load(tmp_path, "hub", registry="docker.io").username == "bot"


@pytest.mark.parametrize("registry,code", [(None, "credential_registry_missing"), ("", "credential_unreadable"),
                                           (["ghcr.io"], "credential_unreadable"), ("ghcr.io:0", "credential_unreadable")])
def test_sec1_missing_or_malformed_registry_binding_is_refused(tmp_path, registry, code):
    _secret(tmp_path, ORG_A, "ghcr-acme", registry=registry)
    with pytest.raises(CredentialUnavailable) as err:
        _load(tmp_path, "ghcr-acme")
    assert err.value.code == code


def test_sec1_a_symlinked_organisation_directory_is_refused(tmp_path):
    _secret(tmp_path, ORG_B, "ghcr-acme")
    try:
        os.symlink(tmp_path / str(ORG_B), tmp_path / str(ORG_A), target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this host")
    with pytest.raises(CredentialUnavailable) as err:
        _load(tmp_path, "ghcr-acme", org=ORG_A)
    assert err.value.code == "credential_unreadable"


# ---------------------------------------------------------------- fake registry

def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class FakeRegistry:
    """Serves one image (optionally behind an index) the way a distribution registry does."""

    def __init__(self, *, host="ghcr.io", repo="org/app", tag="1.0", layers=None, index=True, auth=None,
                 realm="https://ghcr.io/token", manifest_type=OCI_MANIFEST, layer_type="application/vnd.oci.image.layer.v1.tar+gzip",
                 redirect_blobs_to=None):
        self.host, self.repo, self.tag, self.auth, self.realm = host, repo, tag, auth, realm
        self.redirect_blobs_to = redirect_blobs_to
        self.requests: list[httpx.Request] = []
        self.blobs: dict[str, bytes] = {}
        layers = layers if layers is not None else [gzip.compress(b"layer-one" * 1000), gzip.compress(b"layer-two")]
        self.config = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers"}}).encode()
        self.blobs[_digest(self.config)] = self.config
        descs = []
        for blob in layers:
            self.blobs[_digest(blob)] = blob
            descs.append({"mediaType": layer_type, "digest": _digest(blob), "size": len(blob)})
        config_type = ("application/vnd.oci.image.config.v1+json" if manifest_type == OCI_MANIFEST
                       else "application/vnd.docker.container.image.v1+json")
        self.manifest = json.dumps({"schemaVersion": 2, "mediaType": manifest_type, "config": {
            "mediaType": config_type, "digest": _digest(self.config), "size": len(self.config)}, "layers": descs}).encode()
        self.manifests = {_digest(self.manifest): (manifest_type, self.manifest)}
        top = self.manifest
        if index:
            self.index = json.dumps({"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": [
                {"mediaType": OCI_MANIFEST, "digest": "sha256:" + "f" * 64, "size": 10,
                 "platform": {"os": "unknown", "architecture": "unknown"}},
                {"mediaType": manifest_type, "digest": _digest(self.manifest), "size": len(self.manifest),
                 "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
            self.manifests[_digest(self.index)] = (OCI_INDEX, self.index)
            top = self.index
        self.top_digest = _digest(top)
        self.manifests[tag] = self.manifests[self.top_digest]
        self.header_digest_override: str | None = None
        self.token_requests: list[httpx.Request] = []

    def _authorized(self, request: httpx.Request) -> bool:
        if self.auth is None:
            return True
        header = request.headers.get("authorization", "")
        if self.auth == "bearer":
            return header == "Bearer tok-123"
        return header == "Basic " + base64.b64encode(b"bot:pw").decode()

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = request.url
        if self.redirect_blobs_to and url.host == self.redirect_blobs_to:
            digest = url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, content=self.blobs[digest])
        if url.host == httpx.URL(self.realm).host and url.path == httpx.URL(self.realm).path:
            self.token_requests.append(request)
            if request.headers.get("authorization") not in (None, "Basic " + base64.b64encode(b"bot:pw").decode()):
                return httpx.Response(401)
            return httpx.Response(200, json={"token": "tok-123"})
        assert url.host == self.host, url
        if not self._authorized(request):
            challenge = (f'Bearer realm="{self.realm}",service="{self.host}"' if self.auth == "bearer" else 'Basic realm="r"')
            return httpx.Response(401, headers={"www-authenticate": challenge})
        prefix = f"/v2/{self.repo}/"
        assert url.path.startswith(prefix), url.path
        kind, _, ref = url.path[len(prefix):].partition("/")
        if kind == "manifests":
            if ref not in self.manifests:
                return httpx.Response(404)
            media_type, body = self.manifests[ref]
            return httpx.Response(200, content=body, headers={
                "content-type": media_type, "docker-content-digest": self.header_digest_override or _digest(body)})
        if kind == "blobs":
            if self.redirect_blobs_to:
                return httpx.Response(307, headers={"location": f"https://{self.redirect_blobs_to}/blob/{ref}"})
            return httpx.Response(200, content=self.blobs[ref]) if ref in self.blobs else httpx.Response(404)
        return httpx.Response(400)


def _client(reg: FakeRegistry, *, aux=frozenset(), creds=None, limits=None, should_stop=None):
    return RegistryClient(registry_host=reg.host, auxiliary_hosts=frozenset(aux), proxy_url=None, credentials=creds,
                          limits=limits, transport=httpx.MockTransport(reg.handler), should_stop=should_stop)


def test_an_index_is_resolved_to_the_platform_manifest_and_written_as_a_verified_oci_layout(tmp_path):
    reg = FakeRegistry()
    pulled = _client(reg).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "layout")
    assert pulled.index_digest == reg.top_digest and pulled.reference.digest == reg.top_digest
    assert pulled.manifest_digest == _digest(reg.manifest) and pulled.layer_count == 2
    assert pulled.uncompressed_bytes == len(b"layer-one" * 1000) + len(b"layer-two")
    index = json.loads((tmp_path / "layout" / "index.json").read_text())
    assert index["manifests"][0]["digest"] == pulled.manifest_digest
    assert json.loads((tmp_path / "layout" / "oci-layout").read_text()) == {"imageLayoutVersion": "1.0.0"}
    for digest, blob in reg.blobs.items():
        assert (tmp_path / "layout" / "blobs" / "sha256" / digest[7:]).read_bytes() == blob
    assert not list((tmp_path / "layout").rglob("*.part"))
    assert all(r.url.scheme == "https" for r in reg.requests)


def test_a_pinned_digest_is_used_directly_and_must_match(tmp_path):
    reg = FakeRegistry(index=False, manifest_type=DOCKER_MANIFEST)
    pinned = parse_reference(f"ghcr.io/org/app@{reg.top_digest}")
    pulled = _client(reg).pull(pinned, tmp_path / "a")
    assert pulled.reference.digest == reg.top_digest and pulled.index_digest is None
    assert reg.requests[0].url.path.endswith(f"/manifests/{reg.top_digest}")          # never the tag
    # A registry answering a pinned digest with other bytes is refused.
    other = "sha256:" + "e" * 64
    reg.manifests[other] = reg.manifests[reg.top_digest]
    with pytest.raises(RegistryError) as err:
        _client(reg).pull(parse_reference(f"ghcr.io/org/app@{other}"), tmp_path / "b")
    assert err.value.code == "digest_mismatch"


def test_a_lying_docker_content_digest_header_is_refused(tmp_path):
    reg = FakeRegistry()
    reg.header_digest_override = "sha256:" + "0" * 64
    with pytest.raises(RegistryError) as err:
        _client(reg).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert err.value.code == "digest_mismatch"


def test_a_tampered_blob_is_refused_and_leaves_no_file(tmp_path):
    reg = FakeRegistry()
    victim = next(d for d, b in reg.blobs.items() if b != reg.config)
    reg.blobs[victim] = gzip.compress(b"tampered") + b"x" * 0
    with pytest.raises(RegistryError) as err:
        _client(reg).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert err.value.code == "digest_mismatch"
    assert not (tmp_path / "l" / "blobs" / "sha256" / victim[7:]).exists()


@pytest.mark.parametrize("limits,code", [
    (PullLimits(max_layers=1), "layer_limit_exceeded"),
    (PullLimits(max_compressed_bytes=10), "size_limit_exceeded"),
    (PullLimits(max_uncompressed_bytes=5000), "size_limit_exceeded"),
    (PullLimits(max_manifest_bytes=50), "size_limit_exceeded"),
])
def test_limits_are_enforced(tmp_path, limits, code):
    with pytest.raises(RegistryError) as err:
        _client(FakeRegistry(), limits=limits).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert err.value.code == code


def test_size_and_layer_limits_are_checked_before_any_layer_is_downloaded(tmp_path):
    reg = FakeRegistry()
    with pytest.raises(RegistryError):
        _client(reg, limits=PullLimits(max_compressed_bytes=10)).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert not any("/blobs/" in r.url.path for r in reg.requests)


def test_a_decompression_bomb_is_stopped_while_streaming(tmp_path):
    bomb = gzip.compress(b"\0" * (20 * 1024 * 1024))                       # ~20 KiB compressed, 20 MiB inflated
    reg = FakeRegistry(layers=[bomb])
    with pytest.raises(RegistryError) as err:
        _client(reg, limits=PullLimits(max_uncompressed_bytes=1024 * 1024)).pull(parse_reference("ghcr.io/org/app:1.0"),
                                                                                  tmp_path / "l")
    assert err.value.code == "size_limit_exceeded"


@pytest.mark.parametrize("layer_type,code", [("application/vnd.oci.image.layer.v1.tar+zstd", "unsupported_media_type"),
                                             ("application/vnd.docker.image.rootfs.foreign.diff.tar.gzip", "unsupported_media_type")])
def test_unsupported_layer_types_are_refused(tmp_path, layer_type, code):
    with pytest.raises(RegistryError) as err:
        _client(FakeRegistry(layer_type=layer_type)).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert err.value.code == code


def test_foreign_layers_with_urls_are_refused(tmp_path):
    reg = FakeRegistry(index=False)
    doc = json.loads(reg.manifest)
    doc["layers"][0]["urls"] = ["https://evil.example.com/layer"]
    body = json.dumps(doc).encode()
    reg.manifests["1.0"] = (OCI_MANIFEST, body)
    with pytest.raises(RegistryError) as err:
        _client(reg).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert err.value.code == "foreign_layer_refused"


def test_a_missing_platform_is_reported(tmp_path):
    with pytest.raises(RegistryError) as err:
        _client(FakeRegistry()).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l", platform="linux/arm64")
    assert err.value.code == "platform_not_found"


def test_unknown_images_and_platforms(tmp_path):
    with pytest.raises(RegistryError) as err:
        _client(FakeRegistry()).pull(parse_reference("ghcr.io/org/app:nope"), tmp_path / "l")
    assert err.value.code == "image_not_found"
    with pytest.raises(RegistryError) as err:
        _client(FakeRegistry()).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "m", platform="windows/amd64")
    assert err.value.code == "platform_not_supported"


def test_bearer_token_flow_sends_credentials_only_to_the_token_service_and_registry(tmp_path):
    from app.modules.container.credentials import RegistryCredentials
    reg = FakeRegistry(auth="bearer", realm="https://auth.example.net/token", redirect_blobs_to="cdn.example.net")
    creds = RegistryCredentials("bot", "pw")
    pulled = _client(reg, aux={"auth.example.net", "cdn.example.net"}, creds=creds).pull(
        parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert pulled.layer_count == 2
    (token_request,) = reg.token_requests
    assert token_request.url.params["scope"] == "repository:org/app:pull" and token_request.url.params["service"] == "ghcr.io"
    for request in reg.requests:
        auth = request.headers.get("authorization")
        if request.url.host == "cdn.example.net":
            assert auth is None                                   # never forwarded to a CDN
        elif request.url.host == "auth.example.net":
            assert auth == "Basic " + base64.b64encode(b"bot:pw").decode()


def test_anonymous_bearer_and_basic_without_credentials(tmp_path):
    reg = FakeRegistry(auth="bearer", realm="https://ghcr.io/token")
    reg._authorized = lambda request: request.headers.get("authorization") == "Bearer tok-123"
    assert _client(reg).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "a").layer_count == 2
    assert reg.token_requests[0].headers.get("authorization") is None
    with pytest.raises(RegistryError) as err:
        _client(FakeRegistry(auth="basic")).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "b")
    assert err.value.code == "authentication_required"


@pytest.mark.parametrize("realm,aux", [("https://evil.example.com/token", set()), ("http://ghcr.io/token", set()),
                                       ("https://user:pw@auth.example.net/token", {"auth.example.net"})])
def test_token_realms_outside_the_allowed_hosts_are_refused(tmp_path, realm, aux):
    reg = FakeRegistry(auth="bearer", realm=realm)
    with pytest.raises(RegistryError) as err:
        _client(reg, aux=aux).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert err.value.code == "destination_refused"
    assert reg.token_requests == []


def test_blob_redirects_to_unlisted_hosts_are_refused(tmp_path):
    reg = FakeRegistry(redirect_blobs_to="cdn.example.net")
    with pytest.raises(RegistryError) as err:
        _client(reg).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    assert err.value.code == "destination_refused"
    assert not any(r.url.host == "cdn.example.net" for r in reg.requests)


def test_no_proxy_means_no_pull_and_a_stop_request_is_honoured(tmp_path):
    with pytest.raises(RegistryError) as err:
        RegistryClient(registry_host="ghcr.io", auxiliary_hosts=frozenset(), proxy_url=None)
    assert err.value.code == "egress_proxy_not_configured"
    with pytest.raises(PullStopped):
        _client(FakeRegistry(), should_stop=lambda: True).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
    with pytest.raises(RegistryError) as err:
        _client(FakeRegistry(), limits=PullLimits(deadline_seconds=-1)).pull(parse_reference("ghcr.io/org/app:1.0"),
                                                                             tmp_path / "m")
    assert err.value.code == "pull_timeout"


# ---------------------------------------------------------------- syft-image adapter

SBOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [
    {"type": "library", "name": "libssl3", "version": "3.0.11-1~deb12u2",
     "purl": "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl"}]}).encode()


class FakeSyft:
    def __init__(self, *, version="1.57.2", sbom=SBOM, exit_code=0, timed_out=False):
        self.calls, self.version, self.sbom, self.exit_code, self.timed_out = [], version, sbom, exit_code, timed_out

    def run(self, executable, args, *, limits=None, extra_env=None, workdir_parent=None):
        self.calls.append({"executable": executable, "args": list(args), "env": dict(extra_env or {}),
                           "workdir_parent": workdir_parent, "timeout": limits.timeout_seconds if limits else None})
        if args == ["version"]:
            return ProcessResult(executable, 0, f"Application: syft\nVersion: {self.version}\n", "", False, False, False, 0.1)
        output = next(a for a in args if a.startswith("cyclonedx-json@1.6=")).split("=", 1)[1]
        layout = next(a for a in args if a.startswith("oci-dir:")).split(":", 1)[1]
        assert (Path(layout) / "index.json").is_file()            # Syft only ever sees the verified local layout
        if self.sbom is not None:
            Path(output).write_bytes(self.sbom)
        return ProcessResult(executable, None if self.timed_out else self.exit_code, "", "", False, False, self.timed_out, 1.0)


def _settings(tmp_path, **kw):
    base = dict(container_registry_allowlist="ghcr.io", container_registry_auxiliary_hosts="",
                container_registry_secrets_dir=None, container_scan_work_dir=str(tmp_path), container_scan_max_layers=16,
                container_scan_max_compressed_bytes=1024 * 1024, container_scan_max_uncompressed_bytes=4 * 1024 * 1024,
                container_scan_pull_timeout_seconds=60, container_scan_scanner_timeout_seconds=120,
                container_scan_max_sbom_bytes=1024 * 1024, scanner_egress_proxy_url=None, scanner_executables="",
                execution_grace_seconds=5,
                # P1-4: the adapter re-checks the feature flags at execution time; these tests describe an enabled scanner.
                feature_sbom_enabled=True, feature_sbom_vulnerabilities_enabled=True,
                feature_container_scanning_enabled=True)
    return SimpleNamespace(**(base | kw))


def _target(reference="ghcr.io/org/app:1.0", **attrs):
    return ScanTarget(asset_id=uuid.uuid4(), project_id=uuid.uuid4(), asset_type=AssetType.CONTAINER_IMAGE,
                      target=parse_reference(reference).canonical, attributes={"registry_auth": "anonymous",
                                                                               "registry_auth_ref": ""} | attrs)


def _adapter(tmp_path, reg=None, syft=None, **settings):
    reg = reg or FakeRegistry()
    syft = syft or FakeSyft()
    return SyftImageAdapter(syft, transport=httpx.MockTransport(reg.handler), settings=_settings(tmp_path, **settings)), syft, reg


def test_the_adapter_pulls_then_runs_syft_offline_and_returns_the_sbom(tmp_path):
    adapter, syft, reg = _adapter(tmp_path)
    result = adapter.run(uuid.uuid4(), _target(), {"platform": "linux/amd64", "max_duration_minutes": 10})
    assert result.status is ExecutionStatus.SUCCEEDED and result.findings == []
    image = result.container_image
    assert image.resolved_digest == reg.top_digest and image.manifest_digest == _digest(reg.manifest)
    assert image.sbom == SBOM and image.sbom_sha256 == hashlib.sha256(SBOM).hexdigest()
    assert "sbom" not in result.model_dump()["container_image"]                  # never serialised
    assert result.metadata["image_component_count"] == 1 and result.scanner_version == "1.57.2"
    version_call, scan_call = syft.calls
    assert version_call["args"] == ["version"]
    layout = scan_call["args"][1].split(":", 1)[1]
    assert scan_call["args"] == build_syft_arguments(layout, scan_call["args"][3].split("=", 1)[1], "ghcr.io/org/app",
                                                     image.manifest_digest)
    assert scan_call["args"][4:8] == ["--source-name", "ghcr.io/org/app", "--source-version", image.manifest_digest]
    assert scan_call["args"][3].startswith("cyclonedx-json@1.6=")                  # pinned spec (import supports <= 1.6)
    assert scan_call["env"] == {"SYFT_CHECK_FOR_APP_UPDATE": "false"}            # no proxy, no credentials
    assert Path(scan_call["workdir_parent"]).parent == tmp_path
    assert list(tmp_path.iterdir()) == []                                        # scratch removed


@pytest.mark.parametrize("change,status,needle", [
    ({"syft": FakeSyft(version="1.0.0")}, ExecutionStatus.UNSUPPORTED_VERSION, "1.57.2"),
    ({"syft": FakeSyft(exit_code=2)}, ExecutionStatus.EXECUTION_FAILED, "syft exited with code 2"),
    ({"syft": FakeSyft(timed_out=True)}, ExecutionStatus.TIMED_OUT, "time limit"),
    ({"syft": FakeSyft(sbom=None)}, ExecutionStatus.INVALID_OUTPUT, "no SBOM"),
    ({"syft": FakeSyft(sbom=b'{"bomFormat": "SPDX"}')}, ExecutionStatus.INVALID_OUTPUT, "not a CycloneDX"),
    ({"syft": FakeSyft(sbom=b'{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}')}, ExecutionStatus.INVALID_OUTPUT,
     "CycloneDX 1.7"),
    ({"syft": FakeSyft(sbom=b"x" * (1024 * 1024 + 1))}, ExecutionStatus.INVALID_OUTPUT, "limit"),
    ({"reg": FakeRegistry(layers=[gzip.compress(b"\0" * 5 * 1024 * 1024)])}, ExecutionStatus.EXECUTION_FAILED,
     "size_limit_exceeded"),
])
def test_adapter_failures_are_typed_results_and_the_scratch_is_removed(tmp_path, change, status, needle):
    adapter, _, _ = _adapter(tmp_path, reg=change.get("reg"), syft=change.get("syft"))
    result = adapter.run(uuid.uuid4(), _target(), {"platform": "linux/amd64"})
    assert result.status is status and result.container_image is None
    assert needle in result.error.detail
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("target,settings,needle", [
    (_target("docker.io/library/alpine:3.19"), {}, "not on the operator allowlist"),
    (_target(registry_auth="none"), {}, "not registered and enabled"),
    (_target(), {"container_registry_allowlist": ""}, "not on the operator allowlist"),
])
def test_registry_policy_is_checked_before_anything_runs(tmp_path, target, settings, needle):
    adapter, syft, reg = _adapter(tmp_path, **settings)
    result = adapter.run(uuid.uuid4(), target, {"platform": "linux/amd64"})
    assert result.status is ExecutionStatus.INVALID_CONFIGURATION
    assert needle in result.error.detail and syft.calls == [] and reg.requests == []


def test_without_proxy_the_adapter_is_unavailable(tmp_path):
    adapter = SyftImageAdapter(FakeSyft(), settings=_settings(tmp_path))
    result = adapter.run(uuid.uuid4(), _target(), {"platform": "linux/amd64"})
    assert "egress proxy" in result.error.detail


def test_secret_ref_registries_need_the_operator_secret(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    adapter, syft, reg = _adapter(work, reg=FakeRegistry(auth="basic"), container_registry_secrets_dir=str(tmp_path))
    target = _target(registry_auth="secret_ref", registry_auth_ref="ghcr-acme", registry_auth_org=str(ORG_A),
                     registry_auth_host="ghcr.io")
    missing = adapter.run(uuid.uuid4(), target, {"platform": "linux/amd64"})
    assert "credential_not_found" in missing.error.detail and reg.requests == []
    _secret(tmp_path, ORG_A, "ghcr-acme", password="pw")
    ok = adapter.run(uuid.uuid4(), target, {"platform": "linux/amd64"})
    assert ok.status is ExecutionStatus.SUCCEEDED
    assert all("pw" not in json.dumps(c) for c in syft.calls)                   # the secret never reaches Syft


def test_sec1_the_adapter_never_uses_another_organisations_or_another_hosts_secret(tmp_path, caplog):
    work = tmp_path / "work"
    work.mkdir()
    _secret(tmp_path, ORG_B, "ghcr-acme", password="pw-of-b")                      # exists, but belongs to B
    _secret(tmp_path, ORG_A, "hub-only", registry="docker.io", password="pw-hub")  # A's, but issued for Docker Hub
    adapter, syft, reg = _adapter(work, reg=FakeRegistry(auth="basic"), container_registry_secrets_dir=str(tmp_path))
    cases = [
        (dict(registry_auth_ref="ghcr-acme", registry_auth_org=str(ORG_A), registry_auth_host="ghcr.io"),
         "credential_not_found"),
        (dict(registry_auth_ref="hub-only", registry_auth_org=str(ORG_A), registry_auth_host="ghcr.io"),
         "credential_registry_mismatch"),
        (dict(registry_auth_ref="ghcr-acme", registry_auth_org=str(ORG_B), registry_auth_host="docker.io"),
         "credential_registry_mismatch"),                                          # record host != image registry
        (dict(registry_auth_ref="ghcr-acme"), "credential_registry_mismatch"),     # no trusted scope at all
    ]
    for attrs, code in cases:
        result = adapter.run(uuid.uuid4(), _target(registry_auth="secret_ref", **attrs), {"platform": "linux/amd64"})
        assert result.status is not ExecutionStatus.SUCCEEDED and code in result.error.detail
        assert "pw-of-b" not in result.error.detail and "pw-hub" not in result.error.detail
    assert reg.requests == [] and syft.calls == []                                  # nothing was sent anywhere
    assert "pw-of-b" not in caplog.text and "pw-hub" not in caplog.text


def test_sec1_the_worker_ignores_registry_auth_values_stored_on_the_asset():
    from app.workers import scan_worker
    assert set(scan_worker.REGISTRY_AUTH_ATTRIBUTES) == {"registry_auth", "registry_auth_ref", "registry_auth_org",
                                                         "registry_auth_host"}
    source = Path(scan_worker.__file__).read_text(encoding="utf-8")
    pop = source.index("for key in REGISTRY_AUTH_ATTRIBUTES")
    assert pop < source.index("attributes.update(registry_attributes)")           # stripped first, then server-set
    assert '"registry_auth_org": str(registry_record.organization_id)' in source


@pytest.mark.parametrize("config", [{"platform": "windows/amd64"}, {"max_duration_minutes": 61}, {"syft_flags": "-o x"},
                                    {"password": "x"}])
def test_the_profile_config_is_closed(tmp_path, config):
    adapter, syft, _ = _adapter(tmp_path)
    result = adapter.run(uuid.uuid4(), _target(), config)
    assert result.error is not None and syft.calls == []
