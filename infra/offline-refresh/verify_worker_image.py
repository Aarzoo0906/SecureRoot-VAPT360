"""Static verification of a worker image (SecureRoot VAPT360). Runs NO container.

    backend\\venv\\Scripts\\python.exe -I infra\\offline-refresh\\verify_worker_image.py [image]

Default image: secureroot-vapt360-worker:latest. Uses `docker image save` (a
read-only export) and reads the layers in-process:

1. every file under backend/app in this repository exists in the image at
   /srv/vapt360/app with the SAME SHA-256 (so the image runs exactly this
   source, including secret-file support, address validation, Nmap pinning
   and the Phase 1 adapters); extra or missing files are reported;
2. key markers are present in the image's copies: *_KEY_FILE settings,
   validate_resolved_target, the Greenbone import, the K9/K11 fixes
   (cloud adapters were removed on 2026-11-23);
3. the image label org.secureroot.vapt360.keyfile-support=1 is set
   (rotate_zap_key.py refuses images without it);
4. the image's configured environment holds no secret-looking values;
5. the user is `vapt`.

Prints counts, names and booleans only; never file contents.
Exit 0 only if every check passes.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
APP_SRC = ROOT / "backend" / "app"
IMAGE_APP = PurePosixPath("srv/vapt360/app")
LABEL = "org.secureroot.vapt360.keyfile-support"
SECRET_MARKERS = ("KEY=", "SECRET", "PASSWORD", "TOKEN", "CREDENTIAL")
# Public values set by the official python:3.12-slim base (Python 3.12.16), pinned
# EXACTLY. They are not secrets, so they skip the marker rule above, but any other
# value for these names is refused. Verified 2026-11-20 against:
#   GPG_KEY: docker-library/python 3.12/slim-trixie/Dockerfile and python.org's
#     OpenPGP page (Thomas Wouters, 3.12.x release signer, key ID A821E680E5FA6305);
#   PYTHON_SHA256: docker-library/python versions.json (3.12.16) and the SHA-256
#     of Python-3.12.16.tar.xz downloaded from python.org.
# A new Python base changes these values: re-verify them before updating the pins.
PINNED_PUBLIC_ENV = {
    "GPG_KEY": "7169605F62C751356D054A26A821E680E5FA6305",
    "PYTHON_SHA256": "b5796915dc45ff745cfb4e990a7e7c93d6f546328a102ce31448d69ebc37575c",
}
MARKERS = {
    "core/config.py": ["zap_api_key_file", "mobsf_api_key_file", "hide_input_in_errors"],
    "services/scope_service.py": ["def validate_resolved_target"],
    "scanners/network/nmap.py": ["pinned_addresses"],
    "scanners/imports/greenbone.py": ["def decode_strict_utf8"],
    # K11 (2026-11-20) and K9 (2026-11-20): the source fixes the rebuilt image must carry.
    "scanners/mobile/mobsf_report.py": ["scanner_severity=label[:32]"],
    "services/asset_service.py": ['"asset.updated"'],
    "workers/execution.py": ["def validate_extra_env"],
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def repo_files() -> dict[str, str]:
    out = {}
    for path in APP_SRC.rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        out[path.relative_to(APP_SRC).as_posix()] = sha256(path.read_bytes())
    return out


def _open_layer(save: tarfile.TarFile, name: str) -> tarfile.TarFile:
    data = save.extractfile(name).read()
    return tarfile.open(fileobj=io.BytesIO(data), mode="r:*")


def _whiteout(files: dict[str, bytes], target: PurePosixPath, prefix: PurePosixPath) -> None:
    """Apply a deletion of `target` (file or directory) to the collected files."""
    if target == prefix or target in prefix.parents:
        files.clear()
    elif prefix in target.parents:
        rel = target.relative_to(prefix).as_posix()
        for key in [k for k in files if k == rel or k.startswith(rel + "/")]:
            files.pop(key)


def image_files(save_tar: Path, prefix: PurePosixPath = IMAGE_APP) -> tuple[dict[str, bytes], dict]:
    """(files under `prefix` as relative-path -> content, image config) from a
    `docker image save` archive. Layers are applied in order; within a layer,
    its whiteouts (`.wh.<name>`, opaque `.wh..wh..opq`) first remove content of
    LOWER layers, then the layer's own regular files are added."""
    files: dict[str, bytes] = {}
    with tarfile.open(save_tar, mode="r") as save:
        manifest = json.loads(save.extractfile("manifest.json").read())[0]
        config = json.loads(save.extractfile(manifest["Config"]).read())
        for layer_name in manifest["Layers"]:
            with _open_layer(save, layer_name) as layer:
                members = layer.getmembers()
                for member in members:                       # pass 1: whiteouts
                    path = PurePosixPath(member.name.lstrip("./"))
                    if path.name == ".wh..wh..opq":
                        _whiteout(files, path.parent, prefix)
                    elif path.name.startswith(".wh."):
                        _whiteout(files, path.parent / path.name[4:], prefix)
                for member in members:                       # pass 2: this layer's files
                    path = PurePosixPath(member.name.lstrip("./"))
                    if member.isfile() and prefix in path.parents and not path.name.startswith(".wh."):
                        files[path.relative_to(prefix).as_posix()] = layer.extractfile(member).read()
    return files, config


def verify(image_files_map: dict[str, bytes], config: dict, repo: dict[str, str]) -> list[str]:
    problems: list[str] = []
    in_image = {k: sha256(v) for k, v in image_files_map.items() if k.endswith(".py") and "__pycache__" not in k}
    missing = sorted(set(repo) - set(in_image))
    extra = sorted(set(in_image) - set(repo))
    differ = sorted(k for k in set(repo) & set(in_image) if repo[k] != in_image[k])
    print(f"source files: repo={len(repo)} image={len(in_image)} identical={len(set(repo) & set(in_image)) - len(differ)} "
          f"differ={len(differ)} missing={len(missing)} extra={len(extra)}")
    for label, items in (("differ", differ), ("missing in image", missing), ("extra in image", extra)):
        if items:
            problems.append(f"{label}: {', '.join(items[:10])}{' ...' if len(items) > 10 else ''}")
    for rel, needles in MARKERS.items():
        text = image_files_map.get(rel, b"").decode("utf-8", "replace")
        ok = all(n in text for n in needles)
        print(f"marker {rel}: {'present' if ok else 'MISSING'}")
        if not ok:
            problems.append(f"marker missing in {rel}")
    cfg = config.get("config") or config.get("Config") or {}
    labels = cfg.get("Labels") or {}
    print(f"label {LABEL}: {labels.get(LABEL)!r}")
    if labels.get(LABEL) != "1":
        problems.append(f"label {LABEL}=1 is not set")
    env = cfg.get("Env") or []
    suspicious, unexpected_pins = [], []
    for entry in env:
        name, _, value = entry.partition("=")
        if name in PINNED_PUBLIC_ENV:
            if value != PINNED_PUBLIC_ENV[name]:
                unexpected_pins.append(name)        # name only: never print the value
            continue
        if any(m in entry.upper() for m in SECRET_MARKERS) and not name.upper().endswith("_FILE"):
            suspicious.append(name)
    print(f"image environment: {len(env)} variables, secret-looking: {len(suspicious)}, "
          f"unexpected pinned values: {len(unexpected_pins)}")
    if suspicious:
        problems.append(f"secret-looking environment variables in image config: {suspicious}")
    if unexpected_pins:
        problems.append(f"pinned public variables with an unexpected value: {unexpected_pins}")
    user = cfg.get("User") or ""
    print(f"image user: {user!r}")
    if user != "vapt":
        problems.append("image user is not 'vapt'")
    return problems


def main() -> int:
    image = sys.argv[1] if len(sys.argv) > 1 else "secureroot-vapt360-worker:latest"
    with tempfile.TemporaryDirectory(prefix="vapt360-imgverify-") as tmp:
        archive = Path(tmp) / "image.tar"
        r = subprocess.run(["docker", "image", "save", "-o", str(archive), image], capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            print(f"docker image save failed ({r.returncode})")
            return 2
        image_id = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", image], capture_output=True, text=True).stdout.strip()
        print(f"image: {image} id={image_id[7:19]} archive={os.path.getsize(archive)} bytes")
        files, config = image_files(archive)
    problems = verify(files, config, repo_files())
    print("VERDICT:", "PASS" if not problems else "FAIL")
    for p in problems:
        print("  -", p)
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
