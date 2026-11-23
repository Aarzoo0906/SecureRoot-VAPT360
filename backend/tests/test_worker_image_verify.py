"""infra/offline-refresh/verify_worker_image.py and the rotation preflight.
Synthetic `docker image save` archives only; Docker is not used."""
import hashlib
import importlib.util
import io
import json
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("verify_worker_image", ROOT / "infra" / "offline-refresh" / "verify_worker_image.py")
vwi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vwi)


def _layer(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _save(tmp_path, layers, labels=None, env=None, user="vapt"):
    config = {"config": {"Labels": labels or {}, "Env": env or ["PATH=/usr/bin"], "User": user}}
    archive = tmp_path / "image.tar"
    with tarfile.open(archive, "w") as t:
        def add(name, data):
            info = tarfile.TarInfo(name); info.size = len(data); t.addfile(info, io.BytesIO(data))
        names = []
        for i, layer in enumerate(layers):
            names.append(f"blobs/sha256/layer{i}")
            add(names[-1], _layer(layer))
        add("blobs/sha256/config", json.dumps(config).encode())
        add("manifest.json", json.dumps([{"Config": "blobs/sha256/config", "Layers": names}]).encode())
    return archive


def test_rm_rf_then_copy_keeps_only_the_new_files(tmp_path):
    archive = _save(tmp_path, [
        {"srv/vapt360/app/old.py": b"old", "srv/vapt360/app/core/config.py": b"stale", "usr/bin/nmap": b"x"},
        {"srv/vapt360/.wh.app": b""},                                   # RUN rm -rf /srv/vapt360/app
        {"srv/vapt360/app/core/config.py": b"fresh", "srv/vapt360/app/main.py": b"m"},   # COPY app ./app
    ])
    files, _ = vwi.image_files(archive)
    assert files == {"core/config.py": b"fresh", "main.py": b"m"}


def test_file_whiteout_and_opaque_directory(tmp_path):
    archive = _save(tmp_path, [
        {"srv/vapt360/app/a.py": b"a", "srv/vapt360/app/sub/b.py": b"b", "srv/vapt360/app/sub/c.py": b"c"},
        {"srv/vapt360/app/.wh.a.py": b"", "srv/vapt360/app/sub/.wh..wh..opq": b"", "srv/vapt360/app/sub/d.py": b"d"},
    ])
    files, _ = vwi.image_files(archive)
    assert files == {"sub/d.py": b"d"}


def test_verify_detects_differences_markers_label_env_and_user():
    repo = {"main.py": hashlib.sha256(b"m").hexdigest(), "gone.py": hashlib.sha256(b"g").hexdigest()}
    image = {"main.py": b"CHANGED", "extra.py": b"e"}
    problems = vwi.verify(image, {"config": {"Labels": {}, "Env": ["ZAP_API_KEY=abc", "ZAP_API_KEY_FILE=/run/secrets/x"],
                                             "User": "root"}}, repo)
    text = " | ".join(problems)
    assert "differ: main.py" in text and "missing in image: gone.py" in text and "extra in image: extra.py" in text
    assert "label" in text and "ZAP_API_KEY" in text and "'vapt'" in text
    assert "ZAP_API_KEY_FILE" not in text.split("secret-looking")[1]     # *_FILE paths are fine


def test_verify_passes_for_an_exact_image():
    repo = vwi.repo_files()
    image = {rel: (vwi.APP_SRC / rel).read_bytes() for rel in repo}
    cfg = {"config": {"Labels": {vwi.LABEL: "1"}, "Env": ["PATH=/usr/local/bin"], "User": "vapt"}}
    assert vwi.verify(image, cfg, repo) == []


# --- Env secret rule: exact pins for the official python:3.12-slim public values ---

OFFICIAL_GPG_KEY = "7169605F62C751356D054A26A821E680E5FA6305"
OFFICIAL_PYTHON_SHA256 = "b5796915dc45ff745cfb4e990a7e7c93d6f546328a102ce31448d69ebc37575c"


def _env_problems(env):
    """verify() on an otherwise exact image, so only the Env rule can fail."""
    repo = vwi.repo_files()
    image = {rel: (vwi.APP_SRC / rel).read_bytes() for rel in repo}
    return vwi.verify(image, {"config": {"Labels": {vwi.LABEL: "1"}, "Env": env, "User": "vapt"}}, repo)


def test_pins_are_the_verified_official_values():
    assert vwi.PINNED_PUBLIC_ENV == {"GPG_KEY": OFFICIAL_GPG_KEY, "PYTHON_SHA256": OFFICIAL_PYTHON_SHA256}


def test_exact_official_base_image_env_passes():
    env = ["PATH=/usr/local/bin:/usr/bin", "LANG=C.UTF-8", f"GPG_KEY={OFFICIAL_GPG_KEY}",
           "PYTHON_VERSION=3.12.16", f"PYTHON_SHA256={OFFICIAL_PYTHON_SHA256}",
           "PYTHONDONTWRITEBYTECODE=1", "PYTHONUNBUFFERED=1", "PIP_NO_CACHE_DIR=1"]
    assert _env_problems(env) == []


def test_exact_gpg_key_alone_is_accepted():
    assert _env_problems(["PATH=/usr/bin", f"GPG_KEY={OFFICIAL_GPG_KEY}"]) == []


def test_exact_python_sha256_alone_is_accepted():
    assert _env_problems(["PATH=/usr/bin", f"PYTHON_SHA256={OFFICIAL_PYTHON_SHA256}"]) == []


def test_unexpected_gpg_key_value_is_rejected_without_printing_it():
    for bad in ("0" * 40, OFFICIAL_GPG_KEY.lower(), OFFICIAL_GPG_KEY + " ", "", "my-private-signing-key"):
        problems = _env_problems(["PATH=/usr/bin", f"GPG_KEY={bad}"])
        text = " | ".join(problems)
        assert "unexpected value" in text and "GPG_KEY" in text, bad
        if bad:
            assert bad.strip() not in text                              # value never echoed


def test_unexpected_python_sha256_value_is_rejected():
    for bad in ("f" * 64, OFFICIAL_PYTHON_SHA256.upper(), OFFICIAL_PYTHON_SHA256[:-1], ""):
        text = " | ".join(_env_problems(["PATH=/usr/bin", f"PYTHON_SHA256={bad}"]))
        assert "unexpected value" in text and "PYTHON_SHA256" in text, bad


def test_pin_is_exact_name_only():
    # A look-alike name gets no exemption, even with the official value (the
    # unchanged marker rule still applies to it).
    for name in ("gpg_key", "Gpg_Key", "X_GPG_KEY", "PYTHON_GPG_KEY"):
        text = " | ".join(_env_problems(["PATH=/usr/bin", f"{name}={OFFICIAL_GPG_KEY}"]))
        assert "secret-looking" in text and name in text, name


def test_real_secrets_are_still_detected_next_to_the_pinned_values():
    secrets = {"ZAP_API_KEY": "zapSecretValue1", "MOBSF_API_KEY": "mobsfSecretValue2",
               "AWS_SECRET_ACCESS_KEY": "awsSecretValue3", "DB_PASSWORD": "dbSecretValue4",
               "GITHUB_TOKEN": "ghSecretValue5", "SOME_CREDENTIAL": "credSecretValue6", "API_KEY": "apiSecretValue7"}
    env = ["PATH=/usr/bin", f"GPG_KEY={OFFICIAL_GPG_KEY}", f"PYTHON_SHA256={OFFICIAL_PYTHON_SHA256}",
           *(f"{k}={v}" for k, v in secrets.items())]
    text = " | ".join(_env_problems(env))
    for name, value in secrets.items():
        assert f"'{name}'" in text, name                 # every secret-looking name is reported ...
        assert value not in text, name                   # ... by name only, never its value
    assert "GPG_KEY" not in text and "PYTHON_SHA256" not in text


def test_secret_file_paths_remain_allowed():
    env = ["ZAP_API_KEY_FILE=/run/secrets/zap_api_key", "MOBSF_API_KEY_FILE=/run/secrets/mobsf_api_key"]
    assert _env_problems(env) == []


def test_both_worker_dockerfiles_carry_the_label_and_rotation_checks_it():
    for f in (ROOT / "backend" / "Dockerfile.worker", ROOT / "infra" / "offline-refresh" / "Dockerfile.worker"):
        assert f'LABEL {vwi.LABEL}="1"' in f.read_text()
    rotate = (ROOT / "infra" / "offline-refresh" / "rotate_zap_key.py").read_text()
    assert vwi.LABEL in rotate and "refusing" in rotate
    # the label check comes before anything is written or recreated
    assert rotate.index(vwi.LABEL) < rotate.index("atomic_write(SECRET") < rotate.index('"--force-recreate", "zap"')
