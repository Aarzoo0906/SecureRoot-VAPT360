"""infra/offline-refresh/rotate_zap_key.py: enforced health and verification (F1-F3).

Docker is never called: `run` is replaced by a fake, and .env / secret files
live in tmp_path. No real secret, container or database is touched.
"""
import importlib.util
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("rotate_zap_key", ROOT / "infra" / "offline-refresh" / "rotate_zap_key.py")
rzk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rzk)

OLD = "OLDcompromisedKEY0123456789abcdefOLDKEY0123456"          # 44 chars, like the real .env value
GOOD_PROBE = {"env_has_plain_key": False, "key_file_setting_ok": True, "file_key_is_new": True,
              "setting_key_is_new": True, "new_key_status": 200, "old_key_status": 401}


class FakeDocker:
    """Answers the exact commands the script issues; records them."""

    def __init__(self, secret_path, *, zap_health="healthy", worker_health="healthy", probe=None,
                 leak=None, active_jobs="0", label="1"):
        self.secret_path = secret_path
        self.zap_health, self.worker_health = zap_health, worker_health
        self.probe = dict(GOOD_PROBE, **(probe or {}))
        self.leak = leak or {}                  # {(container, "args"|"inspect"|"logs"): "old"|"new"}
        self.active_jobs, self.label = active_jobs, label
        self.calls, self.probe_stdin = [], None

    def _key(self, which):
        return OLD if which == "old" else self.secret_path.read_text()

    def _out(self, container, kind, base):
        which = self.leak.get((container, kind))
        return base + (f" {self._key(which)} " if which else "")

    def __call__(self, args, *, input_text=None, check=True, timeout=600):
        self.calls.append(list(args))
        ok = lambda out="", err="": SimpleNamespace(returncode=0, stdout=out, stderr=err)
        if args[:3] == ["docker", "image", "inspect"]:
            return ok(self.label + "\n")
        if args[:3] == ["docker", "exec", "vapt360-postgres"]:
            return ok(self.active_jobs + "\n")
        if args[:2] == ["docker", "compose"]:
            assert "--no-deps" in args and "--force-recreate" in args
            return ok()
        if args[:2] == ["docker", "inspect"] and "{{.State.Health.Status}}" in args:
            return ok({"vapt360-zap": self.zap_health, "vapt360-worker": self.worker_health}[args[-1]] + "\n")
        if args[:4] == ["docker", "exec", "-i", "vapt360-worker"]:
            self.probe_stdin = input_text
            return ok(json.dumps(self.probe) + "\n")
        if args[:2] == ["docker", "top"]:
            return ok(self._out(args[2], "args", "PID ARGS\nsh -c ...\n"))
        if args[:2] == ["docker", "inspect"]:
            return ok(self._out(args[2], "inspect", '[{"Config": {"Env": ["ZAP_API_KEY_FILE=/run/secrets/zap_api_key"]}}]'))
        if args[:2] == ["docker", "logs"]:
            return ok(self._out(args[2], "logs", "started\n"), "")
        raise AssertionError(f"unexpected command {args[:4]}")

    def compose_services(self):
        return [c[-1] for c in self.calls if c[:2] == ["docker", "compose"]]


@pytest.fixture
def env(tmp_path, monkeypatch):
    dotenv = tmp_path / ".env"
    dotenv.write_bytes(b"POSTGRES_USER=u\r\nZAP_API_KEY=" + OLD.encode() + b"\r\nMOBSF_API_KEY_x=keep\r\n")
    secret = tmp_path / "secrets" / "zap_api_key"
    mobsf = tmp_path / "secrets" / "mobsf_api_key"
    mobsf.parent.mkdir()
    mobsf.write_text("m" * 64)
    monkeypatch.setattr(rzk, "ENV", dotenv)
    monkeypatch.setattr(rzk, "SECRET", secret)
    monkeypatch.setenv("MOBSF_API_KEY_HOST_FILE", str(mobsf))
    clock = {"t": 0.0}
    monkeypatch.setattr(rzk.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(rzk.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s))
    return SimpleNamespace(dotenv=dotenv, secret=secret)


def _run(env, monkeypatch, capsys, **fake_kwargs):
    fake = FakeDocker(env.secret, **fake_kwargs)
    monkeypatch.setattr(rzk, "run", fake)
    code = rzk.main()
    out = capsys.readouterr()
    return code, fake, out.out + out.err


def _assert_no_key_leaked(env, text):
    assert OLD not in text
    if env.secret.exists():
        assert env.secret.read_text() not in text


def _assert_rotated_forward(env):
    """Failure or success: the compromised key is never written back."""
    new = env.secret.read_text()
    assert len(new) == 64 and new != OLD
    assert OLD.encode() not in env.dotenv.read_bytes()
    assert b"ZAP_API_KEY=" not in env.dotenv.read_bytes()
    assert b"POSTGRES_USER=u\r\n" in env.dotenv.read_bytes() and b"MOBSF_API_KEY_x=keep" in env.dotenv.read_bytes()


# --- success ------------------------------------------------------------------

def test_success_exits_zero_only_when_everything_passes(env, monkeypatch, capsys):
    code, fake, text = _run(env, monkeypatch, capsys)
    assert code == 0 and "VERDICT: PASS" in text
    assert fake.compose_services() == ["zap", "worker"]                 # only these, in this order
    assert fake.probe_stdin == f"{OLD} {env.secret.read_text()}"        # keys only via stdin ...
    assert all(OLD not in " ".join(c) and env.secret.read_text() not in " ".join(c) for c in fake.calls)  # ... never argv
    _assert_rotated_forward(env)
    _assert_no_key_leaked(env, text)


# --- F1: ZAP health ----------------------------------------------------------

@pytest.mark.parametrize("status", ["starting", "unhealthy", ""])
def test_zap_health_timeout_stops_before_worker_recreation(env, monkeypatch, capsys, status):
    code, fake, text = _run(env, monkeypatch, capsys, zap_health=status)
    assert code == 1 and "VERDICT: FAIL" in text and "ZAP did not become healthy" in text
    assert fake.compose_services() == ["zap"]                           # worker NOT recreated
    assert not any(c[:4] == ["docker", "exec", "-i", "vapt360-worker"] for c in fake.calls)
    _assert_rotated_forward(env)
    _assert_no_key_leaked(env, text)


def test_worker_health_timeout_fails(env, monkeypatch, capsys):
    code, fake, text = _run(env, monkeypatch, capsys, worker_health="starting")
    assert code == 1 and "worker did not become healthy" in text
    assert fake.compose_services() == ["zap", "worker"]
    _assert_rotated_forward(env)


def test_wait_healthy_respects_the_timeout(env, monkeypatch):
    calls = []
    monkeypatch.setattr(rzk, "run", lambda args, **kw: calls.append(1) or SimpleNamespace(returncode=0, stdout="starting\n", stderr=""))
    assert rzk.wait_healthy("vapt360-zap", 60) is False
    assert 10 <= len(calls) <= 14                                       # polled every 5 s for ~60 s


# --- F2: authentication and secret-file delivery ------------------------------

@pytest.mark.parametrize("status", [401, 403, 500, 0, None])
def test_new_key_authentication_failure_stops(env, monkeypatch, capsys, status):
    code, _, text = _run(env, monkeypatch, capsys, probe={"new_key_status": status})
    assert code == 1 and "new key was not accepted" in text
    _assert_rotated_forward(env)
    _assert_no_key_leaked(env, text)


@pytest.mark.parametrize("status", [200, None])
def test_old_key_still_accepted_stops(env, monkeypatch, capsys, status):
    code, _, text = _run(env, monkeypatch, capsys, probe={"old_key_status": status})
    assert code == 1 and "old key was not rejected" in text
    _assert_rotated_forward(env)


@pytest.mark.parametrize("field,bad,message", [
    ("setting_key_is_new", False, "configured ZAP key is not the new key"),
    ("file_key_is_new", False, "secret file does not hold the new key"),
    ("key_file_setting_ok", False, "ZAP_API_KEY_FILE is not"),
    ("env_has_plain_key", True, "still has a ZAP_API_KEY environment variable"),
    ("env_has_plain_key", None, "still has a ZAP_API_KEY environment variable"),
])
def test_worker_key_mismatch_or_env_delivery_stops(env, monkeypatch, capsys, field, bad, message):
    code, _, text = _run(env, monkeypatch, capsys, probe={field: bad})
    assert code == 1 and message in text
    _assert_rotated_forward(env)


def test_unreadable_probe_output_stops(env, monkeypatch, capsys):
    fake = FakeDocker(env.secret)
    def broken(args, **kw):
        if args[:4] == ["docker", "exec", "-i", "vapt360-worker"]:
            return SimpleNamespace(returncode=0, stdout="Traceback ...\n", stderr="")
        return fake(args, **kw)
    monkeypatch.setattr(rzk, "run", broken)
    assert rzk.main() == 1
    assert "no readable result" in capsys.readouterr().err


# --- F2/F3: leak counts --------------------------------------------------------

@pytest.mark.parametrize("container", ["vapt360-zap", "vapt360-worker"])
@pytest.mark.parametrize("kind", ["args", "inspect", "logs"])
@pytest.mark.parametrize("which", ["new", "old"])
def test_any_nonzero_leak_count_stops(env, monkeypatch, capsys, container, kind, which):
    code, _, text = _run(env, monkeypatch, capsys, leak={(container, kind): which})
    assert code == 1 and "verification failed" in text
    assert f"{container}: {which}_in_{kind} x1" in text                  # count reported ...
    _assert_no_key_leaked(env, text)                                     # ... never the value
    _assert_rotated_forward(env)


def test_process_listing_uses_a_pid_column(env, monkeypatch, capsys):
    # Docker refuses `docker top <c> -eo args` ("Couldn't find PID field"); seen live 2026-11-20.
    code, fake, _ = _run(env, monkeypatch, capsys)
    tops = [c for c in fake.calls if c[:2] == ["docker", "top"]]
    assert code == 0 and len(tops) == 2
    assert all(c[3:] == ["-eo", "pid,args"] for c in tops)


def test_old_key_log_exposure_is_detected(env, monkeypatch, capsys):
    code, _, text = _run(env, monkeypatch, capsys, leak={("vapt360-zap", "logs"): "old"})
    assert code == 1 and "vapt360-zap: old_in_logs x1" in text
    _assert_no_key_leaked(env, text)


def test_evaluate_requires_every_condition():
    clean = {c: {k: 0 for k in ("new_in_args", "new_in_inspect", "new_in_logs",
                                "old_in_args", "old_in_inspect", "old_in_logs")} for c in rzk.CONTAINERS}
    assert rzk.evaluate(dict(GOOD_PROBE), clean) == []
    assert rzk.evaluate({}, clean)                                       # unknown result never passes
    missing = dict(clean); missing.pop("vapt360-worker")
    assert "vapt360-worker: leak check missing" in rzk.evaluate(dict(GOOD_PROBE), missing)


# --- preflight refusals write nothing -----------------------------------------

@pytest.mark.parametrize("kwargs,message", [
    ({"active_jobs": "1"}, "queued/running"),
    ({"label": ""}, "lacks secret-file support"),
])
def test_preflight_refusal_changes_nothing(env, monkeypatch, capsys, kwargs, message):
    before = env.dotenv.read_bytes()
    code, fake, text = _run(env, monkeypatch, capsys, **kwargs)
    assert code == 1 and message in text and "refusing" in text
    assert not env.secret.exists() and env.dotenv.read_bytes() == before
    assert fake.compose_services() == []


def test_command_timeout_becomes_a_clean_failure_without_stdin(monkeypatch):
    def boom(*a, **kw):
        raise subprocess.TimeoutExpired(cmd=a[0], timeout=1)
    monkeypatch.setattr(rzk.subprocess, "run", boom)
    with pytest.raises(rzk.RotationFailed) as exc:
        rzk.run(["docker", "exec", "-i", "vapt360-worker", "python", "-c", "x"], input_text=f"{OLD} secret")
    assert "TimeoutExpired" in str(exc.value) and OLD not in str(exc.value)


def test_rerun_after_failure_rotates_forward_never_back(env, monkeypatch, capsys):
    code, _, _ = _run(env, monkeypatch, capsys, zap_health="unhealthy")
    first = env.secret.read_text()
    assert code == 1
    code, fake, _ = _run(env, monkeypatch, capsys)                       # rerun: old = the file's key
    second = env.secret.read_text()
    assert code == 0 and second not in (first, OLD)
    assert fake.probe_stdin == f"{first} {second}"
