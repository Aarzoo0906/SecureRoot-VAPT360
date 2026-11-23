"""Silent ZAP API key rotation + switch to file-based delivery (SecureRoot VAPT360).

Run ONLY after the Docker VM is healthy (new containers can start), from
D:\\SecureRoot-VAPT360 with the backend venv:

    backend\\venv\\Scripts\\python.exe -I infra\\offline-refresh\\rotate_zap_key.py

Never prints, logs or passes a key on a command line; keys move only through
files and the stdin of `docker exec`. Output: booleans, counts, status codes.

1. preflight: worker image has secret-file support (label); MobSF secret
   file present; no queued/running scan jobs; old key located
2. write a new 64-hex key to the secret file (no newline, replace atomically)
3. remove the now-unused ZAP_API_KEY line from .env (all other lines unchanged)
4. recreate ONLY zap (--no-deps --force-recreate); it MUST become healthy,
   otherwise stop (exit 1) and do NOT touch the worker
5. recreate ONLY worker (--no-deps --force-recreate); it MUST become healthy
6. verify from the worker, ALL enforced (exit 1 on any failure):
   - the worker's key comes from the secret file (no ZAP_API_KEY variable,
     ZAP_API_KEY_FILE=/run/secrets/zap_api_key, file == new key == setting)
   - new key -> HTTP 200; old key -> anything but 200
   - neither key appears in zap/worker process args, `docker inspect`, or logs
Exit 0 only when every check passes ("VERDICT: PASS").

On any failure after step 2 the new key stays in the secret file. The old
(compromised) key is NEVER written back: rerunning this script rotates forward
to another new key (it then treats the file's key as the "old" one).
"""
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(r"D:\SecureRoot-VAPT360")
ENV = ROOT / ".env"
SECRET = Path(os.environ.get("ZAP_API_KEY_HOST_FILE", r"D:\VAPT360-secrets\zap_api_key"))
COMPOSE = ["docker", "compose", "-p", "secureroot-vapt360"]
SECRET_IN_CONTAINER = "/run/secrets/zap_api_key"
ZAP_HEALTH_TIMEOUT = 420        # ZAP start_period 90 s + several 30 s health intervals
WORKER_HEALTH_TIMEOUT = 300     # worker start_period 60 s + 30 s interval
CONTAINERS = ("vapt360-zap", "vapt360-worker")
NO_FORWARD_HINT = ("the new key stays in the secret file; the old key is NOT restored. "
                   "Fix the cause, then rerun this script to rotate forward.")


class RotationFailed(Exception):
    """A check failed. The message never contains a key."""


def run(args, *, input_text=None, check=True, timeout=600):
    try:
        r = subprocess.run(args, cwd=ROOT, input=input_text, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as exc:
        # Only the first arguments are named (never stdin, which may carry keys).
        raise RotationFailed(f"command did not complete ({type(exc).__name__}): {' '.join(args[:7])} ...") from None
    if check and r.returncode != 0:
        raise RotationFailed(f"command failed ({r.returncode}): {' '.join(args[:7])} ...")
    return r


def wait_healthy(container, limit=360):
    """True once Docker reports `healthy`; False after `limit` seconds."""
    deadline = time.monotonic() + limit
    while True:
        r = run(["docker", "inspect", "-f", "{{.State.Health.Status}}", container], check=False)
        if r.returncode == 0 and r.stdout.strip() == "healthy":
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(5)


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(exist_ok=True)
    tmp = path.with_name(path.name + ".rotating")
    tmp.write_bytes(data)
    os.replace(tmp, path)


# Runs inside the worker. Both keys arrive on stdin; prints ONE JSON line of
# booleans and status codes, never a key.
PROBE = (
    "import json, os, sys, httpx\n"
    "from app.core.config import get_settings\n"
    "old, new = sys.stdin.read().split()\n"
    "s = get_settings()\n"
    f"path = {SECRET_IN_CONTAINER!r}\n"
    "try:\n"
    "    file_key = open(path, encoding='ascii').read().strip()\n"
    "except OSError:\n"
    "    file_key = None\n"
    "def code(k):\n"
    "    try:\n"
    "        return httpx.get(s.zap_api_url + '/JSON/core/view/version/', headers={'X-ZAP-API-Key': k}, timeout=10).status_code\n"
    "    except Exception:\n"
    "        return 0\n"
    "print(json.dumps({\n"
    "    'env_has_plain_key': 'ZAP_API_KEY' in os.environ,\n"
    "    'key_file_setting_ok': s.zap_api_key_file == path,\n"
    "    'file_key_is_new': file_key == new,\n"
    "    'setting_key_is_new': s.zap_api_key == new,\n"
    "    'new_key_status': code(new),\n"
    "    'old_key_status': code(old),\n"
    "}))\n"
)


def probe(old: str, new: str) -> dict:
    out = run(["docker", "exec", "-i", "vapt360-worker", "python", "-c", PROBE],
              input_text=f"{old} {new}").stdout.strip().splitlines()
    try:
        result = json.loads(out[-1]) if out else None
    except ValueError:
        result = None
    if not isinstance(result, dict):
        raise RotationFailed("verification probe returned no readable result")
    return result


def leak_counts(container: str, old: str, new: str) -> dict:
    # `docker top` needs a PID column in custom ps output ("-eo args" alone is
    # refused by the daemon: "Couldn't find PID field in ps output").
    args = run(["docker", "top", container, "-eo", "pid,args"]).stdout
    cfg = run(["docker", "inspect", container]).stdout
    logs_r = run(["docker", "logs", container])
    logs = logs_r.stdout + logs_r.stderr
    return {
        "new_in_args": args.count(new), "new_in_inspect": cfg.count(new), "new_in_logs": logs.count(new),
        "old_in_args": args.count(old), "old_in_inspect": cfg.count(old), "old_in_logs": logs.count(old),
    }


def evaluate(result: dict, leaks: dict) -> list[str]:
    """Every required condition; returns the failed ones (no key values)."""
    problems = []
    if result.get("env_has_plain_key") is not False:
        problems.append("worker still has a ZAP_API_KEY environment variable (or it is unknown)")
    if result.get("key_file_setting_ok") is not True:
        problems.append(f"worker ZAP_API_KEY_FILE is not {SECRET_IN_CONTAINER}")
    if result.get("file_key_is_new") is not True:
        problems.append("worker's secret file does not hold the new key")
    if result.get("setting_key_is_new") is not True:
        problems.append("worker's configured ZAP key is not the new key")
    if result.get("new_key_status") != 200:
        problems.append(f"new key was not accepted by ZAP (HTTP {result.get('new_key_status')})")
    if result.get("old_key_status") in (200, None):
        problems.append(f"old key was not rejected by ZAP (HTTP {result.get('old_key_status')})")
    for container in CONTAINERS:
        counts = leaks.get(container)
        if not counts:
            problems.append(f"{container}: leak check missing")
            continue
        for kind, n in sorted(counts.items()):
            if n != 0:
                problems.append(f"{container}: {kind} x{n}")
    return problems


def preflight():
    raw = ENV.read_bytes()
    nl = b"\r\n" if b"\r\n" in raw else b"\n"
    lines = raw.split(nl)
    old_lines = [l for l in lines if l.startswith(b"ZAP_API_KEY=")]
    old = old_lines[0].split(b"=", 1)[1].strip().decode("ascii") if old_lines else ""
    if not old and SECRET.exists():
        old = SECRET.read_text(encoding="ascii").strip()
    if not old:
        raise RotationFailed("preflight: no current ZAP key found (.env or secret file); refusing")
    # The worker this script recreates must read keys from the secret files.
    # Older images only read ZAP_API_KEY / MOBSF_API_KEY from the environment,
    # which docker-compose.yml no longer sets: they would lose ZAP and MobSF.
    label = run(["docker", "image", "inspect", "-f",
                 '{{index .Config.Labels "org.secureroot.vapt360.keyfile-support"}}',
                 "secureroot-vapt360-worker:latest"], check=False).stdout.strip()
    if label != "1":
        raise RotationFailed("preflight: secureroot-vapt360-worker:latest lacks secret-file support "
                             "(label org.secureroot.vapt360.keyfile-support); rebuild and verify the worker first; refusing")
    mobsf_secret = Path(os.environ.get("MOBSF_API_KEY_HOST_FILE", r"D:\VAPT360-secrets\mobsf_api_key"))
    if not mobsf_secret.is_file() or mobsf_secret.stat().st_size == 0:
        raise RotationFailed("preflight: the MobSF secret file is missing or empty; refusing")
    active = run(["docker", "exec", "vapt360-postgres", "sh", "-c",
                  'psql -U "$POSTGRES_USER" -d vapt360 -Atc "select count(*) from scan_jobs where status in (\'queued\',\'running\')"']).stdout.strip()
    if active != "0":
        raise RotationFailed(f"preflight: {active!r} queued/running scan job(s); refusing")
    print("preflight: ok (no active jobs, old key located)")
    return old, lines, nl


def rotate() -> None:
    old, lines, nl = preflight()

    new = secrets.token_hex(32)
    if new == old or len(new) != 64:
        raise RotationFailed("generated key rejected")
    atomic_write(SECRET, new.encode("ascii"))
    kept = [l for l in lines if not l.startswith(b"ZAP_API_KEY=")]
    if len(kept) != len(lines):
        atomic_write(ENV, nl.join(kept))
    print(f"secret file written ({SECRET.stat().st_size} bytes); .env ZAP_API_KEY lines removed: {len(lines) - len(kept)}")

    # From here on, any failure leaves the NEW key in place (fail forward).
    try:
        run(COMPOSE + ["--profile", "zap", "up", "-d", "--no-deps", "--force-recreate", "zap"])
        zap_ok = wait_healthy("vapt360-zap", ZAP_HEALTH_TIMEOUT)
        print("zap recreated; healthy:", zap_ok)
        if not zap_ok:
            raise RotationFailed(f"ZAP did not become healthy within {ZAP_HEALTH_TIMEOUT}s; worker NOT recreated")
        run(COMPOSE + ["--profile", "worker", "up", "-d", "--no-deps", "--force-recreate", "worker"])
        worker_ok = wait_healthy("vapt360-worker", WORKER_HEALTH_TIMEOUT)
        print("worker recreated; healthy:", worker_ok)
        if not worker_ok:
            raise RotationFailed(f"worker did not become healthy within {WORKER_HEALTH_TIMEOUT}s")

        result = probe(old, new)
        print("worker key from secret file:",
              result.get("env_has_plain_key") is False and result.get("key_file_setting_ok") is True
              and result.get("file_key_is_new") is True and result.get("setting_key_is_new") is True)
        print("new key ->", result.get("new_key_status"), "; old key ->", result.get("old_key_status"))
        leaks = {name: leak_counts(name, old, new) for name in CONTAINERS}
        for name, counts in leaks.items():
            print(f"{name}: " + ", ".join(f"{k} x{v}" for k, v in counts.items()))
        problems = evaluate(result, leaks)
        if problems:
            raise RotationFailed("verification failed: " + "; ".join(problems))
    except RotationFailed as exc:
        raise RotationFailed(f"{exc}. {NO_FORWARD_HINT}") from None
    finally:
        del old, new


def main() -> int:
    try:
        rotate()
    except RotationFailed as exc:
        print(f"VERDICT: FAIL - {exc}", file=sys.stderr)
        return 1
    print("VERDICT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
