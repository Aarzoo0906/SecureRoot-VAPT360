"""Safe process execution for future scanner adapters.

What is enforced here, in Python
--------------------------------
* The executable is looked up by *name* in a server-controlled allowlist
  (`SCANNER_EXECUTABLES` in settings). Paths are never accepted from callers.
* Arguments are a list of validated string tokens; `shell=False` always, no
  string interpolation, no NUL/newline/shell metacharacters.
* Wall-clock timeout: terminate, wait the grace period, then kill.
* stdout and stderr are read in bounded chunks; past the limit the rest is
  drained and discarded and the result is flagged truncated.
* Captured text is passed through secret redaction before it is returned.
* A minimal environment (PATH, LANG, HOME to a scratch dir) is used; the
  parent's environment is never inherited.
* stdin is /dev/null; the working directory is a private temporary
  directory removed afterwards.

What is NOT enforced here
-------------------------
Memory, CPU, filesystem and network isolation. Those are container /
operating-system controls (see docker-compose worker service and README).
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from app.workers.cancellation import current_token
from app.workers.redaction import redact_text

# How often a running child is checked for cancellation (worker shutdown).
_CANCEL_POLL_SECONDS = 0.5

if os.name == "nt":  # pragma: no cover - platform specific
    _POPEN_GROUP = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
else:
    _POPEN_GROUP = {"start_new_session": True}  # own session + process group


def _kill_tree(proc: subprocess.Popen, grace_seconds: float) -> None:
    """Day 28 fix: stop the scanner AND everything it started. Terminating
    only the direct child left grandchildren running past the job's window.
    POSIX: signal the process group (TERM, grace, KILL). Windows (dev hosts):
    `taskkill /T /F` by absolute path, no shell."""
    if os.name == "nt":  # pragma: no cover - exercised on Windows dev hosts
        taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "taskkill.exe"
        try:
            subprocess.run([str(taskkill), "/T", "/F", "/PID", str(proc.pid)], shell=False,  # noqa: S603
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=max(5.0, grace_seconds), check=False)
        except (OSError, subprocess.SubprocessError):
            pass
        if proc.poll() is None:
            proc.kill()
        return
    import signal
    for sig, wait in ((signal.SIGTERM, grace_seconds), (signal.SIGKILL, None)):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        if wait is not None:
            try:
                proc.wait(timeout=wait)
            except subprocess.TimeoutExpired:
                continue
            # The leader exited; anything left in its group is still killed.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            return


def _reap_group(proc: subprocess.Popen) -> None:
    """After a normal exit, kill anything the scanner left behind in its
    process group (POSIX). Best effort; nothing to do when the group is gone."""
    if os.name == "nt":  # pragma: no cover
        return
    import signal
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


_SHELL_META = re.compile(r"[;&|`$<>\n\r\x00]")
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
MAX_ARGS = 128
MAX_ARG_LENGTH = 1024


class ExecutionPolicyError(ValueError):
    """The request violates the execution policy; nothing was started."""


@dataclass(frozen=True)
class ExecutionLimits:
    timeout_seconds: int = 3600
    stdout_limit_bytes: int = 5 * 1024 * 1024
    stderr_limit_bytes: int = 1 * 1024 * 1024
    grace_seconds: int = 10

    def __post_init__(self) -> None:
        if not 1 <= self.timeout_seconds <= 8 * 3600:
            raise ExecutionPolicyError("timeout_seconds must be 1..28800")
        if self.stdout_limit_bytes < 1024 or self.stderr_limit_bytes < 1024:
            raise ExecutionPolicyError("output limits must be at least 1 KiB")
        if not 1 <= self.grace_seconds <= 120:
            raise ExecutionPolicyError("grace_seconds must be 1..120")


@dataclass(frozen=True)
class ProcessResult:
    executable: str            # allowlist *name*, never the path
    exit_code: int | None      # None when killed before exiting cleanly
    stdout: str                # redacted, bounded
    stderr: str                # redacted, bounded
    stdout_truncated: bool
    stderr_truncated: bool
    timed_out: bool
    duration_seconds: float

    @property
    def succeeded(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


class ExecutableAllowlist:
    """name -> absolute path, server-side only."""

    def __init__(self, entries: dict[str, str] | None = None) -> None:
        self._entries: dict[str, Path] = {}
        for name, path in (entries or {}).items():
            self.add(name, path)

    @classmethod
    def from_setting(cls, value: str) -> "ExecutableAllowlist":
        """Parse 'name=/abs/path;name2=/abs/path2'."""
        entries: dict[str, str] = {}
        for item in filter(None, (part.strip() for part in value.split(";"))):
            name, sep, path = item.partition("=")
            if not sep:
                raise ExecutionPolicyError(f"SCANNER_EXECUTABLES entry '{item}' must be name=path")
            entries[name.strip()] = path.strip()
        return cls(entries)

    def add(self, name: str, path: str) -> None:
        if not _NAME.match(name):
            raise ExecutionPolicyError(f"invalid executable name '{name}'")
        resolved = Path(path)
        if not resolved.is_absolute():
            raise ExecutionPolicyError(f"executable path for '{name}' must be absolute")
        self._entries[name] = resolved

    def resolve(self, name: str) -> Path:
        if name not in self._entries:
            raise ExecutionPolicyError(f"executable '{name}' is not allowlisted")
        path = self._entries[name]
        if not path.is_file():
            raise ExecutionPolicyError(f"executable '{name}' is not installed")
        return path

    def names(self) -> list[str]:
        return sorted(self._entries)


def validate_arguments(args: list[str]) -> list[str]:
    if len(args) > MAX_ARGS:
        raise ExecutionPolicyError(f"at most {MAX_ARGS} arguments")
    for token in args:
        if not isinstance(token, str):
            raise ExecutionPolicyError("arguments must be strings")
        if not token or len(token) > MAX_ARG_LENGTH:
            raise ExecutionPolicyError("argument tokens must be 1..1024 characters")
        if _SHELL_META.search(token):
            raise ExecutionPolicyError("argument tokens must not contain shell metacharacters")
    return list(args)


# Environment variables an adapter may add for its child process. Only
# *locations* and non-secret selectors: credentials themselves are always read
# by the scanner from a mounted file, never passed as a value. Anything else
# (AWS_SECRET_ACCESS_KEY, tokens, passwords, ...) is refused.
EXTRA_ENV_ALLOWLIST = frozenset({
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
    # Phase 3 (Syft): non-secret switches only. No registry credential variable is ever allowed: Syft scans an
    # already verified local OCI layout and never talks to a registry.
    "SYFT_CHECK_FOR_APP_UPDATE", "SYFT_PARALLELISM", "GOMEMLIMIT",
})
# Backslash is allowed for Windows development paths; no shell ever sees these values.
_ENV_VALUE = re.compile(r"^[A-Za-z0-9_./\\:@,=+-]{1,512}$")


def validate_extra_env(extra: dict[str, str] | None) -> dict[str, str]:
    """Allowlisted, single-line, credential-free environment additions."""
    clean: dict[str, str] = {}
    for key, value in (extra or {}).items():
        if key not in EXTRA_ENV_ALLOWLIST:
            raise ExecutionPolicyError(f"environment variable '{key}' may not be passed to a scanner")
        if not isinstance(value, str) or not _ENV_VALUE.match(value) or _SHELL_META.search(value):
            raise ExecutionPolicyError(f"environment value for '{key}' is not an allowed path or name")
        if key.endswith("_PROXY") and "@" in value:
            raise ExecutionPolicyError("proxy URLs must not carry credentials")
        clean[key] = value
    return clean


def _reader(stream, limit: int, chunks: list[bytes], flags: dict[str, bool]) -> None:
    """Read up to `limit` bytes, then drain the rest so the child never
    blocks on a full pipe."""
    collected = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        if collected < limit:
            keep = chunk[: limit - collected]
            chunks.append(keep)
            collected += len(keep)
            if len(keep) < len(chunk):
                flags["truncated"] = True
        else:
            flags["truncated"] = True
    stream.close()


# P1-5 (2026-12-11): limits applied to every scanner child right after it starts (Linux). No core files (a
# dump could contain secrets), a bounded number of descriptors and a maximum size for any file it writes.
# Address-space limits are deliberately NOT set: Go scanners (syft, nuclei) reserve large virtual ranges and
# would fail; memory is bounded by the container's limit instead.
CHILD_MAX_OPEN_FILES = 4096
CHILD_MAX_FILE_BYTES = 1024 ** 3


def apply_child_limits(pid: int, *, resource_module=None) -> list[str]:
    """Best effort: returns the limits that could be applied (empty off Linux). Never raises."""
    if resource_module is None:
        if not sys.platform.startswith("linux"):
            return []
        import resource as resource_module  # noqa: PLC0415 - POSIX only
    applied = []
    for name, value in (("RLIMIT_CORE", 0), ("RLIMIT_NOFILE", CHILD_MAX_OPEN_FILES),
                        ("RLIMIT_FSIZE", CHILD_MAX_FILE_BYTES)):
        try:
            resource_module.prlimit(pid, getattr(resource_module, name), (value, value))
            applied.append(name)
        except (OSError, ValueError, AttributeError):
            continue
    return applied


def make_process_non_dumpable(*, prctl=None) -> bool:
    """P1-5: PR_SET_DUMPABLE=0 for the worker process (Linux). Scanner children run as the same user; with the
    worker non-dumpable they can no longer read its /proc/<pid>/environ (DATABASE_URL) or memory, and no core
    file of the worker is written. Returns True when set."""
    if prctl is None:
        if not sys.platform.startswith("linux"):
            return False
        try:
            import ctypes  # noqa: PLC0415
            libc = ctypes.CDLL(None, use_errno=True)
            prctl = libc.prctl
        except (OSError, AttributeError):
            return False
    PR_SET_DUMPABLE = 4  # noqa: N806 - <linux/prctl.h>
    try:
        return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    except Exception:  # noqa: BLE001
        return False


class ProcessRunner:
    def __init__(self, allowlist: ExecutableAllowlist, limits: ExecutionLimits | None = None) -> None:
        self.allowlist = allowlist
        self.limits = limits or ExecutionLimits()

    def run(self, executable: str, args: list[str], *, limits: ExecutionLimits | None = None,
            extra_env: dict[str, str] | None = None, workdir_parent: str | None = None) -> ProcessResult:
        limits = limits or self.limits
        path = self.allowlist.resolve(executable)
        argv = [str(path), *validate_arguments(args)]
        additions = validate_extra_env(extra_env)

        # `workdir_parent` (Phase 3): a server-configured scratch volume for tools that need more temporary space
        # than the worker's small /tmp; never a path from a request. The directory is still private and removed.
        workdir = tempfile.mkdtemp(prefix="vapt360-exec-", dir=workdir_parent)
        env = {
            "PATH": os.environ.get("PATH", ""),
            "LANG": "C.UTF-8",
            "HOME": workdir,
            "TMPDIR": workdir,
            "TEMP": workdir,
            "TMP": workdir,
        }
        if os.name == "nt":  # Python on Windows needs SystemRoot to start at all
            env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
        env.update(additions)

        started = time.monotonic()
        timed_out = False
        cancelled = False
        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        out_flags = {"truncated": False}
        err_flags = {"truncated": False}
        try:
            proc = subprocess.Popen(  # noqa: S603 - argv list, allowlisted path, shell=False
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=workdir,
                env=env,
                close_fds=True,
                **_POPEN_GROUP,
            )
            apply_child_limits(proc.pid)
            readers = [
                threading.Thread(target=_reader, args=(proc.stdout, limits.stdout_limit_bytes, out_chunks, out_flags), daemon=True),
                threading.Thread(target=_reader, args=(proc.stderr, limits.stderr_limit_bytes, err_chunks, err_flags), daemon=True),
            ]
            for t in readers:
                t.start()
            # Wait in short slices so a shutdown request (CancelToken, set by
            # the worker's SIGTERM/SIGINT handler) is noticed within ~0.5 s.
            # Timeout and cancellation stop the tree the same way (D28-1).
            token = current_token()
            deadline = started + limits.timeout_seconds
            stop_reason: str | None = None
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    stop_reason = "timeout"
                    break
                if token is not None and token.cancelled:
                    stop_reason = "cancelled"
                    break
                try:
                    proc.wait(timeout=min(remaining, _CANCEL_POLL_SECONDS))
                    break
                except subprocess.TimeoutExpired:
                    continue
            if stop_reason is None:
                _reap_group(proc)
            else:
                timed_out = stop_reason == "timeout"
                cancelled = stop_reason == "cancelled"
                _kill_tree(proc, limits.grace_seconds)
                try:
                    proc.wait(timeout=limits.grace_seconds)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            for t in readers:
                t.join(timeout=limits.grace_seconds)
            exit_code = proc.returncode if not (timed_out or cancelled) else None
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        if cancelled:
            from app.scanners.errors import ExecutionInterrupted  # noqa: PLC0415 - avoids an import cycle
            # Nothing of a cancelled run is returned: partial scanner output
            # must never be parsed as if the scan had finished.
            raise ExecutionInterrupted(f"execution interrupted: {token.reason or 'worker shutdown'}")

        return ProcessResult(
            executable=executable,
            exit_code=exit_code,
            stdout=redact_text(b"".join(out_chunks).decode("utf-8", "replace")) or "",
            stderr=redact_text(b"".join(err_chunks).decode("utf-8", "replace")) or "",
            stdout_truncated=out_flags["truncated"],
            stderr_truncated=err_flags["truncated"],
            timed_out=timed_out,
            duration_seconds=round(time.monotonic() - started, 3),
        )
