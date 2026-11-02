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
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from app.workers.redaction import redact_text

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


class ProcessRunner:
    def __init__(self, allowlist: ExecutableAllowlist, limits: ExecutionLimits | None = None) -> None:
        self.allowlist = allowlist
        self.limits = limits or ExecutionLimits()

    def run(self, executable: str, args: list[str], *, limits: ExecutionLimits | None = None) -> ProcessResult:
        limits = limits or self.limits
        path = self.allowlist.resolve(executable)
        argv = [str(path), *validate_arguments(args)]

        workdir = tempfile.mkdtemp(prefix="vapt360-exec-")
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

        started = time.monotonic()
        timed_out = False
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
            )
            readers = [
                threading.Thread(target=_reader, args=(proc.stdout, limits.stdout_limit_bytes, out_chunks, out_flags), daemon=True),
                threading.Thread(target=_reader, args=(proc.stderr, limits.stderr_limit_bytes, err_chunks, err_flags), daemon=True),
            ]
            for t in readers:
                t.start()
            try:
                proc.wait(timeout=limits.timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                proc.terminate()
                try:
                    proc.wait(timeout=limits.grace_seconds)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            for t in readers:
                t.join(timeout=limits.grace_seconds)
            exit_code = proc.returncode if not timed_out else None
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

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
