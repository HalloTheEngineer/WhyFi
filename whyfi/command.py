"""Timeout-limited subprocess execution for collectors and confirmed adapters."""

from __future__ import annotations

from dataclasses import dataclass
import os
import shutil
import subprocess
import time
from typing import Mapping, Sequence

MAX_OUTPUT_CHARS = 100_000


@dataclass
class CommandResult:
    args: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: float
    timed_out: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and not self.timed_out and self.returncode == 0


def _clip(value: str) -> str:
    if len(value) <= MAX_OUTPUT_CHARS:
        return value
    return value[:MAX_OUTPUT_CHARS] + "\n[output truncated]"


def run_command(
    args: Sequence[str],
    timeout: float = 5.0,
    env: Mapping[str, str] | None = None,
) -> CommandResult:
    command = tuple(str(arg) for arg in args)
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=dict(env) if env is not None else None,
        )
        return CommandResult(
            args=command,
            returncode=completed.returncode,
            stdout=_clip(completed.stdout),
            stderr=_clip(completed.stderr),
            duration_ms=(time.monotonic() - started) * 1000,
        )
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout or ""
        stderr = error.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")
        return CommandResult(
            args=command,
            returncode=None,
            stdout=_clip(stdout),
            stderr=_clip(stderr),
            duration_ms=(time.monotonic() - started) * 1000,
            timed_out=True,
            error=f"Command timed out after {timeout:g}s",
        )
    except (OSError, ValueError) as error:
        return CommandResult(
            args=command,
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=(time.monotonic() - started) * 1000,
            error=str(error),
        )


def run_interactive(args: Sequence[str], timeout: float = 45.0) -> CommandResult:
    """Run a confirmed command with inherited terminal streams.

    Output is deliberately not captured or logged. Callers must keep secrets out
    of argv and use the operating system's own hidden credential prompt.
    """
    command = tuple(str(arg) for arg in args)
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            shell=False,
            timeout=timeout,
            check=False,
        )
        return CommandResult(
            args=command,
            returncode=completed.returncode,
            stdout="",
            stderr="",
            duration_ms=(time.monotonic() - started) * 1000,
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            args=command,
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=(time.monotonic() - started) * 1000,
            timed_out=True,
            error=f"Interactive command timed out after {timeout:g}s",
        )
    except (OSError, ValueError) as error:
        return CommandResult(
            args=command,
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=(time.monotonic() - started) * 1000,
            error=str(error),
        )


def command_exists(name: str) -> bool:
    return shutil.which(name) is not None


def clean_environment() -> dict[str, str]:
    """Return a copy of the environment without proxy variables for direct probes."""
    environment = os.environ.copy()
    for key in list(environment):
        if key.lower() in {"http_proxy", "https_proxy", "all_proxy"}:
            environment.pop(key, None)
    return environment
