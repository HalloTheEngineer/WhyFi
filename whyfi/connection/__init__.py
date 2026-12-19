"""Opt-in connection attempts using existing operating-system profiles."""

from __future__ import annotations

import platform
from typing import Callable

from whyfi.command import CommandResult, run_command, run_interactive
from whyfi.connection.base import ConnectionAdapter, UnsupportedConnectionAdapter
from whyfi.connection.linux_nm import LinuxConnectionAdapter
from whyfi.connection.models import (
    AttemptResult,
    ConnectionPlan,
    ConnectionResult,
    ProfileInventory,
    WiFiProfile,
)
from whyfi.connection.service import ConnectionService
from whyfi.connection.windows_wlan import WindowsConnectionAdapter


def detect_connection_adapter(
    platform_name: str | None = None,
    timeout: float = 45.0,
    runner: Callable[..., CommandResult] = run_command,
    interactive_runner: Callable[..., CommandResult] = run_interactive,
) -> ConnectionAdapter:
    name = (platform_name or platform.system()).lower()
    if name == "linux":
        return LinuxConnectionAdapter(
            timeout=timeout,
            runner=runner,
            interactive_runner=interactive_runner,
        )
    if name == "windows":
        return WindowsConnectionAdapter(timeout=timeout, runner=runner)
    return UnsupportedConnectionAdapter(name or "unknown")


__all__ = [
    "AttemptResult",
    "ConnectionAdapter",
    "ConnectionPlan",
    "ConnectionResult",
    "ConnectionService",
    "LinuxConnectionAdapter",
    "ProfileInventory",
    "UnsupportedConnectionAdapter",
    "WiFiProfile",
    "WindowsConnectionAdapter",
    "detect_connection_adapter",
]
