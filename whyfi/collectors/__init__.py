"""Platform-specific network snapshot collectors."""

from whyfi.collectors.base import (
    Collector,
    UnsupportedCollector,
    system_snapshot,
    proxy_snapshot,
)
from whyfi.collectors.linux import LinuxCollector
from whyfi.collectors.windows import WindowsCollector


def detect_collector(platform_name: str | None = None) -> Collector:
    import platform

    name = (platform_name or platform.system()).lower()
    if name == "linux":
        return LinuxCollector()
    if name == "windows":
        return WindowsCollector()
    return UnsupportedCollector(name or "unknown")


__all__ = [
    "Collector",
    "UnsupportedCollector",
    "LinuxCollector",
    "WindowsCollector",
    "detect_collector",
    "system_snapshot",
    "proxy_snapshot",
]
