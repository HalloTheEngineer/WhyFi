"""Configuration loading and validation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import tomllib
from typing import Any

from whyfi.targets import parse_target


@dataclass
class Config:
    target: str
    controls: tuple[str, ...] = ("example.org",)
    label: str = "diagnostic"
    timeout: float = 5.0
    ports: tuple[int, ...] = (80, 443)
    output_dir: str = "reports"
    include_sensitive: bool = False
    baseline: str | None = None
    public_ip_url: str | None = None

    def __post_init__(self) -> None:
        parse_target(self.target)
        if isinstance(self.controls, (str, bytes)):
            raise ValueError("controls must be a list of hostnames or URLs")
        self.controls = tuple(
            dict.fromkeys(item.strip() for item in self.controls if item.strip())
        )
        for control in self.controls:
            parse_target(control)
        if not self.label.strip():
            raise ValueError("Label cannot be empty")
        self.timeout = float(self.timeout)
        if not 0.1 <= self.timeout <= 120:
            raise ValueError("Timeout must be between 0.1 and 120 seconds")
        self.ports = tuple(sorted(set(int(port) for port in self.ports)))
        if not self.ports or any(not 1 <= port <= 65535 for port in self.ports):
            raise ValueError("At least one valid TCP port is required")
        if self.public_ip_url:
            if "://" not in self.public_ip_url:
                raise ValueError("public_ip_url must be a complete HTTPS URL")
            parsed = parse_target(self.public_ip_url)
            if parsed.scheme != "https":
                raise ValueError("public_ip_url must use HTTPS")

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> "Config":
        allowed = {
            "target",
            "controls",
            "label",
            "timeout",
            "ports",
            "output_dir",
            "include_sensitive",
            "baseline",
            "public_ip_url",
        }
        unknown = sorted(set(data) - allowed)
        if unknown:
            raise ValueError(f"Unknown configuration keys: {', '.join(unknown)}")
        values = dict(data)
        if "controls" in values:
            if isinstance(values["controls"], (str, bytes)):
                raise ValueError("controls must be a list of hostnames or URLs")
            values["controls"] = tuple(values["controls"])
        if "ports" in values:
            values["ports"] = tuple(values["ports"])
        return cls(**values)


def load_config_file(path: str | Path) -> dict[str, Any]:
    config_path = Path(path)
    with config_path.open("rb") as handle:
        data = tomllib.load(handle)
    if not isinstance(data, dict):
        raise ValueError("Configuration root must be a table")
    return data
