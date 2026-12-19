"""Parsing and normalization for user-supplied HTTP(S) targets."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Target:
    raw: str
    host: str
    scheme: str
    port: int
    path: str

    def scheme_for_port(self, port: int) -> str:
        if port == self.port:
            return self.scheme
        if port == 80:
            return "http"
        if port == 443:
            return "https"
        return self.scheme

    def url_for_port(self, port: int) -> str:
        scheme = self.scheme_for_port(port)
        host = f"[{self.host}]" if ":" in self.host else self.host
        default_port = (scheme == "http" and port == 80) or (
            scheme == "https" and port == 443
        )
        netloc = host if default_port else f"{host}:{port}"
        return f"{scheme}://{netloc}{self.path}"


def parse_target(value: str) -> Target:
    raw = value.strip()
    if not raw:
        raise ValueError("Target cannot be empty")
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("Target scheme must be http or https")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Targets containing credentials are not allowed")
        host = parsed.hostname
        if not host or any(character.isspace() for character in host):
            raise ValueError("Target must contain a valid hostname or IP address")
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        if not 1 <= port <= 65535:
            raise ValueError("Target port must be between 1 and 65535")
        host = host.encode("idna").decode("ascii")
    except ValueError as error:
        if str(error).startswith(("Target", "Targets")):
            raise
        raise ValueError(f"Invalid target {raw!r}: {error}") from error
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    return Target(
        raw=raw,
        host=host,
        scheme=parsed.scheme.lower(),
        port=port,
        path=path,
    )
