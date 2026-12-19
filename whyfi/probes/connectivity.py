"""TCP, gateway, and optional egress-IP checks."""

from __future__ import annotations

import ipaddress
import math
import socket
import time
from typing import Callable
from urllib.request import build_opener, ProxyHandler, Request

from whyfi.command import CommandResult, run_command
from whyfi.models import CheckResult, NetworkSnapshot
from whyfi.targets import Target


def probe_tcp(target: Target, port: int, timeout: float = 5.0) -> CheckResult:
    started = time.monotonic()
    check_id = f"tcp:{target.host}:{port}"
    try:
        with socket.create_connection(
            (target.host, port), timeout=timeout
        ) as connection:
            peer = connection.getpeername()
            remote = str(peer[0]) if peer else ""
        return CheckResult(
            check_id=check_id,
            title=f"TCP {port} connection to {target.host}",
            status="PASS",
            summary=f"TCP {port} connected successfully",
            details={
                "host": target.host,
                "port": port,
                "remote_address": remote,
                "direct_connection": True,
            },
            duration_ms=(time.monotonic() - started) * 1000,
        )
    except (OSError, TimeoutError) as error:
        return CheckResult(
            check_id=check_id,
            title=f"TCP {port} connection to {target.host}",
            status="FAIL",
            summary=f"TCP {port} failed: {type(error).__name__}",
            details={
                "host": target.host,
                "port": port,
                "error_type": type(error).__name__,
                "error": str(error),
            },
            duration_ms=(time.monotonic() - started) * 1000,
        )


def probe_gateway(
    snapshot: NetworkSnapshot,
    timeout: float = 5.0,
    runner: Callable[..., CommandResult] = run_command,
) -> CheckResult:
    gateways = [str(item) for item in snapshot.ip.get("gateways", []) if item]
    if not gateways:
        return CheckResult(
            check_id="gateway:ping",
            title="Gateway reachability",
            status="SKIPPED",
            summary="No default gateway was identified",
        )
    gateway = gateways[0]
    os_name = str(snapshot.system.get("os", "")).lower()
    if os_name == "linux":
        args = ["ping", "-c", "1", "-W", str(max(1, math.ceil(timeout))), gateway]
    elif os_name == "windows":
        args = ["ping", "-n", "1", "-w", str(max(1, int(timeout * 1000))), gateway]
    else:
        return CheckResult(
            check_id="gateway:ping",
            title="Gateway reachability",
            status="SKIPPED",
            summary="Gateway ping is not implemented on this platform",
            details={"gateway": gateway},
        )
    started = time.monotonic()
    result = runner(args, timeout=timeout + 1)
    if result.error and not result.timed_out:
        status = "SKIPPED"
        summary = "Gateway probe could not run: " + (
            result.error or "unknown command error"
        )
    elif result.ok:
        status = "PASS"
        summary = "Gateway answered an ICMP echo request"
    else:
        # ICMP is commonly filtered even when IP connectivity works.
        status = "WARN"
        summary = "Gateway did not answer ICMP; this alone does not indicate a failure"
    return CheckResult(
        check_id="gateway:ping",
        title="Gateway reachability",
        status=status,
        summary=summary,
        details={
            "gateway": gateway,
            "returncode": result.returncode,
            "error": result.error or result.stderr[:300],
        },
        duration_ms=(time.monotonic() - started) * 1000,
    )


def probe_public_ip(url: str, timeout: float = 5.0) -> CheckResult:
    started = time.monotonic()
    try:
        request = Request(url, headers={"User-Agent": "WhyFi-Diagnostic/0.1"})
        opener = build_opener(ProxyHandler({}))
        with opener.open(request, timeout=timeout) as response:
            value = response.read(128).decode("ascii", errors="replace").strip()
        address = ipaddress.ip_address(value)
        return CheckResult(
            check_id="public_ip:egress",
            title="Optional public egress address",
            status="PASS",
            summary="Public egress address retrieved from the configured service",
            details={"address": str(address), "service": url},
            duration_ms=(time.monotonic() - started) * 1000,
        )
    except (OSError, ValueError) as error:
        return CheckResult(
            check_id="public_ip:egress",
            title="Optional public egress address",
            status="FAIL",
            summary=f"Public egress lookup failed: {type(error).__name__}",
            details={
                "service": url,
                "error_type": type(error).__name__,
                "error": str(error),
            },
            duration_ms=(time.monotonic() - started) * 1000,
        )
