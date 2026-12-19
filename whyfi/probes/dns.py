"""DNS resolution checks with explicit error classification."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
import socket
import time
from typing import Callable, Any

from whyfi.models import CheckResult
from whyfi.targets import Target


def _resolve(resolver: Callable[..., Any], host: str, port: int, timeout: float) -> Any:
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(resolver, host, port, type=socket.SOCK_STREAM)
    try:
        return future.result(timeout=timeout)
    except FutureTimeout as error:
        raise TimeoutError(f"DNS resolution exceeded {timeout:g}s") from error
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def probe_dns(
    target: Target, timeout: float = 5.0, resolver: Callable[..., Any] | None = None
) -> CheckResult:
    started = time.monotonic()
    check_id = f"dns:{target.host}"
    resolve = resolver or socket.getaddrinfo
    try:
        raw_addresses = _resolve(resolve, target.host, target.port, timeout)
        addresses = sorted(
            {str(item[4][0]) for item in raw_addresses if len(item) >= 5}
        )
        if not addresses:
            raise OSError("Resolver returned no addresses")
        return CheckResult(
            check_id=check_id,
            title=f"DNS resolution for {target.host}",
            status="PASS",
            summary=f"Resolved to {len(addresses)} address(es)",
            details={"host": target.host, "addresses": addresses},
            duration_ms=(time.monotonic() - started) * 1000,
        )
    except (socket.gaierror, TimeoutError, OSError) as error:
        return CheckResult(
            check_id=check_id,
            title=f"DNS resolution for {target.host}",
            status="FAIL",
            summary=f"DNS resolution failed: {type(error).__name__}",
            details={
                "host": target.host,
                "error_type": type(error).__name__,
                "error": str(error),
            },
            duration_ms=(time.monotonic() - started) * 1000,
        )
