"""Direct HTTP and HTTPS probes, including TLS certificate metadata."""

from __future__ import annotations

import http.client
import ssl
import time
from typing import Any

from whyfi.models import CheckResult
from whyfi.targets import Target

MAX_BODY_CHARS = 2000
SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie"}


def _tls_details(
    connection: http.client.HTTPSConnection, target: Target
) -> dict[str, Any]:
    sock = connection.sock
    if not isinstance(sock, ssl.SSLSocket):
        return {}
    certificate = sock.getpeercert() or {}
    return {
        "requested_sni": target.host,
        "version": sock.version(),
        "cipher": sock.cipher(),
        "certificate": {
            "subject": certificate.get("subject"),
            "issuer": certificate.get("issuer"),
            "serial_number": certificate.get("serialNumber"),
            "not_before": certificate.get("notBefore"),
            "not_after": certificate.get("notAfter"),
        },
    }


def probe_http(
    target: Target, port: int | None = None, timeout: float = 5.0
) -> CheckResult:
    selected_port = port or target.port
    scheme = target.scheme_for_port(selected_port)
    check_id = f"http:{target.host}:{selected_port}"
    started = time.monotonic()
    connection: http.client.HTTPConnection | None = None
    try:
        if scheme == "https":
            connection = http.client.HTTPSConnection(
                target.host,
                selected_port,
                timeout=timeout,
                context=ssl.create_default_context(),
            )
        else:
            connection = http.client.HTTPConnection(
                target.host, selected_port, timeout=timeout
            )
        connection.connect()
        details: dict[str, Any] = {
            "host": target.host,
            "port": selected_port,
            "scheme": scheme,
            "url": target.url_for_port(selected_port),
            "direct_connection": True,
        }
        if isinstance(connection, http.client.HTTPSConnection):
            details["tls"] = _tls_details(connection, target)
        connection.request(
            "GET",
            target.path,
            headers={
                "User-Agent": "WhyFi-Diagnostic/0.1",
                "Accept": "text/html,application/json;q=0.8,*/*;q=0.5",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        body = response.read(MAX_BODY_CHARS * 2)
        headers = {
            key: value
            for key, value in response.getheaders()
            if key.lower() not in SENSITIVE_HEADERS
        }
        details.update(
            {
                "status_code": response.status,
                "reason": response.reason,
                "headers": headers,
                "body_excerpt": body[: MAX_BODY_CHARS * 2].decode(
                    "utf-8", errors="replace"
                )[:MAX_BODY_CHARS],
            }
        )
        warning = response.status in {401, 403, 406, 407, 409, 451, 511}
        return CheckResult(
            check_id=check_id,
            title=f"{scheme.upper()} request to {target.host}:{selected_port}",
            status="WARN" if warning else "PASS",
            summary=f"Received HTTP {response.status} {response.reason}",
            details=details,
            duration_ms=(time.monotonic() - started) * 1000,
        )
    except ssl.SSLError as error:
        return CheckResult(
            check_id=check_id,
            title=f"{scheme.upper()} request to {target.host}:{selected_port}",
            status="FAIL",
            summary=f"TLS failed: {type(error).__name__}",
            details={
                "host": target.host,
                "port": selected_port,
                "scheme": scheme,
                "stage": "tls",
                "error_type": type(error).__name__,
                "error": str(error),
            },
            duration_ms=(time.monotonic() - started) * 1000,
        )
    except (OSError, http.client.HTTPException) as error:
        return CheckResult(
            check_id=check_id,
            title=f"{scheme.upper()} request to {target.host}:{selected_port}",
            status="FAIL",
            summary=f"HTTP request failed: {type(error).__name__}",
            details={
                "host": target.host,
                "port": selected_port,
                "scheme": scheme,
                "stage": "http",
                "error_type": type(error).__name__,
                "error": str(error),
            },
            duration_ms=(time.monotonic() - started) * 1000,
        )
    finally:
        if connection is not None:
            connection.close()
