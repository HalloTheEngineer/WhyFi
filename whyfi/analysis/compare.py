"""Comparison of two structured diagnostic reports."""

from __future__ import annotations

from typing import Any

from whyfi.models import CheckResult, Report

DETAIL_FIELDS = (
    "addresses",
    "status_code",
    "remote_address",
    "error_type",
    "tls_version",
    "tls_issuer",
)


def _detail(check: CheckResult, field: str) -> Any:
    details = check.details
    if field in details:
        return details[field]
    tls = details.get("tls") or {}
    if field == "tls_version":
        return tls.get("version")
    if field == "tls_issuer":
        return (tls.get("certificate") or {}).get("issuer")
    return None


def _has_redaction(value: Any) -> bool:
    if isinstance(value, str):
        return "<redacted" in value
    if isinstance(value, dict):
        return any(_has_redaction(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_has_redaction(item) for item in value)
    return False


def compare_reports(current: Report, baseline: Report) -> dict[str, Any]:
    current_checks = {check.check_id: check for check in current.checks}
    baseline_checks = {check.check_id: check for check in baseline.checks}
    changes = []
    detail_changes = []
    for check_id, current_check in current_checks.items():
        baseline_check = baseline_checks.get(check_id)
        if not baseline_check:
            continue
        if baseline_check.status != current_check.status:
            changes.append(
                {
                    "id": check_id,
                    "title": current_check.title,
                    "before": baseline_check.status,
                    "after": current_check.status,
                    "before_summary": baseline_check.summary,
                    "after_summary": current_check.summary,
                }
            )
        for field in DETAIL_FIELDS:
            before = _detail(baseline_check, field)
            after = _detail(current_check, field)
            if before is None or after is None or before == after:
                continue
            if _has_redaction(before) or _has_redaction(after):
                continue
            detail_changes.append(
                {
                    "id": check_id,
                    "title": current_check.title,
                    "field": field,
                    "before": before,
                    "after": after,
                }
            )
    return {
        "baseline_label": baseline.label,
        "baseline_generated_at": baseline.generated_at,
        "changes": changes,
        "detail_changes": detail_changes,
        "added": sorted(set(current_checks) - set(baseline_checks)),
        "removed": sorted(set(baseline_checks) - set(current_checks)),
    }
