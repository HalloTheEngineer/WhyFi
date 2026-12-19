"""JSON serialization with redaction at the output boundary."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from whyfi.models import Report
from whyfi.redact import redact_data


def report_data(report: Report, include_sensitive: bool = False) -> dict[str, Any]:
    return redact_data(report.to_dict(), include_sensitive=include_sensitive)


def dump_report(report: Report, include_sensitive: bool = False) -> str:
    return (
        json.dumps(
            report_data(report, include_sensitive),
            indent=2,
            ensure_ascii=False,
            sort_keys=True,
        )
        + "\n"
    )


def load_report(path: str | Path) -> Report:
    with Path(path).open(encoding="utf-8") as handle:
        return Report.from_dict(json.load(handle))
