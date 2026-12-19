"""Output file naming and writing."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
import re

from whyfi.models import Report
from whyfi.reporters.json_report import dump_report
from whyfi.reporters.markdown_report import render_markdown


def _slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-.")
    return slug[:60] or "diagnostic"


def write_reports(
    report: Report, output_dir: str | Path, include_sensitive: bool = False
) -> tuple[Path, Path]:
    try:
        timestamp = datetime.fromisoformat(report.generated_at).strftime(
            "%Y%m%dT%H%M%SZ"
        )
    except ValueError:
        timestamp = datetime.now().strftime("%Y%m%dT%H%M%SZ")
    directory = Path(output_dir) / f"{timestamp}-{_slug(report.label)}"
    suffix = 1
    while directory.exists():
        directory = Path(output_dir) / f"{timestamp}-{_slug(report.label)}-{suffix}"
        suffix += 1
    directory.mkdir(parents=True, exist_ok=False)
    json_path = directory / "report.json"
    markdown_path = directory / "report.md"
    json_path.write_text(dump_report(report, include_sensitive), encoding="utf-8")
    markdown_path.write_text(
        render_markdown(report, include_sensitive), encoding="utf-8"
    )
    return json_path, markdown_path
