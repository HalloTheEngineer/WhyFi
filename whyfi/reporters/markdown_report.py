"""Human-readable Markdown reports."""

from __future__ import annotations

import json
from typing import Any

from whyfi.models import Report
from whyfi.reporters.json_report import report_data
from whyfi.redact import redact_data, redact_text


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return value.replace("|", "&#124;").replace("\r", " ").replace("\n", " ")[:4000]


def render_markdown(report: Report, include_sensitive: bool = False) -> str:
    data = report_data(report, include_sensitive)
    lines = [
        "# WhyFi diagnostic report",
        "",
        f"- **Label:** {_cell(data['label'])}",
        f"- **Generated:** {_cell(data['generated_at'])}",
        f"- **Target:** {_cell(data['target'])}",
        f"- **Controls:** {_cell(', '.join(data['controls']) or 'none')}",
        "",
        "## Summary",
        "",
        "Statuses describe observations, not proof of a remote firewall rule. See the findings for confidence and alternative causes.",
        "",
        "## Checks",
        "",
        "| Check | Status | Summary | Duration (ms) |",
        "|---|---|---|---:|",
    ]
    for check in data["checks"]:
        duration = check.get("duration_ms")
        duration_text = f"{duration:.1f}" if isinstance(duration, (int, float)) else ""
        lines.append(
            f"| {_cell(check['title'])} | {_cell(check['status'])} | {_cell(check['summary'])} | {duration_text} |"
        )
    lines.extend(["", "## Findings", ""])
    if not data["findings"]:
        lines.append("No findings were generated.")
    for finding in data["findings"]:
        lines.extend(
            [
                f"### {_cell(finding['title'])}",
                "",
                f"- **Assessment:** {_cell(finding['status'])}; **confidence:** {_cell(finding['confidence'])}",
                f"- **Summary:** {_cell(finding['summary'])}",
            ]
        )
        if finding["possible_causes"]:
            lines.append("- **Possible causes:**")
            lines.extend(f"  - {_cell(cause)}" for cause in finding["possible_causes"])
        if finding["evidence"]:
            lines.append(f"- **Evidence:** {_cell(', '.join(finding['evidence']))}")
        if finding["next_check"]:
            lines.append(f"- **Next check:** {_cell(finding['next_check'])}")
        lines.append("")
    comparison = data.get("baseline_comparison") or {}
    if comparison:
        lines.extend(
            [
                "## Baseline comparison",
                "",
                f"Compared with **{_cell(comparison.get('baseline_label', 'baseline'))}**.",
                "",
                "| Check | Before | After |",
                "|---|---|---|",
            ]
        )
        for change in comparison.get("changes", []):
            lines.append(
                f"| {_cell(change['title'])} | {_cell(change['before'])} | {_cell(change['after'])} |"
            )
        if not comparison.get("changes"):
            lines.append("| No status changes | — | — |")
        if comparison.get("detail_changes"):
            lines.extend(
                ["", "| Detail check | Field | Before | After |", "|---|---|---|---|"]
            )
            for change in comparison["detail_changes"]:
                lines.append(
                    f"| {_cell(change['title'])} | {_cell(change['field'])} | {_cell(change['before'])} | {_cell(change['after'])} |"
                )
        lines.append("")
    lines.extend(["## Network snapshot", ""])
    snapshot = data["snapshot"]
    for section in ("system", "wifi", "ip", "dns", "proxy"):
        lines.extend([f"### {_cell(section.upper())}", ""])
        rendered = json.dumps(
            snapshot.get(section, {}), indent=2, ensure_ascii=False, sort_keys=True
        )
        lines.extend("    " + line for line in rendered.splitlines())
        lines.append("")
    if snapshot.get("collection_errors"):
        lines.extend(["### Collection warnings", ""])
        lines.extend(f"- {_cell(error)}" for error in snapshot["collection_errors"])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_comparison(current: Report, baseline: Report) -> str:
    from whyfi.analysis.compare import compare_reports

    comparison = redact_data(compare_reports(current, baseline))
    current_label = redact_text(current.label)
    baseline_label = redact_text(baseline.label)
    lines = [
        f"# WhyFi comparison: {_cell(current_label)} vs {_cell(baseline_label)}",
        "",
        "| Check | Baseline | Current |",
        "|---|---|---|",
    ]
    for change in comparison["changes"]:
        lines.append(
            f"| {_cell(change['title'])} | {_cell(change['before'])} | {_cell(change['after'])} |"
        )
    if not comparison["changes"]:
        lines.append("| No status changes | — | — |")
    if comparison.get("detail_changes"):
        lines.extend(
            ["", "| Detail check | Field | Before | After |", "|---|---|---|---|"]
        )
        for change in comparison["detail_changes"]:
            lines.append(
                f"| {_cell(change['title'])} | {_cell(change['field'])} | {_cell(change['before'])} | {_cell(change['after'])} |"
            )
    return "\n".join(lines) + "\n"
