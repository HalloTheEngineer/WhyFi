"""Command-line interface for WhyFi."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from whyfi import __version__
from whyfi.config import Config, load_config_file
from whyfi.connection.cli import add_connection_parser, dispatch_connection
from whyfi.diagnostics import run_diagnosis
from whyfi.redact import redact_text
from whyfi.reporters.json_report import load_report
from whyfi.reporters.markdown_report import render_comparison, render_markdown
from whyfi.reporters.output import write_reports

COMMANDS = {"diagnose", "compare", "report", "connect"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="whyfi.py",
        description="Wi-Fi diagnostics and opt-in existing-profile connection attempts.",
    )
    parser.add_argument("--version", action="version", version=f"WhyFi {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    diagnose = subparsers.add_parser(
        "diagnose", help="run a complete diagnostic (default)"
    )
    diagnose.add_argument(
        "--config", help="TOML configuration file (default: whyfi.toml when present)"
    )
    diagnose.add_argument("--target", help="hostname or HTTP(S) URL to test")
    diagnose.add_argument(
        "--control",
        dest="controls",
        action="append",
        help="control hostname/URL; repeatable",
    )
    diagnose.add_argument("--label", help="label for this run")
    diagnose.add_argument("--timeout", type=float, help="per-probe timeout in seconds")
    diagnose.add_argument(
        "--port",
        dest="ports",
        action="append",
        type=int,
        help="TCP/HTTP port; repeatable",
    )
    diagnose.add_argument("--output-dir", help="directory for generated reports")
    diagnose.add_argument("--baseline", help="previous report.json for comparison")
    diagnose.add_argument(
        "--public-ip-url", help="optional HTTPS endpoint returning a plain IP address"
    )
    diagnose.add_argument(
        "--include-sensitive",
        action="store_true",
        default=None,
        help="retain local network identifiers in reports",
    )

    compare = subparsers.add_parser("compare", help="compare two report.json files")
    compare.add_argument("current", help="current report.json")
    compare.add_argument("baseline", help="baseline report.json")
    compare.add_argument("--output", help="write Markdown here instead of stdout")

    report = subparsers.add_parser(
        "report", help="render an existing report.json as Markdown"
    )
    report.add_argument("report_json", help="report.json to render")
    report.add_argument("--output", help="write Markdown here instead of stdout")
    report.add_argument(
        "--include-sensitive",
        action="store_true",
        help="retain identifiers if present in the JSON",
    )
    add_connection_parser(subparsers)
    return parser


def _diagnose_config(
    args: argparse.Namespace, parser: argparse.ArgumentParser
) -> Config:
    config_path = args.config or (
        "whyfi.toml" if Path("whyfi.toml").is_file() else None
    )
    values = load_config_file(config_path) if config_path else {}
    overrides = {
        "target": args.target,
        "controls": args.controls,
        "label": args.label,
        "timeout": args.timeout,
        "ports": args.ports,
        "output_dir": args.output_dir,
        "baseline": args.baseline,
        "public_ip_url": args.public_ip_url,
        "include_sensitive": args.include_sensitive,
    }
    for key, value in overrides.items():
        if value is not None:
            values[key] = value
    if not values.get("target"):
        parser.error(
            "a target is required; use --target example.com or create whyfi.toml"
        )
    try:
        return Config.from_mapping(values)
    except (TypeError, ValueError) as error:
        parser.error(str(error))
    raise AssertionError("unreachable")


def _print_diagnosis(
    report, json_path: Path, markdown_path: Path, include_sensitive: bool
) -> None:
    print(f"\nWhyFi diagnostic: {report.label}")
    print(f"Target: {report.target}")
    print("\n| Check | Status | Summary |")
    print("|---|---|---|")
    for check in report.checks:
        summary = redact_text(check.summary.replace("|", "&#124;"), include_sensitive)
        title = check.title.replace("|", "&#124;")
        print(f"| {title} | {check.status} | {summary} |")
    print("\n| Finding | Assessment | Confidence |")
    print("|---|---|---|")
    for finding in report.findings:
        title = finding.title.replace("|", "&#124;")
        print(f"| {title} | {finding.status} | {finding.confidence} |")
    print(f"\nJSON report: {json_path}")
    print(f"Markdown report: {markdown_path}")
    print(
        "Diagnostic findings are not proof of a remote firewall rule; review the evidence and alternatives."
    )


def _write_text(path: str | None, content: str) -> None:
    if path:
        Path(path).write_text(content, encoding="utf-8")
        print(f"Wrote {path}")
    else:
        print(content, end="")


def _dispatch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.command == "connect":
        return dispatch_connection(args, parser)
    if args.command == "compare":
        current = load_report(args.current)
        baseline = load_report(args.baseline)
        _write_text(args.output, render_comparison(current, baseline))
        return 0
    if args.command == "report":
        report = load_report(args.report_json)
        _write_text(args.output, render_markdown(report, args.include_sensitive))
        return 0
    config = _diagnose_config(args, parser)
    report = run_diagnosis(config)
    json_path, markdown_path = write_reports(
        report, config.output_dir, config.include_sensitive
    )
    _print_diagnosis(report, json_path, markdown_path, config.include_sensitive)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments:
        arguments = ["diagnose"]
    elif arguments[0] not in COMMANDS and arguments[0] not in {
        "-h",
        "--help",
        "--version",
    }:
        arguments.insert(0, "diagnose")
    parser = build_parser()
    args = parser.parse_args(arguments)
    if not args.command:
        parser.print_help()
        return 0
    try:
        return _dispatch(args, parser)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as error:
        print(f"whyfi: error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("whyfi: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
