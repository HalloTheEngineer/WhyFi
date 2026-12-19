"""CLI for opt-in existing-profile connection attempts."""

from __future__ import annotations

import argparse
import sys

from whyfi.collectors import detect_collector
from whyfi.config import Config
from whyfi.connection import ConnectionService, detect_connection_adapter
from whyfi.connection.report import (
    render_connection_plan,
    render_connection_result,
    write_connection_report,
)
from whyfi.diagnostics import run_diagnosis
from whyfi.redact import redact_text
from whyfi.reporters.output import write_reports


def add_connection_parser(subparsers) -> None:
    connect = subparsers.add_parser(
        "connect",
        help="try existing Wi-Fi profiles with explicit confirmation (opt-in)",
    )
    connect.add_argument("--ssid", required=True, help="Wi-Fi name to match")
    connect.add_argument(
        "--profile",
        help="restrict attempts to one existing profile name or UUID",
    )
    mode = connect.add_mutually_exclusive_group()
    mode.add_argument(
        "--apply",
        action="store_true",
        help="allow confirmed connection attempts; without this, only a dry run is performed",
    )
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="show the plan without activation (the default)",
    )
    connect.add_argument(
        "--max-attempts",
        type=int,
        choices=(1, 2, 3),
        default=1,
        help="maximum confirmed existing-profile attempts (default: 1; hard cap: 3)",
    )
    connect.add_argument(
        "--connect-timeout",
        type=float,
        default=45.0,
        help="timeout for each operating-system activation command (default: 45s)",
    )
    connect.add_argument(
        "--target",
        default="example.com",
        help="domain to probe after reported activation success (default: example.com)",
    )
    connect.add_argument(
        "--control",
        dest="controls",
        action="append",
        help="control hostname/URL for post-connection diagnostics; repeatable",
    )
    connect.add_argument(
        "--port",
        dest="ports",
        action="append",
        type=int,
        help="post-connection TCP/HTTP port; repeatable",
    )
    connect.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="timeout for snapshot commands and post-connection probes (default: 5s)",
    )
    connect.add_argument("--output-dir", default="reports")
    connect.add_argument("--label", default="connection")
    connect.add_argument(
        "--include-sensitive",
        action="store_true",
        help="retain profile and network identifiers in generated reports",
    )


def _confirm(prompt: str) -> bool:
    try:
        answer = input(prompt)
    except EOFError:
        return False
    return answer.strip().lower() in {"y", "yes"}


def _diagnostic_config(
    args: argparse.Namespace, parser: argparse.ArgumentParser
) -> Config:
    if not 1 <= args.connect_timeout <= 300:
        parser.error("--connect-timeout must be between 1 and 300 seconds")
    try:
        return Config(
            target=args.target,
            controls=(
                tuple(args.controls) if args.controls is not None else ("example.org",)
            ),
            label=f"{args.label}-diagnostic",
            timeout=args.timeout,
            ports=tuple(args.ports) if args.ports is not None else (80, 443),
            output_dir=args.output_dir,
            include_sensitive=args.include_sensitive,
        )
    except (TypeError, ValueError) as error:
        parser.error(str(error))
    raise AssertionError("unreachable")


def _print_diagnostic_result(
    report, json_path, markdown_path, include_sensitive: bool
) -> None:
    print("")
    print("Post-connection diagnostic checks:")
    for check in report.checks:
        summary = redact_text(check.summary, include_sensitive)
        print(f"  {check.status:7} {check.title}: {summary}")
    print(f"Diagnostic JSON report: {json_path}")
    print(f"Diagnostic Markdown report: {markdown_path}")


def dispatch_connection(
    args: argparse.Namespace, parser: argparse.ArgumentParser
) -> int:
    config = _diagnostic_config(args, parser)
    adapter = detect_connection_adapter(timeout=args.connect_timeout)
    collector = detect_collector()
    service = ConnectionService(
        adapter,
        snapshot_provider=lambda: collector.collect(timeout=args.timeout),
    )
    plan = service.build_plan(args.ssid, profile_filter=args.profile)
    print(
        render_connection_plan(
            plan,
            config.target,
            list(config.controls),
            args.max_attempts,
        )
    )
    if not args.apply:
        print("")
        print(
            "Dry run only; no activation command was run. Use --apply to permit confirmed attempts."
        )
        return 0

    result = service.execute(
        plan,
        max_attempts=args.max_attempts,
        confirm=_confirm,
    )
    diagnosis_error: Exception | None = None
    if result.selected_profile is not None:
        try:
            report = run_diagnosis(config)
            json_path, markdown_path = write_reports(
                report,
                config.output_dir,
                config.include_sensitive,
            )
            _print_diagnostic_result(
                report,
                json_path,
                markdown_path,
                config.include_sensitive,
            )
        except Exception as error:
            # Restoration and the connection report must still happen after a probe error.
            diagnosis_error = error
    else:
        print("")
        print(
            "Domain probes were not run because no profile reported activation success."
        )

    service.restore_previous(plan, result, _confirm)
    connection_json, connection_markdown = write_connection_report(
        result,
        args.output_dir,
        args.label,
        args.include_sensitive,
    )
    print(render_connection_result(result))
    print(f"Connection JSON report: {connection_json}")
    print(f"Connection Markdown report: {connection_markdown}")
    if diagnosis_error is not None:
        message = redact_text(str(diagnosis_error), args.include_sensitive)
        print(
            f"whyfi: post-connection diagnostic failed: {type(diagnosis_error).__name__}: {message}",
            file=sys.stderr,
        )
    if result.status == "CANCELLED":
        return 130
    if diagnosis_error is not None:
        return 2
    if result.restoration and result.restoration.status != "SUCCESS":
        return 1
    return 0 if result.status == "CONNECTED" else 1
