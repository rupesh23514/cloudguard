import os
import sys
from copy import copy
from pathlib import Path

import boto3
import typer
from botocore.exceptions import BotoCoreError, ClientError

from cloudguard import __version__
from cloudguard.collectors import collectors_for
from cloudguard.config import ConfigError, apply_exclusions, load_config
from cloudguard.engine.orchestrator import ScanOrchestrator
from cloudguard.models import ScanResult, Severity, Status
from cloudguard.reporters.console_reporter import render_console
from cloudguard.reporters.html_reporter import render_html
from cloudguard.reporters.json_reporter import render_json
from cloudguard.rules import load_builtin_rules
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import get_all_rules, get_rule
from cloudguard.session import ScanSession, resolve_regions
from cloudguard.utils.errors import describe_aws_error
from cloudguard.utils.logging import configure_logging

# --------------------------------------------------
# APPLICATION
# --------------------------------------------------

app = typer.Typer(
    name="cloudguard",
    help="CloudGuard - Read-only AWS security misconfiguration scanner.",
    no_args_is_help=True,
)

rules_app = typer.Typer(
    help="Manage and inspect security rules.",
    no_args_is_help=True,
)

app.add_typer(rules_app, name="rules")


# --------------------------------------------------
# CLI OPTIONS
# --------------------------------------------------

PROFILE_OPTION = typer.Option(
    None,
    "--profile",
    help="AWS CLI profile to use.",
)

REGION_OPTION = typer.Option(
    None,
    "--region",
    "-r",
    help="AWS region to scan. Repeat for several, or use 'all' for every enabled region.",
)

OUTPUT_OPTION = typer.Option(
    None,
    "--output",
    help="Report format: console, json, or html. Default: console, or output.formats from the config.",
)

OUTPUT_FILE_OPTION = typer.Option(
    None,
    "--output-file",
    help="File path for saving a JSON or HTML report.",
)

SEVERITY_OPTION = typer.Option(
    None,
    "--severity",
    help=(
        "Minimum severity to include: critical, high, medium, low, or info. "
        "Default: info."
    ),
)

FAIL_ON_OPTION = typer.Option(
    None,
    "--fail-on",
    help=(
        "Exit with code 1 if a failed finding meets this severity "
        "threshold. Default: high."
    ),
)

RULES_OPTION = typer.Option(
    None,
    "--rules",
    help="Security rule IDs to execute. Can be specified multiple times.",
)

CONFIG_OPTION = typer.Option(
    None,
    "--config",
    help="Path to a cloudguard.yaml config file (default: ./cloudguard.yaml).",
)

WORKERS_OPTION = typer.Option(
    None,
    "--workers",
    min=1,
    max=64,
    help="Parallel collector threads. Default: 8.",
)

VERBOSE_OPTION = typer.Option(
    False,
    "--verbose",
    "-v",
    help="Show progress and per-rule timing on stderr.",
)

QUIET_OPTION = typer.Option(
    False,
    "--quiet",
    "-q",
    help="Only show errors on stderr.",
)


# --------------------------------------------------
# SEVERITY PRIORITY
# --------------------------------------------------

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

OUTPUT_FORMATS = ("console", "json", "html")
FILE_EXTENSIONS = {"json": "json", "html": "html"}
RENDERERS = {"json": render_json, "html": render_html}


# --------------------------------------------------
# ROOT COMMAND
# --------------------------------------------------


@app.callback()
def cli_callback():
    """CloudGuard CLI application."""


# --------------------------------------------------
# VERSION COMMAND
# --------------------------------------------------


@app.command()
def version():
    """Display CloudGuard version."""

    typer.echo(f"CloudGuard version {__version__}")


# --------------------------------------------------
# RULES LIST COMMAND
# --------------------------------------------------


@rules_app.command("list")
def list_rules():
    """Display all registered security rules."""

    load_builtin_rules()

    registered_rules = get_all_rules()

    if not registered_rules:
        typer.echo("No security rules registered.")
        return

    typer.echo(f"{'RULE ID':<15} {'SEVERITY':<12} {'SERVICE':<12} TITLE")
    typer.echo("-" * 80)

    for rule in sorted(
        registered_rules,
        key=lambda item: item.rule_id,
    ):
        typer.echo(
            f"{rule.rule_id:<15} "
            f"{rule.severity.value:<12} "
            f"{rule.service:<12} "
            f"{rule.title}"
        )


# --------------------------------------------------
# RULES SHOW COMMAND
# --------------------------------------------------


@rules_app.command("show")
def show_rule(rule_id: str):
    """Display detailed information about a security rule."""

    load_builtin_rules()

    try:
        rule = get_rule(rule_id)

    except KeyError:
        typer.echo(
            f"Rule not found: {rule_id}",
            err=True,
        )
        raise typer.Exit(code=1) from None

    typer.echo(f"Rule ID:     {rule.rule_id}")
    typer.echo(f"Title:       {rule.title}")
    typer.echo(f"Severity:    {rule.severity.value}")
    typer.echo(f"Service:     {rule.service}")
    typer.echo(f"Description: {rule.description}")
    typer.echo(f"Remediation: {rule.remediation}")

    typer.echo(f"Compliance:  {', '.join(rule.compliance) or 'Not mapped'}")


# --------------------------------------------------
# SCAN HELPERS
# --------------------------------------------------


def _parse_severity(value: str | None, default: Severity, option: str) -> Severity:
    if value is None:
        return default

    try:
        return Severity(value.lower())

    except ValueError:
        raise typer.BadParameter(
            f"{option} must be critical, high, medium, low, or info."
        ) from None


def _select_rules(
    requested: list[str] | None,
    disabled: list[str],
) -> list[type[Rule]]:
    """Pick rules from --rules, or all rules minus the disabled ones."""

    load_builtin_rules()

    available_rules = get_all_rules()
    available_rule_ids = {rule.rule_id for rule in available_rules}

    if requested:
        unknown_rules = [
            rule_id for rule_id in requested if rule_id not in available_rule_ids
        ]

        if unknown_rules:
            raise typer.BadParameter(f"Unknown rule IDs: {', '.join(unknown_rules)}")

        selected_rule_ids = set(requested)

        return [rule for rule in available_rules if rule.rule_id in selected_rule_ids]

    unknown_disabled = sorted(set(disabled) - available_rule_ids)

    if unknown_disabled:
        typer.echo(
            "Invalid configuration: unknown rule IDs in "
            f"rules.disabled: {', '.join(unknown_disabled)}",
            err=True,
        )
        raise typer.Exit(code=2)

    return [rule for rule in available_rules if rule.rule_id not in set(disabled)]


def _write_report(path: Path, report: str, label: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(report, encoding="utf-8")

    except OSError as error:
        typer.echo(
            f"Could not save report: {error}",
            err=True,
        )
        raise typer.Exit(code=2) from error

    typer.echo(f"{label.upper()} report saved to: {path}")


def _use_color() -> bool:
    """Color only for an interactive terminal, and never with NO_COLOR set."""
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _stdout_is_utf8() -> bool:
    encoding = (getattr(sys.stdout, "encoding", None) or "").lower()
    return encoding.replace("-", "").replace("_", "") in ("utf8", "utf8sig")


def _summary_line(result: ScanResult, suppressed: int) -> str:
    duration = result.duration_seconds
    timing = f" in {duration:.1f}s" if duration is not None else ""
    regions = ", ".join(result.regions) or "default"

    return (
        f"Scanned {regions} with {result.rules_run} rule(s){timing}: "
        f"{result.passed_findings} passed, {result.failed_findings} failed, "
        f"{result.error_findings + len(result.errors)} error(s), "
        f"{suppressed} suppressed."
    )


# --------------------------------------------------
# SCAN COMMAND
# --------------------------------------------------


@app.command()
def scan(
    profile: str | None = PROFILE_OPTION,
    regions: list[str] = REGION_OPTION,
    output: str | None = OUTPUT_OPTION,
    output_file: str | None = OUTPUT_FILE_OPTION,
    severity: str | None = SEVERITY_OPTION,
    fail_on: str | None = FAIL_ON_OPTION,
    rules: list[str] = RULES_OPTION,
    config_file: Path | None = CONFIG_OPTION,
    workers: int | None = WORKERS_OPTION,
    verbose: bool = VERBOSE_OPTION,
    quiet: bool = QUIET_OPTION,
):
    """Scan AWS resources for security misconfigurations."""

    if verbose and quiet:
        raise typer.BadParameter("--verbose and --quiet cannot be used together.")

    configure_logging(verbose=verbose, quiet=quiet)

    # ----------------------------------------------
    # 1. LOAD CONFIG (file + environment) AND MERGE CLI FLAGS
    # ----------------------------------------------

    try:
        config = load_config(config_file)

    except ConfigError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error

    profile = profile or config.profile
    requested_regions = regions or config.regions or None
    minimum_severity = _parse_severity(severity, config.min_severity, "Severity")
    fail_threshold = _parse_severity(fail_on, config.fail_on, "Fail-on")
    max_workers = workers or config.max_workers

    # ----------------------------------------------
    # 2. VALIDATE OUTPUT FORMAT
    # ----------------------------------------------

    if output is not None and output not in OUTPUT_FORMATS:
        raise typer.BadParameter("Output must be 'console', 'json', or 'html'.")

    if output_file and output in (None, "console"):
        raise typer.BadParameter(
            "--output-file requires --output json or --output html."
        )

    if output is not None:
        formats = [output]
    else:
        formats = list(dict.fromkeys(config.output.formats))

    # ----------------------------------------------
    # 3. SELECT RULES
    # ----------------------------------------------

    selected_rules = _select_rules(rules, config.rules.disabled)

    # ----------------------------------------------
    # 4. RUN THE SCAN
    # ----------------------------------------------

    if not quiet:
        typer.echo("Starting CloudGuard scan...", err=True)

    try:
        if profile:
            session = ScanSession(boto3.Session(profile_name=profile))
        else:
            session = ScanSession(boto3.Session())

        scan_regions = resolve_regions(session, requested_regions)

        orchestrator = ScanOrchestrator(
            session=session,
            collectors=collectors_for({rule.service for rule in selected_rules}),
            # The orchestrator calls evaluate() on instances, not classes.
            rules=[rule_class() for rule_class in selected_rules],
            max_workers=max_workers,
        )

        scan_result = orchestrator.run_scan(regions=scan_regions)

    except (BotoCoreError, ClientError) as error:
        typer.echo(
            f"AWS scan failed: {describe_aws_error(error)}",
            err=True,
        )
        raise typer.Exit(code=3) from error

    except ValueError as error:
        typer.echo(
            f"Invalid scan configuration: {error}",
            err=True,
        )
        raise typer.Exit(code=2) from error

    # ----------------------------------------------
    # 5. APPLY EXCLUSIONS (accepted risks)
    # ----------------------------------------------

    kept_findings, suppressed = apply_exclusions(
        scan_result.findings,
        config.exclude,
    )

    if suppressed:
        typer.echo(
            f"{len(suppressed)} finding(s) suppressed by config exclusions.",
            err=True,
        )

    scan_result = copy(scan_result)
    scan_result.findings = kept_findings

    # ----------------------------------------------
    # 6. APPLY SEVERITY FILTER TO REPORT
    #    (the fail-on gate below still sees every finding)
    # ----------------------------------------------

    report_result = copy(scan_result)
    report_result.findings = [
        finding
        for finding in scan_result.findings
        if SEVERITY_ORDER[finding.severity] <= SEVERITY_ORDER[minimum_severity]
    ]

    # ----------------------------------------------
    # 7. RENDER REPORTS (always, even if the scan was incomplete)
    # ----------------------------------------------

    for report_format in formats:
        if report_format == "console":
            typer.echo(
                render_console(
                    report_result,
                    color=_use_color(),
                    ascii_only=not _stdout_is_utf8(),
                )
            )
            continue

        report = RENDERERS[report_format](report_result)

        if output is not None:
            if output_file:
                _write_report(Path(output_file), report, report_format)
            else:
                typer.echo(report)
        else:
            path = config.output.directory / (
                f"cloudguard-report.{FILE_EXTENSIONS[report_format]}"
            )
            _write_report(path, report, report_format)

    # ----------------------------------------------
    # 8. SUMMARY AND COMPLETENESS
    # ----------------------------------------------

    if not quiet:
        typer.echo(_summary_line(scan_result, len(suppressed)), err=True)

    incomplete = bool(scan_result.errors) or scan_result.error_findings > 0

    if scan_result.errors:
        typer.echo(
            f"SCAN INCOMPLETE: {len(scan_result.errors)} error(s) occurred.",
            err=True,
        )

        for message in scan_result.errors:
            typer.echo(f"  - {message}", err=True)

    elif incomplete:
        typer.echo(
            "SCAN INCOMPLETE: One or more rules returned ERROR findings.",
            err=True,
        )

    # ----------------------------------------------
    # 9. CI/CD FAIL-ON SECURITY GATE
    #    1 = blocking findings, 3 = incomplete scan, 0 = clean
    # ----------------------------------------------

    threshold_priority = SEVERITY_ORDER[fail_threshold]

    blocking_findings = [
        finding
        for finding in scan_result.findings
        if (
            finding.status == Status.FAIL
            and SEVERITY_ORDER[finding.severity] <= threshold_priority
        )
    ]

    if blocking_findings:
        typer.echo(
            f"Security gate FAILED: "
            f"{len(blocking_findings)} finding(s) "
            f"meet the --fail-on {fail_threshold.value} threshold.",
            err=True,
        )

        raise typer.Exit(code=1)

    if incomplete:
        raise typer.Exit(code=3)

    typer.echo(
        f"Security gate PASSED: "
        f"No failed findings meet the "
        f"--fail-on {fail_threshold.value} threshold.",
        err=True,
    )


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------


def main():
    app()


if __name__ == "__main__":
    main()
