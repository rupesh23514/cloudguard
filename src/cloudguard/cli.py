
from copy import copy
from pathlib import Path

import boto3
import typer
from botocore.exceptions import BotoCoreError, ClientError

from cloudguard.collectors import collectors_for
from cloudguard.config import ConfigError, apply_exclusions, load_config
from cloudguard.engine.orchestrator import ScanOrchestrator
from cloudguard.models import Severity, Status
from cloudguard.reporters.console_reporter import render_console
from cloudguard.reporters.html_reporter import render_html
from cloudguard.reporters.json_reporter import render_json
from cloudguard.rules import load_builtin_rules
from cloudguard.rules.registry import get_all_rules, get_rule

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
    help="AWS region to scan. Can be specified multiple times.",
)

OUTPUT_OPTION = typer.Option(
    "console",
    "--output",
    help="Report format: console, json, or html.",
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

    typer.echo("CloudGuard version 0.1.0")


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

    typer.echo(
        f"{'RULE ID':<15} {'SEVERITY':<12} {'SERVICE':<10} TITLE"
    )
    typer.echo("-" * 80)

    for rule in sorted(
        registered_rules,
        key=lambda item: item.rule_id,
    ):
        typer.echo(
            f"{rule.rule_id:<15} "
            f"{rule.severity.value:<12} "
            f"{rule.service:<10} "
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
        raise typer.Exit(code=1)

    typer.echo(f"Rule ID:     {rule.rule_id}")
    typer.echo(f"Title:       {rule.title}")
    typer.echo(f"Severity:    {rule.severity.value}")
    typer.echo(f"Service:     {rule.service}")
    typer.echo(f"Description: {rule.description}")
    typer.echo(f"Remediation: {rule.remediation}")

    typer.echo(
        f"Compliance:  {', '.join(rule.compliance) or 'Not mapped'}"
    )


# --------------------------------------------------
# SCAN COMMAND
# --------------------------------------------------

@app.command()
def scan(
    profile: str | None = PROFILE_OPTION,
    regions: list[str] = REGION_OPTION,
    output: str = OUTPUT_OPTION,
    output_file: str | None = OUTPUT_FILE_OPTION,
    severity: str = SEVERITY_OPTION,
    fail_on: str = FAIL_ON_OPTION,
    rules: list[str] = RULES_OPTION,
    config_file: Path | None = CONFIG_OPTION,
):
    """Scan AWS resources for security misconfigurations."""

    # ----------------------------------------------
    # 0. LOAD CONFIG (file + environment)
    # ----------------------------------------------

    try:
        config = load_config(config_file)

    except ConfigError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error

    profile = profile or config.profile
    regions = regions or config.regions or None

    # ----------------------------------------------
    # 1. VALIDATE SEVERITY FILTER
    # ----------------------------------------------

    if severity is None:
        minimum_severity = config.min_severity

    else:
        try:
            minimum_severity = Severity(severity.lower())

        except ValueError:
            raise typer.BadParameter(
                "Severity must be critical, high, medium, low, or info."
            )

    # ----------------------------------------------
    # 2. VALIDATE FAIL-ON THRESHOLD
    # ----------------------------------------------

    if fail_on is None:
        fail_threshold = config.fail_on

    else:
        try:
            fail_threshold = Severity(fail_on.lower())

        except ValueError:
            raise typer.BadParameter(
                "Fail-on must be critical, high, medium, low, or info."
            )

    # ----------------------------------------------
    # 3. VALIDATE OUTPUT FORMAT
    # ----------------------------------------------

    if output not in ("console", "json", "html"):
        raise typer.BadParameter(
            "Output must be 'console', 'json', or 'html'."
        )

    if output_file and output == "console":
        raise typer.BadParameter(
            "--output-file requires --output json or --output html."
        )

    # ----------------------------------------------
    # 4. LOAD AND VALIDATE RULES
    # ----------------------------------------------

    load_builtin_rules()

    available_rules = get_all_rules()

    if rules:
        available_rule_ids = {
            rule.rule_id for rule in available_rules
        }

        unknown_rules = [
            rule_id
            for rule_id in rules
            if rule_id not in available_rule_ids
        ]

        if unknown_rules:
            raise typer.BadParameter(
                f"Unknown rule IDs: {', '.join(unknown_rules)}"
            )

        selected_rule_ids = set(rules)

        selected_rules = [
            rule
            for rule in available_rules
            if rule.rule_id in selected_rule_ids
        ]

    else:
        available_rule_ids = {
            rule.rule_id for rule in available_rules
        }

        unknown_disabled = sorted(
            set(config.rules.disabled) - available_rule_ids
        )

        if unknown_disabled:
            typer.echo(
                "Invalid configuration: unknown rule IDs in "
                f"rules.disabled: {', '.join(unknown_disabled)}",
                err=True,
            )
            raise typer.Exit(code=2)

        disabled = set(config.rules.disabled)

        selected_rules = [
            rule
            for rule in available_rules
            if rule.rule_id not in disabled
        ]

    # ----------------------------------------------
    # 5. INITIALIZE AWS SESSION
    # ----------------------------------------------

    typer.echo("Starting CloudGuard scan...")

    try:
        if profile:
            session = boto3.Session(profile_name=profile)
        else:
            session = boto3.Session()

        # ------------------------------------------
        # 6. SELECT REQUIRED COLLECTORS
        # ------------------------------------------

        required_services = {
            rule.service for rule in selected_rules
        }

        collectors = collectors_for(required_services)

        # ------------------------------------------
        # 7. INITIALIZE ORCHESTRATOR
        # ------------------------------------------

        orchestrator = ScanOrchestrator(
            session=session,
            collectors=collectors,
            # The orchestrator calls evaluate() on instances, not classes.
            rules=[rule_class() for rule_class in selected_rules],
        )

        # ------------------------------------------
        # 8. EXECUTE SCAN
        # ------------------------------------------

        scan_result = orchestrator.run_scan(
            regions=regions
        )

    except (BotoCoreError, ClientError) as error:
        typer.echo(
            f"AWS scan failed: {error}",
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
    # 9. CHECK SCAN COMPLETENESS
    # ----------------------------------------------

    if scan_result.errors:
        typer.echo(
            f"SCAN INCOMPLETE: {len(scan_result.errors)} error(s) occurred.",
            err=True,
        )

        for error in scan_result.errors:
            typer.echo(f"  - {error}", err=True)

        raise typer.Exit(code=3)

    if any(
        finding.status == Status.ERROR
        for finding in scan_result.findings
    ):
        typer.echo(
            "SCAN INCOMPLETE: One or more rules returned ERROR findings.",
            err=True,
        )
        raise typer.Exit(code=3)

    # ----------------------------------------------
    # 10. APPLY EXCLUSIONS (accepted risks)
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
    # 11. APPLY SEVERITY FILTER TO REPORT
    # ----------------------------------------------

    filtered_findings = [
        finding
        for finding in scan_result.findings
        if SEVERITY_ORDER[finding.severity]
        <= SEVERITY_ORDER[minimum_severity]
    ]

    # Keep original findings for CI/CD evaluation.
    filtered_result = copy(scan_result)
    filtered_result.findings = filtered_findings

    # ----------------------------------------------
    # 12. GENERATE REPORT
    # ----------------------------------------------

    if output == "json":
        report = render_json(filtered_result)

    elif output == "html":
        report = render_html(filtered_result)

    else:
        typer.echo(render_console(filtered_result))
        report = None

    # ----------------------------------------------
    # 13. SAVE OR DISPLAY REPORT
    # ----------------------------------------------

    if report is not None:

        if output_file:
            try:
                Path(output_file).write_text(
                    report,
                    encoding="utf-8",
                )

                typer.echo(
                    f"{output.upper()} report saved to: {output_file}"
                )

            except OSError as error:
                typer.echo(
                    f"Could not save report: {error}",
                    err=True,
                )
                raise typer.Exit(code=2) from error

        else:
            typer.echo(report)

    # ----------------------------------------------
    # 14. CI/CD FAIL-ON SECURITY GATE
    # ----------------------------------------------

    threshold_priority = SEVERITY_ORDER[fail_threshold]

    blocking_findings = [
        finding
        for finding in scan_result.findings
        if (
            finding.status == Status.FAIL
            and SEVERITY_ORDER[finding.severity]
            <= threshold_priority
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

    typer.echo(
        f"Security gate PASSED: "
        f"No failed findings meet the "
        f"--fail-on {fail_threshold.value} threshold."
    )


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

def main():
    app()


if __name__ == "__main__":
    main()
