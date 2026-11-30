"""Checks that keep docs, examples and helper scripts in sync with the code."""

import importlib.util
import json
import re
from datetime import UTC, datetime
from pathlib import Path

from cloudguard import __version__
from cloudguard.config import load_config
from cloudguard.models import Finding, ScanResult, Severity, Status
from cloudguard.reporters.console_reporter import render_console
from cloudguard.rules import load_builtin_rules
from cloudguard.rules.registry import get_all_rules

ROOT = Path(__file__).resolve().parents[2]


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_example_config_is_valid():
    config = load_config(ROOT / "cloudguard.yaml.example", env={})

    assert config.exclude[0].reason
    assert config.output.formats == ["console", "html"]


def test_readme_lists_every_rule():
    load_builtin_rules()
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    for rule in get_all_rules():
        assert f"`{rule.rule_id}`" in readme, f"{rule.rule_id} missing from README"


def test_every_rule_has_complete_metadata():
    load_builtin_rules()

    for rule in get_all_rules():
        assert re.fullmatch(r"CG-[A-Z0-9]+-\d{3}", rule.rule_id)
        assert rule.title and rule.description and rule.remediation
        assert isinstance(rule.compliance, list)


def test_changelog_has_entry_for_current_version():
    notes = load_script("changelog_notes")
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    assert "CG-S3-001" in notes.notes_for(__version__, text)


def test_iam_policy_doc_covers_collector_calls():
    policy = (ROOT / "docs" / "iam-policy.md").read_text(encoding="utf-8")

    for action in (
        "s3:ListAllMyBuckets",
        "ec2:DescribeAddresses",
        "iam:GetCredentialReport",
        "cloudtrail:GetEventSelectors",
        "rds:DescribeDBInstances",
    ):
        assert action in policy


def test_verify_e2e_script(tmp_path, capsys):
    verify = load_script("verify_e2e")
    outputs = {
        "public_bucket": {"value": "b"},
        "open_ssh_security_group": {"value": "sg-1"},
        "unencrypted_volume": {"value": "vol-1"},
        "unencrypted_volume_encrypted": {"value": False},
        "no_mfa_user": {"value": "u"},
        "idle_eip_allocation_id": {"value": None},
    }
    found = [
        ("CG-S3-001", "b"),
        ("CG-S3-003", "b"),
        ("CG-EC2-001", "sg-1"),
        ("CG-COST-001", "vol-1"),
        ("CG-IAM-001", "u"),
        ("CG-EC2-002", "vol-1"),
    ]
    report = {
        "findings": [
            {"rule_id": rule_id, "resource_id": resource, "status": "fail"}
            for rule_id, resource in found
        ]
    }
    (tmp_path / "out.json").write_text(json.dumps(outputs))
    (tmp_path / "report.json").write_text(json.dumps(report))

    assert verify.main(str(tmp_path / "out.json"), str(tmp_path / "report.json")) == 0

    report["findings"].pop()
    (tmp_path / "report.json").write_text(json.dumps(report))

    assert verify.main(str(tmp_path / "out.json"), str(tmp_path / "report.json")) == 1
    assert "MISSING CG-EC2-002" in capsys.readouterr().out


# --------------------------------------------------
# Console reporter modes
# --------------------------------------------------


def console_result():
    return ScanResult(
        account_id="123456789012",
        started_at=datetime.now(UTC),
        findings=[
            Finding(
                "CG-X-001",
                "t",
                Severity.CRITICAL,
                Status.FAIL,
                "s3",
                "global",
                "bucket-a",
                "bad",
                "fix it",
                ["CIS 1.1"],
            ),
            Finding(
                "CG-X-002",
                "t",
                Severity.LOW,
                Status.PASS,
                "s3",
                "global",
                "bucket-b",
                "ok",
                "No action required.",
            ),
        ],
    )


def test_console_ascii_mode_has_no_box_characters():
    report = render_console(console_result(), ascii_only=True)

    assert "bucket-a" in report
    assert all(ord(char) < 128 for char in report)


def test_console_plain_mode_has_no_ansi_codes():
    assert "\x1b[" not in render_console(console_result())


def test_console_color_mode_has_ansi_codes():
    assert "\x1b[" in render_console(console_result(), color=True)


def test_console_hides_passes_and_groups_remediation():
    report = render_console(console_result())

    assert "bucket-b" not in report
    assert "1 passed check(s) not shown" in report
    assert "CG-X-001 [CIS 1.1]: fix it" in report


def test_console_all_passed_message():
    result = console_result()
    result.findings = result.findings[1:]

    assert "All 1 checks passed." in render_console(result)
