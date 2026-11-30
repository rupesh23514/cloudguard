from pathlib import Path

import pytest

from cloudguard.config import (
    ConfigError,
    Exclusion,
    apply_exclusions,
    load_config,
)
from cloudguard.models import Finding, Severity, Status


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "cloudguard.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def finding(rule_id="CG-S3-001", resource_id="site-bucket"):
    return Finding(
        rule_id=rule_id,
        title="t",
        severity=Severity.CRITICAL,
        status=Status.FAIL,
        service="s3",
        region="global",
        resource_id=resource_id,
        description="d",
        remediation="r",
    )


def test_defaults_when_no_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    config = load_config(env={})

    assert config.regions == []
    assert config.min_severity == Severity.INFO
    assert config.fail_on == Severity.HIGH
    assert config.exclude == []


def test_loads_documented_example(tmp_path):
    path = write(
        tmp_path,
        """
regions: [ap-south-1, us-east-1]
min_severity: medium
rules:
  disabled: [CG-COST-001]
exclude:
  - rule: CG-S3-001
    resource: my-public-website-bucket
    reason: Static website, public by design
""",
    )

    config = load_config(path, env={})

    assert config.regions == ["ap-south-1", "us-east-1"]
    assert config.min_severity == Severity.MEDIUM
    assert config.rules.disabled == ["CG-COST-001"]
    assert config.exclude[0].reason == "Static website, public by design"


def test_default_file_in_cwd_is_picked_up(tmp_path, monkeypatch):
    write(tmp_path, "fail_on: critical\n")
    monkeypatch.chdir(tmp_path)

    assert load_config(env={}).fail_on == Severity.CRITICAL


def test_env_overrides_file(tmp_path):
    path = write(tmp_path, "regions: [us-east-1]\nmin_severity: low\n")

    config = load_config(
        path,
        env={
            "CLOUDGUARD_REGIONS": "eu-west-1, ap-south-1",
            "CLOUDGUARD_MIN_SEVERITY": "HIGH",
        },
    )

    assert config.regions == ["eu-west-1", "ap-south-1"]
    assert config.min_severity == Severity.HIGH


def test_exclusion_without_reason_is_rejected(tmp_path):
    path = write(
        tmp_path,
        "exclude:\n  - rule: CG-S3-001\n    resource: b\n    reason: '  '\n",
    )

    with pytest.raises(ConfigError, match="reason"):
        load_config(path, env={})


def test_exclusion_missing_reason_field_is_rejected(tmp_path):
    path = write(tmp_path, "exclude:\n  - rule: CG-S3-001\n    resource: b\n")

    with pytest.raises(ConfigError, match=r"exclude\.0\.reason"):
        load_config(path, env={})


def test_unknown_key_is_rejected(tmp_path):
    path = write(tmp_path, "regoins: [us-east-1]\n")

    with pytest.raises(ConfigError, match="regoins"):
        load_config(path, env={})


def test_invalid_severity_is_rejected(tmp_path):
    path = write(tmp_path, "min_severity: urgent\n")

    with pytest.raises(ConfigError, match="min_severity"):
        load_config(path, env={})


def test_bad_yaml_is_rejected(tmp_path):
    path = write(tmp_path, "regions: [unclosed\n")

    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_config(path, env={})


def test_missing_explicit_file_is_rejected(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml", env={})


def test_apply_exclusions_exact_and_glob():
    exclusions = [
        Exclusion(rule="CG-S3-001", resource="site-bucket", reason="public site"),
        Exclusion(rule="CG-COST-*", resource="*", reason="cost checks not wanted"),
    ]
    findings = [
        finding(),
        finding(resource_id="private-bucket"),
        finding(rule_id="CG-COST-001", resource_id="vol-1"),
    ]

    kept, suppressed = apply_exclusions(findings, exclusions)

    assert [f.resource_id for f in kept] == ["private-bucket"]
    assert {f.resource_id for f in suppressed} == {"site-bucket", "vol-1"}
