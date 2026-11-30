from datetime import UTC, datetime, timedelta

import pytest

from cloudguard.models import Severity, Status
from cloudguard.rules.iam.access_keys import IAMAccessKeyRotationRule
from cloudguard.rules.iam.mfa import IAMConsoleUserMFARule
from cloudguard.rules.iam.password_policy import IAMPasswordPolicyRule
from cloudguard.rules.iam.root_account import RootAccountUsageRule

NOW = datetime(2026, 6, 1, tzinfo=UTC)


def iso(days_ago: int) -> str:
    return (NOW - timedelta(days=days_ago)).isoformat()


def user(name="alice", password=True, mfa=False, keys=None):
    return {
        "resource_type": "iam_user",
        "user_name": name,
        "password_enabled": password,
        "mfa_active": mfa,
        "access_keys": keys or [],
    }


# --------------------------------------------------
# CG-IAM-001 console user without MFA
# --------------------------------------------------


@pytest.mark.parametrize(
    ("password", "mfa", "expected"),
    [
        (True, False, Status.FAIL),
        (True, True, Status.PASS),
        (False, False, Status.PASS),
        (None, False, Status.ERROR),
    ],
)
def test_mfa_rule_statuses(password, mfa, expected):
    findings = IAMConsoleUserMFARule().evaluate(
        [user(password=password, mfa=mfa)], "global"
    )

    assert len(findings) == 1
    assert findings[0].status == expected
    assert findings[0].resource_id == "alice"
    assert findings[0].severity == Severity.HIGH


def test_mfa_rule_ignores_other_resource_types():
    resources = [
        {"resource_type": "root_account"},
        {"resource_type": "password_policy"},
    ]

    assert IAMConsoleUserMFARule().evaluate(resources, "global") == []


# --------------------------------------------------
# CG-IAM-002 access key age
# --------------------------------------------------


def test_access_key_older_than_90_days_fails():
    keys = [{"key_number": 1, "active": True, "last_rotated": iso(120)}]

    findings = IAMAccessKeyRotationRule(now=NOW).evaluate([user(keys=keys)], "global")

    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert findings[0].resource_id == "alice/access_key_1"
    assert "120 days" in findings[0].description


def test_recent_access_key_passes():
    keys = [{"key_number": 2, "active": True, "last_rotated": iso(10)}]

    findings = IAMAccessKeyRotationRule(now=NOW).evaluate([user(keys=keys)], "global")

    assert findings[0].status == Status.PASS
    assert findings[0].resource_id == "alice/access_key_2"


def test_key_exactly_90_days_old_passes():
    keys = [{"key_number": 1, "active": True, "last_rotated": iso(90)}]

    findings = IAMAccessKeyRotationRule(now=NOW).evaluate([user(keys=keys)], "global")

    assert findings[0].status == Status.PASS


def test_inactive_keys_are_skipped():
    keys = [{"key_number": 1, "active": False, "last_rotated": iso(400)}]

    assert IAMAccessKeyRotationRule(now=NOW).evaluate([user(keys=keys)], "global") == []


def test_active_key_without_rotation_date_is_error():
    keys = [{"key_number": 1, "active": True, "last_rotated": None}]

    findings = IAMAccessKeyRotationRule(now=NOW).evaluate([user(keys=keys)], "global")

    assert findings[0].status == Status.ERROR


# --------------------------------------------------
# CG-IAM-003 root account
# --------------------------------------------------


def root(keys=False, last_used=None):
    return {
        "resource_type": "root_account",
        "mfa_active": True,
        "access_keys_active": keys,
        "password_last_used": last_used,
    }


def test_root_with_access_keys_fails():
    findings = RootAccountUsageRule(now=NOW).evaluate([root(keys=True)], "global")

    assert findings[0].status == Status.FAIL
    assert findings[0].severity == Severity.CRITICAL
    assert "access keys" in findings[0].description


def test_root_recent_sign_in_fails():
    findings = RootAccountUsageRule(now=NOW).evaluate(
        [root(last_used=iso(5))], "global"
    )

    assert findings[0].status == Status.FAIL
    assert "5 days ago" in findings[0].description


def test_root_unused_without_keys_passes():
    findings = RootAccountUsageRule(now=NOW).evaluate(
        [root(last_used=iso(200))], "global"
    )

    assert findings[0].status == Status.PASS
    assert findings[0].resource_id == "root"


# --------------------------------------------------
# CG-IAM-004 password policy
# --------------------------------------------------


def policy(value):
    return {"resource_type": "password_policy", "policy": value}


def test_missing_password_policy_fails():
    findings = IAMPasswordPolicyRule().evaluate([policy(None)], "global")

    assert findings[0].status == Status.FAIL
    assert "no account password policy" in findings[0].description


def test_short_password_policy_fails():
    findings = IAMPasswordPolicyRule().evaluate(
        [policy({"MinimumPasswordLength": 8, "PasswordReusePrevention": 24})],
        "global",
    )

    assert findings[0].status == Status.FAIL
    assert "minimum length is 8" in findings[0].description
    assert "reuse" not in findings[0].description


def test_strong_password_policy_passes():
    findings = IAMPasswordPolicyRule().evaluate(
        [policy({"MinimumPasswordLength": 14, "PasswordReusePrevention": 24})],
        "global",
    )

    assert findings[0].status == Status.PASS
    assert findings[0].remediation == "No action required."
