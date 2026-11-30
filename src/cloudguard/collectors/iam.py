import csv
import io
import time
from collections.abc import Callable
from typing import Any

from botocore.exceptions import ClientError

from cloudguard.collectors.base import (
    Collector,
    client_error_to_collection_error,
)
from cloudguard.models import CollectionError, CollectionResult

ROOT_USER = "<root_account>"


def _parse_bool(value: str | None) -> bool | None:
    """Credential report booleans are the strings 'true' and 'false'."""
    if value == "true":
        return True
    if value == "false":
        return False
    return None


def _parse_date(value: str | None) -> str | None:
    """Return an ISO 8601 timestamp, or None for 'N/A' style values."""
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    return value


class IAMCollector(Collector):
    """
    Collect IAM users, root account usage and the password policy.

    Users and the root account come from the IAM credential report, which
    covers console access, MFA and access key age in a single API call.
    """

    service = "iam"
    is_global = True

    REPORT_POLL_ATTEMPTS = 10
    REPORT_POLL_SECONDS = 2.0

    def __init__(self, sleep: Callable[[float], None] = time.sleep) -> None:
        self._sleep = sleep

    def collect(
        self,
        session: Any,
        region: str | None = None,
    ) -> CollectionResult:
        iam = session.client("iam", region_name=region)
        result = CollectionResult()

        self._collect_credential_report(iam, result)
        self._collect_password_policy(iam, result)

        return result

    # --------------------------------------------------
    # CREDENTIAL REPORT
    # --------------------------------------------------

    def _fetch_credential_report(self, iam: Any) -> str | None:
        """Generate the credential report and wait until it is ready."""
        for _ in range(self.REPORT_POLL_ATTEMPTS):
            state = iam.generate_credential_report().get("State")

            if state == "COMPLETE":
                try:
                    content = iam.get_credential_report()["Content"]
                except ClientError as error:
                    code = error.response.get("Error", {}).get("Code")
                    if code not in ("ReportInProgress", "ReportNotPresent"):
                        raise
                else:
                    if isinstance(content, bytes):
                        content = content.decode("utf-8")
                    return content

            self._sleep(self.REPORT_POLL_SECONDS)

        return None

    def _collect_credential_report(
        self,
        iam: Any,
        result: CollectionResult,
    ) -> None:
        try:
            content = self._fetch_credential_report(iam)
        except ClientError as error:
            result.errors.append(
                client_error_to_collection_error(
                    self.service,
                    "credential_report",
                    "get_credential_report",
                    error,
                )
            )
            return

        if content is None:
            result.errors.append(
                CollectionError(
                    service=self.service,
                    resource_id="credential_report",
                    operation="generate_credential_report",
                    message="Credential report was not ready in time.",
                )
            )
            return

        for row in csv.DictReader(io.StringIO(content)):
            access_keys = [
                {
                    "key_number": number,
                    "active": _parse_bool(row.get(f"access_key_{number}_active")),
                    "last_rotated": _parse_date(
                        row.get(f"access_key_{number}_last_rotated")
                    ),
                }
                for number in (1, 2)
            ]

            if row.get("user") == ROOT_USER:
                result.resources.append(
                    {
                        "resource_type": "root_account",
                        "mfa_active": _parse_bool(row.get("mfa_active")),
                        "access_keys_active": any(
                            key["active"] for key in access_keys
                        ),
                        "password_last_used": _parse_date(
                            row.get("password_last_used")
                        ),
                    }
                )
                continue

            result.resources.append(
                {
                    "resource_type": "iam_user",
                    "user_name": row.get("user"),
                    "password_enabled": _parse_bool(row.get("password_enabled")),
                    "mfa_active": _parse_bool(row.get("mfa_active")),
                    "access_keys": access_keys,
                }
            )

    # --------------------------------------------------
    # PASSWORD POLICY
    # --------------------------------------------------

    def _collect_password_policy(
        self,
        iam: Any,
        result: CollectionResult,
    ) -> None:
        try:
            policy = iam.get_account_password_policy()["PasswordPolicy"]
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") == "NoSuchEntity":
                policy = None
            else:
                result.errors.append(
                    client_error_to_collection_error(
                        self.service,
                        "password_policy",
                        "get_account_password_policy",
                        error,
                    )
                )
                return

        result.resources.append(
            {
                "resource_type": "password_policy",
                "policy": policy,
            }
        )
