import logging
from unittest.mock import Mock

import boto3
import pytest
from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    NoRegionError,
    ProfileNotFound,
)
from moto import mock_aws

from cloudguard.session import CLIENT_CONFIG, ScanSession, resolve_regions
from cloudguard.utils.errors import describe_aws_error
from cloudguard.utils.logging import configure_logging, get_logger


def client_error(code):
    return ClientError({"Error": {"Code": code, "Message": "boom"}}, "Op")


# --------------------------------------------------
# ScanSession
# --------------------------------------------------


def test_scan_session_passes_retry_config():
    inner = Mock(region_name="eu-west-1")

    session = ScanSession(inner)
    session.client("s3", region_name="us-east-1")

    inner.client.assert_called_once_with(
        "s3", region_name="us-east-1", config=CLIENT_CONFIG
    )
    assert session.region_name == "eu-west-1"


def test_client_config_uses_adaptive_retries():
    # botocore stores max_attempts=5 retries as 6 total attempts.
    assert CLIENT_CONFIG.retries == {"mode": "adaptive", "total_max_attempts": 6}


def test_scan_session_region_name_tolerates_plain_objects():
    assert ScanSession(object()).region_name is None


# --------------------------------------------------
# resolve_regions
# --------------------------------------------------


def test_resolve_regions_defaults_to_session_region():
    assert resolve_regions(ScanSession(Mock(region_name="ap-south-1")), None) == [
        "ap-south-1"
    ]


def test_resolve_regions_falls_back_to_us_east_1():
    assert resolve_regions(ScanSession(Mock(region_name=None)), []) == ["us-east-1"]


def test_resolve_regions_deduplicates_in_order():
    session = ScanSession(Mock(region_name=None))

    assert resolve_regions(session, ["eu-west-1", "us-east-1", "eu-west-1"]) == [
        "eu-west-1",
        "us-east-1",
    ]


def test_resolve_regions_all_lists_enabled_regions(monkeypatch):
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    with mock_aws():
        session = ScanSession(
            boto3.Session(
                aws_access_key_id="testing",
                aws_secret_access_key="testing",
                region_name="us-east-1",
            )
        )

        regions = resolve_regions(session, ["ALL"])

    assert "us-east-1" in regions
    assert "eu-west-1" in regions
    assert regions == sorted(regions)


# --------------------------------------------------
# describe_aws_error
# --------------------------------------------------


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (NoCredentialsError(), "No AWS credentials found"),
        (ProfileNotFound(profile="nope"), "list-profiles"),
        (NoRegionError(), "No AWS region set"),
        (EndpointConnectionError(endpoint_url="https://x"), "Could not reach AWS"),
        (client_error("ExpiredToken"), "expired"),
        (client_error("InvalidClientTokenId"), "rejected the credentials"),
        (client_error("AccessDenied"), "SecurityAudit"),
        (client_error("Throttling"), "AWS error"),
    ],
)
def test_describe_aws_error(error, expected):
    assert expected in describe_aws_error(error)


# --------------------------------------------------
# logging
# --------------------------------------------------


@pytest.mark.parametrize(
    ("verbose", "quiet", "level"),
    [
        (False, False, logging.WARNING),
        (True, False, logging.DEBUG),
        (False, True, logging.ERROR),
    ],
)
def test_configure_logging_levels(verbose, quiet, level):
    configure_logging(verbose=verbose, quiet=quiet)

    logger = logging.getLogger("cloudguard")
    assert logger.level == level
    assert len(logger.handlers) == 1
    assert get_logger("x").name == "cloudguard.x"


def test_configure_logging_does_not_stack_handlers():
    configure_logging()
    configure_logging()

    assert len(logging.getLogger("cloudguard").handlers) == 1
