"""
AWS session handling.

CloudGuard never asks for, stores or prints credentials. It relies on the
standard AWS credential chain (environment variables, shared profiles, SSO,
assumed roles) through boto3.
"""

import threading
from typing import Any

import boto3
from botocore.config import Config

from cloudguard import __version__

DEFAULT_REGION = "us-east-1"
ALL_REGIONS = "all"

CLIENT_CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": 5},
    user_agent_extra=f"cloudguard/{__version__}",
)


class ScanSession:
    """
    Wrap a boto3 Session so that every client gets retry settings and
    client creation is thread-safe.

    boto3 clients are thread-safe, but creating them from a shared Session
    is not, so creation happens under a lock.
    """

    def __init__(self, session: Any) -> None:
        self._session = session
        self._lock = threading.Lock()

    @property
    def region_name(self) -> str | None:
        return getattr(self._session, "region_name", None)

    def client(self, service_name: str, region_name: str | None = None) -> Any:
        with self._lock:
            return self._session.client(
                service_name,
                region_name=region_name,
                config=CLIENT_CONFIG,
            )


def build_session(profile: str | None = None) -> ScanSession:
    """Create a ScanSession from the standard AWS credential chain."""
    if profile:
        session = boto3.Session(profile_name=profile)
    else:
        session = boto3.Session()
    return ScanSession(session)


def resolve_regions(session: Any, requested: list[str] | None) -> list[str]:
    """
    Turn the requested regions into a concrete, de-duplicated list.

    - nothing requested: the session's default region, else us-east-1
    - "all": every region enabled for the account
    """
    if not requested:
        return [session.region_name or DEFAULT_REGION]

    if ALL_REGIONS in (region.lower() for region in requested):
        ec2 = session.client("ec2", region_name=session.region_name or DEFAULT_REGION)
        response = ec2.describe_regions(AllRegions=False)
        return sorted(region["RegionName"] for region in response["Regions"])

    return list(dict.fromkeys(requested))
