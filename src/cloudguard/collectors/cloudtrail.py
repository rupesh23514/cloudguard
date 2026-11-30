from typing import Any

from botocore.exceptions import ClientError

from cloudguard.collectors.base import (
    Collector,
    client_error_to_collection_error,
)
from cloudguard.models import CollectionResult

DEFAULT_REGION = "us-east-1"


def _has_all_management_events(selectors: dict[str, Any]) -> bool:
    """
    Return True when the trail records both read and write management events.

    Trails use either basic EventSelectors or AdvancedEventSelectors.
    """
    for selector in selectors.get("EventSelectors") or []:
        if selector.get("IncludeManagementEvents", True) and (
            selector.get("ReadWriteType", "All") == "All"
        ):
            return True

    for selector in selectors.get("AdvancedEventSelectors") or []:
        fields = {
            item.get("Field"): item
            for item in selector.get("FieldSelectors", [])
        }
        category = fields.get("eventCategory", {})
        if "Management" not in category.get("Equals", []):
            continue
        # A readOnly filter means only reads or only writes are recorded.
        if "readOnly" not in fields:
            return True

    return False


class CloudTrailCollector(Collector):
    """
    Collect every CloudTrail trail visible to the account.

    Produces one 'cloudtrail_account' resource so the rule can judge the
    account as a whole, and knows whether collection was complete.
    """

    service = "cloudtrail"
    is_global = True

    def collect(
        self,
        session: Any,
        region: str | None = None,
    ) -> CollectionResult:
        home = region or getattr(session, "region_name", None) or DEFAULT_REGION
        cloudtrail = session.client("cloudtrail", region_name=home)
        result = CollectionResult()

        try:
            trails = cloudtrail.describe_trails(
                includeShadowTrails=True
            ).get("trailList", [])
        except ClientError as error:
            result.errors.append(
                client_error_to_collection_error(
                    self.service, "trails", "describe_trails", error
                )
            )
            result.resources.append(
                {"resource_type": "cloudtrail_account", "trails": [], "complete": False}
            )
            return result

        complete = True
        normalized = []

        for trail in trails:
            arn = trail.get("TrailARN")
            is_logging = None
            management_events_all = None

            try:
                status = cloudtrail.get_trail_status(Name=arn)
                is_logging = bool(status.get("IsLogging"))
            except ClientError as error:
                complete = False
                result.errors.append(
                    client_error_to_collection_error(
                        self.service, arn, "get_trail_status", error
                    )
                )

            try:
                selectors = cloudtrail.get_event_selectors(TrailName=arn)
                management_events_all = _has_all_management_events(selectors)
            except ClientError as error:
                complete = False
                result.errors.append(
                    client_error_to_collection_error(
                        self.service, arn, "get_event_selectors", error
                    )
                )

            normalized.append(
                {
                    "name": trail.get("Name"),
                    "arn": arn,
                    "home_region": trail.get("HomeRegion"),
                    "is_multi_region": bool(trail.get("IsMultiRegionTrail")),
                    "is_logging": is_logging,
                    "management_events_all": management_events_all,
                }
            )

        # Shadow trails make a multi-region trail appear once per region.
        unique = {trail["arn"]: trail for trail in normalized}
        result.resources.append(
            {
                "resource_type": "cloudtrail_account",
                "trails": sorted(unique.values(), key=lambda t: t["arn"] or ""),
                "complete": complete,
            }
        )
        return result
