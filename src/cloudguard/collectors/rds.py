from typing import Any

from botocore.exceptions import ClientError

from cloudguard.collectors.base import (
    Collector,
    client_error_to_collection_error,
)
from cloudguard.models import CollectionResult


class RDSCollector(Collector):
    """Collect RDS DB instances and their network exposure settings."""

    service = "rds"
    is_global = False

    def collect(
        self,
        session: Any,
        region: str | None = None,
    ) -> CollectionResult:
        rds = session.client("rds", region_name=region)
        result = CollectionResult()

        try:
            paginator = rds.get_paginator("describe_db_instances")

            for page in paginator.paginate():
                for instance in page.get("DBInstances", []):
                    result.resources.append(
                        {
                            "resource_type": "db_instance",
                            "db_instance_id": instance.get(
                                "DBInstanceIdentifier"
                            ),
                            "engine": instance.get("Engine"),
                            "publicly_accessible": instance.get(
                                "PubliclyAccessible"
                            ),
                        }
                    )

        except ClientError as error:
            result.errors.append(
                client_error_to_collection_error(
                    self.service,
                    "db_instances",
                    "describe_db_instances",
                    error,
                )
            )

        return result
