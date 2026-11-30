from cloudguard.collectors.base import Collector
from cloudguard.collectors.cloudtrail import CloudTrailCollector
from cloudguard.collectors.ec2 import EC2Collector
from cloudguard.collectors.iam import IAMCollector
from cloudguard.collectors.rds import RDSCollector
from cloudguard.collectors.s3 import S3Collector

COLLECTORS: dict[str, type[Collector]] = {
    collector.service: collector
    for collector in (
        S3Collector,
        EC2Collector,
        IAMCollector,
        CloudTrailCollector,
        RDSCollector,
    )
}


def collectors_for(services: set[str]) -> list[Collector]:
    """Instantiate one collector per required service, in stable order."""
    return [
        collector_class()
        for service, collector_class in sorted(COLLECTORS.items())
        if service in services
    ]
