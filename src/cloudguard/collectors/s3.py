
from typing import Any, ClassVar

from botocore.exceptions import ClientError

from cloudguard.collectors.base import Collector
from cloudguard.models import CollectionError, CollectionResult


class S3Collector(Collector):
    service = "s3"
    is_global = True

    BLOCK_PUBLIC_ACCESS_SETTINGS: ClassVar[list[str]] = [
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    ]

    def collect(
        self,
        session: Any,
        region: str | None = None,
    ) -> CollectionResult:

        s3 = session.client("s3", region_name=region)

        response = s3.list_buckets()
        buckets = response.get("Buckets", [])

        result = CollectionResult()

        for bucket in buckets:
            bucket_name = bucket["Name"]

            # --------------------------------------
            # 1. CHECK DEFAULT ENCRYPTION
            # --------------------------------------

            encryption_enabled = None

            try:
                s3.get_bucket_encryption(Bucket=bucket_name)
                encryption_enabled = True

            except ClientError as error:
                error_details = error.response.get("Error", {})
                error_code = error_details.get("Code", "Unknown")
                error_message = error_details.get("Message", str(error))

                if error_code == "ServerSideEncryptionConfigurationNotFoundError":
                    encryption_enabled = False

                else:
                    result.errors.append(
                        CollectionError(
                            service=self.service,
                            resource_id=bucket_name,
                            operation="get_bucket_encryption",
                            message=f"{error_code}: {error_message}",
                        )
                    )

            # --------------------------------------
            # 2. CHECK BLOCK PUBLIC ACCESS
            # --------------------------------------

            block_public_access = None

            try:
                response = s3.get_public_access_block(
                    Bucket=bucket_name
                )

                block_public_access = response.get(
                    "PublicAccessBlockConfiguration",
                    {},
                )

            except ClientError as error:
                error_details = error.response.get("Error", {})
                error_code = error_details.get("Code", "Unknown")
                error_message = error_details.get("Message", str(error))

                if error_code == "NoSuchPublicAccessBlockConfiguration":
                    # No bucket-level configuration means all four
                    # protections are treated as disabled.
                    block_public_access = {
                        setting: False
                        for setting in self.BLOCK_PUBLIC_ACCESS_SETTINGS
                    }

                else:
                    result.errors.append(
                        CollectionError(
                            service=self.service,
                            resource_id=bucket_name,
                            operation="get_public_access_block",
                            message=f"{error_code}: {error_message}",
                        )
                    )

            # --------------------------------------
            # 3. CHECK BUCKET VERSIONING
            # --------------------------------------

            versioning_status = None
            versioning_error = False

            try:
                response = s3.get_bucket_versioning(
                    Bucket=bucket_name
                )

                # None means versioning has never been enabled
                # when the API request succeeds.
                versioning_status = response.get("Status")

            except ClientError as error:
                versioning_error = True

                error_details = error.response.get("Error", {})
                error_code = error_details.get("Code", "Unknown")
                error_message = error_details.get("Message", str(error))

                result.errors.append(
                    CollectionError(
                        service=self.service,
                        resource_id=bucket_name,
                        operation="get_bucket_versioning",
                        message=f"{error_code}: {error_message}",
                    )
                )

            # --------------------------------------
            # 4. STORE NORMALIZED RESOURCE
            # --------------------------------------

            result.resources.append(
                {
                    "bucket_name": bucket_name,
                    "encryption_enabled": encryption_enabled,
                    "block_public_access": block_public_access,
                    "versioning_status": versioning_status,
                    "versioning_error": versioning_error,
                }
            )

        return result
