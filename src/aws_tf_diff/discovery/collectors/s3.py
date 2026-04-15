"""
S3 bucket collector — global service.

Lists all buckets and enriches each with its region and basic configuration.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from botocore.exceptions import ClientError

from aws_tf_diff.discovery.base import BaseCollector, aws_retry
from aws_tf_diff.models.aws_resource import AWSResource

logger = logging.getLogger(__name__)


class S3Collector(BaseCollector):
    SERVICE = "s3"
    RESOURCE_TYPES = ["bucket"]
    IS_GLOBAL = True

    def collect(self) -> list[AWSResource]:
        # s3.list_buckets works with any region endpoint; use us-east-1.
        client = self._client("s3")
        resources: list[AWSResource] = []

        try:
            response = client.list_buckets()
        except Exception as exc:
            logger.warning("S3 list_buckets failed", extra={"error": str(exc)})
            return resources

        now = datetime.now(timezone.utc)

        for bucket in response.get("Buckets", []):
            bucket_name = bucket["Name"]
            try:
                resource = self._describe_bucket(client, bucket_name, now)
                if resource:
                    resources.append(resource)
            except Exception as exc:
                logger.warning(
                    "S3 bucket description failed",
                    extra={"bucket": bucket_name, "error": str(exc)},
                )

        logger.info("S3 buckets collected", extra={"count": len(resources)})
        return resources

    @aws_retry
    def _describe_bucket(
        self, client: Any, bucket_name: str, now: datetime
    ) -> AWSResource | None:
        # Get region
        try:
            loc_response = client.get_bucket_location(Bucket=bucket_name)
            # None → us-east-1 (AWS quirk)
            region = loc_response.get("LocationConstraint") or "us-east-1"
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchBucket":
                return None  # Bucket was deleted after list_buckets returned
            raise

        # Build ARN
        arn = f"arn:aws:s3:::{bucket_name}"

        # Versioning
        versioning_status: str | None = None
        try:
            v = client.get_bucket_versioning(Bucket=bucket_name)
            versioning_status = v.get("Status")  # "Enabled" | "Suspended" | None
        except ClientError:
            pass

        # Public access block
        public_access_block: dict[str, bool] = {}
        try:
            pab = client.get_public_access_block(Bucket=bucket_name)
            public_access_block = pab.get("PublicAccessBlockConfiguration", {})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
                pass  # Leave empty dict

        # Tags
        tags: dict[str, str] = {}
        try:
            t = client.get_bucket_tagging(Bucket=bucket_name)
            tags = self._tags_to_dict(t.get("TagSet", []))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchTagSet":
                pass

        return AWSResource(
            service=self.SERVICE,
            resource_type="bucket",
            arn=arn,
            resource_id=bucket_name,
            name=bucket_name,
            tags=tags,
            region=region,
            account_id=self._account_id,
            attributes={
                "versioning": versioning_status,
                "public_access_block": public_access_block or None,
            },
            discovery_timestamp=now,
        )
