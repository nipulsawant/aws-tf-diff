"""
Lambda function collector.

SECURITY NOTE: list_functions returns Environment.Variables which may contain
application secrets.  These are passed through redact_lambda_attributes() before
being stored in AWSResource.attributes.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from aws_tf_diff.discovery.base import BaseCollector, aws_retry
from aws_tf_diff.models.aws_resource import AWSResource
from aws_tf_diff.security.redactor import Redactor, redact_lambda_attributes

if TYPE_CHECKING:
    from aws_tf_diff.config import SecurityConfig

logger = logging.getLogger(__name__)


class LambdaCollector(BaseCollector):
    SERVICE = "lambda"
    RESOURCE_TYPES = ["function"]

    def __init__(
        self,
        session: Any,
        region: str,
        account_id: str,
        security_config: "SecurityConfig | None" = None,
    ) -> None:
        super().__init__(session, region, account_id)
        self._redactor: Redactor | None = (
            Redactor(security_config) if security_config else None
        )

    def collect(self) -> list[AWSResource]:
        client = self._client("lambda")
        resources: list[AWSResource] = []
        try:
            resources.extend(self._collect_functions(client))
        except Exception as exc:
            logger.warning(
                "Lambda collection failed",
                extra={"region": self._region, "error": str(exc)},
            )
        return resources

    @aws_retry
    def _collect_functions(self, client: Any) -> list[AWSResource]:
        paginator = client.get_paginator("list_functions")
        resources: list[AWSResource] = []
        now = datetime.now(timezone.utc)

        for page in paginator.paginate():
            for fn in page.get("Functions", []):
                fn_name = fn["FunctionName"]
                arn = fn["FunctionArn"]
                tags: dict[str, str] = {}

                # Tags require a separate call
                try:
                    tag_resp = client.list_tags(Resource=arn)
                    tags = tag_resp.get("Tags", {})
                except Exception:
                    pass

                raw_attributes: dict[str, Any] = {
                    "runtime": fn.get("Runtime"),
                    "handler": fn.get("Handler"),
                    "description": fn.get("Description"),
                    "memory_size": fn.get("MemorySize"),
                    "timeout": fn.get("Timeout"),
                    "code_size": fn.get("CodeSize"),
                    "role": fn.get("Role"),
                    "architectures": fn.get("Architectures"),
                    "package_type": fn.get("PackageType"),
                    "environment": fn.get("Environment", {}),  # may contain secrets
                    "vpc_config": {
                        "vpc_id": fn.get("VpcConfig", {}).get("VpcId"),
                        "subnet_ids": fn.get("VpcConfig", {}).get("SubnetIds"),
                        "security_group_ids": fn.get("VpcConfig", {}).get("SecurityGroupIds"),
                    } if fn.get("VpcConfig", {}).get("VpcId") else None,
                    "last_modified": fn.get("LastModified"),
                    "code_sha256": fn.get("CodeSha256"),
                    "layers": [
                        {"arn": la.get("Arn"), "code_size": la.get("CodeSize")}
                        for la in fn.get("Layers", [])
                    ],
                    "ephemeral_storage_mb": fn.get("EphemeralStorage", {}).get("Size"),
                }

                # Apply targeted redaction to environment variables
                if self._redactor:
                    raw_attributes = redact_lambda_attributes(raw_attributes, self._redactor)

                resources.append(AWSResource(
                    service=self.SERVICE,
                    resource_type="function",
                    arn=arn,
                    resource_id=fn_name,
                    name=fn_name,
                    tags=tags,
                    region=self._region,
                    account_id=self._account_id,
                    attributes={k: v for k, v in raw_attributes.items() if v is not None},
                    discovery_timestamp=now,
                ))

        logger.info("Lambda functions collected", extra={"region": self._region, "count": len(resources)})
        return resources
