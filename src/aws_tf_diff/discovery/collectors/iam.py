"""
IAM collector — global service, runs once regardless of region list.

Discovers all IAM roles in the account.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from aws_tf_diff.discovery.base import BaseCollector, aws_retry
from aws_tf_diff.models.aws_resource import AWSResource

logger = logging.getLogger(__name__)


class IAMCollector(BaseCollector):
    SERVICE = "iam"
    RESOURCE_TYPES = ["role"]
    IS_GLOBAL = True  # IAM has no region; caller should use region="us-east-1"

    def collect(self) -> list[AWSResource]:
        client = self._client("iam")
        resources: list[AWSResource] = []
        try:
            resources.extend(self._collect_roles(client))
        except Exception as exc:
            logger.warning(
                "IAM role collection failed", extra={"error": str(exc)}
            )
        return resources

    @aws_retry
    def _collect_roles(self, client: Any) -> list[AWSResource]:
        paginator = client.get_paginator("list_roles")
        resources: list[AWSResource] = []
        now = datetime.now(timezone.utc)

        for page in paginator.paginate():
            for role in page.get("Roles", []):
                # Note: tags require a separate API call per role; we skip them
                # here to avoid O(n) API calls.  Roles can be re-tagged later
                # if needed via list_role_tags.
                role_name = role["RoleName"]
                arn = role["Arn"]

                attributes: dict[str, Any] = {
                    "path": role.get("Path"),
                    "max_session_duration": role.get("MaxSessionDuration"),
                    "description": role.get("Description"),
                    "create_date": (
                        role["CreateDate"].isoformat()
                        if role.get("CreateDate") else None
                    ),
                    # AssumeRolePolicyDocument is returned as a URL-encoded string
                    # by list_roles; we store it as-is for drift comparison.
                    "assume_role_policy_document": role.get("AssumeRolePolicyDocument"),
                }

                resources.append(AWSResource(
                    service=self.SERVICE,
                    resource_type="role",
                    arn=arn,
                    resource_id=role_name,
                    name=role_name,
                    tags={},   # omitted intentionally (see above)
                    region="global",
                    account_id=self._account_id,
                    attributes={k: v for k, v in attributes.items() if v is not None},
                    discovery_timestamp=now,
                ))

        logger.info("IAM roles collected", extra={"count": len(resources)})
        return resources
