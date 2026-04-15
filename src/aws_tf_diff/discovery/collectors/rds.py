"""
RDS collector.

Discovers RDS DB instances in a region.
Note: AWS APIs never return passwords in describe calls, so no redaction is
needed here beyond what is already in the attributes selection.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from aws_tf_diff.discovery.base import BaseCollector, aws_retry
from aws_tf_diff.models.aws_resource import AWSResource

logger = logging.getLogger(__name__)


class RDSCollector(BaseCollector):
    SERVICE = "rds"
    RESOURCE_TYPES = ["db"]

    def collect(self) -> list[AWSResource]:
        client = self._client("rds")
        resources: list[AWSResource] = []
        try:
            resources.extend(self._collect_db_instances(client))
        except Exception as exc:
            logger.warning(
                "RDS collection failed",
                extra={"region": self._region, "error": str(exc)},
            )
        return resources

    @aws_retry
    def _collect_db_instances(self, client: Any) -> list[AWSResource]:
        paginator = client.get_paginator("describe_db_instances")
        resources: list[AWSResource] = []
        now = datetime.now(timezone.utc)

        for page in paginator.paginate():
            for db in page.get("DBInstances", []):
                db_id = db["DBInstanceIdentifier"]
                arn = db.get("DBInstanceArn", "")
                tags = self._tags_to_dict(db.get("TagList", []))

                attributes: dict[str, Any] = {
                    "engine": db.get("Engine"),
                    "engine_version": db.get("EngineVersion"),
                    "instance_class": db.get("DBInstanceClass"),
                    "db_name": db.get("DBName"),
                    "master_username": db.get("MasterUsername"),
                    "status": db.get("DBInstanceStatus"),
                    "multi_az": db.get("MultiAZ"),
                    "publicly_accessible": db.get("PubliclyAccessible"),
                    "storage_type": db.get("StorageType"),
                    "allocated_storage": db.get("AllocatedStorage"),
                    "max_allocated_storage": db.get("MaxAllocatedStorage"),
                    "storage_encrypted": db.get("StorageEncrypted"),
                    "vpc_id": db.get("DBSubnetGroup", {}).get("VpcId"),
                    "availability_zone": db.get("AvailabilityZone"),
                    "endpoint_address": db.get("Endpoint", {}).get("Address"),
                    "endpoint_port": db.get("Endpoint", {}).get("Port"),
                    "backup_retention_period": db.get("BackupRetentionPeriod"),
                    "deletion_protection": db.get("DeletionProtection"),
                    "iam_database_authentication_enabled": db.get("IAMDatabaseAuthenticationEnabled"),
                    "vpc_security_group_ids": [
                        sg["VpcSecurityGroupId"]
                        for sg in db.get("VpcSecurityGroups", [])
                        if sg.get("Status") == "active"
                    ],
                }

                resources.append(AWSResource(
                    service=self.SERVICE,
                    resource_type="db",
                    arn=arn,
                    resource_id=db_id,
                    name=db_id,
                    tags=tags,
                    region=self._region,
                    account_id=self._account_id,
                    attributes={k: v for k, v in attributes.items() if v is not None},
                    discovery_timestamp=now,
                ))

        logger.info("RDS instances collected", extra={"region": self._region, "count": len(resources)})
        return resources
