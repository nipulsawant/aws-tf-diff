"""
AWS resource discovery orchestrator.

Coordinates parallel discovery across regions and services.  Each region runs
its collectors concurrently; IAM and S3 (global) run exactly once.

Design:
  - ThreadPoolExecutor for concurrency (boto3 is thread-safe at the client level)
  - A collector failure is logged as a warning; other collectors continue
  - Returns a flat list of AWSResource + an AWSInventory wrapper
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

from aws_tf_diff.config import AppConfig
from aws_tf_diff.discovery.base import BaseCollector
from aws_tf_diff.discovery.collectors import (
    EC2Collector,
    ELBCollector,
    IAMCollector,
    LambdaCollector,
    RDSCollector,
    S3Collector,
    VPCCollector,
)
from aws_tf_diff.models.aws_resource import AWSInventory, AWSResource
from aws_tf_diff.security.audit_log import AuditLogger

logger = logging.getLogger(__name__)

# Services supported in this version
SUPPORTED_SERVICES = ["ec2", "iam", "s3", "rds", "lambda", "elbv2"]


class AWSDiscoverer:
    """
    Orchestrates multi-region, multi-service AWS resource discovery.

    Usage:
        discoverer = AWSDiscoverer(config, audit_logger)
        inventory = discoverer.discover(execution_id="abc-123")
    """

    def __init__(self, config: AppConfig, audit_logger: AuditLogger) -> None:
        self._config = config
        self._audit = audit_logger

    def discover(self, execution_id: str) -> AWSInventory:
        """
        Run the full discovery pipeline.

        Returns:
            AWSInventory with all discovered resources and metadata.
        """
        start = datetime.now(timezone.utc)
        session = self._build_session()
        account_id = self._resolve_account_id(session)

        logger.info(
            "Starting AWS discovery",
            extra={"account_id": account_id, "regions": self._config.aws.regions},
        )
        self._audit.source_accessed(source_type="aws_api", location=f"account:{account_id}")

        all_resources: list[AWSResource] = []
        errors: list[dict[str, str]] = []

        # --- Regional collectors (run per region, in parallel) ---
        with ThreadPoolExecutor(max_workers=len(self._config.aws.regions)) as region_pool:
            region_futures = {
                region_pool.submit(
                    self._discover_region,
                    session=session,
                    region=region,
                    account_id=account_id,
                ): region
                for region in self._config.aws.regions
            }
            for future in as_completed(region_futures):
                region = region_futures[future]
                try:
                    resources, region_errors = future.result()
                    all_resources.extend(resources)
                    errors.extend(region_errors)
                except Exception as exc:
                    msg = f"Region {region} discovery failed: {exc}"
                    logger.error(msg)
                    errors.append({"region": region, "service": "all", "error": str(exc)})

        # --- Global collectors (IAM, S3) — run once ---
        global_resources, global_errors = self._discover_global(session, account_id)
        all_resources.extend(global_resources)
        errors.extend(global_errors)

        duration = (datetime.now(timezone.utc) - start).total_seconds()
        logger.info(
            "AWS discovery complete",
            extra={"total_resources": len(all_resources), "duration_s": round(duration, 2)},
        )

        return AWSInventory(
            execution_id=execution_id,
            account_id=account_id,
            scanned_regions=self._config.aws.regions,
            supported_services=SUPPORTED_SERVICES,
            resource_count=len(all_resources),
            errors=errors,
            resources=all_resources,
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _discover_region(
        self,
        session: boto3.Session,
        region: str,
        account_id: str,
    ) -> tuple[list[AWSResource], list[dict[str, str]]]:
        """Run all regional collectors for one region concurrently."""
        security_config = self._config.security

        collector_classes: list[type[BaseCollector]] = [
            EC2Collector,
            VPCCollector,
            RDSCollector,
            ELBCollector,
        ]

        resources: list[AWSResource] = []
        errors: list[dict[str, str]] = []

        # Lambda needs SecurityConfig for env-var redaction
        lambda_collector = LambdaCollector(session, region, account_id, security_config)
        collector_instances: list[BaseCollector] = [
            cls(session, region, account_id) for cls in collector_classes
        ]
        collector_instances.append(lambda_collector)

        max_workers = min(len(collector_instances), self._config.aws.max_concurrency)
        with ThreadPoolExecutor(max_workers=max_workers) as svc_pool:
            futures = {
                svc_pool.submit(c.collect): c.__class__.__name__
                for c in collector_instances
            }
            for future in as_completed(futures):
                collector_name = futures[future]
                try:
                    found = future.result()
                    resources.extend(found)
                    logger.debug(
                        "Collector finished",
                        extra={"collector": collector_name, "region": region, "count": len(found)},
                    )
                except Exception as exc:
                    msg = str(exc)
                    logger.warning(
                        "Collector failed (non-fatal)",
                        extra={"collector": collector_name, "region": region, "error": msg},
                    )
                    self._audit.discovery_error(
                        service=collector_name, region=region, error=msg
                    )
                    errors.append({"region": region, "service": collector_name, "error": msg})

        return resources, errors

    def _discover_global(
        self,
        session: boto3.Session,
        account_id: str,
    ) -> tuple[list[AWSResource], list[dict[str, str]]]:
        """Collect IAM and S3 — global services, run once."""
        resources: list[AWSResource] = []
        errors: list[dict[str, str]] = []

        global_collectors: list[BaseCollector] = [
            IAMCollector(session, "us-east-1", account_id),
            S3Collector(session, "us-east-1", account_id),
        ]
        for collector in global_collectors:
            try:
                found = collector.collect()
                resources.extend(found)
            except Exception as exc:
                msg = str(exc)
                logger.warning(
                    "Global collector failed",
                    extra={"collector": collector.__class__.__name__, "error": msg},
                )
                self._audit.discovery_error(
                    service=collector.__class__.__name__,
                    region="global",
                    error=msg,
                )
                errors.append({"region": "global", "service": collector.__class__.__name__, "error": msg})

        return resources, errors

    def _build_session(self) -> boto3.Session:
        """
        Build a boto3 Session, optionally assuming a role.

        Uses AssumeRole if aws.assume_role_arn is configured; otherwise falls
        back to the default credential chain (env vars, instance profile, etc.).
        """
        aws_cfg = self._config.aws
        base_session = boto3.Session(profile_name=aws_cfg.profile)

        if not aws_cfg.assume_role_arn:
            return base_session

        # Assume the configured role and return a session with short-lived creds.
        logger.info("Assuming role for AWS discovery", extra={"role": aws_cfg.assume_role_arn})
        sts = base_session.client("sts", region_name=self._config.aws.regions[0])

        assume_kwargs: dict[str, Any] = {
            "RoleArn": aws_cfg.assume_role_arn,
            "RoleSessionName": aws_cfg.session_name,
            "DurationSeconds": 3600,
        }
        if aws_cfg.external_id:
            assume_kwargs["ExternalId"] = aws_cfg.external_id

        creds = sts.assume_role(**assume_kwargs)["Credentials"]

        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )

    def _resolve_account_id(self, session: boto3.Session) -> str:
        """Return the AWS account ID for the current session."""
        try:
            sts = session.client("sts", region_name=self._config.aws.regions[0])
            return sts.get_caller_identity()["Account"]
        except ClientError as exc:
            logger.warning("Could not resolve account ID: %s", exc)
            return "unknown"
