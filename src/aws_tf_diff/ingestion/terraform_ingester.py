"""
Terraform state ingester.

Reads a Terraform state file from S3, parses it (schema version 4),
and produces a normalised TerraformInventory.

State schema v4 structure:
  {
    "version": 4,
    "terraform_version": "1.5.7",
    "serial": 42,
    "lineage": "...",
    "outputs": {},
    "resources": [
      {
        "module": "module.vpc",    # optional
        "mode": "managed",         # "managed" | "data" (we skip "data")
        "type": "aws_vpc",
        "name": "main",
        "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
        "instances": [
          {
            "index_key": null | int | str,   # null, count index, or for_each key
            "schema_version": 1,
            "attributes": { ... },
            "sensitive_attributes": [],
            "dependencies": []
          }
        ]
      }
    ]
  }

SECURITY: Sensitive attributes are redacted immediately after parsing, before
the TerraformResource objects are created.  The raw state dict is never stored.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional, Union

import boto3
from botocore.exceptions import ClientError
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from aws_tf_diff.config import AppConfig
from aws_tf_diff.models.terraform_resource import TerraformInventory, TerraformResource
from aws_tf_diff.security.audit_log import AuditLogger
from aws_tf_diff.security.redactor import Redactor

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Identifier extraction — maps TF resource type to the attribute keys that
# hold AWS-side identifiers.  "id" is always attempted as a fallback.
# ---------------------------------------------------------------------------

_NAME_ATTRIBUTE_KEYS: dict[str, str] = {
    "aws_lambda_function":    "function_name",
    "aws_s3_bucket":          "bucket",
    "aws_iam_role":           "name",
    "aws_iam_user":           "name",
    "aws_iam_group":          "name",
    "aws_iam_policy":         "name",
    "aws_security_group":     "name",
    "aws_db_instance":        "identifier",
    "aws_lb":                 "name",
    "aws_alb":                "name",
    "aws_elb":                "name",
    "aws_cloudwatch_log_group": "name",
    "aws_sns_topic":          "name",
    "aws_sqs_queue":          "name",
    "aws_key_pair":           "key_name",
    "aws_nat_gateway":        "tags.Name",
    "aws_vpc":                "tags.Name",
    "aws_subnet":             "tags.Name",
    "aws_instance":           "tags.Name",
    "aws_route_table":        "tags.Name",
    "aws_internet_gateway":   "tags.Name",
}


def _extract_aws_identifiers(
    tf_type: str,
    attributes: dict[str, Any],
) -> dict[str, str]:
    """
    Extract AWS-side identifiers from a Terraform resource's attributes.

    Returns a dict with keys: id, arn, name (whichever are present).
    """
    identifiers: dict[str, str] = {}

    # Universal: 'id' and 'arn' are present in almost all AWS resources.
    if id_val := attributes.get("id"):
        identifiers["id"] = str(id_val)
    if arn_val := attributes.get("arn"):
        identifiers["arn"] = str(arn_val)

    # Type-specific name extraction
    name_key = _NAME_ATTRIBUTE_KEYS.get(tf_type, "")
    if name_key:
        if "." in name_key:
            # Dotted path, e.g. "tags.Name"
            outer, inner = name_key.split(".", 1)
            outer_val = attributes.get(outer)
            if isinstance(outer_val, dict):
                name_val = outer_val.get(inner)
                if name_val:
                    identifiers["name"] = str(name_val)
        else:
            name_val = attributes.get(name_key)
            if name_val:
                identifiers["name"] = str(name_val)

    return identifiers


def _build_terraform_address(
    module_path: str,
    resource_type: str,
    resource_name: str,
    index_key: Optional[Union[str, int]],
) -> str:
    """Construct a canonical Terraform resource address."""
    base = f"{resource_type}.{resource_name}"
    if module_path:
        base = f"{module_path}.{base}"
    if index_key is not None:
        if isinstance(index_key, str):
            base = f'{base}["{index_key}"]'
        else:
            base = f"{base}[{index_key}]"
    return base


def _clean_provider_string(raw: str) -> str:
    """Normalise provider string, e.g. 'provider["registry.terraform.io/..."]' → clean form."""
    # Strip provider["..."] wrapper if present
    if raw.startswith('provider["') and raw.endswith('"]'):
        return raw[len('provider["'):-2]
    return raw


# ---------------------------------------------------------------------------
# Main ingester
# ---------------------------------------------------------------------------

class TerraformIngester:
    """
    Downloads and parses a Terraform state file from S3.

    Usage:
        ingester = TerraformIngester(config, audit_logger)
        inventory = ingester.ingest(execution_id="abc-123")
    """

    def __init__(self, config: AppConfig, audit_logger: AuditLogger) -> None:
        self._config = config
        self._audit = audit_logger
        self._redactor = Redactor(config.security)

    def ingest(self, execution_id: str) -> TerraformInventory:
        """
        Download state from S3, parse it, apply redaction, and return inventory.

        Returns:
            TerraformInventory with normalised resources.

        Raises:
            ValueError: If the state file format is unsupported.
            ClientError: If S3 download fails after retries.
        """
        tf_cfg = self._config.terraform
        s3_uri = tf_cfg.s3_uri

        logger.info("Ingesting Terraform state", extra={"location": s3_uri})
        self._audit.source_accessed(source_type="s3_terraform_state", location=s3_uri)

        raw_state = self._download_state(
            bucket=tf_cfg.state_bucket,
            key=tf_cfg.state_key,
            region=tf_cfg.state_region,
            assume_role_arn=tf_cfg.assume_role_arn,
        )

        resources = self._parse_state(raw_state, s3_uri)

        logger.info(
            "Terraform state ingested",
            extra={"resource_count": len(resources), "location": s3_uri},
        )

        return TerraformInventory(
            execution_id=execution_id,
            source_state_location=s3_uri,
            terraform_version=raw_state.get("terraform_version"),
            state_serial=raw_state.get("serial"),
            resource_count=len(resources),
            resources=resources,
        )

    # ------------------------------------------------------------------
    # Download
    # ------------------------------------------------------------------

    @retry(
        retry=retry_if_exception_type(ClientError),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        stop=stop_after_attempt(4),
        reraise=True,
    )
    def _download_state(
        self,
        bucket: str,
        key: str,
        region: str,
        assume_role_arn: Optional[str],
    ) -> dict[str, Any]:
        session = self._build_s3_session(region, assume_role_arn)
        s3 = session.client("s3", region_name=region)

        logger.debug("Downloading state file", extra={"bucket": bucket, "key": key})
        response = s3.get_object(Bucket=bucket, Key=key)
        raw_bytes = response["Body"].read()

        try:
            state: dict[str, Any] = json.loads(raw_bytes)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Terraform state file is not valid JSON: {exc}") from exc

        version = state.get("version")
        if version != 4:
            raise ValueError(
                f"Unsupported Terraform state schema version: {version!r}. "
                "Only version 4 (Terraform >= 0.13) is supported."
            )

        return state

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------

    def _parse_state(
        self,
        state: dict[str, Any],
        source_location: str,
    ) -> list[TerraformResource]:
        """Parse state v4 resources list into TerraformResource objects."""
        resources: list[TerraformResource] = []
        now = datetime.now(timezone.utc)
        redaction_total = 0

        for raw_resource in state.get("resources", []):
            # Skip data sources — they're read-only references, not managed resources.
            if raw_resource.get("mode") != "managed":
                continue

            # Skip non-AWS providers
            provider = _clean_provider_string(raw_resource.get("provider", ""))
            if "hashicorp/aws" not in provider and "aws" not in provider.lower():
                logger.debug(
                    "Skipping non-AWS resource",
                    extra={"type": raw_resource.get("type"), "provider": provider},
                )
                continue

            tf_type = raw_resource.get("type", "")
            resource_name = raw_resource.get("name", "")
            raw_module = raw_resource.get("module", "")

            for instance in raw_resource.get("instances", []):
                index_key = instance.get("index_key")  # None | int | str
                raw_attrs = instance.get("attributes", {})

                # --- Redaction (mutates a copy; raw_attrs is never stored) ---
                redacted_attrs, keys_redacted = self._apply_redaction(tf_type, raw_attrs)
                redaction_total += keys_redacted

                # --- Identifier extraction (from the original attrs) ---
                aws_ids = _extract_aws_identifiers(tf_type, raw_attrs)

                address = _build_terraform_address(
                    module_path=raw_module,
                    resource_type=tf_type,
                    resource_name=resource_name,
                    index_key=index_key,
                )

                resources.append(TerraformResource(
                    terraform_address=address,
                    terraform_type=tf_type,
                    provider=provider,
                    module_path=raw_module,
                    resource_name=resource_name,
                    instance_key=index_key,
                    aws_identifiers=aws_ids,
                    attributes=redacted_attrs,
                    source_state_location=source_location,
                    ingestion_timestamp=now,
                ))

        if redaction_total > 0:
            self._audit.redaction_applied(
                resource_type="terraform_state_attributes",
                keys_redacted=redaction_total,
            )

        return resources

    def _apply_redaction(
        self,
        tf_type: str,
        raw_attrs: dict[str, Any],
    ) -> tuple[dict[str, Any], int]:
        """
        Redact sensitive attributes from a resource's attribute dict.

        Returns:
            (redacted_dict, count_of_redacted_keys)
        """
        if not self._config.security.redact_attributes:
            return dict(raw_attrs), 0

        redacted = self._redactor.redact(dict(raw_attrs))
        assert isinstance(redacted, dict)

        # Count how many top-level keys were redacted (for audit)
        keys_redacted = sum(
            1 for k in raw_attrs
            if redacted.get(k) == self._config.security.redaction_placeholder
            and raw_attrs.get(k) != self._config.security.redaction_placeholder
        )
        return redacted, keys_redacted

    # ------------------------------------------------------------------
    # Session helpers
    # ------------------------------------------------------------------

    def _build_s3_session(
        self,
        region: str,
        assume_role_arn: Optional[str],
    ) -> boto3.Session:
        """Build a boto3 session for S3 access, optionally assuming a role."""
        tf_cfg = self._config.terraform
        aws_cfg = self._config.aws

        # Use terraform-specific role if configured, else fall back to aws role
        role_arn = assume_role_arn or aws_cfg.assume_role_arn

        base_session = boto3.Session(profile_name=aws_cfg.profile)
        if not role_arn:
            return base_session

        sts = base_session.client("sts", region_name=region)
        assume_kwargs: dict[str, Any] = {
            "RoleArn": role_arn,
            "RoleSessionName": f"{aws_cfg.session_name}-tf-state",
            "DurationSeconds": 900,  # state download is quick; 15 min is plenty
        }
        if aws_cfg.external_id:
            assume_kwargs["ExternalId"] = aws_cfg.external_id

        creds = sts.assume_role(**assume_kwargs)["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
