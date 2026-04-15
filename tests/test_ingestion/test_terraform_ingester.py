"""
Unit tests for TerraformIngester.

Uses a local fixture state file injected via a mock S3 client.
No real AWS calls are made.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from aws_tf_diff.config import AppConfig
from aws_tf_diff.ingestion.terraform_ingester import (
    TerraformIngester,
    _build_terraform_address,
    _extract_aws_identifiers,
)
from aws_tf_diff.security.audit_log import AuditLogger


FIXTURE_DIR = Path(__file__).parent.parent / "fixtures"

PLACEHOLDER = "[REDACTED]"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_mock_audit() -> AuditLogger:
    mock = MagicMock(spec=AuditLogger)
    return mock


def _mock_s3_get_object(state_data: dict[str, Any]) -> Any:
    """Return a mock boto3 S3 client whose get_object returns state_data."""
    body = MagicMock()
    body.read.return_value = json.dumps(state_data).encode()

    client = MagicMock()
    client.get_object.return_value = {"Body": body}
    return client


# ---------------------------------------------------------------------------
# Address builder
# ---------------------------------------------------------------------------

class TestBuildTerraformAddress:
    def test_root_module_no_index(self) -> None:
        addr = _build_terraform_address("", "aws_instance", "web", None)
        assert addr == "aws_instance.web"

    def test_root_module_with_count_index(self) -> None:
        addr = _build_terraform_address("", "aws_instance", "web", 0)
        assert addr == "aws_instance.web[0]"

    def test_root_module_with_for_each_key(self) -> None:
        addr = _build_terraform_address("", "aws_subnet", "private", "us-east-1a")
        assert addr == 'aws_subnet.private["us-east-1a"]'

    def test_nested_module(self) -> None:
        addr = _build_terraform_address("module.vpc", "aws_vpc", "main", None)
        assert addr == "module.vpc.aws_vpc.main"

    def test_deeply_nested_module(self) -> None:
        addr = _build_terraform_address("module.network.module.vpc", "aws_subnet", "pub", 2)
        assert addr == "module.network.module.vpc.aws_subnet.pub[2]"


# ---------------------------------------------------------------------------
# Identifier extraction
# ---------------------------------------------------------------------------

class TestExtractAWSIdentifiers:
    def test_instance_with_arn_and_id(self) -> None:
        attrs = {
            "id": "i-0abc123",
            "arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123",
            "tags": {"Name": "web"},
        }
        ids = _extract_aws_identifiers("aws_instance", attrs)
        assert ids["id"] == "i-0abc123"
        assert ids["arn"] == "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123"
        assert ids["name"] == "web"

    def test_lambda_function_name(self) -> None:
        attrs = {
            "id": "my-func",
            "arn": "arn:aws:lambda:us-east-1:123456789012:function:my-func",
            "function_name": "my-func",
        }
        ids = _extract_aws_identifiers("aws_lambda_function", attrs)
        assert ids["name"] == "my-func"

    def test_s3_bucket_name(self) -> None:
        attrs = {"id": "my-bucket", "bucket": "my-bucket", "arn": "arn:aws:s3:::my-bucket"}
        ids = _extract_aws_identifiers("aws_s3_bucket", attrs)
        assert ids["name"] == "my-bucket"

    def test_iam_role_name(self) -> None:
        attrs = {"id": "my-role", "name": "my-role", "arn": "arn:aws:iam::123:role/my-role"}
        ids = _extract_aws_identifiers("aws_iam_role", attrs)
        assert ids["name"] == "my-role"

    def test_no_name_key_for_unknown_type(self) -> None:
        attrs = {"id": "res-123"}
        ids = _extract_aws_identifiers("aws_some_unknown_type", attrs)
        assert ids["id"] == "res-123"
        assert "name" not in ids

    def test_empty_attributes(self) -> None:
        ids = _extract_aws_identifiers("aws_instance", {})
        assert ids == {}


# ---------------------------------------------------------------------------
# Ingester integration (mocked S3)
# ---------------------------------------------------------------------------

class TestTerraformIngester:
    def _make_ingester(self, config: AppConfig, state: dict) -> TerraformIngester:
        """Create ingester with S3 mocked to return *state*."""
        ingester = TerraformIngester(config, _make_mock_audit())
        mock_client = _mock_s3_get_object(state)
        ingester._build_s3_session = MagicMock(
            return_value=MagicMock(
                client=MagicMock(return_value=mock_client)
            )
        )
        return ingester

    def test_parses_managed_resources(self, app_config: AppConfig, sample_tf_state: dict) -> None:
        ingester = self._make_ingester(app_config, sample_tf_state)
        inventory = ingester.ingest("test-exec-1")

        # data source (aws_caller_identity) should be skipped
        # 5 managed resources in fixture
        assert inventory.resource_count == 5
        assert len(inventory.resources) == 5

    def test_resource_types(self, app_config: AppConfig, sample_tf_state: dict) -> None:
        ingester = self._make_ingester(app_config, sample_tf_state)
        inventory = ingester.ingest("test-exec-2")

        types = {r.terraform_type for r in inventory.resources}
        assert "aws_instance" in types
        assert "aws_vpc" in types
        assert "aws_iam_role" in types
        assert "aws_s3_bucket" in types
        assert "aws_lambda_function" in types
        # data source must be excluded
        assert "aws_caller_identity" not in types

    def test_redaction_of_password_field(self, app_config: AppConfig, sample_tf_state: dict) -> None:
        ingester = self._make_ingester(app_config, sample_tf_state)
        inventory = ingester.ingest("test-exec-3")

        instance = next(r for r in inventory.resources if r.terraform_type == "aws_instance")
        assert instance.attributes.get("password") == PLACEHOLDER
        assert instance.attributes.get("user_data") == PLACEHOLDER
        # Non-sensitive attrs preserved
        assert instance.attributes.get("instance_type") == "t3.medium"

    def test_lambda_env_var_redaction(self, app_config: AppConfig, sample_tf_state: dict) -> None:
        ingester = self._make_ingester(app_config, sample_tf_state)
        inventory = ingester.ingest("test-exec-4")

        fn = next(r for r in inventory.resources if r.terraform_type == "aws_lambda_function")
        env = fn.attributes.get("environment", {})
        # "environment" is a container key: the redactor recurses into it.
        # Inside, "variables" matches the sensitive_key_patterns → entire block redacted.
        # This is conservative/safe behavior: no env var values leak.
        variables = env.get("variables") or env.get("Variables")
        assert variables == PLACEHOLDER

    def test_aws_identifiers_populated(self, app_config: AppConfig, sample_tf_state: dict) -> None:
        ingester = self._make_ingester(app_config, sample_tf_state)
        inventory = ingester.ingest("test-exec-5")

        vpc = next(r for r in inventory.resources if r.terraform_type == "aws_vpc")
        assert vpc.aws_id == "vpc-0a1b2c3d4e5f60001"
        assert vpc.aws_arn == "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0a1b2c3d4e5f60001"

    def test_metadata_populated(self, app_config: AppConfig, sample_tf_state: dict) -> None:
        ingester = self._make_ingester(app_config, sample_tf_state)
        inventory = ingester.ingest("test-exec-6")

        assert inventory.terraform_version == "1.5.7"
        assert inventory.state_serial == 12
        assert inventory.source_state_location == "s3://test-bucket/test.tfstate"

    def test_unsupported_state_version_raises(self, app_config: AppConfig) -> None:
        bad_state = {"version": 3, "resources": []}
        ingester = self._make_ingester(app_config, bad_state)
        with pytest.raises(ValueError, match="Unsupported Terraform state schema version"):
            ingester.ingest("test-exec-7")

    def test_invalid_json_raises(self, app_config: AppConfig) -> None:
        ingester = TerraformIngester(app_config, _make_mock_audit())
        body = MagicMock()
        body.read.return_value = b"not json {"
        mock_client = MagicMock()
        mock_client.get_object.return_value = {"Body": body}
        ingester._build_s3_session = MagicMock(
            return_value=MagicMock(client=MagicMock(return_value=mock_client))
        )
        with pytest.raises(ValueError, match="not valid JSON"):
            ingester.ingest("test-exec-8")

    def test_non_aws_provider_skipped(self, app_config: AppConfig) -> None:
        state = {
            "version": 4,
            "terraform_version": "1.5.0",
            "serial": 1,
            "lineage": "abc",
            "resources": [
                {
                    "mode": "managed",
                    "type": "google_compute_instance",
                    "name": "vm",
                    "provider": 'provider["registry.terraform.io/hashicorp/google"]',
                    "instances": [{"index_key": None, "attributes": {"id": "gce-123"}}],
                }
            ],
        }
        ingester = self._make_ingester(app_config, state)
        inventory = ingester.ingest("test-exec-9")
        assert inventory.resource_count == 0

    def test_count_indexed_resource(self, app_config: AppConfig) -> None:
        state = {
            "version": 4,
            "terraform_version": "1.5.0",
            "serial": 1,
            "lineage": "abc",
            "resources": [
                {
                    "mode": "managed",
                    "type": "aws_instance",
                    "name": "web",
                    "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
                    "instances": [
                        {"index_key": 0, "attributes": {"id": "i-000", "arn": "arn:...0"}},
                        {"index_key": 1, "attributes": {"id": "i-001", "arn": "arn:...1"}},
                    ],
                }
            ],
        }
        ingester = self._make_ingester(app_config, state)
        inventory = ingester.ingest("test-exec-10")
        assert inventory.resource_count == 2
        addresses = {r.terraform_address for r in inventory.resources}
        assert "aws_instance.web[0]" in addresses
        assert "aws_instance.web[1]" in addresses
