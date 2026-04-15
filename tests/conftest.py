"""
Shared pytest fixtures for aws-tf-diff tests.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aws_tf_diff.config import AppConfig, AWSConfig, TerraformConfig, AIConfig, SecurityConfig, OutputConfig, LoggingConfig


FIXTURE_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def sample_tf_state() -> dict[str, Any]:
    with (FIXTURE_DIR / "sample_tf_state.json").open() as f:
        return json.load(f)


@pytest.fixture
def app_config() -> AppConfig:
    """Minimal AppConfig suitable for unit tests (no real AWS/AI calls)."""
    return AppConfig(
        aws=AWSConfig(regions=["us-east-1"]),
        terraform=TerraformConfig(
            state_bucket="test-bucket",
            state_key="test.tfstate",
            state_region="us-east-1",
        ),
        ai=AIConfig(enabled=False),
        security=SecurityConfig(redact_attributes=True),
        output=OutputConfig(directory="/tmp/aws-tf-diff-test"),
        logging=LoggingConfig(level="WARNING"),
    )
