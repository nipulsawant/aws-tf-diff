"""
Configuration management for aws-tf-diff.

Supports loading from:
  - YAML config file (--config flag)
  - Environment variables  (prefixed AWS_TF_DIFF_*)
  - Explicit dict overrides (CLI flags)

Priority (highest → lowest): CLI overrides → env vars → YAML file → defaults.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator


# ---------------------------------------------------------------------------
# Default sensitive-data patterns (used by the Redactor)
# ---------------------------------------------------------------------------

SENSITIVE_KEY_PATTERNS_DEFAULT: list[str] = [
    "password", "passwd", "pass", "pwd",
    "secret", "secret_string", "secret_binary",
    "token", "access_token", "refresh_token", "id_token",
    "access_key", "secret_key", "secret_access_key",
    "private_key", "private_key_pem", "private_key_openssh",
    "certificate_body", "certificate_chain", "certificate_pem",
    "connection_string", "connection_url",
    "api_key", "apikey", "auth_token", "bearer_token",
    "client_secret",
    "master_password", "admin_password", "db_password",
    "authorization",
    "user_data",       # EC2 launch user-data (may contain bootstrap secrets)
    "ssm_parameter_value",
    "variables",       # terraform.tfvars block values
]

# These keys hold dicts/lists whose *values* may be sensitive;
# the redactor recurses into them applying key-pattern rules on sub-keys.
SENSITIVE_CONTAINER_KEYS_DEFAULT: list[str] = [
    "environment",     # Lambda { "Variables": { "MY_SECRET": "..." } }
    "env_vars",
]

SENSITIVE_VALUE_PATTERNS_DEFAULT: list[str] = [
    r"AKIA[A-Z0-9]{16}",           # AWS long-term access key
    r"ASIA[A-Z0-9]{16}",           # AWS temporary access key
    r"-----BEGIN.*PRIVATE KEY",    # PEM private key header
    r"(?i)(password|passwd|pwd)\s*=\s*\S+",  # password= in connection strings
    r":[^:@\s]{3,}@[a-z0-9\-\.]+\.[a-z]{2,}",  # user:pass@ in URLs
]


# ---------------------------------------------------------------------------
# Config sub-models
# ---------------------------------------------------------------------------

class AWSConfig(BaseModel):
    """AWS connection and discovery settings."""

    regions: list[str] = Field(
        default=["us-east-1"],
        description="AWS regions to scan. Accepts a comma-separated string or list.",
    )
    assume_role_arn: Optional[str] = Field(
        default=None, description="IAM role ARN to assume for AWS API calls."
    )
    session_name: str = Field(
        default="aws-tf-diff-scan",
        description="STS session name used when assuming a role.",
    )
    external_id: Optional[str] = Field(
        default=None, description="STS external ID (required by some role trust policies)."
    )
    profile: Optional[str] = Field(
        default=None, description="Named AWS credential profile (~/.aws/credentials)."
    )
    max_concurrency: int = Field(
        default=5, ge=1, le=20,
        description="Max concurrent API calls per region.",
    )

    @field_validator("regions", mode="before")
    @classmethod
    def coerce_regions(cls, v: Any) -> list[str]:
        """Allow comma-separated string for env-var convenience."""
        if isinstance(v, str):
            return [r.strip() for r in v.split(",") if r.strip()]
        return v


class TerraformConfig(BaseModel):
    """Terraform state ingestion settings."""

    state_bucket: str = Field(description="S3 bucket that holds the Terraform state file.")
    state_key: str = Field(description="S3 object key of the state file.")
    state_region: str = Field(default="us-east-1", description="AWS region of the S3 bucket.")
    assume_role_arn: Optional[str] = Field(
        default=None,
        description="IAM role ARN to assume for S3 state access (if different from aws.assume_role_arn).",
    )

    @property
    def s3_uri(self) -> str:
        return f"s3://{self.state_bucket}/{self.state_key}"


class AIConfig(BaseModel):
    """AI-assisted summary settings."""

    enabled: bool = Field(default=True, description="Set false to skip AI summary entirely.")
    model: str = Field(default="claude-sonnet-4-6", description="Anthropic model ID.")
    max_tokens: int = Field(default=4096, ge=256, le=8192)
    api_key: Optional[str] = Field(
        default=None,
        description="Anthropic API key. Prefer setting ANTHROPIC_API_KEY env var.",
    )
    timeout_seconds: int = Field(default=120, ge=30, le=600)


class SecurityConfig(BaseModel):
    """Data sanitization and redaction settings."""

    redact_attributes: bool = Field(
        default=True,
        description="Redact sensitive attributes before storage and before sending data to AI.",
    )
    sensitive_key_patterns: list[str] = Field(
        default_factory=lambda: SENSITIVE_KEY_PATTERNS_DEFAULT.copy(),
        description="Attribute key names (case-insensitive substring match) whose values are redacted.",
    )
    sensitive_container_keys: list[str] = Field(
        default_factory=lambda: SENSITIVE_CONTAINER_KEYS_DEFAULT.copy(),
        description="Dict keys that hold nested structures to recurse into for sub-key redaction.",
    )
    sensitive_value_patterns: list[str] = Field(
        default_factory=lambda: SENSITIVE_VALUE_PATTERNS_DEFAULT.copy(),
        description="Regex patterns applied to string values; matches are redacted.",
    )
    redaction_placeholder: str = Field(default="[REDACTED]")


class OutputConfig(BaseModel):
    """Output file and directory settings."""

    directory: str = Field(default="./output", description="Base output directory.")
    save_aws_inventory: bool = True
    save_tf_inventory: bool = True
    save_comparison_report: bool = True
    save_summary_report: bool = True
    pretty_json: bool = Field(default=True, description="Indent JSON output files.")

    @property
    def path(self) -> Path:
        return Path(self.directory)


class LoggingConfig(BaseModel):
    """Structured logging settings."""

    level: str = Field(default="INFO", pattern="^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")
    format: str = Field(
        default="json",
        pattern="^(json|console)$",
        description="'json' for production/log aggregation, 'console' for development.",
    )
    audit_log_file: Optional[str] = Field(
        default=None,
        description="Explicit path for the audit log. Defaults to <output_dir>/<execution_id>/audit.log.",
    )


class AppConfig(BaseModel):
    """Root application configuration."""

    aws: AWSConfig
    terraform: TerraformConfig
    ai: AIConfig = Field(default_factory=AIConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)

    @model_validator(mode="after")
    def _resolve_api_key_from_env(self) -> "AppConfig":
        """Pull ANTHROPIC_API_KEY from environment if not explicitly configured."""
        if self.ai.enabled and not self.ai.api_key:
            env_key = os.environ.get("ANTHROPIC_API_KEY")
            if env_key:
                self.ai.api_key = env_key
        return self


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------

def load_config(
    config_file: Optional[str] = None,
    overrides: Optional[dict[str, Any]] = None,
) -> AppConfig:
    """
    Build an AppConfig from file + env-var + override layering.

    Args:
        config_file: Path to a YAML config file (optional).
        overrides: Dict keyed by top-level config section, e.g.
                   {"aws": {"regions": ["us-west-2"]}, "ai": {"enabled": False}}.

    Returns:
        Validated AppConfig.

    Raises:
        FileNotFoundError: If config_file is given but does not exist.
        pydantic.ValidationError: If the merged config is invalid.
    """
    config_data: dict[str, Any] = {}

    # Layer 1: YAML file
    if config_file:
        path = Path(config_file)
        if not path.exists():
            raise FileNotFoundError(f"Config file not found: {config_file}")
        with path.open() as f:
            loaded = yaml.safe_load(f)
            if isinstance(loaded, dict):
                config_data.update(loaded)

    # Layer 2: well-known environment variables (override file values)
    _ENV_MAPPINGS: list[tuple[str, str, str]] = [
        ("AWS_TF_DIFF_ASSUME_ROLE_ARN",    "aws",       "assume_role_arn"),
        ("AWS_TF_DIFF_TF_ASSUME_ROLE_ARN", "terraform", "assume_role_arn"),
        ("AWS_TF_DIFF_AI_MODEL",           "ai",        "model"),
        ("AWS_TF_DIFF_OUTPUT_DIR",         "output",    "directory"),
        ("AWS_TF_DIFF_LOG_LEVEL",          "logging",   "level"),
    ]
    for env_var, section, key in _ENV_MAPPINGS:
        value = os.environ.get(env_var)
        if value:
            config_data.setdefault(section, {})[key] = value

    if os.environ.get("AWS_TF_DIFF_AI_DISABLED", "").lower() in ("true", "1", "yes"):
        config_data.setdefault("ai", {})["enabled"] = False

    # Layer 3: explicit overrides (CLI flags)
    if overrides:
        for section, values in overrides.items():
            if isinstance(values, dict) and isinstance(config_data.get(section), dict):
                config_data[section].update(values)
            else:
                config_data[section] = values

    return AppConfig(**config_data)
