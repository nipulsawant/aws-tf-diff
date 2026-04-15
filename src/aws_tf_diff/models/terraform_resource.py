"""
Pydantic models for normalized Terraform state inventory records.

Each TerraformResource represents one resource instance parsed from a
Terraform state file (schema version 4).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional, Union

from pydantic import BaseModel, Field


class TerraformResource(BaseModel):
    """
    Normalized representation of a single Terraform-managed resource instance.

    Covers both root-module resources and module-nested resources.
    Handles count (integer index_key) and for_each (string index_key) instances.
    """

    # --- Terraform addressing ---
    terraform_address: str = Field(
        description=(
            "Full Terraform resource address, e.g. 'aws_instance.web', "
            "'module.vpc.aws_subnet.private[0]'."
        )
    )
    terraform_type: str = Field(
        description="Terraform resource type, e.g. 'aws_instance', 'aws_vpc'."
    )
    provider: str = Field(
        description="Provider source string, e.g. 'registry.terraform.io/hashicorp/aws'."
    )
    module_path: str = Field(
        default="",
        description="Module path prefix, empty string for root module, e.g. 'module.vpc'.",
    )
    resource_name: str = Field(
        description="The name label given in the Terraform configuration, e.g. 'web'."
    )
    instance_key: Optional[Union[str, int]] = Field(
        default=None,
        description=(
            "Instance key for count (int) or for_each (str) resources. "
            "None for single-instance resources."
        ),
    )

    # --- AWS identifiers extracted from state attributes ---
    aws_identifiers: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "AWS-side identifiers extracted from state attributes: "
            "'id', 'arn', 'name' where available."
        ),
    )

    # --- Sanitized attributes ---
    attributes: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Selected configuration attributes from state. "
            "All sensitive values are redacted before this field is populated."
        ),
    )

    # --- Provenance ---
    source_state_location: str = Field(
        description="S3 URI of the state file this resource was read from, e.g. 's3://bucket/key'."
    )
    ingestion_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    @property
    def display_address(self) -> str:
        """Full address including instance key suffix if present."""
        if self.instance_key is not None:
            return f"{self.terraform_address}[{self.instance_key!r}]"
        return self.terraform_address

    @property
    def aws_id(self) -> Optional[str]:
        """Shortcut to aws_identifiers['id'] if present."""
        return self.aws_identifiers.get("id")

    @property
    def aws_arn(self) -> Optional[str]:
        """Shortcut to aws_identifiers['arn'] if present."""
        return self.aws_identifiers.get("arn")

    @property
    def aws_name(self) -> Optional[str]:
        """Shortcut to aws_identifiers['name'] if present."""
        return self.aws_identifiers.get("name")

    model_config = {"json_encoders": {datetime: lambda v: v.isoformat()}}


class TerraformInventory(BaseModel):
    """
    Top-level container written to terraform_inventory.json.
    """

    schema_version: str = Field(default="1.0")
    execution_id: str
    ingestion_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    source_state_location: str
    terraform_version: Optional[str] = Field(
        default=None,
        description="Terraform version recorded in the state file header.",
    )
    state_serial: Optional[int] = Field(
        default=None,
        description="State serial number from the state file header.",
    )
    resource_count: int
    resources: list[TerraformResource]

    model_config = {"json_encoders": {datetime: lambda v: v.isoformat()}}
