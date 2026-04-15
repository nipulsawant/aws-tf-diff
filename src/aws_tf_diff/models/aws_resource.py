"""
Pydantic models for normalized AWS inventory records.

Each AWSResource represents one live AWS resource as discovered by a collector.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, Field


class AWSResource(BaseModel):
    """
    Normalized representation of a single live AWS resource.

    All collectors produce instances of this model so the comparison engine
    has a uniform interface regardless of AWS service.
    """

    # --- Identity ---
    service: str = Field(description="AWS service name, e.g. 'ec2', 'iam', 's3'")
    resource_type: str = Field(
        description="Resource type within the service, e.g. 'instance', 'role', 'bucket'"
    )
    arn: Optional[str] = Field(
        default=None,
        description="Full AWS ARN. Not all resource types have an ARN in describe responses.",
    )
    resource_id: str = Field(
        description="Primary resource identifier (instance ID, bucket name, role name, …)"
    )
    name: Optional[str] = Field(
        default=None,
        description="Human-readable name; usually the 'Name' tag or a name attribute.",
    )

    # --- Context ---
    tags: dict[str, str] = Field(
        default_factory=dict,
        description="Resource tags as a flat key=value dict.",
    )
    region: str = Field(description="AWS region this resource was discovered in.")
    account_id: str = Field(description="AWS account ID that owns this resource.")

    # --- Selected configuration attributes ---
    attributes: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Service-specific configuration attributes selected by the collector. "
            "Sensitive values are redacted before this field is populated."
        ),
    )

    # --- Provenance ---
    discovery_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when this resource was discovered.",
    )

    # Composite key used internally for deduplication within the comparison engine.
    @property
    def composite_key(self) -> str:
        """Stable identifier: service|resource_type|resource_id."""
        return f"{self.service}|{self.resource_type}|{self.resource_id}"

    @property
    def display_name(self) -> str:
        """Best human-readable label for log/report output."""
        return self.name or self.arn or self.resource_id

    model_config = {"json_encoders": {datetime: lambda v: v.isoformat()}}


class AWSInventory(BaseModel):
    """
    Top-level container written to aws_inventory.json.

    Wraps the list of AWSResource records with execution metadata.
    """

    schema_version: str = Field(default="1.0")
    execution_id: str
    discovery_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    account_id: str = Field(description="Primary AWS account ID scanned.")
    scanned_regions: list[str]
    supported_services: list[str]
    resource_count: int
    errors: list[dict[str, str]] = Field(
        default_factory=list,
        description="Non-fatal errors encountered during discovery (service skipped, etc.).",
    )
    resources: list[AWSResource]

    model_config = {"json_encoders": {datetime: lambda v: v.isoformat()}}
