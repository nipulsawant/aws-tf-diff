"""
Base class for AWS resource collectors.

Each collector is responsible for one AWS service and returns a list of
normalised AWSResource objects.

Design principles:
  - A collector failure is non-fatal; the discoverer catches exceptions and
    logs warnings so other services continue.
  - Retry logic is applied per-page, not per-collector, so partial results
    are returned on throttling.
  - Each collector creates its own boto3 client scoped to a specific region
    and session, so thread-safety is not a concern.
"""
from __future__ import annotations

import abc
import logging
from typing import TYPE_CHECKING, Any

import boto3
from botocore.exceptions import ClientError
from tenacity import (
    RetryError,
    retry,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential,
)

from aws_tf_diff.models.aws_resource import AWSResource

if TYPE_CHECKING:
    from mypy_boto3_sts import STSClient  # type: ignore[import]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Throttling detection
# ---------------------------------------------------------------------------

_THROTTLE_CODES: frozenset[str] = frozenset(
    {
        "ThrottlingException",
        "Throttling",
        "RequestLimitExceeded",
        "TooManyRequestsException",
        "ProvisionedThroughputExceededException",
        "SlowDown",               # S3
        "RequestThrottled",       # SQS
        "EC2ThrottledException",
    }
)


def _is_throttling(exc: Exception) -> bool:
    if isinstance(exc, ClientError):
        return exc.response["Error"]["Code"] in _THROTTLE_CODES
    return False


def aws_retry(func: Any) -> Any:
    """Decorator that retries on AWS throttling with exponential back-off."""
    return retry(
        retry=retry_if_exception(_is_throttling),
        wait=wait_exponential(multiplier=1, min=2, max=60),
        stop=stop_after_attempt(6),
        reraise=True,
    )(func)


# ---------------------------------------------------------------------------
# Base collector
# ---------------------------------------------------------------------------

class BaseCollector(abc.ABC):
    """
    Abstract base for service-specific resource collectors.

    Subclasses implement `collect()` and optionally `SERVICE` / `RESOURCE_TYPES`
    class attributes for registration and logging.
    """

    SERVICE: str = ""           # e.g. "ec2", "iam"
    RESOURCE_TYPES: list[str] = []  # e.g. ["instance"]
    IS_GLOBAL: bool = False     # True for IAM, S3 (no region looping)

    def __init__(
        self,
        session: boto3.Session,
        region: str,
        account_id: str,
    ) -> None:
        self._session = session
        self._region = region
        self._account_id = account_id

    @abc.abstractmethod
    def collect(self) -> list[AWSResource]:
        """
        Discover all resources managed by this collector.

        Returns:
            List of AWSResource instances.  Empty list if none found.

        Raises:
            ClientError: Re-raised after retries are exhausted (non-throttle errors
                         are raised immediately).
        """

    def _client(self, service: str) -> Any:
        """Create a boto3 client for *service* in this collector's region."""
        return self._session.client(service, region_name=self._region)

    def _paginate(self, client: Any, operation: str, **kwargs: Any) -> list[dict[str, Any]]:
        """
        Paginate through all pages of *operation* and return combined items.

        Handles the common pattern of boto3 paginators returning a list at a
        specific key.  Subclasses can call this or use paginators directly.
        """
        paginator = client.get_paginator(operation)
        pages = paginator.paginate(**kwargs)
        return list(pages.search("@"))  # returns raw pages; subclasses index the key

    @staticmethod
    def _tags_to_dict(tag_list: list[dict[str, str]]) -> dict[str, str]:
        """Convert AWS [{Key: k, Value: v}, …] tag list to a plain dict."""
        return {t["Key"]: t["Value"] for t in (tag_list or [])}

    @staticmethod
    def _name_from_tags(tags: dict[str, str]) -> str | None:
        return tags.get("Name")
