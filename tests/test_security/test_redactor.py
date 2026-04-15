"""
Unit tests for the Redactor.

Tests cover:
  - Flat dict key redaction
  - Nested dict key redaction
  - List traversal
  - Value pattern matching (AWS access keys, private keys, basic auth URLs)
  - Container keys (environment variables)
  - Non-sensitive values pass through unchanged
  - Disabled redaction (redact_attributes=False)
"""
from __future__ import annotations

import pytest

from aws_tf_diff.config import SecurityConfig
from aws_tf_diff.security.redactor import Redactor


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def redactor() -> Redactor:
    return Redactor(SecurityConfig(redact_attributes=True))


@pytest.fixture
def disabled_redactor() -> Redactor:
    return Redactor(SecurityConfig(redact_attributes=False))


PLACEHOLDER = "[REDACTED]"


# ---------------------------------------------------------------------------
# Key-name matching
# ---------------------------------------------------------------------------

class TestKeyNameRedaction:
    def test_top_level_password_key(self, redactor: Redactor) -> None:
        result = redactor.redact({"password": "s3cr3t", "name": "alice"})
        assert result["password"] == PLACEHOLDER
        assert result["name"] == "alice"

    def test_key_is_case_insensitive(self, redactor: Redactor) -> None:
        for key in ["Password", "PASSWORD", "db_Password"]:
            result = redactor.redact({key: "secret"})
            assert result[key] == PLACEHOLDER

    def test_partial_key_match(self, redactor: Redactor) -> None:
        """Any key containing a sensitive substring is redacted."""
        result = redactor.redact({
            "master_password": "secret",
            "db_password_hash": "deadbeef",
            "s3_access_key_id": "AKIAIOSFODNN7EXAMPLE",
        })
        assert result["master_password"] == PLACEHOLDER
        assert result["db_password_hash"] == PLACEHOLDER
        assert result["s3_access_key_id"] == PLACEHOLDER

    def test_non_sensitive_key_unchanged(self, redactor: Redactor) -> None:
        result = redactor.redact({
            "instance_type": "t3.medium",
            "cidr_block": "10.0.0.0/16",
            "region": "us-east-1",
        })
        assert result == {
            "instance_type": "t3.medium",
            "cidr_block": "10.0.0.0/16",
            "region": "us-east-1",
        }

    def test_user_data_redacted(self, redactor: Redactor) -> None:
        result = redactor.redact({"user_data": "#!/bin/bash\nexport SECRET=abc"})
        assert result["user_data"] == PLACEHOLDER

    def test_token_key_redacted(self, redactor: Redactor) -> None:
        result = redactor.redact({"auth_token": "Bearer xyz123"})
        assert result["auth_token"] == PLACEHOLDER


# ---------------------------------------------------------------------------
# Value-pattern matching
# ---------------------------------------------------------------------------

class TestValuePatternRedaction:
    def test_aws_long_term_access_key(self, redactor: Redactor) -> None:
        result = redactor.redact({"some_value": "AKIAIOSFODNN7EXAMPLE"})
        assert result["some_value"] == PLACEHOLDER

    def test_aws_temp_access_key(self, redactor: Redactor) -> None:
        result = redactor.redact({"cred": "ASIAIOSFODNN7EXAMPLE123"})
        assert result["cred"] == PLACEHOLDER

    def test_private_key_pem_header(self, redactor: Redactor) -> None:
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA..."
        result = redactor.redact({"key_material": pem})
        assert result["key_material"] == PLACEHOLDER

    def test_basic_auth_in_url(self, redactor: Redactor) -> None:
        url = "postgresql://admin:hunter2@db.example.com:5432/mydb"
        result = redactor.redact({"connection_url_value": url})
        # Key-name will catch this too, but let's also test value pattern
        # Use a non-sensitive key name
        result2 = redactor.redact({"endpoint": url})
        assert result2["endpoint"] == PLACEHOLDER

    def test_non_sensitive_string_passes_through(self, redactor: Redactor) -> None:
        result = redactor.redact({"description": "My VPC for production workloads"})
        assert result["description"] == "My VPC for production workloads"


# ---------------------------------------------------------------------------
# Nested structures
# ---------------------------------------------------------------------------

class TestNestedRedaction:
    def test_nested_dict(self, redactor: Redactor) -> None:
        data = {
            "config": {
                "db": {
                    "host": "localhost",
                    "password": "s3cr3t",
                    "port": 5432,
                },
                "name": "myapp",
            }
        }
        result = redactor.redact(data)
        assert result["config"]["db"]["host"] == "localhost"
        assert result["config"]["db"]["password"] == PLACEHOLDER
        assert result["config"]["db"]["port"] == 5432
        assert result["config"]["name"] == "myapp"

    def test_list_of_dicts(self, redactor: Redactor) -> None:
        data = [
            {"name": "alice", "api_key": "key-123"},
            {"name": "bob",   "api_key": "key-456"},
        ]
        result = redactor.redact(data)
        assert result[0]["name"] == "alice"
        assert result[0]["api_key"] == PLACEHOLDER
        assert result[1]["api_key"] == PLACEHOLDER

    def test_deeply_nested(self, redactor: Redactor) -> None:
        data = {"a": {"b": {"c": {"secret": "shh"}}}}
        result = redactor.redact(data)
        assert result["a"]["b"]["c"]["secret"] == PLACEHOLDER

    def test_non_string_values_pass_through(self, redactor: Redactor) -> None:
        data = {"count": 42, "enabled": True, "ratio": 3.14, "nothing": None}
        result = redactor.redact(data)
        assert result == data


# ---------------------------------------------------------------------------
# Container keys (environment variables)
# ---------------------------------------------------------------------------

class TestContainerKeyRedaction:
    def test_lambda_environment_container_recursed(self, redactor: Redactor) -> None:
        """
        'environment' is a sensitive_container_key: the redactor recurses into
        it and applies key-pattern rules to each sub-key.

        The sub-key 'Variables' matches the 'variables' sensitive_key_pattern
        (case-insensitive substring), so the entire Variables dict is redacted
        conservatively — this is the correct safe behaviour because we cannot
        know which individual env vars contain secrets without inspecting names.
        """
        data = {
            "function_name": "my-func",
            "environment": {
                "Variables": {
                    "APP_NAME": "my-service",
                    "DB_PASSWORD": "hunter2",
                }
            }
        }
        result = redactor.redact(data)
        env_block = result["environment"]
        # function_name is outside the container → unchanged
        assert result["function_name"] == "my-func"
        # 'environment' is a container key → recursed
        assert isinstance(env_block, dict)
        # 'Variables' matches the 'variables' sensitive key pattern → fully redacted
        assert env_block.get("Variables") == PLACEHOLDER

    def test_non_sensitive_key_in_environment_passes_through(self, redactor: Redactor) -> None:
        """Sub-keys inside environment that don't match any pattern pass through."""
        data = {
            "environment": {
                "timeout": 30,  # safe sub-key
                "Variables": "already tested above",
            }
        }
        result = redactor.redact(data)
        assert result["environment"]["timeout"] == 30


# ---------------------------------------------------------------------------
# Disabled redaction
# ---------------------------------------------------------------------------

class TestDisabledRedaction:
    def test_disabled_passes_everything_through(self, disabled_redactor: Redactor) -> None:
        data = {
            "password": "secret",
            "api_key": "AKIAIOSFODNN7EXAMPLE",
            "safe": "value",
        }
        result = disabled_redactor.redact(data)
        # Everything unchanged
        assert result == data


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------

class TestEdgeCases:
    def test_empty_dict(self, redactor: Redactor) -> None:
        assert redactor.redact({}) == {}

    def test_empty_list(self, redactor: Redactor) -> None:
        assert redactor.redact([]) == []

    def test_none_value(self, redactor: Redactor) -> None:
        assert redactor.redact(None) is None

    def test_integer_value(self, redactor: Redactor) -> None:
        assert redactor.redact(42) == 42

    def test_dict_with_none_value(self, redactor: Redactor) -> None:
        result = redactor.redact({"password": None})
        # None is not a string so the value pattern doesn't match;
        # but the key-name rule still fires → redact
        assert result["password"] == PLACEHOLDER

    def test_is_sensitive_key_helper(self, redactor: Redactor) -> None:
        assert redactor.is_sensitive_key("db_password") is True
        assert redactor.is_sensitive_key("access_token") is True
        assert redactor.is_sensitive_key("instance_type") is False
        assert redactor.is_sensitive_key("cidr_block") is False

    def test_mixed_type_list(self, redactor: Redactor) -> None:
        data = [1, "hello", {"secret": "shh"}, None, True]
        result = redactor.redact(data)
        assert result[0] == 1
        assert result[1] == "hello"
        assert result[2]["secret"] == PLACEHOLDER
        assert result[3] is None
        assert result[4] is True
