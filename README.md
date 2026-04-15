# aws-tf-diff

Compare live AWS infrastructure against Terraform state and generate a deterministic compliance report with an AI-assisted summary and remediation recommendations.

```
┌──────────────────────────────────────────────────────────────────┐
│  AWS Account              Terraform State (S3)                   │
│  (read-only)              (encrypted, versioned)                 │
└────────────┬──────────────────────┬─────────────────────────────┘
             │                      │
             ▼                      ▼
     ┌───────────────┐     ┌────────────────┐
     │ AWS Discovery │     │  TF Ingestion  │  ← redaction applied here
     │  (parallel)   │     │  (S3 download) │
     └───────┬───────┘     └───────┬────────┘
             │                     │
             └──────────┬──────────┘
                        ▼
              ┌──────────────────┐
              │   Comparison     │  deterministic, no AI
              │   Engine         │  4-pass matching
              └────────┬─────────┘
                       │
              ┌────────┴──────────┐
              │                   │
              ▼                   ▼
     comparison_report.json     AI Summary (Claude)
                                 ← sanitized payload only
                                summary_report.md
```

---

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [AWS permissions](#aws-permissions)
- [Running a scan](#running-a-scan)
- [CLI reference](#cli-reference)
- [Output files](#output-files)
- [Running tests](#running-tests)
- [Project structure](#project-structure)
- [Security design](#security-design)
- [Supported resource types](#supported-resource-types)
- [Extending the tool](#extending-the-tool)
- [Troubleshooting](#troubleshooting)

---

## Features

- **Multi-region, parallel AWS discovery** — scans all configured regions concurrently; each region runs its service collectors in parallel
- **Terraform state v4 ingestion** — downloads state from S3, parses resources including modules, `count`, and `for_each` instances
- **Deterministic 4-pass comparison engine** — matches on ARN → resource ID → name+type → tag subset; no AI involved in matching
- **Confidence-scored results** — every result carries a confidence score and the matching reason(s)
- **Drift detection** — compares declared attributes per resource type; classifies mismatches as `info / warning / critical`
- **Security-first redaction** — sensitive Terraform state attributes are redacted *at ingestion time* before any storage or AI call
- **AI-assisted summary** — sends only sanitized comparison data to Claude; produces executive summary, probable causes, and prioritized actions
- **Structured audit log** — JSON-lines file per execution recording all sources accessed, redaction counts, and AI call metadata
- **Idempotent runs** — each execution writes to `output/<execution_id>/`; previous results are never overwritten

---

## How it works

### Comparison engine — 4 passes

Resources are matched greedily in priority order. Once a resource is claimed it cannot be matched again.

| Pass | Signal | Confidence |
|------|--------|-----------|
| 1 | ARN exact match | 1.00 |
| 2 | Resource ID exact match (type-scoped) | 0.95 |
| 3 | Name + resource type match | 0.80 |
| 4 | Tag subset (≥ 2 tags) + resource type | 0.72 |

After matching, drift is detected by comparing declared attributes (e.g. `instance_type`, `publicly_accessible`). If significant drift is found, the match type is downgraded to `probable_drift`.

### Match type classifications

| Classification | Meaning |
|---|---|
| `matched` | Confidently paired, attributes agree |
| `probable_drift` | Confidently paired, but attributes differ |
| `aws_only` | Exists in AWS, not in Terraform state — **unmanaged** |
| `terraform_only` | In Terraform state, not found in AWS — **phantom / destroyed** |
| `partial_match` | Moderate-confidence pairing |
| `low_confidence_match` | Weak signal only; manual review recommended |

---

## Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | ≥ 3.11 | Uses `match`/`case` and modern type hints |
| AWS credentials | — | Read-only access to target account |
| Terraform state | v4 only | Terraform ≥ 0.13 (most active workspaces) |
| Anthropic API key | — | Optional; required only for AI summary |

> **macOS note:** The system Python on macOS is 3.9. Install Python 3.11+ via Homebrew:
> ```bash
> brew install python@3.13
> ```

---

## Installation

### 1. Clone and enter the project

```bash
git clone <repo-url> aws-tf-diff
cd aws-tf-diff
```

### 2. Create a virtual environment

```bash
# macOS with Homebrew Python (adjust path if you use pyenv / mise / etc.)
/opt/homebrew/bin/python3.13 -m venv .venv
source .venv/bin/activate
```

### 3. Install the package

```bash
# Runtime only
pip install -e .

# With development/test dependencies
pip install -e ".[dev]"
```

### 4. Verify the install

```bash
aws-tf-diff --help
```

Expected output:

```
Usage: aws-tf-diff [OPTIONS] COMMAND [ARGS]...

 Compare live AWS infrastructure with Terraform state.

Commands:
  scan    Run the full discovery → comparison → report pipeline.
  report  Re-generate summary_report.md from an existing comparison_report.json
```

---

## Configuration

### Option A — YAML config file (recommended)

Copy the provided template and edit it:

```bash
cp config/default_config.yaml my-config.yaml
```

Key fields to fill in:

```yaml
aws:
  regions:
    - us-east-1
    - us-west-2
  # assume_role_arn: arn:aws:iam::123456789012:role/ReadOnlyScanner   # optional

terraform:
  state_bucket: my-terraform-state-bucket   # required
  state_key: env/prod/terraform.tfstate     # required
  state_region: us-east-1

ai:
  enabled: true
  model: claude-sonnet-4-6

output:
  directory: ./output
```

### Option B — Environment variables

All sensitive values should be in environment variables, never in YAML files.

```bash
# Required for AI summary
export ANTHROPIC_API_KEY=sk-ant-...

# AWS credentials (standard boto3 credential chain)
export AWS_ACCESS_KEY_ID=AKIA...
export AWS_SECRET_ACCESS_KEY=...
export AWS_DEFAULT_REGION=us-east-1

# aws-tf-diff specific overrides (all optional)
export AWS_TF_DIFF_ASSUME_ROLE_ARN=arn:aws:iam::123456789012:role/ReadOnlyScanner
export AWS_TF_DIFF_TF_ASSUME_ROLE_ARN=arn:aws:iam::123456789012:role/TFStateReader
export AWS_TF_DIFF_AI_DISABLED=false
export AWS_TF_DIFF_OUTPUT_DIR=./output
export AWS_TF_DIFF_LOG_LEVEL=INFO
```

Copy `.env.example` to `.env` and fill in values:

```bash
cp .env.example .env
# Edit .env — never commit this file
```

### Option C — CLI flags

All config fields can be overridden at runtime via flags (see [CLI reference](#cli-reference)).

```bash
aws-tf-diff scan \
  --tf-bucket my-bucket \
  --tf-key terraform.tfstate \
  --regions us-east-1,us-west-2 \
  --no-ai
```

### Configuration precedence

```
CLI flags  >  environment variables  >  YAML config file  >  built-in defaults
```

---

## AWS permissions

The tool requires **read-only** access. Attach the following IAM policy to the role or user:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EC2ReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeInstances",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeRouteTables",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeNatGateways",
        "ec2:DescribeSecurityGroups"
      ],
      "Resource": "*"
    },
    {
      "Sid": "IAMReadOnly",
      "Effect": "Allow",
      "Action": [
        "iam:ListRoles",
        "iam:GetRole"
      ],
      "Resource": "*"
    },
    {
      "Sid": "S3ReadOnly",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketVersioning",
        "s3:GetBucketTagging",
        "s3:GetPublicAccessBlock"
      ],
      "Resource": "*"
    },
    {
      "Sid": "RDSReadOnly",
      "Effect": "Allow",
      "Action": [
        "rds:DescribeDBInstances"
      ],
      "Resource": "*"
    },
    {
      "Sid": "LambdaReadOnly",
      "Effect": "Allow",
      "Action": [
        "lambda:ListFunctions",
        "lambda:ListTags"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ELBReadOnly",
      "Effect": "Allow",
      "Action": [
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTags"
      ],
      "Resource": "*"
    },
    {
      "Sid": "STSReadOnly",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    },
    {
      "Sid": "TerraformStateAccess",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": "arn:aws:s3:::YOUR-STATE-BUCKET/*"
    }
  ]
}
```

Replace `YOUR-STATE-BUCKET` with your actual Terraform state bucket name.

### Cross-account scanning with AssumeRole

If the tool runs from a CI/CD account and scans a separate target account:

```yaml
# my-config.yaml
aws:
  assume_role_arn: arn:aws:iam::TARGET-ACCOUNT-ID:role/ReadOnlyScanner
  session_name: aws-tf-diff-scan

terraform:
  # Use a different role if state bucket is in a different account
  assume_role_arn: arn:aws:iam::STATE-ACCOUNT-ID:role/TFStateReader
```

The role trust policy must allow the principal (EC2 instance profile, CI/CD role, etc.) to assume it:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {
      "AWS": "arn:aws:iam::CI-ACCOUNT-ID:role/CIRole"
    },
    "Action": "sts:AssumeRole"
  }]
}
```

---

## Running a scan

### Quick start (minimal flags)

```bash
# Activate the virtual environment
source .venv/bin/activate

# Set credentials
export AWS_PROFILE=my-profile
export ANTHROPIC_API_KEY=sk-ant-...

# Run
aws-tf-diff scan \
  --tf-bucket my-terraform-state-bucket \
  --tf-key terraform.tfstate \
  --regions us-east-1
```

### Using a config file

```bash
aws-tf-diff scan --config my-config.yaml
```

### Multi-region scan without AI

```bash
aws-tf-diff scan \
  --config my-config.yaml \
  --regions us-east-1,us-west-2,eu-west-1 \
  --no-ai \
  --output-dir ./scans
```

### Scan with role assumption and JSON logs (CI/CD mode)

```bash
aws-tf-diff scan \
  --config my-config.yaml \
  --assume-role arn:aws:iam::123456789012:role/ReadOnlyScanner \
  --log-format json \
  --log-level INFO
```

### Re-generate the Markdown report from existing JSON (no API calls)

```bash
aws-tf-diff report ./output/abc-123/comparison_report.json
```

---

## CLI reference

### `aws-tf-diff scan`

```
Options:
  -c, --config TEXT        Path to YAML config file
  -r, --regions TEXT       Comma-separated AWS regions (e.g. us-east-1,eu-west-1)
      --tf-bucket TEXT      S3 bucket containing Terraform state
      --tf-key TEXT         S3 object key of the state file
      --tf-region TEXT      AWS region of the state S3 bucket
      --assume-role TEXT    IAM role ARN to assume for AWS API calls
  -o, --output-dir TEXT    Output directory [default: ./output]
      --no-ai               Disable AI summary generation
      --log-level TEXT      Logging level: DEBUG|INFO|WARNING|ERROR [default: INFO]
      --log-format TEXT     Log format: console|json [default: console]
```

### `aws-tf-diff report`

```
Arguments:
  INPUT_PATH               Path to an existing comparison_report.json [required]

Options:
  -o, --output-dir TEXT    Directory to write summary_report.md
```

---

## Output files

Every scan writes to a dedicated directory: `<output-dir>/<execution-id>/`

```
output/
└── 550e8400-e29b-41d4-a716-446655440000/   ← execution ID (UUID)
    ├── aws_inventory.json           AWS resources discovered
    ├── terraform_inventory.json     Terraform resources parsed from state
    ├── comparison_report.json       Deterministic comparison results
    ├── summary_report.md            Human-readable report (with AI summary)
    └── audit.log                    Append-only JSON-lines audit log
```

### `aws_inventory.json` — structure

```json
{
  "schema_version": "1.0",
  "execution_id": "550e8400-...",
  "account_id": "123456789012",
  "scanned_regions": ["us-east-1"],
  "resource_count": 42,
  "resources": [
    {
      "service": "ec2",
      "resource_type": "instance",
      "arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc",
      "resource_id": "i-0abc",
      "name": "web-server",
      "tags": { "Name": "web-server", "Env": "prod" },
      "region": "us-east-1",
      "account_id": "123456789012",
      "attributes": {
        "instance_type": "t3.medium",
        "state": "running",
        "ami_id": "ami-0c55b159cbfafe1f0"
      },
      "discovery_timestamp": "2024-01-15T10:30:00+00:00"
    }
  ]
}
```

### `terraform_inventory.json` — structure

```json
{
  "schema_version": "1.0",
  "terraform_version": "1.5.7",
  "state_serial": 42,
  "source_state_location": "s3://my-bucket/terraform.tfstate",
  "resource_count": 38,
  "resources": [
    {
      "terraform_address": "aws_instance.web",
      "terraform_type": "aws_instance",
      "provider": "registry.terraform.io/hashicorp/aws",
      "module_path": "",
      "resource_name": "web",
      "instance_key": null,
      "aws_identifiers": {
        "id": "i-0abc",
        "arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc",
        "name": "web-server"
      },
      "attributes": {
        "instance_type": "t3.medium",
        "ami": "ami-0c55b159cbfafe1f0",
        "password": "[REDACTED]"
      }
    }
  ]
}
```

### `comparison_report.json` — structure

```json
{
  "schema_version": "1.0",
  "execution_id": "550e8400-...",
  "summary_stats": {
    "matched": 35,
    "probable_drift": 3,
    "aws_only": 4,
    "terraform_only": 2,
    "partial_match": 1,
    "critical_findings": 1
  },
  "results": [
    {
      "match_type": "probable_drift",
      "confidence_score": 0.95,
      "matching_reasons": ["resource_id_exact_match"],
      "aws_resource": { ... },
      "terraform_resource": { ... },
      "mismatch_details": [
        {
          "attribute": "instance_type",
          "aws_value": "t3.large",
          "terraform_value": "t3.medium",
          "severity": "warning"
        }
      ]
    }
  ]
}
```

### `audit.log` — structure

Each line is a JSON object. Example entries:

```jsonlines
{"timestamp":"2024-01-15T10:30:00+00:00","execution_id":"550e8400","event":"SCAN_STARTED","regions":["us-east-1"],"ai_enabled":true,"redaction_enabled":true}
{"timestamp":"2024-01-15T10:30:01+00:00","execution_id":"550e8400","event":"SOURCE_ACCESSED","source_type":"s3_terraform_state","location":"s3://my-bucket/terraform.tfstate"}
{"timestamp":"2024-01-15T10:30:05+00:00","execution_id":"550e8400","event":"REDACTION_APPLIED","resource_type":"terraform_state_attributes","keys_redacted":3}
{"timestamp":"2024-01-15T10:30:12+00:00","execution_id":"550e8400","event":"AI_CALL_MADE","model":"claude-sonnet-4-6","payload_bytes":4218,"prompt_token_estimate":1054}
{"timestamp":"2024-01-15T10:30:25+00:00","execution_id":"550e8400","event":"SCAN_COMPLETED","duration_seconds":25.4,"aws_resource_count":42,"matched_count":35}
```

---

## Running tests

### Prerequisites

Install the package with dev dependencies:

```bash
pip install -e ".[dev]"
```

### Run the full test suite

```bash
pytest
```

### Run with verbose output

```bash
pytest -v
```

### Run a specific test module

```bash
pytest tests/test_security/test_redactor.py -v
pytest tests/test_comparison/test_engine.py -v
pytest tests/test_ingestion/test_terraform_ingester.py -v
pytest tests/test_discovery/test_collectors.py -v
```

### Run a specific test class or test

```bash
pytest tests/test_comparison/test_engine.py::TestDriftDetection -v
pytest tests/test_comparison/test_engine.py::TestDriftDetection::test_instance_type_drift -v
```

### Run with coverage report

```bash
pytest --cov=aws_tf_diff --cov-report=term-missing
```

### Expected output

```
======================== 70 passed, 9 skipped in 0.50s =========================
```

The 9 skipped tests are AWS collector integration tests that require `moto[lambda]`. Install moto extras to enable them:

```bash
pip install "moto[ec2,iam,s3,rds,lambda,elbv2]"
pytest tests/test_discovery/ -v
```

### Test coverage by module

| Test file | What it tests |
|---|---|
| `test_security/test_redactor.py` | Key-name redaction, value-pattern detection, nested structures, container keys, disabled redaction |
| `test_comparison/test_engine.py` | All 4 matching passes, drift detection, claim-once deduplication, summary stats, normalisation helpers |
| `test_ingestion/test_terraform_ingester.py` | TF state parsing, module paths, count/for_each indexes, redaction integration, error handling |
| `test_discovery/test_collectors.py` | EC2, VPC, IAM, S3 collectors against moto mock AWS |

---

## Project structure

```
aws-tf-diff/
├── pyproject.toml                     Package metadata and dependencies
├── .env.example                       Environment variable template
├── config/
│   └── default_config.yaml            Full config reference with comments
├── src/
│   └── aws_tf_diff/
│       ├── cli.py                     CLI entry point (typer)
│       ├── config.py                  Configuration loading and validation
│       ├── models/
│       │   ├── aws_resource.py        AWSResource, AWSInventory (Pydantic)
│       │   ├── terraform_resource.py  TerraformResource, TerraformInventory
│       │   └── comparison.py         ComparisonReport, ComparisonResult, MatchType
│       ├── security/
│       │   ├── redactor.py            Sensitive data redaction engine
│       │   └── audit_log.py           Append-only JSON-lines audit logger
│       ├── discovery/
│       │   ├── base.py                BaseCollector, retry decorator
│       │   ├── aws_discoverer.py      Multi-region parallel orchestrator
│       │   └── collectors/
│       │       ├── ec2.py             EC2 instances
│       │       ├── vpc.py             VPC, subnets, route tables, IGW, NAT GW, SGs
│       │       ├── iam.py             IAM roles (global)
│       │       ├── s3.py              S3 buckets (global)
│       │       ├── rds.py             RDS DB instances
│       │       ├── lambda_.py         Lambda functions (with env-var redaction)
│       │       └── elb.py             ALB, NLB, Classic ELB
│       ├── ingestion/
│       │   └── terraform_ingester.py  S3 download + TF state v4 parser
│       ├── comparison/
│       │   ├── type_mapping.py        TF type → AWS service/type + drift checks
│       │   └── engine.py              Deterministic 4-pass comparison engine
│       ├── ai/
│       │   └── summarizer.py          Claude API integration (sanitized payload)
│       └── reporting/
│           └── report_generator.py    JSON + Markdown report writer
└── tests/
    ├── conftest.py                    Shared fixtures
    ├── fixtures/
    │   └── sample_tf_state.json       Terraform state v4 fixture (with secrets)
    ├── test_security/
    │   └── test_redactor.py
    ├── test_comparison/
    │   └── test_engine.py
    ├── test_ingestion/
    │   └── test_terraform_ingester.py
    └── test_discovery/
        └── test_collectors.py
```

---

## Security design

### Redaction pipeline

```
S3 download (raw state)
       │
       ▼
TerraformIngester._parse_state()
       │
       ▼  ← Redactor.redact() applied here
TerraformResource.attributes (sanitized)
       │
       ├──→ terraform_inventory.json   (no secrets)
       │
       └──→ ComparisonEngine           (no secrets)
                │
                ├──→ comparison_report.json   (no secrets)
                │
                └──→ AISummarizer payload     (no secrets)
```

### What gets redacted

**By key name** (case-insensitive substring match):

| Pattern | Examples |
|---|---|
| `password` | `password`, `db_password`, `master_password` |
| `secret` | `secret_string`, `client_secret` |
| `token` | `access_token`, `auth_token`, `bearer_token` |
| `access_key` / `secret_key` | `aws_access_key`, `secret_access_key` |
| `private_key` | `private_key_pem`, `private_key_openssh` |
| `certificate_*` | `certificate_body`, `certificate_chain` |
| `connection_url` / `connection_string` | Database connection strings |
| `user_data` | EC2 launch user data |
| `variables` | Terraform variable blocks |
| `authorization` | HTTP auth headers |

**By value pattern** (regex):

| Pattern | Matches |
|---|---|
| `AKIA[A-Z0-9]{16}` | AWS long-term access key IDs |
| `ASIA[A-Z0-9]{16}` | AWS temporary access key IDs |
| `-----BEGIN.*PRIVATE KEY` | PEM private key headers |
| `password=\S+` | Inline password in connection strings |
| `:[^@]+@hostname` | Basic auth credentials in URLs |

### What the AI receives

The AI model **never** receives:
- Raw Terraform state attributes
- Any value that has been redacted
- Full attribute dicts

The AI model **only** receives:
- Aggregated counts (matched, drifted, unmanaged, phantom)
- Resource type + ID + region for unmatched resources
- Attribute *names* and *already-redacted values* for drift items
- Scanned regions and supported services

### Credential handling

- AssumeRole credentials are never logged (only the role ARN is logged)
- `ANTHROPIC_API_KEY` is read from the environment, never from YAML or logs
- S3 pre-signed URLs are never generated or stored

---

## Supported resource types

| Terraform type | AWS service | Resource type |
|---|---|---|
| `aws_instance` | ec2 | instance |
| `aws_vpc` | ec2 | vpc |
| `aws_subnet` | ec2 | subnet |
| `aws_route_table` | ec2 | route-table |
| `aws_internet_gateway` | ec2 | internet-gateway |
| `aws_nat_gateway` | ec2 | natgateway |
| `aws_security_group` | ec2 | security-group |
| `aws_iam_role` | iam | role |
| `aws_s3_bucket` | s3 | bucket |
| `aws_db_instance` | rds | db |
| `aws_lambda_function` | lambda | function |
| `aws_lb` / `aws_alb` | elbv2 | loadbalancer |
| `aws_elb` | elb | loadbalancer |

Resources using unsupported Terraform types are silently excluded from comparison results (visible in logs at `DEBUG` level).

---

## Extending the tool

### Adding a new AWS resource type

1. **Create a collector** in `src/aws_tf_diff/discovery/collectors/`:

```python
# src/aws_tf_diff/discovery/collectors/sqs.py
from aws_tf_diff.discovery.base import BaseCollector, aws_retry
from aws_tf_diff.models.aws_resource import AWSResource

class SQSCollector(BaseCollector):
    SERVICE = "sqs"
    RESOURCE_TYPES = ["queue"]

    def collect(self) -> list[AWSResource]:
        client = self._client("sqs")
        # ... implement using paginator ...
        return resources
```

2. **Register** it in `collectors/__init__.py` and `aws_discoverer.py` (`_discover_region` method).

3. **Add a type mapping** in `comparison/type_mapping.py`:

```python
TF_TO_AWS_TYPE = {
    ...
    "aws_sqs_queue": ("sqs", "queue"),
}
```

4. **Optionally declare drift checks**:

```python
DRIFT_CHECK_ATTRIBUTES = {
    ...
    "aws_sqs_queue": [
        ("visibility_timeout_seconds", "visibility_timeout_seconds", "warning"),
        ("message_retention_seconds",  "message_retention_seconds",  "info"),
    ],
}
```

5. **Write tests** using moto's `@mock_sqs` decorator.

### Adding custom redaction patterns

Extend the defaults in your config file:

```yaml
security:
  sensitive_key_patterns:
    - my_corp_api_key
    - internal_token
  sensitive_value_patterns:
    - "CORP_[A-Z0-9]{32}"
```

---

## Troubleshooting

### `No module named 'aws_tf_diff'`

The package is not installed. Run:

```bash
pip install -e ".[dev]"
```

### `ANTHROPIC_API_KEY not configured`

The AI summary will be skipped and a placeholder will appear in the report.  
Set the variable or pass `--no-ai` to suppress the warning:

```bash
export ANTHROPIC_API_KEY=sk-ant-...
# or
aws-tf-diff scan --no-ai ...
```

### `Unsupported Terraform state schema version: 3`

The state file uses TF state v3 (Terraform < 0.13). Upgrade your Terraform version and run `terraform state push` to migrate, or request v3 support as a feature.

### `botocore.exceptions.NoCredentialsError`

No AWS credentials found. Options:

```bash
# Option 1: Named profile
export AWS_PROFILE=my-profile

# Option 2: Explicit credentials
export AWS_ACCESS_KEY_ID=AKIA...
export AWS_SECRET_ACCESS_KEY=...

# Option 3: AssumeRole via CLI flag
aws-tf-diff scan --assume-role arn:aws:iam::123456789012:role/Scanner ...
```

### `ClientError: Access Denied` on S3 state file

Verify the IAM policy includes `s3:GetObject` on the state bucket:

```json
{
  "Effect": "Allow",
  "Action": "s3:GetObject",
  "Resource": "arn:aws:s3:::YOUR-BUCKET/*"
}
```

If the bucket is encrypted with a customer KMS key, also grant `kms:Decrypt`.

### Scan is slow with many regions

Reduce the scope to relevant regions:

```bash
aws-tf-diff scan --regions us-east-1,us-west-2 ...
```

Or reduce `aws.max_concurrency` in your config to avoid throttling.

### AWS API throttling

The tool retries throttled calls automatically (up to 6 attempts, exponential back-off from 2 s to 60 s). If you still see throttling errors, reduce `max_concurrency`:

```yaml
aws:
  max_concurrency: 2
```

### A resource appears as `aws_only` when it should match

The most common cause is that the Terraform address uses a module path. Check `terraform_inventory.json` for the `terraform_address` field — it should look like `module.vpc.aws_subnet.private["us-east-1a"]`. Matching requires the AWS-side identifier (`id` or `arn`) to be present in `aws_identifiers`.

If the TF state does not include an `arn` or `id` attribute for the resource type, open an issue or add a name-key mapping to `ingestion/terraform_ingester.py:_NAME_ATTRIBUTE_KEYS`.

---

## License

MIT
