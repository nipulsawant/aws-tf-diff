"""
CLI entry point for aws-tf-diff.

Commands:
  scan   — Full pipeline: discover AWS, ingest TF state, compare, report
  report — Re-generate report from an existing comparison_report.json (no API calls)

Usage examples:
  aws-tf-diff scan --config config/default_config.yaml
  aws-tf-diff scan --config config.yaml --regions us-east-1,us-west-2 --no-ai
  aws-tf-diff scan --tf-bucket my-bucket --tf-key terraform.tfstate
  aws-tf-diff report --input ./output/abc-123/comparison_report.json
"""
from __future__ import annotations

import logging
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich import print as rprint

from aws_tf_diff.config import load_config
from aws_tf_diff.ai.summarizer import AISummarizer
from aws_tf_diff.comparison.engine import ComparisonEngine
from aws_tf_diff.discovery.aws_discoverer import AWSDiscoverer
from aws_tf_diff.ingestion.terraform_ingester import TerraformIngester
from aws_tf_diff.reporting.report_generator import ReportGenerator
from aws_tf_diff.security.audit_log import AuditLogger

app = typer.Typer(
    name="aws-tf-diff",
    help="Compare live AWS infrastructure with Terraform state.",
    add_completion=False,
)
console = Console()


# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

def _setup_logging(level: str, fmt: str) -> None:
    """Configure Python stdlib logging (structlog wraps this)."""
    numeric = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler(sys.stdout)

    if fmt == "json":
        import json as _json

        class _JSONFormatter(logging.Formatter):
            def format(self, record: logging.LogRecord) -> str:
                data = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "level": record.levelname,
                    "logger": record.name,
                    "message": record.getMessage(),
                }
                if hasattr(record, "__dict__"):
                    # Include extra fields
                    extras = {
                        k: v for k, v in record.__dict__.items()
                        if k not in (
                            "name", "msg", "args", "levelname", "levelno", "pathname",
                            "filename", "module", "exc_info", "exc_text", "stack_info",
                            "lineno", "funcName", "created", "msecs", "relativeCreated",
                            "thread", "threadName", "processName", "process", "message",
                        )
                    }
                    if extras:
                        data["context"] = extras
                return _json.dumps(data)

        handler.setFormatter(_JSONFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-8s %(name)s: %(message)s"))

    logging.basicConfig(level=numeric, handlers=[handler], force=True)


# ---------------------------------------------------------------------------
# scan command
# ---------------------------------------------------------------------------

@app.command()
def scan(
    config_file: Optional[str] = typer.Option(
        None, "--config", "-c", help="Path to YAML config file."
    ),
    regions: Optional[str] = typer.Option(
        None, "--regions", "-r",
        help="Comma-separated list of AWS regions to scan (overrides config)."
    ),
    tf_bucket: Optional[str] = typer.Option(
        None, "--tf-bucket", help="S3 bucket containing the Terraform state file."
    ),
    tf_key: Optional[str] = typer.Option(
        None, "--tf-key", help="S3 object key of the Terraform state file."
    ),
    tf_region: Optional[str] = typer.Option(
        None, "--tf-region", help="Region of the Terraform state S3 bucket."
    ),
    assume_role: Optional[str] = typer.Option(
        None, "--assume-role", help="IAM role ARN to assume for AWS API calls."
    ),
    output_dir: Optional[str] = typer.Option(
        None, "--output-dir", "-o", help="Output directory (default: ./output)."
    ),
    no_ai: bool = typer.Option(
        False, "--no-ai", help="Disable AI summary generation."
    ),
    log_level: str = typer.Option("INFO", "--log-level"),
    log_format: str = typer.Option("console", "--log-format", help="'console' or 'json'"),
) -> None:
    """Run the full discovery → comparison → report pipeline."""

    _setup_logging(log_level, log_format)

    # Build config overrides from CLI flags
    overrides: dict = {}
    if regions:
        overrides.setdefault("aws", {})["regions"] = regions
    if assume_role:
        overrides.setdefault("aws", {})["assume_role_arn"] = assume_role
    if tf_bucket:
        overrides.setdefault("terraform", {})["state_bucket"] = tf_bucket
    if tf_key:
        overrides.setdefault("terraform", {})["state_key"] = tf_key
    if tf_region:
        overrides.setdefault("terraform", {})["state_region"] = tf_region
    if output_dir:
        overrides.setdefault("output", {})["directory"] = output_dir
    if no_ai:
        overrides.setdefault("ai", {})["enabled"] = False

    try:
        config = load_config(config_file, overrides)
    except FileNotFoundError as exc:
        typer.echo(f"[ERROR] {exc}", err=True)
        raise typer.Exit(1)
    except Exception as exc:
        typer.echo(f"[ERROR] Config validation failed: {exc}", err=True)
        raise typer.Exit(1)

    execution_id = str(uuid.uuid4())
    start_time = time.monotonic()

    # Determine output directory for this run
    run_dir = config.output.path / execution_id
    run_dir.mkdir(parents=True, exist_ok=True)

    audit_log_path = run_dir / "audit.log"

    console.print(f"\n[bold cyan]aws-tf-diff[/bold cyan] — execution [yellow]{execution_id}[/yellow]")
    console.print(f"Output: [green]{run_dir}[/green]\n")

    with AuditLogger(audit_log_path, execution_id) as audit:
        audit.scan_started(
            regions=config.aws.regions,
            services=["ec2", "iam", "s3", "rds", "lambda", "elbv2"],
            tf_state_location=config.terraform.s3_uri,
            ai_enabled=config.ai.enabled,
            ai_model=config.ai.model if config.ai.enabled else None,
            redaction_enabled=config.security.redact_attributes,
        )

        try:
            # 1. AWS Discovery
            with console.status("[bold]Discovering AWS resources..."):
                discoverer = AWSDiscoverer(config, audit)
                aws_inventory = discoverer.discover(execution_id)

            console.print(
                f"  ✓ AWS discovery: [green]{aws_inventory.resource_count}[/green] resources "
                f"across {len(aws_inventory.scanned_regions)} region(s)"
            )
            if aws_inventory.errors:
                console.print(
                    f"    [yellow]⚠ {len(aws_inventory.errors)} collection error(s) — "
                    "see audit.log[/yellow]"
                )

            # 2. Terraform state ingestion
            with console.status("[bold]Ingesting Terraform state..."):
                ingester = TerraformIngester(config, audit)
                tf_inventory = ingester.ingest(execution_id)

            console.print(
                f"  ✓ TF ingestion: [green]{tf_inventory.resource_count}[/green] resources "
                f"from {tf_inventory.source_state_location}"
            )

            # 3. Comparison
            with console.status("[bold]Running comparison engine..."):
                engine = ComparisonEngine()
                report = engine.compare(aws_inventory, tf_inventory)
                report.ai_summary_enabled = config.ai.enabled

            _print_comparison_summary(report)

            # 4. AI summary
            ai_summary = None
            if config.ai.enabled:
                with console.status(f"[bold]Generating AI summary ({config.ai.model})..."):
                    summarizer = AISummarizer(config, audit)
                    ai_summary = summarizer.summarize(report)
                console.print("  ✓ AI summary generated")

            # 5. Write reports
            generator = ReportGenerator(run_dir, config.output.pretty_json)
            paths = generator.write_all(aws_inventory, tf_inventory, report, ai_summary)

            duration = time.monotonic() - start_time
            audit.scan_completed(
                duration_seconds=duration,
                aws_resource_count=aws_inventory.resource_count,
                tf_resource_count=tf_inventory.resource_count,
                matched_count=report.summary_stats.matched,
                aws_only_count=report.summary_stats.aws_only,
                tf_only_count=report.summary_stats.terraform_only,
            )

            console.print(f"\n[bold green]✓ Scan complete[/bold green] in {duration:.1f}s\n")
            console.print("Output files:")
            for label, path in paths.items():
                console.print(f"  {path}")
            console.print(f"  {audit_log_path} (audit log)")
            console.print()

        except Exception as exc:
            audit.scan_failed(error=str(exc))
            console.print(f"\n[bold red]✗ Scan failed:[/bold red] {exc}")
            logging.exception("Scan failed")
            raise typer.Exit(1)


# ---------------------------------------------------------------------------
# report command (offline re-render)
# ---------------------------------------------------------------------------

@app.command()
def report(
    input_path: Path = typer.Argument(..., help="Path to an existing comparison_report.json."),
    output_dir: Optional[str] = typer.Option(None, "--output-dir", "-o"),
) -> None:
    """Re-generate summary_report.md from an existing comparison_report.json (no AWS/AI calls)."""
    import json

    from aws_tf_diff.models.comparison import ComparisonReport

    if not input_path.exists():
        typer.echo(f"File not found: {input_path}", err=True)
        raise typer.Exit(1)

    with input_path.open() as f:
        data = json.load(f)
    comparison = ComparisonReport(**data)

    out = Path(output_dir) if output_dir else input_path.parent
    generator = ReportGenerator(out, pretty_json=True)
    path = generator.write_summary_report(comparison, ai_summary=None)
    console.print(f"[green]Report written:[/green] {path}")


# ---------------------------------------------------------------------------
# Pretty-print helpers
# ---------------------------------------------------------------------------

def _print_comparison_summary(report: Any) -> None:
    stats = report.summary_stats
    table = Table(title="Comparison Results", show_header=True, header_style="bold cyan")
    table.add_column("Category", style="bold")
    table.add_column("Count", justify="right")
    table.add_row("✅ Matched (clean)",          str(stats.matched))
    table.add_row("⚠️  Probable drift",           str(stats.probable_drift), style="yellow")
    table.add_row("🔴 AWS-only (unmanaged)",      str(stats.aws_only),        style="red")
    table.add_row("🔵 Terraform-only (phantom)", str(stats.terraform_only),  style="blue")
    table.add_row("🟡 Partial matches",           str(stats.partial_match))
    table.add_row("🔍 Low confidence",            str(stats.low_confidence_match))
    table.add_row("🚨 Critical findings",         str(stats.critical_findings), style="bold red")
    console.print(table)


if __name__ == "__main__":
    app()
