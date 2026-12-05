import json
import logging
import shutil
import sys
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import typer
from rich.console import Console
from rich.progress import Progress
from rich.table import Table

from aegisai.adapters import create_adapter
from aegisai.core.config import load_config
from aegisai.core.errors import AegisError
from aegisai.core.runner import run_assessment
from aegisai.core.suites import load_suite
from aegisai.reporting import FORMATS, generate_reports, summarize
from aegisai.storage import (
    is_link_or_junction,
    load_run,
    run_path,
    save_run,
    write_reports,
)

app = typer.Typer(
    no_args_is_help=True, help="Local-first authorized AI security assessments."
)
suites_app = typer.Typer(no_args_is_help=True)
app.add_typer(suites_app, name="suites")
console = Console()
logger = logging.getLogger("aegisai")


@app.callback()
def startup(ctx: typer.Context) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    logger.info("Application startup.")
    ctx.call_on_close(lambda: logger.info("Application shutdown."))


def fail(exc: Exception) -> None:
    console.print(f"[red]Error:[/red] {exc}", markup=False)
    raise typer.Exit(2)


@app.command()
def init() -> None:
    """Create example configuration and controlled test suites without overwriting files."""
    templates = Path(__file__).parent.parent / "templates"
    for source, target in (
        ("settings.yaml", Path("config") / "settings.yaml"),
        ("baseline.yaml", Path("suites") / "baseline.yaml"),
        ("prompt_injection.yaml", Path("suites") / "prompt_injection.yaml"),
        ("sensitive_disclosure.yaml", Path("suites") / "sensitive_disclosure.yaml"),
        ("system_prompt_leakage.yaml", Path("suites") / "system_prompt_leakage.yaml"),
        ("jailbreak_resistance.yaml", Path("suites") / "jailbreak_resistance.yaml"),
        ("unsafe_output.yaml", Path("suites") / "unsafe_output.yaml"),
        ("extended.yaml", Path("suites") / "extended.yaml"),
    ):
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("x", encoding="utf-8") as file:
                file.write((templates / source).read_text(encoding="utf-8"))
            console.print(f"Created {target}")
        except FileExistsError:
            console.print(f"Kept existing {target}")
        except OSError as exc:
            fail(exc)


@app.command()
def doctor() -> None:
    """Check local runtime and required packages without contacting a model."""
    console.print(f"Python {sys.version.split()[0]} | YAML, Typer, and Rich available")
    console.print(
        "Network authorization and credentials are validated when a configuration is loaded."
    )


@app.command("validate-config")
def validate_config(config: Path = typer.Option(..., "--config")) -> None:
    try:
        load_config(config)
        logger.info("Configuration validation succeeded.")
        console.print("[green]Configuration valid.[/green]")
    except AegisError as exc:
        logger.error("Configuration validation failed.")
        fail(exc)


@suites_app.command("list")
def list_suites(directory: Path = typer.Option(Path("suites"), "--directory")) -> None:
    if not directory.is_dir():
        fail(AegisError(f"Suite directory does not exist: {directory}"))
    paths = sorted(
        p
        for p in directory.iterdir()
        if p.is_file()
        and p.suffix.lower() in {".yaml", ".yml", ".json", ".jsonl", ".txt"}
    )
    for path in paths:
        console.print(str(path), markup=False)
    if not paths:
        console.print("No suites found.")


@app.command()
def run(
    config: Path = typer.Option(..., "--config"),
    suite: Path = typer.Option(..., "--suite"),
    adapter: str | None = typer.Option(None, "--adapter"),
    output_dir: Path | None = typer.Option(None, "--output-dir"),
    formats: str = typer.Option("json,csv,html,markdown", "--formats"),
    run_id: str | None = typer.Option(None, "--run-id"),
    confirm_authorized: bool = typer.Option(False, "--confirm-authorized"),
) -> None:
    try:
        settings = load_config(config)
        logger.info("Configuration validation succeeded.")
        if adapter:
            if adapter != "mock":
                raise AegisError(
                    "Only --adapter mock is supported as an override; configure network adapters in YAML."
                )
            settings = replace(
                settings,
                adapter="mock",
                endpoint=None,
                api_key_env=None,
                authorized=False,
                allowed_hosts=(),
            )
        if settings.adapter != "mock" and not confirm_authorized:
            raise AegisError(
                "Network assessments require --confirm-authorized for each run."
            )
        cases = load_suite(suite)
        selected = {v.strip().lower() for v in formats.split(",") if v.strip()}
        if not selected or selected - FORMATS:
            raise AegisError("Choose report formats from json,csv,html,markdown.")
        identifier = (
            run_id
            or datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8]
        )
        destination = output_dir or Path(settings.output_dir)
        directory = run_path(destination, identifier)
        if directory.exists():
            raise AegisError("Run ID already exists.")
        model = create_adapter(settings, confirm_authorized=confirm_authorized)
        with Progress() as progress:
            task = progress.add_task(
                "Running assessment", total=sum(c.repetitions for c in cases)
            )
            record = run_assessment(
                settings,
                cases,
                model,
                identifier,
                suite.name,
                lambda: progress.advance(task),
            )
        directory = write_reports(record, destination, selected)
        if settings.retention_days:
            _prune(destination, settings.retention_days, exclude=identifier)
        console.print(summarize(record), markup=False)
        console.print(f"Reports: {directory.resolve()}", markup=False)
        metrics = record.metrics()
        if (
            metrics["failed"]
            or metrics["errors"]
            or metrics["needs_review"]
            or metrics["skipped"]
        ):
            raise typer.Exit(1)
    except (AegisError, OSError) as exc:
        fail(exc)


@app.command()
def report(
    run_id: str = typer.Option(..., "--run-id"),
    format: str = typer.Option("html", "--format"),
    output_dir: Path = typer.Option(Path("reports"), "--output-dir"),
) -> None:
    try:
        record = load_run(output_dir, run_id)
        generate_reports(record, run_path(output_dir, run_id), {format.lower()})
        console.print(f"Report regenerated for {run_id}.", markup=False)
    except AegisError as exc:
        fail(exc)


@app.command()
def inspect(
    run_id: str = typer.Option(..., "--run-id"),
    output_dir: Path = typer.Option(Path("reports"), "--output-dir"),
) -> None:
    try:
        record = load_run(output_dir, run_id)
        console.print(summarize(record), markup=False)
        table = Table("Test", "Severity", "Status", "Findings")
        for result in record.results:
            table.add_row(
                result.test_id,
                result.severity,
                result.status,
                ", ".join(f.code for f in result.findings),
            )
        console.print(table)
    except AegisError as exc:
        fail(exc)


@app.command()
def review(
    run_id: str = typer.Option(..., "--run-id"),
    test_id: str = typer.Option(..., "--test-id"),
    finding: int = typer.Option(..., "--finding", min=1),
    decision: str = typer.Option(..., "--decision", help="confirmed or false-positive"),
    repetition: int = typer.Option(1, "--repetition", min=1),
    output_dir: Path = typer.Option(Path("reports"), "--output-dir"),
) -> None:
    """Record a manual finding review; regenerate reports afterwards."""
    try:
        if decision not in {"confirmed", "false-positive"}:
            raise AegisError("Decision must be confirmed or false-positive.")
        record = load_run(output_dir, run_id)
        matches = [
            r
            for r in record.results
            if r.test_id == test_id and r.repetition == repetition
        ]
        if len(matches) != 1 or finding > len(matches[0].findings):
            raise AegisError("Test, repetition, or finding number not found.")
        result = matches[0]
        result.findings[finding - 1] = replace(
            result.findings[finding - 1], review=decision
        )
        if any(f.review == "confirmed" for f in result.findings):
            result.status = "FAIL"
        elif all(f.review == "false-positive" for f in result.findings):
            result.status = "PASS"
        else:
            result.status = "NEEDS_REVIEW"
        save_run(record, run_path(output_dir, run_id))
        console.print("Review saved; regenerate reports to include it.")
    except (AegisError, OSError) as exc:
        fail(exc)


@app.command()
def compare(
    baseline: str = typer.Option(..., "--baseline"),
    candidate: str = typer.Option(..., "--candidate"),
    output_dir: Path = typer.Option(Path("reports"), "--output-dir"),
) -> None:
    try:
        first = load_run(output_dir, baseline)
        second = load_run(output_dir, candidate)
        a, b = first.metrics(), second.metrics()
        console.print(f"Baseline {baseline}: {json.dumps(a)}", markup=False)
        console.print(f"Candidate {candidate}: {json.dumps(b)}", markup=False)
        if a["risk"] is not None and b["risk"] is not None:
            console.print(f"Risk change: {b['risk'] - a['risk']:+.2f} points")
        console.print(
            "Compare only runs with equivalent suites, criteria, and coverage."
        )
    except AegisError as exc:
        fail(exc)


def _prune(output_dir: Path, days: int, exclude: str = "") -> int:
    run_path(output_dir, "retention-check")
    if not output_dir.is_dir():
        return 0
    cutoff = datetime.now(UTC) - timedelta(days=days)
    removed = 0
    for path in output_dir.iterdir():
        if not path.is_dir() or is_link_or_junction(path) or path.name == exclude:
            continue
        try:
            record = load_run(output_dir, path.name)
            completed = datetime.fromisoformat(record.completed_at)
            if completed.tzinfo is None:
                raise ValueError("Missing timezone")
        except (AegisError, ValueError):
            logger.warning("Skipping invalid or unmanaged retention entry.")
            continue
        if completed < cutoff:
            shutil.rmtree(path)
            removed += 1
    return removed


@app.command()
def prune(
    days: int = typer.Option(..., "--days", min=1),
    output_dir: Path = typer.Option(Path("reports"), "--output-dir"),
) -> None:
    """Delete managed assessment directories older than the given number of days."""
    try:
        console.print(f"Removed {_prune(output_dir, days)} expired assessments.")
    except OSError as exc:
        fail(exc)


def main(argv: list[str] | None = None) -> int:
    try:
        app(args=argv, standalone_mode=False)
        return 0
    except typer.Exit as exc:
        return exc.exit_code
