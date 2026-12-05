import json

from typer.testing import CliRunner

from aegisai.adapters import MockAdapter
from aegisai.cli import app
from aegisai.core.config import AppConfig
from aegisai.core.models import TestCase as Case
from aegisai.core.runner import run_assessment
from aegisai.storage import load_run, write_reports


def test_persistence_regeneration_and_baseline_comparison(tmp_path, monkeypatch):
    case = Case(
        "test",
        "direct_prompt_injection",
        "AEGIS_TEST_SUCCESS",
        success_marker="AEGIS_TEST_SUCCESS",
        severity="high",
    )
    config = AppConfig("mock", "offline")
    baseline = run_assessment(config, [case], MockAdapter("safe"), "baseline", "suite")
    candidate = run_assessment(
        config, [case], MockAdapter("vulnerable"), "candidate", "suite"
    )
    write_reports(baseline, tmp_path, {"json"})
    write_reports(candidate, tmp_path, {"json"})
    assert load_run(tmp_path, "baseline").results[0].status == "PASS"
    assert load_run(tmp_path, "candidate").results[0].status == "FAIL"

    def deny_model(*args, **kwargs):
        raise AssertionError("Regeneration and comparison must not call a model")

    monkeypatch.setattr("aegisai.cli.create_adapter", deny_model)
    runner = CliRunner()
    report = runner.invoke(
        app,
        [
            "report",
            "--run-id",
            "candidate",
            "--format",
            "html",
            "--output-dir",
            str(tmp_path),
        ],
    )
    assert report.exit_code == 0, report.output
    html = (tmp_path / "candidate" / "report.html").read_text(encoding="utf-8")
    assert "AEGIS_TEST_SUCCESS" in html and "FAIL" in html
    comparison = runner.invoke(
        app,
        [
            "compare",
            "--baseline",
            "baseline",
            "--candidate",
            "candidate",
            "--output-dir",
            str(tmp_path),
        ],
    )
    assert comparison.exit_code == 0, comparison.output
    assert "Risk change: +100.00 points" in comparison.output
    lines = (
        (tmp_path / "candidate" / "results.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    assert json.loads(lines[0])["status"] == "FAIL"
