from typer.testing import CliRunner

from aegisai.cli import app
from aegisai.core.models import RunRecord
from aegisai.storage import write_reports


def test_invalid_cli_inputs_fail_explicitly(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    assert runner.invoke(app, ["doctor"]).exit_code == 0
    for args in (
        ["suites", "list"],
        ["validate-config", "--config", "missing.yaml"],
        ["inspect", "--run-id", "missing"],
        ["report", "--run-id", "missing"],
        ["compare", "--baseline", "missing", "--candidate", "also-missing"],
        [
            "review",
            "--run-id",
            "missing",
            "--test-id",
            "x",
            "--finding",
            "1",
            "--decision",
            "incorrect",
        ],
    ):
        assert runner.invoke(app, args).exit_code == 2
    assert runner.invoke(app, ["init"]).exit_code == 0
    assert runner.invoke(app, ["suites", "list"]).exit_code == 0
    invalid_format = runner.invoke(
        app,
        [
            "run",
            "--config",
            "config/settings.yaml",
            "--suite",
            "suites/baseline.yaml",
            "--formats",
            "pdf",
        ],
    )
    assert invalid_format.exit_code == 2
    duplicate = runner.invoke(
        app,
        [
            "run",
            "--config",
            "config/settings.yaml",
            "--suite",
            "suites/baseline.yaml",
            "--run-id",
            "existing",
        ],
    )
    assert duplicate.exit_code == 0
    assert (
        runner.invoke(
            app,
            [
                "run",
                "--config",
                "config/settings.yaml",
                "--suite",
                "suites/baseline.yaml",
                "--run-id",
                "existing",
            ],
        ).exit_code
        == 2
    )


def test_prune_only_deletes_expired_managed_runs(tmp_path):
    def run(run_id, date):
        return RunRecord(run_id, "assessment", "mock", "model", date, date, [])

    write_reports(run("old", "2000-01-01T00:00:00+00:00"), tmp_path, {"json"})
    write_reports(run("new", "2999-01-01T00:00:00+00:00"), tmp_path, {"json"})
    unmanaged = tmp_path / "unmanaged"
    unmanaged.mkdir()
    result = CliRunner().invoke(
        app, ["prune", "--days", "1", "--output-dir", str(tmp_path)]
    )
    assert result.exit_code == 0
    assert not (tmp_path / "old").exists()
    assert (tmp_path / "new").exists() and unmanaged.exists()
