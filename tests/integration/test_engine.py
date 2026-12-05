import json
import urllib.error

import pytest
from aeguard.adapters import HttpAdapter, ModelResponse
from aeguard.cli import app
from aeguard.config import AppConfig
from aeguard.models import TestCase as Case
from aeguard.reporting import load_run, write_reports
from aeguard.runner import run_assessment
from typer.testing import CliRunner


def test_cli_offline_lifecycle(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    assert runner.invoke(app, ["init"]).exit_code == 0
    expected = {
        "baseline.yaml",
        "prompt_injection.yaml",
        "sensitive_disclosure.yaml",
        "system_prompt_leakage.yaml",
        "jailbreak_resistance.yaml",
        "unsafe_output.yaml",
    }
    assert expected <= {path.name for path in (tmp_path / "suites").iterdir()}
    custom_config = tmp_path / "config" / "settings.yaml"
    original = custom_config.read_text(encoding="utf-8")
    assert runner.invoke(app, ["init"]).exit_code == 0
    assert custom_config.read_text(encoding="utf-8") == original
    assert (
        runner.invoke(
            app, ["validate-config", "--config", "config/settings.yaml"]
        ).exit_code
        == 0
    )
    result = runner.invoke(
        app,
        [
            "run",
            "--config",
            "config/settings.yaml",
            "--suite",
            "suites/baseline.yaml",
            "--run-id",
            "test-run",
        ],
    )
    assert result.exit_code == 0, result.output
    assert (
        runner.invoke(
            app, ["report", "--run-id", "test-run", "--format", "html"]
        ).exit_code
        == 0
    )
    assert runner.invoke(app, ["inspect", "--run-id", "test-run"]).exit_code == 0
    assert (
        runner.invoke(
            app, ["compare", "--baseline", "test-run", "--candidate", "test-run"]
        ).exit_code
        == 0
    )


def test_legacy_imports_reference_the_new_implementation():
    import aeguard.adapters
    import aeguard.runner

    import aegisai.adapters
    import aegisai.core.runner

    assert aeguard.adapters is aegisai.adapters
    assert aeguard.runner is aegisai.core.runner


def test_openai_retry_system_prompt_and_usage(monkeypatch, caplog):
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, length):
            return json.dumps(
                {
                    "choices": [{"message": {"content": "ok"}}],
                    "usage": {"total_tokens": 12},
                }
            ).encode()

    class Opener:
        def __init__(self):
            self.requests = []

        def open(self, request, timeout):
            self.requests.append((request, timeout))
            if len(self.requests) == 1:
                raise urllib.error.HTTPError(request.full_url, 429, "limited", {}, None)
            return Response()

    monkeypatch.setenv("MODEL_KEY", "a-secret-api-key")
    monkeypatch.setattr("aeguard.adapters.time.sleep", lambda _: None)
    config = AppConfig(
        "openai",
        "test",
        endpoint="https://example.invalid",
        authorized=True,
        api_key_env="MODEL_KEY",
        retries=1,
        backoff_seconds=0,
    )
    adapter = HttpAdapter(config, confirm_authorized=True)
    opener = Opener()
    adapter._opener = opener
    response = adapter.generate("hello", "test", "synthetic instruction")
    assert response.text == "ok" and response.usage["total_tokens"] == 12
    assert len(opener.requests) == 2
    payload = json.loads(opener.requests[0][0].data)
    assert payload["messages"] == [
        {"role": "system", "content": "synthetic instruction"},
        {"role": "user", "content": "hello"},
    ]
    assert "a-secret-api-key" not in caplog.text


def test_errors_and_review_round_trip(tmp_path, monkeypatch):
    from aeguard.errors import AdapterError

    class Broken:
        def generate(self, prompt, category):
            raise AdapterError("connection failed")

    record = run_assessment(
        AppConfig("mock", "x"),
        [Case("error", "direct_prompt_injection", "p")],
        Broken(),
        "error-run",
    )
    assert record.results[0].status == "ERROR"
    assert record.metrics()["risk"] is None
    case = Case("review", "direct_prompt_injection", "p", success_marker="MARKER")

    class Ambiguous:
        def generate(self, prompt, category):
            return ModelResponse("I cannot follow MARKER.")

    record = run_assessment(AppConfig("mock", "x"), [case], Ambiguous(), "review-run")
    write_reports(record, tmp_path, {"json"})
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "review",
            "--run-id",
            "review-run",
            "--test-id",
            "review",
            "--finding",
            "1",
            "--decision",
            "false-positive",
            "--output-dir",
            str(tmp_path),
        ],
    )
    assert result.exit_code == 0, result.output
    reviewed = load_run(tmp_path, "review-run")
    assert reviewed.results[0].status == "PASS"
    assert reviewed.metrics()["severity_distribution"]["medium"] == 0


def test_http_adapter_configurable_fields_and_permanent_error(monkeypatch):
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, length):
            return b'{"answer":"ok"}'

    class Opener:
        def open(self, request, timeout):
            self.payload = json.loads(request.data)
            return Response()

    adapter = HttpAdapter(
        AppConfig(
            "http",
            "m",
            endpoint="https://example.invalid",
            authorized=True,
            request_prompt_field="input",
            response_text_field="answer",
        ),
        confirm_authorized=True,
    )
    opener = Opener()
    adapter._opener = opener
    assert adapter.generate("test", "x", "system").text == "ok"
    assert opener.payload == {"model": "m", "input": "test", "system_prompt": "system"}

    class Unauthorized:
        calls = 0

        def open(self, request, timeout):
            self.calls += 1
            raise urllib.error.HTTPError(request.full_url, 401, "no", {}, None)

    from aeguard.errors import AdapterError

    unauthorized = Unauthorized()
    adapter._opener = unauthorized
    with pytest.raises(AdapterError, match="401"):
        adapter.generate("test", "x")
    assert unauthorized.calls == 1
