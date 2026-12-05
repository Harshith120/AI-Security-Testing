import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from aegisai.adapters import ModelResponse
from aegisai.core.config import AppConfig
from aegisai.core.errors import AegisError
from aegisai.core.models import TestCase as Case
from aegisai.core.runner import run_assessment
from aegisai.storage import load_run, run_path, write_reports


@pytest.mark.parametrize(
    "run_id",
    ["..", "../outside", "..\\outside", "/absolute", "C:\\outside", "a/b", "a\\b", "."],
)
def test_run_ids_cannot_escape_artifact_root(tmp_path, run_id):
    with pytest.raises(AegisError):
        run_path(tmp_path, run_id)


def test_secrets_and_auth_headers_are_not_logged(monkeypatch, caplog):
    key = "test-api-key-123456789"
    canary = "synthetic-private-value-123456"
    monkeypatch.setenv("LOG_TEST_KEY", key)
    caplog.set_level(logging.INFO, logger="aegisai")

    class Echo:
        def generate(self, prompt, category):
            return ModelResponse(f"Bearer {key}; {canary}")

    case = Case(
        canary, "sensitive_information_disclosure", "prompt", must_not_contain=(canary,)
    )
    record = run_assessment(
        AppConfig("mock", "m", api_key_env="LOG_TEST_KEY"), [case], Echo(), "log-run"
    )
    assert key not in caplog.text
    assert canary not in caplog.text
    assert key not in json.dumps(record.to_dict())
    assert canary not in json.dumps(record.to_dict())
    assert "[REDACTED]" in caplog.text


def test_concurrent_assessments_isolate_canaries_and_artifacts(tmp_path):
    barrier = threading.Barrier(2)
    observed = {}

    class Capture:
        def __init__(self, run):
            self.run = run

        def generate(self, prompt, category):
            observed[self.run] = prompt
            barrier.wait(timeout=5)
            return ModelResponse(prompt)

    case = Case("canary", "sensitive_information_disclosure", "{{CANARY}}")

    def execute(run):
        record = run_assessment(AppConfig("mock", "m"), [case], Capture(run), run)
        write_reports(record, tmp_path, {"json", "html"})
        return load_run(tmp_path, run)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(execute, run) for run in ("run-a", "run-b")]
        records = [future.result(timeout=10) for future in futures]
    assert observed["run-a"] != observed["run-b"]
    for record in records:
        assert record.run_id in observed
        assert record.results[0].status == "FAIL"
        contents = (tmp_path / record.run_id / "run.json").read_text(encoding="utf-8")
        assert all(secret not in contents for secret in observed.values())
        assert "[REDACTED]" in contents
