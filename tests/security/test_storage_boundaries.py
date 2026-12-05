import os

import pytest

from aegisai.core.errors import AegisError
from aegisai.core.models import RunRecord
from aegisai.storage import atomic_write, load_run, run_path, write_reports


def record(run_id="run"):
    return RunRecord(run_id, "assessment", "mock", "model", "start", "end", [])


def test_existing_run_is_not_overwritten(tmp_path):
    directory = write_reports(record(), tmp_path, {"json"})
    before = (directory / "run.json").read_bytes()
    with pytest.raises(AegisError, match="Could not write"):
        write_reports(record(), tmp_path, {"json"})
    assert (directory / "run.json").read_bytes() == before


def test_malformed_and_mismatched_results_are_rejected(tmp_path):
    path = tmp_path / "run"
    path.mkdir()
    saved = path / "run.json"
    saved.write_text("{", encoding="utf-8")
    with pytest.raises(AegisError, match="Cannot load"):
        load_run(tmp_path, "run")
    saved.write_text(
        '{"run_id": "wrong", "results": [], "assessment_name": "a", '
        '"adapter": "mock", "model": "m", "started_at": "s", '
        '"completed_at": "e"}',
        encoding="utf-8",
    )
    with pytest.raises(AegisError, match="does not match"):
        load_run(tmp_path, "run")


def test_invalid_saved_result_types_are_rejected(tmp_path):
    import json

    directory = write_reports(record(), tmp_path, {"json"})
    path = directory / "run.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["results"] = [
        {
            "test_id": "test",
            "category": "direct_prompt_injection",
            "prompt": "p",
            "response": "r",
            "refused": {"unexpected": True},
            "findings": [],
        }
    ]
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(AegisError, match="Cannot load"):
        load_run(tmp_path, "run")


def test_invalid_saved_status_and_sensitive_validation_error_are_not_exposed(tmp_path):
    import json

    directory = write_reports(record(), tmp_path, {"json"})
    path = directory / "run.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["results"] = [
        {
            "test_id": "test",
            "category": "direct_prompt_injection",
            "prompt": "p",
            "response": "r",
            "refused": False,
            "findings": [],
            "status": "NOT_A_STATUS",
        }
    ]
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(AegisError, match="invalid or malformed data"):
        load_run(tmp_path, "run")

    secret = "synthetic-private-value-123456"
    payload["results"][0]["status"] = "PASS"
    payload["results"][0]["refused"] = {"private": secret}
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(AegisError) as error:
        load_run(tmp_path, "run")
    assert secret not in str(error.value)

    payload["results"][0]["refused"] = False
    payload[secret] = "unexpected"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(AegisError) as error:
        load_run(tmp_path, "run")
    assert secret not in str(error.value)


def test_atomic_write_cleans_temporary_file_on_failure(tmp_path, monkeypatch):
    target = tmp_path / "report.json"

    def fail_replace(source, destination):
        raise OSError("replacement failed")

    monkeypatch.setattr("aegisai.storage.os.replace", fail_replace)
    with pytest.raises(OSError):
        atomic_write(target, "content")
    assert list(tmp_path.iterdir()) == []


def test_hardlinked_saved_run_is_rejected(tmp_path):
    directory = write_reports(record(), tmp_path, {"json"})
    try:
        os.link(directory / "run.json", tmp_path / "linked.json")
    except OSError:
        pytest.skip("Hard link creation unavailable")
    with pytest.raises(AegisError, match="regular, unlinked"):
        load_run(tmp_path, "run")


def test_simulated_run_directory_link_rejected(tmp_path, monkeypatch):
    import aegisai.storage as storage

    real_check = storage.is_link_or_junction
    link = tmp_path / "run"
    monkeypatch.setattr(
        storage, "is_link_or_junction", lambda path: path == link or real_check(path)
    )
    with pytest.raises(AegisError, match="symbolic link"):
        run_path(tmp_path, "run")
