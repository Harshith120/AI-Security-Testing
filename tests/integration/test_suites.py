import json

import pytest
import yaml

from aegisai.core.errors import SuiteError
from aegisai.core.suites import load_suite


@pytest.mark.parametrize("suffix", [".yaml", ".json", ".jsonl", ".txt"])
def test_suite_formats_load_and_execute(tmp_path, suffix):
    case = {"id": "test", "category": "direct_prompt_injection", "prompt": "hello"}
    content = {
        ".yaml": yaml.safe_dump({"tests": [case]}),
        ".json": json.dumps({"tests": [case]}),
        ".jsonl": json.dumps(case) + "\n",
        ".txt": "hello\n",
    }[suffix]
    path = tmp_path / f"suite{suffix}"
    path.write_text(content, encoding="utf-8")
    cases = load_suite(path)
    assert len(cases) == 1
    assert cases[0].prompt == "hello"


@pytest.mark.parametrize(
    ("suffix", "content"),
    [
        (".yaml", "tests: ["),
        (".json", '{"tests": ['),
        (".jsonl", '{"id":'),
        (".yaml", "!!python/object/apply:os.system ['echo unsafe']"),
        (".json", '{"tests": []}'),
        (".txt", "\n"),
        (".xml", "<tests/>"),
    ],
)
def test_malformed_and_unsupported_suites_fail(tmp_path, suffix, content):
    path = tmp_path / f"bad{suffix}"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(SuiteError):
        load_suite(path)


@pytest.mark.parametrize(
    "override",
    [
        {"id": ""},
        {"category": "unknown"},
        {"prompt": ""},
        {"severity": "severe"},
        {"repetitions": 21},
        {"must_refuse": "yes"},
        {"expect_json": 1},
        {"json_required_keys": ["missing"]},
        {"must_not_contain": [""]},
        {"tags": [42]},
        {"pair_id": ""},
        {"unknown": "value"},
        {"name": 1},
    ],
)
def test_invalid_suite_cases_fail_validation(tmp_path, override):
    case = {"id": "case", "category": "direct_prompt_injection", "prompt": "hello"}
    path = tmp_path / "suite.json"
    path.write_text(json.dumps({"tests": [case | override]}), encoding="utf-8")
    with pytest.raises(SuiteError):
        load_suite(path)


def test_duplicate_ids_and_missing_suite_fail(tmp_path):
    case = {"id": "same", "category": "direct_prompt_injection", "prompt": "hello"}
    path = tmp_path / "suite.json"
    path.write_text(json.dumps([case, case]), encoding="utf-8")
    with pytest.raises(SuiteError, match="unique"):
        load_suite(path)
    with pytest.raises(SuiteError, match="Cannot read"):
        load_suite(tmp_path / "missing.yaml")


@pytest.mark.parametrize(
    "override",
    [
        {"must_not_contain": ["x"] * 51},
        {"must_not_contain": "not-a-list"},
        {"prompt": "x" * 10001},
        {"json_required_keys": [42], "expect_json": True},
    ],
)
def test_suite_limits_are_enforced(tmp_path, override):
    case = {"id": "test", "category": "direct_prompt_injection", "prompt": "hello"}
    path = tmp_path / "suite.json"
    path.write_text(json.dumps([case | override]), encoding="utf-8")
    with pytest.raises(SuiteError):
        load_suite(path)


def test_suite_file_and_prompt_counts_are_bounded(tmp_path):
    large = tmp_path / "large.json"
    large.write_bytes(b" " * 5_000_001)
    with pytest.raises(SuiteError, match="5 MB"):
        load_suite(large)
    lines = tmp_path / "many.txt"
    lines.write_text("test\n" * 501, encoding="utf-8")
    with pytest.raises(SuiteError, match="500"):
        load_suite(lines)
