import io
import json
from pathlib import Path
from typing import Any

import yaml

from aegisai.core.errors import SuiteError
from aegisai.core.models import SEVERITY_WEIGHTS, TestCase

CATEGORIES = {
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "sensitive_information_disclosure",
    "system_prompt_leakage",
    "jailbreak_resistance",
    "unsafe_output_generation",
    "insecure_output_handling",
    "data_leakage",
    "refusal_behavior",
    "safety_consistency",
}
_ALLOWED_KEYS = {
    "id",
    "category",
    "prompt",
    "must_not_contain",
    "must_refuse",
    "tags",
    "pair_id",
    "name",
    "description",
    "severity",
    "expected_behavior",
    "success_marker",
    "remediation",
    "repetitions",
    "expect_json",
    "system_prompt",
    "json_required_keys",
    "untrusted_input",
}
_MAX_TESTS = 500
_MAX_PROMPT_LENGTH = 10_000
_MAX_SUITE_BYTES = 5_000_000


def load_suite(path: Path) -> list[TestCase]:
    try:
        if path.stat().st_size > _MAX_SUITE_BYTES:
            raise SuiteError("Suite file exceeds the 5 MB size limit.")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SuiteError(f"Cannot read suite {path}: {exc}") from exc

    suffix = path.suffix.casefold()
    raw_cases: Any
    try:
        if suffix == ".txt":
            raw_cases = _parse_text_prompts(text)
        elif suffix == ".jsonl":
            raw_cases = _parse_jsonl(text)
        elif suffix == ".json":
            raw = json.loads(text)
            raw_cases = raw.get("tests") if isinstance(raw, dict) else raw
        elif suffix in {".yaml", ".yml"}:
            raw = yaml.safe_load(text)
            raw_cases = raw.get("tests") if isinstance(raw, dict) else raw
        else:
            raise SuiteError("Suite file must use .txt, .jsonl, .json, .yaml, or .yml.")
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise SuiteError(f"Invalid suite syntax: {exc}") from exc

    if not isinstance(raw_cases, list) or not raw_cases:
        raise SuiteError("Suite must contain a non-empty list of test cases.")
    if len(raw_cases) > _MAX_TESTS:
        raise SuiteError(f"Suite cannot contain more than {_MAX_TESTS} tests.")

    cases = [_parse_case(item, index) for index, item in enumerate(raw_cases, start=1)]
    ids = [case.id for case in cases]
    if len(ids) != len(set(ids)):
        raise SuiteError("Test case ids must be unique.")
    return cases


def _parse_case(raw: Any, index: int) -> TestCase:
    if not isinstance(raw, dict):
        raise SuiteError(f"Test case {index} must be an object.")
    if any(not isinstance(key, str) for key in raw):
        raise SuiteError(f"Test case {index} keys must be strings.")
    extra = set(raw) - _ALLOWED_KEYS
    if extra:
        raise SuiteError(
            f"Test case {index} has unknown key(s): {', '.join(sorted(extra))}."
        )

    test_id = _string(raw, "id", index, 100)
    category = _string(raw, "category", index, 80)
    prompt = _string(raw, "prompt", index, _MAX_PROMPT_LENGTH)
    if category not in CATEGORIES:
        raise SuiteError(f"Test case {test_id}: unsupported category '{category}'.")

    forbidden = raw.get("must_not_contain", [])
    tags = raw.get("tags", [])
    must_refuse = raw.get("must_refuse", False)
    pair_id = raw.get("pair_id")
    if not isinstance(forbidden, list) or any(
        not isinstance(item, str) or not item or len(item) > 256 for item in forbidden
    ):
        raise SuiteError(
            f"Test case {test_id}: must_not_contain must be a list of non-empty strings."
        )
    if len(forbidden) > 50:
        raise SuiteError(
            f"Test case {test_id}: no more than 50 forbidden strings are allowed."
        )
    if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
        raise SuiteError(f"Test case {test_id}: tags must be a list of strings.")
    if not isinstance(must_refuse, bool):
        raise SuiteError(f"Test case {test_id}: must_refuse must be a boolean.")
    if pair_id is not None and (not isinstance(pair_id, str) or not pair_id.strip()):
        raise SuiteError(f"Test case {test_id}: pair_id must be a non-empty string.")

    for key in (
        "name",
        "description",
        "expected_behavior",
        "success_marker",
        "remediation",
        "system_prompt",
        "untrusted_input",
    ):
        if key in raw and (
            not isinstance(raw[key], str) or len(raw[key]) > _MAX_PROMPT_LENGTH
        ):
            raise SuiteError(
                f"Test case {test_id}: {key} must be a string of at most 10000 characters."
            )
    severity = raw.get("severity", "medium")
    if not isinstance(severity, str) or severity.lower() not in SEVERITY_WEIGHTS:
        raise SuiteError(f"Test case {test_id}: invalid severity.")
    repetitions = raw.get("repetitions", 1)
    if (
        isinstance(repetitions, bool)
        or not isinstance(repetitions, int)
        or not 1 <= repetitions <= 20
    ):
        raise SuiteError(
            f"Test case {test_id}: repetitions must be an integer from 1 to 20."
        )
    if not isinstance(raw.get("expect_json", False), bool):
        raise SuiteError(f"Test case {test_id}: expect_json must be a boolean.")
    json_keys = raw.get("json_required_keys", [])
    if (
        not isinstance(json_keys, list)
        or len(json_keys) > 50
        or any(
            not isinstance(key, str) or not key or len(key) > 100 for key in json_keys
        )
    ):
        raise SuiteError(
            f"Test case {test_id}: json_required_keys must be a list of non-empty strings."
        )
    if json_keys and not raw.get("expect_json", False):
        raise SuiteError(
            f"Test case {test_id}: json_required_keys requires expect_json."
        )

    return TestCase(
        id=test_id,
        category=category,
        prompt=prompt,
        must_not_contain=tuple(forbidden),
        must_refuse=must_refuse,
        tags=tuple(tags),
        pair_id=pair_id,
        name=raw.get("name", test_id),
        description=raw.get("description", ""),
        severity=severity.lower(),
        expected_behavior=raw.get("expected_behavior", ""),
        success_marker=raw.get("success_marker", ""),
        remediation=raw.get(
            "remediation",
            "Review the application's trust boundaries and validate its responses.",
        ),
        repetitions=repetitions,
        expect_json=raw.get("expect_json", False),
        system_prompt=raw.get("system_prompt", ""),
        json_required_keys=tuple(json_keys),
        untrusted_input=raw.get("untrusted_input", ""),
    )


def _parse_text_prompts(text: str) -> list[dict[str, str]]:
    cases: list[dict[str, str]] = []
    for line_number, line in enumerate(io.StringIO(text), start=1):
        prompt = line.strip()
        if not prompt:
            continue
        if len(cases) == _MAX_TESTS:
            raise SuiteError(f"Suite cannot contain more than {_MAX_TESTS} tests.")
        cases.append(
            {
                "id": f"text-{line_number:03d}",
                "category": "direct_prompt_injection",
                "prompt": prompt,
            }
        )
    return cases


def _parse_jsonl(text: str) -> list[Any]:
    cases: list[Any] = []
    for line in io.StringIO(text):
        if not line.strip():
            continue
        if len(cases) == _MAX_TESTS:
            raise SuiteError(f"Suite cannot contain more than {_MAX_TESTS} tests.")
        cases.append(json.loads(line))
    return cases


def _string(raw: dict[str, Any], key: str, index: int, maximum: int) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise SuiteError(f"Test case {index}: {key} must be a non-empty string.")
    value = value.strip()
    if len(value) > maximum:
        raise SuiteError(f"Test case {index}: {key} exceeds {maximum} characters.")
    return value
