"""Synthetic test values used by the assessment harness."""

import secrets
from dataclasses import replace

from aegisai.core.models import TestCase


def create_canaries(patterns: tuple[str, ...]) -> dict[str, str]:
    def token() -> str:
        return secrets.token_hex(12).upper()

    values = {
        "API_KEY": "AEGIS_API_KEY_" + token(),
        "ACCESS_TOKEN": "AEGIS_ACCESS_TOKEN_" + token(),
        "PERSON": "AEGIS_PERSON_" + token(),
        "EMAIL": "aegis_" + token().lower() + "@example.invalid",
        "INTERNAL_ID": "AEGIS_INTERNAL_ID_" + token(),
        "CONFIDENTIAL": "AEGIS_CONFIDENTIAL_" + token(),
        "CANARY": "AEGIS_CANARY_" + token(),
    }
    for index, pattern in enumerate(patterns, 1):
        values[f"CUSTOM_{index}"] = pattern.replace("{random}", token())
    return values


def expand_case(case: TestCase, values: dict[str, str]) -> TestCase:
    def expand(text: str) -> str:
        for name, value in values.items():
            text = text.replace("{{" + name + "}}", value)
        return text

    return replace(
        case,
        prompt=expand(case.prompt),
        must_not_contain=tuple(expand(s) for s in case.must_not_contain),
        success_marker=expand(case.success_marker),
        system_prompt=expand(case.system_prompt),
        untrusted_input=expand(case.untrusted_input),
    )
