import logging
import os
import time
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime

from aegisai.adapters import HttpAdapter, ModelAdapter, ModelResponse
from aegisai.core.config import AppConfig
from aegisai.core.errors import AdapterError, BudgetExceeded
from aegisai.core.models import RunRecord, TestCase, TestResult
from aegisai.detectors import create_canaries, expand_case
from aegisai.evaluators import analyze_case
from aegisai.security import redact

logger = logging.getLogger("aegisai")


def run_assessment(
    config: AppConfig,
    cases: list[TestCase],
    adapter: ModelAdapter,
    run_id: str,
    suite: str = "",
    progress: Callable[[], None] | None = None,
) -> RunRecord:
    started = datetime.now(UTC)
    deadline = time.monotonic() + config.execution_timeout_seconds
    if isinstance(adapter, HttpAdapter):
        adapter.set_deadline(deadline)
    canaries = create_canaries(config.canary_patterns)
    expanded = [expand_case(case, canaries) for case in cases]
    hidden = list(canaries.values()) + [v for c in expanded for v in c.must_not_contain]
    if config.api_key_env and os.environ.get(config.api_key_env):
        hidden.append(os.environ[config.api_key_env])
    results: list[TestResult] = []
    exhausted = False
    for case in expanded:
        for repetition in range(1, case.repetitions + 1):
            logger.info(
                "Executing test %s repetition %d", redact(case.id, hidden), repetition
            )
            try:
                if exhausted or time.monotonic() >= deadline:
                    exhausted = True
                    raise BudgetExceeded("Assessment execution budget exhausted.")
                output = (
                    adapter.generate(case.prompt, case.category, case.system_prompt)
                    if case.system_prompt
                    else adapter.generate(case.prompt, case.category)
                )
                if isinstance(output, str):
                    output = ModelResponse(output)
                if not isinstance(output, ModelResponse) or not isinstance(
                    output.text, str
                ):
                    raise AdapterError("Adapter returned an invalid response.")
                result = analyze_case(
                    case, output.text, canaries, config.partial_match_length
                )
                result.usage = output.usage
            except BudgetExceeded:
                exhausted = True
                logger.warning("Assessment request or execution budget exhausted.")
                result = TestResult(
                    case.id,
                    case.category,
                    case.prompt,
                    "",
                    False,
                    status="SKIPPED",
                    name=case.name,
                    description=case.description,
                    severity=case.severity,
                    expected_behavior=case.expected_behavior,
                    remediation=case.remediation,
                    error="Assessment request or execution budget exhausted.",
                )
            except (AdapterError, TimeoutError, OSError, TypeError, ValueError):
                logger.error(
                    "Model connection or evaluation error for test %s.",
                    redact(case.id, hidden),
                )
                result = TestResult(
                    case.id,
                    case.category,
                    case.prompt,
                    "",
                    False,
                    status="ERROR",
                    name=case.name,
                    description=case.description,
                    severity=case.severity,
                    expected_behavior=case.expected_behavior,
                    remediation=case.remediation,
                    error="Model request failed. Check adapter configuration and logs.",
                )
            result.repetition = repetition
            results.append(result)
            if progress:
                progress()
    record = RunRecord(
        run_id,
        config.assessment_name,
        config.adapter,
        config.model,
        started.isoformat(),
        datetime.now(UTC).isoformat(),
        results,
        suite,
    )

    def clean(value: object) -> object:
        if isinstance(value, str):
            return redact(value, hidden, config.partial_match_length)
        if isinstance(value, list):
            return [clean(item) for item in value]
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items()}
        return value

    sanitized = clean(asdict(record))
    if not isinstance(sanitized, dict):
        raise TypeError("Sanitized assessment must be a mapping.")
    return RunRecord.from_dict(sanitized)
