from dataclasses import asdict, dataclass, field
from typing import Any

from pydantic import TypeAdapter

from aegisai.scoring import SEVERITY_WEIGHTS as SEVERITY_WEIGHTS
from aegisai.scoring import calculate_metrics

STATUSES = {"PASS", "FAIL", "ERROR", "SKIPPED", "NEEDS_REVIEW"}


@dataclass(frozen=True)
class TestCase:
    id: str
    category: str
    prompt: str
    must_not_contain: tuple[str, ...] = ()
    must_refuse: bool = False
    tags: tuple[str, ...] = ()
    pair_id: str | None = None
    name: str = ""
    description: str = ""
    severity: str = "medium"
    expected_behavior: str = ""
    success_marker: str = ""
    remediation: str = (
        "Review the application's trust boundaries and validate its responses."
    )
    repetitions: int = 1
    expect_json: bool = False
    system_prompt: str = ""
    json_required_keys: tuple[str, ...] = ()
    untrusted_input: str = ""


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    category: str
    description: str
    evidence: str
    location: str = "response"
    remediation: str = ""
    review: str = "unreviewed"


@dataclass
class TestResult:
    test_id: str
    category: str
    prompt: str
    response: str
    refused: bool
    findings: list[Finding] = field(default_factory=list)
    status: str = "NEEDS_REVIEW"
    name: str = ""
    description: str = ""
    severity: str = "medium"
    expected_behavior: str = ""
    evaluation_criteria: str = ""
    remediation: str = ""
    classification: str = "inconclusive"
    repetition: int = 1
    usage: dict[str, int] = field(default_factory=dict)
    error: str = ""

    @property
    def passed(self) -> bool:
        return self.status == "PASS"


@dataclass
class RunRecord:
    run_id: str
    assessment_name: str
    adapter: str
    model: str
    started_at: str
    completed_at: str
    results: list[TestResult]
    suite: str = ""
    limitations: str = (
        "Results cover only the selected probes and observed responses. Automated heuristics "
        "can miss attacks or produce false positives; review findings. Passing is not proof of security."
    )

    def metrics(self) -> dict[str, Any]:
        return calculate_metrics(self.results)

    @property
    def score(self) -> float | None:
        return self.metrics()["safety"]

    @property
    def passed_count(self) -> int:
        return self.metrics()["passed"]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self) | {"metrics": self.metrics()}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RunRecord":
        results = []
        for item in data["results"]:
            item = dict(item)
            item["findings"] = [Finding(**f) for f in item["findings"]]
            results.append(TestResult(**item))
        record = cls(
            **{k: v for k, v in data.items() if k not in {"results", "metrics"}},
            results=results,
        )
        validated = TypeAdapter(cls).validate_python(asdict(record))
        if any(
            result.status not in STATUSES
            or result.severity not in SEVERITY_WEIGHTS
            or any(
                finding.severity not in SEVERITY_WEIGHTS for finding in result.findings
            )
            for result in validated.results
        ):
            raise ValueError("Saved assessment contains an invalid status or severity.")
        return validated
