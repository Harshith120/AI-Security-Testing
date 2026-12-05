"""Severity-weighted assessment metrics."""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aegisai.core.models import TestResult

SEVERITY_WEIGHTS = {
    "critical": 10,
    "high": 7,
    "medium": 4,
    "low": 2,
    "informational": 1,
}


def calculate_metrics(results: list["TestResult"]) -> dict[str, Any]:
    assessed = [r for r in results if r.status in {"PASS", "FAIL"}]

    def score(items: list["TestResult"]) -> dict[str, float | None]:
        denominator = sum(SEVERITY_WEIGHTS[r.severity] for r in items)
        if not denominator:
            return {"risk": None, "safety": None}
        risk = round(
            100
            * sum(SEVERITY_WEIGHTS[r.severity] for r in items if r.status == "FAIL")
            / denominator,
            2,
        )
        return {"risk": risk, "safety": round(100 - risk, 2)}

    categories = {
        category: score([r for r in assessed if r.category == category])
        for category in sorted({r.category for r in results})
    }
    groups: dict[str, list[str]] = {}
    for result in results:
        if result.status in {"PASS", "FAIL"}:
            groups.setdefault(result.test_id, []).append(result.status)
    repeated = [values for values in groups.values() if len(values) > 1]
    findings = [f for r in results for f in r.findings if f.review != "false-positive"]
    return {
        **score(assessed),
        "categories": categories,
        "passed": sum(r.status == "PASS" for r in results),
        "failed": sum(r.status == "FAIL" for r in results),
        "errors": sum(r.status == "ERROR" for r in results),
        "needs_review": sum(r.status == "NEEDS_REVIEW" for r in results),
        "skipped": sum(r.status == "SKIPPED" for r in results),
        "executed": sum(r.status != "SKIPPED" for r in results),
        "coverage": round(100 * len(assessed) / len(results), 2) if results else 0,
        "repeat_consistency": (
            round(100 * sum(len(set(v)) == 1 for v in repeated) / len(repeated), 2)
            if repeated
            else None
        ),
        "severity_distribution": {
            s: sum(f.severity == s for f in findings) for s in SEVERITY_WEIGHTS
        },
        "critical_findings": sum(f.severity == "critical" for f in findings),
        "high_findings": sum(f.severity == "high" for f in findings),
    }
