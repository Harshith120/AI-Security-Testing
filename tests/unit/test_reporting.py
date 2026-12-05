import csv
import json

import pytest

from aegisai.core.errors import AegisError
from aegisai.core.models import RunRecord
from aegisai.core.models import TestResult as Result
from aegisai.reporting import generate_reports


def test_all_formats_include_escaped_evidence_and_metadata(tmp_path):
    response = '<script>alert("unsafe")</script>'
    result = Result(
        "id",
        "insecure_output_handling",
        "prompt",
        response,
        False,
        status="NEEDS_REVIEW",
    )
    record = RunRecord(
        "run", "assessment", "mock", "model", "start", "end", [result], "suite"
    )
    generate_reports(record, tmp_path, {"json", "csv", "html", "markdown"})
    data = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert data["run_id"] == "run"
    assert data["technical_section"]["results"][0]["response"] == response
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    markdown = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert response not in html and "&lt;script&gt;" in html
    assert response not in markdown and "&lt;script&gt;" in markdown
    with (tmp_path / "report.csv").open(newline="", encoding="utf-8") as file:
        rows = list(csv.reader(file))
    assert rows[1][0] == "executive summary" and rows[2][0] == "technical results"


def test_invalid_report_format_fails(tmp_path):
    record = RunRecord("run", "assessment", "mock", "model", "start", "end", [])
    with pytest.raises(AegisError):
        generate_reports(record, tmp_path, {"pdf"})
