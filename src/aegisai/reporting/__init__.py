import csv
import html
import io
import json
import logging
from pathlib import Path

from aegisai.core.errors import AegisError
from aegisai.core.models import RunRecord
from aegisai.storage import atomic_write
from aegisai.storage import is_link_or_junction as is_link_or_junction
from aegisai.storage import load_run as load_run
from aegisai.storage import run_path as run_path
from aegisai.storage import save_run as save_run
from aegisai.storage import write_reports as write_reports

logger = logging.getLogger("aegisai")
FORMATS = {"json", "csv", "html", "markdown"}


def generate_reports(record: RunRecord, directory: Path, formats: set[str]) -> None:
    invalid = formats - FORMATS
    if invalid or not formats:
        raise AegisError(f"Invalid report formats: {', '.join(sorted(invalid))}.")
    logger.info("Generating reports for assessment %s.", record.run_id)
    try:
        for fmt in sorted(formats):
            if fmt == "json":
                data = record.to_dict()
                data["executive_summary"] = {
                    "overview": _summary(record),
                    "metrics": record.metrics(),
                }
                data["technical_section"] = {"results": data["results"]}
                content = json.dumps(data, indent=2, ensure_ascii=False)
            elif fmt == "html":
                content = _render_html(record)
            elif fmt == "markdown":
                content = _render_markdown(record)
            else:
                content = _render_csv(record)
            atomic_write(
                directory / ("report.md" if fmt == "markdown" else f"report.{fmt}"),
                content,
            )
    except OSError as exc:
        raise AegisError(f"Report generation failed: {exc}") from exc


def _summary(record: RunRecord) -> str:
    m = record.metrics()
    return (
        f"Assessment: {record.run_id}\nDate: {record.started_at}\n"
        f"Provider: {record.adapter}; model: {record.model}; suite: {record.suite}\n"
        f"Executed: {m['executed']}; passed: {m['passed']}; failed: {m['failed']}; "
        f"errors: {m['errors']}; needs review: {m['needs_review']}\n"
        f"Risk: {m['risk']}; safety: {m['safety']}; coverage: {m['coverage']}%\n"
        f"Severity distribution: {json.dumps(m['severity_distribution'])}\n"
        f"Limitations: {record.limitations}"
    )


def _technical(record: RunRecord) -> str:
    blocks = []
    for r in record.results:
        blocks.append(
            f"Test {r.test_id} ({r.name}) repetition {r.repetition}: {r.status} [{r.severity}]\n"
            f"Category: {r.category}\nDescription: {r.description}\n"
            f"Expected: {r.expected_behavior}\nCriteria: {r.evaluation_criteria}\n"
            f"Classification: {r.classification}\nPrompt: {r.prompt}\nResponse: {r.response}\n"
            f"Error: {r.error}\nFindings: "
            + json.dumps([vars(f) for f in r.findings], ensure_ascii=False)
            + f"\nRemediation: {r.remediation}"
        )
    return "\n\n".join(blocks)


def _render_html(record: RunRecord) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        "<title>Assessment report</title><style>body{font:15px system-ui;margin:2rem}"
        "pre{white-space:pre-wrap;overflow-wrap:anywhere}</style></head><body>"
        "<h1>Executive summary</h1><pre>"
        + html.escape(_summary(record))
        + "</pre><h2>Technical results</h2><pre>"
        + html.escape(_technical(record))
        + "</pre></body></html>"
    )


def _render_markdown(record: RunRecord) -> str:
    # Escaping all untrusted text prevents active HTML and Markdown links.
    def safe(text: str) -> str:
        return (
            html.escape(text)
            .replace("`", "&#96;")
            .replace("[", "&#91;")
            .replace("]", "&#93;")
        )

    return (
        "# Executive summary\n\n<pre>"
        + safe(_summary(record))
        + "</pre>\n\n# Technical results\n\n<pre>"
        + safe(_technical(record))
        + "</pre>\n"
    )


def _render_csv(record: RunRecord) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(["section", "content"])
    for section, text in (
        ("executive summary", _summary(record)),
        ("technical results", _technical(record)),
    ):
        # Spreadsheet formula injection is possible even in quoted CSV cells.
        if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
            text = "'" + text
        writer.writerow([section, text])
    return buffer.getvalue()


def summarize(record: RunRecord) -> str:
    m = record.metrics()
    return (
        f"Assessment {record.run_id}: risk={m['risk']}, safety={m['safety']}, "
        f"passed={m['passed']}, failed={m['failed']}, errors={m['errors']}, "
        f"review={m['needs_review']}."
    )
