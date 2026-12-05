# Architecture

The `aeguard` CLI loads a validated configuration and suite, creates an
adapter, runs tests serially, evaluates responses, redacts evidence, and saves
a local assessment with generated reports. No database is required.

- `src/aegisai/core`: configuration, data models, suite loading, and execution.
- `src/aegisai/adapters`: mock and authorized HTTP/OpenAI-compatible adapters.
- `src/aegisai/detectors`: synthetic canary creation and case expansion.
- `src/aegisai/evaluators`: response checks and conservative classifications.
- `src/aegisai/scoring`: severity-weighted metrics.
- `src/aegisai/security`: evidence redaction.
- `src/aegisai/storage`: local run files and path restrictions.
- `src/aegisai/reporting`: report rendering.
- `src/aegisai/cli` and `main.py`: command-line entry points.
- `src/aegisai/utils`: reserved for shared utilities.

The older `aeguard` Python package name remains a compatibility alias.
Packaged templates power `aeguard init`; the project-level suites are editable
copies. `config/policies.yaml` is a documentation checklist, not runtime policy.
