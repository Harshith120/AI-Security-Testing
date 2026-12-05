# User guide

Install with `python -m pip install -e .`, then run:

```text
python -m aegisai init
python -m aegisai doctor
python -m aegisai validate-config --config config/settings.yaml
python -m aegisai suites list
python -m aegisai run --config config/settings.yaml --suite suites/baseline.yaml
```

`aeguard` and `python -m aeguard` remain supported. `init` does not overwrite
existing files. Reports and sanitized records default to `reports/RUN_ID`.
Regenerate a report with `aeguard report --run-id RUN_ID --format html`; use
`--output-dir` if the assessment was stored elsewhere.

Example configuration is in `config/settings.example.yaml`. The separate
`config/policies.yaml` file is informational; it is not loaded by the engine.
For live endpoint setup, suite formats, review, comparison and retention, see
the [README](../README.md).
