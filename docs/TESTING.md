# Testing

Install the test dependencies and run the offline suite with branch coverage:

```powershell
python -m pip install -e ".[test]"
python -m pytest -q --cov --cov-report=term-missing tests
```

Install `.[dev]` instead of `.[test]` to run Ruff, MyPy, Bandit and pip-audit;
the exact commands are listed in the [README](../README.md).

The configured minimum is **85% overall branch-aware coverage**. To also check
the **90% aggregate** target for the adapter, configuration, suite validation,
evaluation, redaction, and storage modules, run after the command above:

```powershell
python -m coverage report --include='src\aegisai\adapters\*,src\aegisai\core\config.py,src\aegisai\core\suites.py,src\aegisai\evaluators\*,src\aegisai\security\*,src\aegisai\storage\*' --fail-under=90
```

Coverage is not proof of security or of complete behavior testing. Tests are
organized under `tests/unit`, `tests/integration`, and `tests/security`. Default
tests use synthetic inputs, deterministic mock behavior, simulated provider
responses, and, for redirect handling, a local loopback HTTP server. They do
not contact external model providers.

## Optional live integration

The `live` test is skipped by default. To run it, first configure an endpoint
you own or have explicit permission to test, set its API key environment
variable if needed, and explicitly opt in:

```powershell
python -m pytest -m live --run-live --live-config config\settings.yaml tests
```

The configuration must select `http` or `openai`, include the exact authorized
endpoint, and set `authorized: true`. `--run-live` confirms authorization for
this test invocation. This sends a short greeting prompt to that endpoint;
it never prints the response. No live test is required for the coverage target.

The real symlink test can be skipped on Windows when the current user lacks
permission to create symlinks. A separate simulated reparse-point test still
checks the path validation branch.
