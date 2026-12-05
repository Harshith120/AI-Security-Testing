# Production readiness assessment

**Status: not declared production-ready.** The offline checks below passed,
but live provider compatibility, independent security review, deployment
controls, and additional platform testing remain outstanding. A passing test
suite or score is not proof that this framework or a target is secure.

## Verification record

Checked on 2026-12-05 on Windows with Python 3.12.10. The full offline suite
reported **135 passed, 2 skipped** and **92.67% branch-aware coverage**. The
separate integration suite reported **58 passed, 1 skipped**. The skips were
the opt-in live test and a Windows symlink test where symlink creation was
unavailable; a simulated link/reparse-point test passed.

| Requirement | Status and evidence |
| --- | --- |
| 1. Directory structure | Checked: requested source packages, configuration, suites, fixture directories, results, reports, tests, scripts and documentation exist. `LICENSE` is absent, as its selection was deferred by the project owner. |
| 2. Dependency compatibility | Checked: a fresh Python 3.12 virtual environment installed the copied project as a non-editable wheel, and `pip check` found no broken requirements. This covers one resolved dependency set, not every allowed version or Python release. |
| 3. Ruff | Passed lint and format checks for `src` and `tests`. |
| 4. MyPy | Passed for 20 source files using project settings. |
| 5. Bandit | Passed scanning `src`. |
| 6. pip-audit | No known vulnerabilities reported for the dependencies resolved from `requirements.txt` at the time of this check. Optional developer dependencies and other possible resolutions were not audited by this command. |
| 7. Offline tests | Passed: 135 tests; two tests skipped as described above. Aggregate coverage for selected security-sensitive modules was 95%, above the documented 90% target. |
| 8. Mock integration tests | Passed: 58 integration tests; the live integration test was skipped. |
| 9. Malformed input | Passed tests for malformed YAML, JSON, JSONL, saved records, provider responses and invalid configurations. |
| 10. Failed API connections | Passed a real refused loopback connection test, plus simulated timeout, retry and request-budget tests. No external model request was made. |
| 11. Reports | Passed format and escaping tests for HTML, JSON, CSV and Markdown. All four were regenerated from a saved mock run in the clean-install CLI check. Regeneration without a model call is tested separately. |
| 12. Redaction | Passed synthetic canary and environment-secret checks across saved records and all report formats, and tests for sensitive data in errors and logs. Pattern-based redaction is not exhaustive. |
| 13. Database and Docker | No application database or Docker dependency found in the runtime dependencies or source. Local JSON/JSONL files store results. Development tools may create their own caches. |
| 14. CLI commands | Checked `init`, `doctor`, `validate-config`, `suites list`, `run`, `inspect`, `review`, `report`, `compare`, and `prune` from the clean installation. The vulnerable mock correctly returned a nonzero run status; retention deletion is tested separately. |
| 15. Clean installation | Passed a non-editable install and mock CLI workflow from a separate working directory and fresh virtual environment. This was not a test of every supported OS or interpreter. |

## Development phase evidence

Existing implementation was preserved and checked by the offline
suite: configuration and CLI; adapters and mock execution; direct and indirect
injection; disclosure and prompt leakage; jailbreak and output handling; runner
and scoring; report formats and regeneration; and authorization, logging,
redaction and filesystem boundaries. The full suite, quality checks, and
documentation complete the remaining verification and documentation phases
for this offline assessment. See [TESTING.md](TESTING.md) for reproducible
commands and test organization.

## Outstanding before a production deployment

- Conduct an independent security review and approve the
  [threat model](THREAT_MODEL.md), authorization process, operational controls,
  incident response, and environment-specific deployment.
- Run optional live integration tests only against explicitly authorized
  endpoints with appropriate credentials. No live provider compatibility or
  provider-specific behavior is established by the offline tests.
- Validate the intended operating systems and Python versions, including Python
  3.11, and test actual filesystem permissions and symlink handling in the
  deployment environment.
- Select and maintain a license when the project owner is ready. Consider a
  locked dependency set and repeat audits for the actual deployment environment.
- Configure private artifact ACLs, network egress controls and an external
  process timeout where required. Built-in deadlines are cooperative, and
  custom adapters are responsible for their own network and execution controls.
- Review heuristic findings and potential false positives or misses. Redaction
  cannot guarantee removal of unknown, transformed or private information;
  never use real secrets or customer data in test inputs.
- Pylance reports pre-existing unresolved dynamic `aeguard` compatibility
  imports in some tests despite their successful execution.

The tool cannot verify that an operator actually has permission to test a
target. Further security assumptions and residual risks are documented in
[SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
