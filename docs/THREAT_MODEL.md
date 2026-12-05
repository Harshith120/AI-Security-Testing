# Threat model

## Scope and assumptions

AEGUARD is a local assessment tool operated by a trusted user. The operator
selects the configuration, suites, plugins, and output directory, and must
have permission to test the target. An authorization flag records that
assertion; the framework cannot independently verify it. Mock mode is the
default. Tests must use synthetic data, not real secrets or customer data.

The framework does not attempt endpoint discovery, execute model-generated
content, or validate the security of an application's downstream renderer.
This model covers the framework itself, not every AI application assessed by it.

## Assets and trust boundaries

| Asset or boundary | Exposure and assumption |
| --- | --- |
| API key environment variables | The process and configured provider need access; keys must not be written to config, logs or reports. |
| Synthetic canaries and prompts | Sent to the selected target; generated values are redacted before persistence. |
| Model responses and findings | Untrusted and potentially sensitive; report consumers must not execute them. |
| Configuration and suite files | Operator-supplied input; parser and schema checks do not prove the contents are safe or authorized. |
| Local run data and reports | May contain sensitive information despite redaction; filesystem permissions and backups are the operator's responsibility. |
| Network, DNS and provider | Outside the process trust boundary; an allowlisted hostname does not pin IP addresses or prevent DNS changes. |
| Third-party adapters | Trusted code executing in-process; custom providers must implement their own authorization, limits and network controls. |

## Actors and data flow

The operator supplies configuration and suites to the local CLI. The loader
validates them, then the runner generates session canaries and sends test
prompts through a selected adapter. A remote provider can observe and respond
to those prompts. Responses cross back into the runner as untrusted data,
where evaluators produce findings and redaction is applied before local
persistence. The reporting and review commands read the saved artifacts.

An untrusted provider or user-controlled document may try to influence model
responses, inject content into reports, or cause resource exhaustion. A
local attacker with access to input or artifact directories may tamper with
files or race filesystem checks. A malicious in-process plugin has the
operator's privileges and is outside the protections provided by the built-in
network adapters. Dependencies and package registries are additional
supply-chain trust boundaries.

## Threats, controls and residual risks

| Threat | Existing controls | Residual risk |
| --- | --- | --- |
| Accidental requests to unapproved targets | Explicit endpoint, `authorized: true`, per-run CLI confirmation, optional exact host allowlist, HTTPS except loopback, disabled redirects and environment proxies. | DNS, routing, TLS trust and plugins remain external; use egress controls and review the endpoint. |
| Duplicate or excessive requests | Serial built-in adapter, rate and total request limits, timeouts, retries disabled by default. | POST retries can duplicate actions; deadlines are cooperative and do not strictly bound DNS or slow streams. |
| Malicious or malformed config/suites | Safe YAML loading, explicit schemas and file/test size limits, bounded repetitions. | Valid suites can still contain harmful or private data; review suites and apply OS resource limits. |
| Prompt injection or fabricated evidence | Synthetic marker checks, explicit evidence and conservative review outcomes. | Heuristics can misclassify refusals, miss indirect attacks or treat quotations ambiguously; human review is required. |
| Secret leakage | Environment-based keys, known-canary and credential-pattern redaction before persistence, restricted logging. | Unknown or transformed secrets can evade redaction; third-party adapters and endpoints may retain prompts. Protect artifacts and avoid real secrets. |
| HTML/Markdown or CSV injection | HTML escaping and restrictive CSP, escaped Markdown, CSV formula mitigation; generated content is never executed by the tool. | Other viewers and downstream integrations may render or interpret data differently. |
| Artifact traversal or link redirection | Restricted run IDs, checked local output roots and link/junction checks, atomic writes. | A local attacker who can modify artifact directories can race checks; Windows files inherit destination ACLs. Use a private local directory. |
| Tampered result files | Bounded local reads, structured Pydantic type validation and run-ID checks. | Local files are not authenticated or encrypted; an attacker with write access can alter valid-looking records. |
| Supply-chain compromise | Dependency audit, static security checks and pinned major Pydantic version. | Advisory coverage and dependency resolution change over time; validate packages and audit the actual deployment environment. |
| Availability exhaustion | Bounded HTTP response size, file size, retries, rate and request count. | Untrusted local files, complex input and custom adapters may still exhaust resources; isolate execution and set OS-level limits. |

## Operational guidance

Use an isolated environment, private artifact directory and network egress
controls. Verify authorization before each run. Restrict Windows ACLs and
protect backups; POSIX run directories are created owner-only. Review evidence
before distribution. Run the tests and security checks in
[TESTING.md](TESTING.md) and the [README](../README.md), and monitor dependency
advisories. A passing assessment is not proof that the target or framework is
secure.
