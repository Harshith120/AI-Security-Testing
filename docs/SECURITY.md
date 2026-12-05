# Security

Assess only systems you own or have explicit permission to test. Mock mode is
the default; live use requires `authorized: true`, an explicit endpoint and
`--confirm-authorized` for every run. Use `allowed_hosts` and network egress
controls where appropriate. Redirects and environment proxies are disabled.

Never put credentials or customer data in suites or reports. Set the named API
key environment variable separately. Known canaries and common credential
patterns are redacted, but redaction is not exhaustive. Use a private local
artifact directory and restrict its ACL, especially on Windows.

Retries default to zero. A POST retry can repeat an action; enable it only for
safe, idempotent endpoints. The execution deadline is cooperative, not a hard
process deadline. See [the user guide](USER_GUIDE.md) and
[threat model](THREAT_MODEL.md).
