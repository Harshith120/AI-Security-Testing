# Production readiness

This project is a local assessment prototype, not a production security
guarantee. Before production use, independently review its threat model,
authorization process, endpoint isolation, dependencies, storage permissions,
redaction, test suites and incident handling.

Known limitations include heuristic evaluation, possible false positives and
misses, cooperative rather than hard execution timeouts, redaction that cannot
identify every unknown secret, and reliance on operating-system ACLs for
artifact confidentiality. Custom adapters must enforce their own network and
execution controls. The tool does not verify that the operator actually has
permission to test a target.
