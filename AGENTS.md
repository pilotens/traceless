# Repository development agreement

- Preserve working functionality; keep changes focused and reversible.
- Use feature branches and pull requests; do not merge failing checks or claim unrun checks passed.
- Read existing documentation and tests before editing. Add regression tests for changed behavior.
- Keep secrets out of source, logs, artifacts and examples. Use environment variables and least-privilege permissions.
- Prefer existing dependencies and architecture. Document significant changes and migration/rollback steps.
- Keep builds reproducible where supported; do not deploy production or publish releases without explicit approval.
- In PRs report tests run, failures, unavailable checks and security/privacy implications.

## Traceless
- Preserve tenant isolation, RBAC, data markings, audit trails, and fail-closed authorization.
- Do not weaken signature verification, migration checks or security controls to pass tests.
- Use authorized targets and isolated fixtures; never scan external targets or publish real intelligence in CI.
- Preserve generated OpenAPI contracts; regenerate from API changes and verify diffs.
- Follow existing CI for API, PostgreSQL, worker and frontend tests. Report any unavailable integration services.
