# FACET implementation plan

## Definition of done

- [x] Define a clear evidence-inventory schema and supported observable types.
- [x] Validate required fields, identifiers, timestamps, SHA-256 values, confidence values, and CSV structure.
- [x] Keep correlations isolated by case and use deterministic observable normalization.
- [x] Generate a machine-readable evidence graph with explicit investigative-lead limitations.
- [x] Verify referenced artifact bytes against recorded SHA-256 digests when requested.
- [x] Prevent artifact path traversal and reject symbolic-link traversal during artifact verification.
- [x] Add automated tests for validation, normalization, correlation, artifact verification, output handling, and CLI behavior.
- [x] Document architecture, installation, usage, schema, security boundaries, and limitations.
- [x] Add CI for supported Python versions and a repeatable test command.
- [ ] Verify a clean installation and CI run on GitHub Actions after push.
- [ ] Create the requested backup-before-agent Git tag (GitHub connection does not expose tag-write operations).
- [ ] Publish a release only after external CI and an operational deployment target exist.

## Milestones

1. **Baseline and safety**: inspect the repository, preserve the starting revision, and identify available build/test access.
2. **Core engine**: implement evidence ingestion, validation, artifact integrity checks, and case-scoped correlations.
3. **Quality gates**: add unit/integration tests, CI, and security constraints.
4. **Documentation and release readiness**: complete setup, usage, schema, architecture, change log, and operating limitations.
5. **External verification**: confirm GitHub Actions and perform a fresh clone/install/test cycle when network access permits.

## Design decisions

- Python 3.11+ and the standard library are used to avoid runtime service dependencies and external packages.
- CSV is the interchange format so evidence inventories can be generated and reviewed with common tools.
- Each row represents one evidence item and one observable; evidence identifiers must be unique.
- Correlations are limited to exact normalized observable matches within the same case.
- The correlation score is a ranking heuristic, not a probability or an evidentiary conclusion.
- Original artifacts remain outside the repository. FACET reads them only when explicit hash verification is requested.
