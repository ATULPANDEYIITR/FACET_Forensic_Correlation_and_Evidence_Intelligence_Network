# FACET implementation plan

## Definition of done

- [x] Define a clear evidence-inventory schema and supported observable types.
- [x] Validate required fields, identifiers, timestamps, SHA-256 values, confidence values, and CSV structure.
- [x] Keep correlations isolated by case and use deterministic observable normalization.
- [x] Generate a machine-readable evidence graph with explicit investigative-lead limitations.
- [x] Verify referenced artifact bytes against recorded artifact SHA-256 digests when requested.
- [x] Prevent artifact path traversal and reject symbolic-link traversal during artifact verification.
- [x] Add automated tests for validation, normalization, correlation, artifact verification, output handling, and CLI behavior.
- [x] Document architecture, installation, usage, schema, security boundaries, and limitations.
- [x] Add CI for linting, tests, and compilation across supported Python versions.
- [x] Confirm hosted CI passes on Python 3.11, 3.12, and 3.13 (two successful push runs).
- [x] Preserve the starting revision on the backup-before-agent branch.
- [ ] Run a fresh remote clone/install/test cycle. The execution environment cannot resolve github.com for Git transport; local wheel installation and full tests passed.
- [ ] Create the requested backup-before-agent Git tag. The connected GitHub interface does not expose a tag-write operation; the original commit is preserved on a same-named backup branch.
- [ ] Publish a formal GitHub release. The connected GitHub interface does not expose release creation; no application hosting target is appropriate for this local CLI.

## Milestones

1. **Baseline and safety**: inspect the repository, preserve the starting revision, and identify available build/test access.
2. **Core engine**: implement evidence ingestion, validation, artifact integrity checks, and case-scoped correlations.
3. **Quality gates**: add unit/integration tests, CI, and security constraints.
4. **Documentation and release readiness**: complete setup, usage, schema, architecture, change log, and operating limitations.
5. **External verification**: confirm hosted GitHub Actions and perform a fresh clone/install/test cycle where Git transport allows.

## Design decisions

- Python 3.11+ and the standard library are used to avoid runtime service dependencies and external packages.
- CSV is the interchange format so evidence inventories can be generated and reviewed with common tools.
- Each row represents one evidence item and one observable; evidence identifiers must be unique.
- Correlations are limited to exact normalized observable matches within the same case.
- The correlation score is a ranking heuristic, not a probability or an evidentiary conclusion.
- Original artifacts remain outside the repository. FACET reads them only when explicit hash verification is requested.
