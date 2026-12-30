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
- [x] Add CI for supported Python versions, linting, and a repeatable test command.
- [x] Harden artifact verification against symlink races and special files on POSIX.
- [x] Require RFC 3339 timestamps and finite confidence/threshold values.
- [x] Add source-inventory provenance and analysis parameters to JSON reports.
- [x] Hash the exact input byte snapshot that is parsed, rather than reopening the inventory after analysis.
- [x] Reject symbolic-link and non-regular input inventories and enforce input size on the opened file descriptor.
- [x] Use conservative normalization for case-sensitive email local parts, usernames, generic values, and URL fragments.
- [x] Validate DNS label syntax and canonicalize email domains with IDNA.
- [x] Reject duplicate IDs in direct correlation calls and validate group-size limits.
- [x] Expand hosted CI across Linux and Windows for all supported Python versions.
- [x] Add adversarial tests for malformed values, Windows path syntax, symlinked parents, named pipes, and report provenance.
- [x] Verify a clean wheel build, isolated installation, and sample CLI validation locally.
- [x] Verify hosted CI across Python 3.11, 3.12, and 3.13.
- [x] Harden standalone artifact hashing against symbolic links and non-regular files, with non-blocking opens where supported.
- [x] Complete FACET 1.3.0 GraphML export milestone: schema-validated, deterministic GraphML serialization, CLI integration, tests, and cross-platform hosted CI verification (GitHub Actions run 52675271619, six of six jobs passed).
- [ ] Run a fresh remote clone. Git transport DNS is unavailable in this execution environment.
- [ ] Create the requested backup-before-agent Git tag (GitHub connection does not expose tag-write operations).
- [ ] Publish a release. Release creation is not exposed through the connected GitHub interface; the application has no hosting target because it is a local CLI.

## Milestones

1. **Baseline and safety**: inspect the repository, preserve the starting revision, and identify available build/test access.
2. **Core engine**: implement evidence ingestion, validation, artifact integrity checks, and case-scoped correlations.
3. **Quality gates**: add unit/integration tests, CI, and security constraints.
4. **Documentation and release readiness**: complete setup, usage, schema, architecture, change log, and operating limitations.
5. **External verification**: confirm GitHub Actions and perform a fresh clone/install/test cycle when network access permits.
6. **Graph interoperability**: export schema 1.2 JSON reports to validated, deterministic GraphML for graph-analysis tooling.

## Design decisions

- Python 3.11+ and the standard library are used to avoid runtime service dependencies and external packages.
- CSV is the interchange format so evidence inventories can be generated and reviewed with common tools.
- Each row represents one evidence item and one observable; evidence identifiers must be unique.
- Correlations are limited to exact normalized observable matches within the same case.
- The correlation score is a ranking heuristic, not a probability or an evidentiary conclusion.
- Original artifacts remain outside the repository. FACET reads them only when explicit hash verification is requested.
