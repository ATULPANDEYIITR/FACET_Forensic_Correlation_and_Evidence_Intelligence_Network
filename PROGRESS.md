# FACET progress

## Active development - 2026-12-30

- Development branch: `feat/graphml-export`, created from the verified `main` revision.
- Proposed release: FACET 1.3.0; the `main` branch remains on its existing release until review and merge.
- Added a validated, deterministic GraphML serializer, CLI `export` command, and focused security/format tests.
- Draft pull request: https://github.com/ATULPANDEYIITR/FACET_Forensic_Correlation_and_Evidence_Intelligence_Network/pull/3.
- Hosted CI run 52675271619 completed successfully against branch head `25ee5736be695a846b3ca1cc4e305c2237cf700e`: all six Ubuntu/Windows and Python 3.11/3.12/3.13 jobs passed. Each job ran 72 tests; three POSIX-only checks were skipped on Windows.

## Current state

- Repository: ATULPANDEYIITR/FACET_Forensic_Correlation_and_Evidence_Intelligence_Network.
- Default branch: main.
- Main baseline package version: 1.2.1; the FACET 1.3.0 GraphML exporter is under review on `feat/graphml-export`.
- Latest CI workflow commit: 26d873d1453c5d2c12413c2e58decc3918c60f09.
- Original starting revision preserved on backup-before-agent: e6d7a46f8264b3d2ac38dde9f7c9f125586dae30.
- Latest refinement hardens standalone artifact hashing: symbolic links and directories are rejected, non-blocking and no-follow flags are used where supported, opened descriptors are checked, and file bytes are streamed.
- A first hosted run exposed Windows directory-open behavior; a platform-aware pre-check was added and the full matrix passed on rerun.
- GitHub Actions run 51233252294 completed successfully after the Windows fix. All six jobs passed across Ubuntu and Windows on Python 3.11, 3.12, and 3.13.
- GitHub Actions run 51233504860 completed successfully after updating actions/checkout and actions/setup-python to v7. All six jobs passed.
- The hosted workflow performed a fresh GitHub checkout, installed the package and Ruff, ran tests, and compiled Python sources. Both v7 action upgrades worked across the full matrix.
- The connected GitHub interface supports branch updates but does not expose tag or release creation. Direct Git transport is unavailable in the local execution environment.

## Completed implementation

- Python 3.11+ local CLI with no runtime third-party dependencies.
- CSV inventory validation, unique evidence IDs, RFC 3339 timestamps with known offsets, SHA-256 format validation, finite confidence bounds, and typed observable normalization.
- Case-scoped exact observable correlation with an explicitly non-probabilistic geometric-mean ranking score.
- Optional source-artifact SHA-256 verification with path confinement, POSIX descriptor-relative no-follow opens, symlink rejection, and special-file rejection.
- Standalone `facet hash` now applies regular-file checks, rejects symbolic links, opens non-blockingly where supported, and streams data through a checked descriptor.
- Input inventories are regular files only, checked through a file descriptor, bounded by a hard byte limit, and parsed from the exact bytes hashed for report provenance.
- Windows input reads use binary mode to preserve CRLF bytes in the source inventory digest.
- Conservative matching preserves case for email local parts, usernames, and generic values; DNS names and hashes are case-insensitive; URL fragments are retained.
- JSON report schema 1.2 includes source inventory digest, FACET version, normalization/correlation method, score method, and threshold.
- 72 automated unit and CLI tests passed in each of the six FACET 1.3.0 candidate CI jobs. Windows skipped three POSIX-only checks; all other tests passed. Coverage includes GraphML schema validation, deterministic output, XML safety, CLI integration, malformed reports, graph topology, and existing evidence-handling safeguards.
- README, architecture notes, PLAN, CHANGELOG, synthetic sample inventory, packaging metadata, CI, and Dependabot configuration.
- CI hardening: read-only repository permission, disabled checkout credential persistence, bounded job runtime, cancellation of superseded runs, and weekly dependency update checks.
- Cross-platform CI matrix: six successful jobs across Ubuntu/Windows and Python 3.11/3.12/3.13. Workflow actions are actions/checkout@v7 and actions/setup-python@v7.
- Dependabot PRs #1 and #2 were closed after their exact v7 updates were applied directly to the workflow and passed the full matrix.

## Verification results

- Hosted CI run 52675271619: success, six of six jobs passed on Ubuntu/Windows and Python 3.11/3.12/3.13 for the FACET 1.3.0 candidate. Each job completed package installation, Ruff linting, 72 tests, and Python compilation; three POSIX-only tests were skipped on Windows.
- Hosted CI run 51233252294: success, six of six jobs passed after the Windows hash-path correction.
- Hosted CI run 51233504860: success, six of six jobs passed with actions/checkout@v7 and actions/setup-python@v7.
- Each job passed package installation, Ruff linting, 58 automated tests, and Python compilation.
- Local test suite before hosted verification: 51/51 passed.
- Local compile check: passed.
- FACET 1.2.0 wheel build and isolated install: passed in the previous pass. Version 1.2.1 installed successfully in hosted CI; a separate 1.2.1 wheel build was not run in this pass.
- Installed sample inventory validation: passed (4 evidence records, 2 cases).
- Sample analysis produced one same-case correlation with conservative case-sensitive email matching.
- Local Ruff execution was unavailable because package-index DNS was unavailable; hosted CI installed Ruff and passed.

## Decisions

- Main branch package version: 1.2.1. FACET 1.3.0 GraphML candidate: `feat/graphml-export`. Report schema remains 1.2.
- The source inventory digest identifies the exact CSV bytes parsed by the application, not a subsequent file read.
- Evidence stays outside Git. FACET does not transmit artifacts or reports.
- The report digest does not establish a trusted timestamp, acquisition provenance, or collector identity.

## Pending / access limitations

- Exact requested backup-before-agent Git tag: not created; the original commit is preserved on the backup branch.
- Formal GitHub release: release creation is not exposed through the connected GitHub interface.
- A release artifact and published release are not created in this pass. No hosted deployment applies to this local CLI.
- A separate manual local Git clone and README-only rehearsal could not be performed in the local execution environment; the hosted Actions runner did a fresh checkout and complete install/lint/test/compile cycle.
