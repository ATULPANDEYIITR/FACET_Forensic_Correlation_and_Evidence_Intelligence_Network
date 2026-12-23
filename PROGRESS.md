# FACET progress

## Current state

- Repository access: read, push, maintain, and admin permissions confirmed.
- Default branch: main.
- Original HEAD preserved on branch backup-before-agent (e6d7a46f8264b3d2ac38dde9f7c9f125586dae30).
- Requested backup tag could not be created because the available GitHub connector does not expose tag creation; direct Git clone/push is blocked by network DNS in the execution environment.
- Baseline: five small scaffold files, no application behavior, no tests, no workflows, no issues, no pull requests, and no releases.

## Completed

- Implemented a Python 3.11+ evidence inventory and correlation CLI using only the standard library.
- Added strict CSV schema validation, unique evidence IDs, UTC-aware timestamps, SHA-256 syntax checks, confidence range checks, observable normalization, and input bounds.
- Added case-scoped exact observable matching and a clearly qualified geometric-mean ranking score.
- Added optional artifact byte verification with root confinement, symlink rejection, and streaming SHA-256.
- Added atomic JSON report output and defined CLI exit codes.
- Added 28 unit and CLI integration tests, synthetic sample data, package metadata, a Python 3.11/3.12/3.13 CI matrix with Ruff linting, and complete operating documentation.
- Removed the unused C++ hello-world/CMake scaffold because the working application is now a dependency-free Python CLI.
- Local Python 3.13.5 test suite: 28/28 passed.
- Local compile check: passed (python -m compileall -q facet main.py tests).
- Local package build and isolated wheel installation: passed; installed CLI version and sample inventory validation both passed.
- Ruff is configured in CI and pinned in requirements-dev.txt; it could not be executed locally because the linter is not installed and network package downloads are unavailable in this environment.

## Pending

- Publish the implementation to main through the GitHub API.
- Verify the resulting repository tree and default-branch commit.
- Observe hosted GitHub Actions results; CI cannot be reported as passing until the workflow runs.
- Run a fresh remote clone test, create the requested backup tag, and publish a formal release. Direct Git transport is unavailable, and the GitHub connection does not expose tag creation. A release is deferred until hosted CI passes.
