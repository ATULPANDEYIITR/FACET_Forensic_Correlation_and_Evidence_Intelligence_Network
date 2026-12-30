# Changelog

## 1.3.0 - 2026-12-30

- Add deterministic GraphML export for validated FACET 1.2 JSON evidence reports.
- Add bounded, symlink-resistant report input handling and validation for evidence IDs, SHA-256 values, confidence values, edge endpoints, and case boundaries.
- Add the `facet export --input REPORT --output FILE` command and CLI integration tests.
- Add GraphML export documentation and XML 1.0 character-safety checks.

## 1.2.1 - 2026-12-23

- Harden standalone file hashing with no-follow and non-blocking opens where supported.
- Reject symbolic links and non-regular files in the `facet hash` command; stream regular-file bytes through a checked descriptor.
- Add regression tests for symbolic links, directories, missing files, and named pipes.

## 1.2.0 - 2026-12-23

- Bind the input inventory SHA-256 digest to the exact byte snapshot parsed by FACET.
- Reject symbolic-link and non-regular input inventory files; read through a checked file descriptor with a hard byte limit.
- Use conservative observable matching: preserve email local-part, username, and generic-value case; normalize DNS domains and hashes only.
- Validate DNS label syntax and IDNA-normalize email domains.
- Preserve URL fragments to avoid merging distinct client-side routes or tokens.
- Reject RFC 3339 unknown-offset timestamps (-00:00) for fields that require a known instant.
- Reject duplicate evidence IDs in direct correlation calls and cap oversized correlation groups.
- Add cross-platform CI coverage for Linux and Windows, including safe descriptor-relative and portable artifact-verification paths.

## 1.1.0 - 2026-12-23

- Harden artifact verification with descriptor-relative, no-follow opens on POSIX systems.
- Reject Windows absolute/backslash artifact paths, symbolic-link traversal, and non-regular artifact files.
- Require RFC 3339 timestamps and finite confidence/threshold values.
- Tighten phone and username normalization to reduce malformed observable collisions.
- Add report provenance: inventory SHA-256, engine version, correlation method, score method, and threshold.
- Expand adversarial tests for path handling, special files, malformed values, and report metadata.
- Harden CI job isolation and dependency update configuration.

## 1.0.0 - 2026-12-23

- Replace the initial project banner with a working evidence inventory and correlation CLI.
- Add evidence schema validation, observable normalization, case isolation, and JSON graph reporting.
- Add optional artifact SHA-256 verification with path safety checks.
- Add automated unit and CLI tests, CI workflow, sample inventory, and operating documentation.
