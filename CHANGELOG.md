# Changelog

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
