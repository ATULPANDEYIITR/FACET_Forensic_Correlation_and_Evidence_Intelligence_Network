# FACET - Forensic Correlation and Evidence Intelligence Network

FACET 1.3.0 is a local command-line tool for validating structured evidence inventories, optionally verifying source-artifact SHA-256 digests, and producing case-scoped correlation graphs. It uses Python 3.11+ and the standard library. No database, cloud service, API key, or runtime dependency is required.

> **Forensic limitation:** A correlation is an investigative lead, not proof of identity, intent, causation, authenticity, or guilt. Preserve original evidence and independently validate findings before operational or legal use.

## Features

- Strict CSV inventory validation with unique evidence identifiers and bounded input size.
- UTC-aware timestamp validation, SHA-256 format checks, and confidence range checks.
- Observable normalization for email, IP, domain, phone, hash, username, URL, and generic values.
- Case isolation: records from different cases are never correlated.
- Deterministic exact-match correlation with a configurable heuristic score threshold.
- Optional SHA-256 verification of referenced artifact bytes.
- Standalone hashing rejects symbolic links and special files, and streams regular files through checked descriptors.
- Artifact path confinement, no-follow file opens on POSIX, symbolic-link traversal rejection, and streaming hashing.
- Report provenance with the exact parsed inventory byte-snapshot SHA-256, engine version, normalization policy, correlation method, and score threshold.
- Deterministic GraphML export for validated FACET 1.2 JSON evidence reports, with evidence attributes, case-scoped correlation edges, and XML-safe serialization.
- Conservative matching rules that preserve case where source-system semantics may be case-sensitive.
- Atomic, versioned JSON output suitable for downstream graph tooling.
- Local-only operation with no external network calls.

## Requirements

- Python 3.11 or newer.
- No runtime third-party packages.

## Installation

Run from the repository root:

~~~bash
python -m venv .venv
~~~

Activate the environment:

~~~bash
# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
.\.venv\Scripts\Activate.ps1
~~~

Install the package in editable mode:

~~~bash
python -m pip install --upgrade pip
python -m pip install -e .
~~~

The package exposes the facet command. Without installation, use python -m facet or python main.py from the repository root.

## Quick start

Validate the included synthetic example:

~~~bash
python -m facet validate --input examples/sample_evidence.csv
~~~

Generate a JSON evidence graph:

~~~bash
python -m facet analyze --input examples/sample_evidence.csv --output reports/sample-report.json
~~~

Export the report as a GraphML graph for compatible graph-analysis tools:

~~~bash
python -m facet export --input reports/sample-report.json --output reports/sample-report.graphml
~~~

Require a minimum correlation score:

~~~bash
python -m facet analyze --input examples/sample_evidence.csv --output reports/sample-report.json --min-score 0.80
~~~

Calculate an artifact digest:

~~~bash
python -m facet hash path/to/artifact.bin
~~~

The hash command accepts regular files only. It rejects symbolic links and special files such as named pipes; file bytes are streamed rather than loaded into memory.

Verify all artifact bytes referenced by the inventory:

~~~bash
python -m facet validate --input path/to/evidence.csv --verify-artifacts --artifact-root path/to/evidence-root
~~~

When --artifact-root is omitted, relative artifact paths are resolved beneath the inventory's directory. Artifact paths must use relative forward-slash paths and may not traverse symbolic links or escape the root. On POSIX, FACET opens path components relative to trusted directory descriptors with no-follow flags and rejects special files such as named pipes. Inventory inputs are also required to be regular files; symbolic-link inventory paths are rejected.

## Evidence CSV schema

The header must include these columns in any order. Timestamps must use RFC 3339 with seconds and a known explicit timezone, for example 2026-10-01T09:15:00Z. The RFC 3339 unknown-offset form -00:00 is rejected because it does not identify a known instant. Confidence values must be finite numbers between 0 and 1:

| Column | Required | Meaning |
|---|---:|---|
| evidence_id | Yes | Unique identifier for one evidence record. |
| case_id | Yes | Case boundary. Correlations never cross this value. |
| source | Yes | Source system, custodian, or collection reference. |
| artifact_type | Yes | Artifact category, such as endpoint-log or message-header. |
| observable_type | Yes | One of email, ip, domain, phone, hash, username, url, or generic. |
| observable_value | Yes | Original observable value. |
| observed_at_utc | Yes | RFC 3339 timestamp with timezone, preferably Z. |
| sha256 | Yes | 64-character hexadecimal SHA-256 digest of the source artifact. |
| confidence | Yes | Source confidence from 0 through 1, inclusive. |
| artifact_path | No | Relative path to artifact bytes for optional hash verification. |

Each row represents one evidence item and one observable. Evidence IDs must be unique. Keep actual case data and artifacts outside the source repository. The sample file in examples contains synthetic, non-operational values.

## Commands

| Command | Purpose |
|---|---|
| facet validate --input FILE | Validate inventory structure and fields. |
| facet validate --input FILE --verify-artifacts | Also verify every referenced artifact digest. |
| facet analyze --input FILE --output FILE | Generate the evidence graph JSON report. |
| facet export --input REPORT --output FILE | Validate a FACET JSON report and export a GraphML graph. |
| facet analyze ... --min-score 0.75 | Filter edges below the heuristic score threshold. |
| facet hash FILE | Print the file's SHA-256 digest. |
| facet --version | Print the installed version. |

Exit codes: 0 means success, 2 means invalid inventory or analysis input, 3 means an artifact or output operation failed, and 130 means interrupted by the user.

## Correlation model

FACET creates an edge only when two distinct evidence records in the same case share the same normalized observable type and value. Matching is deliberately conservative: email local parts, usernames, and generic values preserve case; DNS names and hashes are case-insensitive; URL fragments are retained. These rules avoid assuming that every source system treats identifiers identically. The score is the geometric mean of the two input confidence values. It is used only to rank leads. The score is not a probability and must not be interpreted as proof of common identity, authorship, intent, or causation.

## Report format

The JSON report contains:

- analysis metadata with FACET engine version, normalization policy, exact-match correlation method, scoring method, minimum score, and SHA-256 of the exact input CSV byte snapshot that was parsed.
- schema_version and generated_at_utc.
- A disclaimer describing interpretive limits.
- summary counts for cases, evidence, correlations, and verified artifacts.
- evidence records, including whether artifact verification was requested and completed.
- correlations containing case-scoped evidence pairs, matching observable keys, and heuristic scores.

Reports are written atomically. FACET refuses to overwrite the input CSV.

### GraphML export

`facet export` reads a FACET JSON report with schema version `1.2` and writes a deterministic, undirected GraphML graph. Each evidence record becomes a node; each case-scoped correlation becomes an edge. Node data preserves evidence IDs, case IDs, source, artifact type, observable details, observation time, SHA-256, confidence, and artifact-verification status. Edge data preserves case ID, observable type, normalized observable, heuristic score, and score method. Node and edge IDs are stable within the exported report; the original evidence IDs remain available as node data.

The exporter uses only the Python standard library. It rejects symbolic-link and non-regular report inputs, reports larger than 100 MiB, duplicate JSON keys, unsupported schemas, invalid digests or scores, missing edge endpoints, cross-case correlations, and characters forbidden by XML 1.0. The output is written atomically and may not overwrite the source report. GraphML retains evidence identifiers and observable values, so protect exported files with the same access controls as the source report. Exported correlations remain investigative leads, not forensic conclusions.

## Tests and quality checks

Run the complete test suite with Python's built-in test runner:

~~~bash
python -m unittest discover -v
~~~

Run bytecode compilation:

~~~bash
python -m compileall -q facet main.py tests
~~~

Optional linting:

~~~bash
python -m pip install -r requirements-dev.txt
ruff check .
~~~

GitHub Actions runs automated tests, Ruff linting, and compile checks on Python 3.11, 3.12, and 3.13 on Linux and Windows for pushes and pull requests to main.

## Configuration

FACET has no environment variables, secrets, network endpoints, or database credentials. The .env.example file is retained as an explicit indication that no environment configuration is required. Input, output, artifact root, and score threshold are supplied as command-line arguments.

## Architecture

See docs/architecture.md for processing stages, data boundaries, correlation scoring, artifact verification safeguards, report provenance, and known limitations. See PLAN.md for the implementation checklist and CHANGELOG.md for release notes.

## Security and operational handling

- Do not commit case evidence, source artifacts, generated reports, local environment files, or credentials.
- Use a controlled, access-restricted evidence root for artifact verification.
- Preserve original artifacts; FACET reads but does not alter them.
- Validate acquisition and chain-of-custody records using your organization's approved forensic procedures.
- Treat report correlations as leads requiring independent confirmation.

## Troubleshooting

- **Unsupported observable type:** use one of the eight documented values or generic.
- **Timestamp rejected:** add an explicit known UTC offset, for example 2026-10-01T09:15:00Z. The -00:00 unknown-offset form is not accepted.
- **SHA-256 mismatch:** recalculate the source artifact digest and investigate any discrepancy. Do not silently replace evidence values.
- **Artifact path rejected:** use a relative path contained beneath --artifact-root; symbolic links and parent traversal are rejected.
- **No correlations returned:** the inventory may not contain exact observable matches within the same case, or --min-score may be too high.
- **Output directory missing:** create the report directory before running analyze.

## License

No license was present in the starter repository. This implementation does not add or change a repository license. Obtain permission from the repository owner before redistributing the project.
