# FACET GraphML export

## Purpose

FACET 1.3.0 can export a validated FACET JSON report (schema version `1.2`) as a standard GraphML document. This enables review in applications that read GraphML without changing FACET's correlation engine or JSON report format.

## Usage

From the repository root:

```bash
python -m facet analyze --input examples/sample_evidence.csv --output reports/sample-report.json
python -m facet export --input reports/sample-report.json --output reports/sample-report.graphml
```

After installing the package, use `facet` instead of `python -m facet`.

## Graph mapping

- Each evidence record is represented as one node.
- Each existing correlation is represented as an undirected edge between its two evidence nodes.
- Node attributes preserve evidence ID, case ID, source, artifact type, observable type and value, observation time, SHA-256 digest, confidence, and artifact-verification status.
- Edge attributes preserve case ID, observable type, normalized observable, correlation score, and score method.
- Node and edge IDs are deterministic within the file. The original FACET evidence IDs remain available as node attributes.

FACET does not create new correlations during export. The graph contains only the edges already present in the JSON report.

## Input validation and safety

The exporter accepts only schema version `1.2`. It reads a regular, non-symbolic-link file with a 100 MiB maximum size. It rejects malformed UTF-8 JSON, duplicate JSON object keys, non-finite JSON numbers, duplicate evidence IDs, malformed SHA-256 values, invalid confidence and score ranges, unknown edge endpoints, self-links, cross-case edges, inconsistent observable types, duplicate edges, and characters that XML 1.0 cannot represent.

GraphML is written to a temporary file in the destination directory and then atomically replaced into place. The destination directory must already exist. The exporter refuses to overwrite its source JSON report. Existing destination files may be replaced intentionally.

## Data handling

GraphML includes evidence identifiers, source metadata, observable values, timestamps, and hashes. Treat it as sensitive case material. Keep it outside version control and apply the same access controls, retention rules, and chain-of-custody procedures as the JSON report and original evidence. FACET's matching score is a ranking heuristic, not a probability or an evidentiary conclusion.
