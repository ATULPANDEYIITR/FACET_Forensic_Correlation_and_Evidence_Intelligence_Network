# FACET architecture

## Scope

FACET is a local, dependency-free command-line tool for validating structured forensic evidence inventories and generating case-scoped correlation leads. It is not a case-management platform, digital-forensics acquisition suite, attribution engine, or legal decision system.

## Processing flow

1. **Inventory loading** reads a UTF-8 CSV file with a strict header and bounded file/record sizes.
2. **Validation** checks evidence identifiers, case metadata, timestamp offsets, confidence bounds, SHA-256 syntax, and supported observable types.
3. **Normalization** creates comparison keys for IP addresses, email addresses, domains, phones, hashes, usernames, URLs, and generic strings. The original observable is retained in the evidence record.
4. **Artifact verification (optional)** resolves relative paths beneath an approved root, rejects symbolic-link traversal, streams file content through SHA-256, and compares the result to the inventory digest.
5. **Correlation** groups records by (case_id, observable_type, normalized_observable) and links distinct evidence identifiers within the same case only.
6. **Reporting** writes a versioned JSON graph atomically, with evidence, correlation edges, counts, verification statuses, and limitations.

## Correlation score

For records A and B, FACET calculates sqrt(confidence_A * confidence_B). This is a ranking heuristic that carries forward the supplied source confidence values. It is not a calibrated probability, statistical likelihood ratio, or proof that the evidence records share a source, person, device, or event.

## Data boundaries

- The repository contains code and synthetic sample data only.
- Case evidence and report output should remain in controlled local storage and must not be committed to Git.
- FACET does not transmit evidence to an external service.
- The CLI does not alter source artifacts.
- Artifact path verification is optional and requires explicit --verify-artifacts.

## Known limitations

- One CSV row describes one evidence item and one observable.
- Correlation is exact-match based; no fuzzy entity resolution, temporal inference, geospatial analysis, or cross-case matching is performed.
- FACET does not perform acquisition, preservation certification, digital signatures, chain-of-custody event recording, malware scanning, or legal admissibility assessment.
- SHA-256 checks only establish whether bytes at a referenced path match the digest recorded in the inventory at verification time. They do not prove when or how an artifact was acquired.
