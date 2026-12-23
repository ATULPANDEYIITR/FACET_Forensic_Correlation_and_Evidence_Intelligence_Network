from __future__ import annotations

import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from facet.cli import EXIT_OPERATIONAL, EXIT_SUCCESS, EXIT_VALIDATION, main
from facet.correlation import build_report, correlate
from facet.errors import ArtifactVerificationError, InputValidationError, OutputError
from facet.io import write_json_report
from facet.validation import load_inventory, normalize_observable, verify_artifacts

HEADER = [
    "evidence_id", "case_id", "source", "artifact_type", "observable_type",
    "observable_value", "observed_at_utc", "sha256", "confidence", "artifact_path",
]


def write_inventory(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=HEADER)
        writer.writeheader()
        writer.writerows(rows)


def row(evidence_id: str, **overrides: str) -> dict[str, str]:
    values = {
        "evidence_id": evidence_id,
        "case_id": "CASE-1",
        "source": "sensor-a",
        "artifact_type": "log",
        "observable_type": "email",
        "observable_value": "person@example.org",
        "observed_at_utc": "2026-10-01T09:15:00Z",
        "sha256": "a" * 64,
        "confidence": "0.81",
        "artifact_path": "",
    }
    values.update(overrides)
    return values


class NormalizationTests(unittest.TestCase):
    def test_email_casefolding(self) -> None:
        self.assertEqual(normalize_observable("email", "Analyst@Example.ORG"), "analyst@example.org")

    def test_ip_canonicalization(self) -> None:
        self.assertEqual(normalize_observable("ip", "2001:0db8:0:0::1"), "2001:db8::1")

    def test_domain_idna(self) -> None:
        self.assertEqual(normalize_observable("domain", "BÜCHER.example."), "xn--bcher-kva.example")

    def test_rejects_malformed_email(self) -> None:
        with self.assertRaises(ValueError):
            normalize_observable("email", "invalid address")

    def test_rejects_url_credentials(self) -> None:
        with self.assertRaises(ValueError):
            normalize_observable("url", "https://user:password@example.org/path")

    def test_url_normalizes_default_port_and_fragment(self) -> None:
        self.assertEqual(
            normalize_observable("url", "HTTPS://Example.ORG:443/path#fragment"),
            "https://example.org/path",
        )

    def test_url_keeps_ipv6_host_valid(self) -> None:
        self.assertEqual(
            normalize_observable("url", "https://[2001:db8::1]/event"),
            "https://[2001:db8::1]/event",
        )

    def test_rejects_empty_username(self) -> None:
        with self.assertRaises(ValueError):
            normalize_observable("username", "@@@")


class InventoryTests(unittest.TestCase):
    def test_loads_and_normalizes_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            write_inventory(inventory, [row("E-1")])
            records = load_inventory(inventory)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0].normalized_observable, "person@example.org")
            self.assertIsNotNone(records[0].observed_at_utc.tzinfo)

    def test_duplicate_ids_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            write_inventory(inventory, [row("E-1"), row("E-1")])
            with self.assertRaisesRegex(InputValidationError, "duplicate evidence_id"):
                load_inventory(inventory)

    def test_timestamp_requires_timezone(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            write_inventory(inventory, [row("E-1", observed_at_utc="2026-10-01T09:15:00")])
            with self.assertRaisesRegex(InputValidationError, "timezone"):
                load_inventory(inventory)

    def test_confidence_range_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            write_inventory(inventory, [row("E-1", confidence="1.01")])
            with self.assertRaisesRegex(InputValidationError, "between 0 and 1"):
                load_inventory(inventory)

    def test_sha256_format_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            write_inventory(inventory, [row("E-1", sha256="xyz")])
            with self.assertRaisesRegex(InputValidationError, "64 hexadecimal"):
                load_inventory(inventory)

    def test_quoted_csv_values_are_supported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            write_inventory(inventory, [row("E-1", source='sensor, "north"')])
            self.assertEqual(load_inventory(inventory)[0].source, 'sensor, "north"')


class CorrelationTests(unittest.TestCase):
    def _records(self, directory: str):
        inventory = Path(directory) / "evidence.csv"
        write_inventory(inventory, [
            row("E-2", confidence="0.81", observable_value="Analyst@example.org"),
            row("E-1", confidence="1.0", observable_value="analyst@example.org"),
            row("E-3", case_id="CASE-2", confidence="0.99"),
            row("E-4", observable_value="other@example.org"),
        ])
        return load_inventory(inventory)

    def test_only_same_case_matching_observables_are_linked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            records = self._records(directory)
            edges = correlate(records)
            self.assertEqual(len(edges), 1)
            self.assertEqual((edges[0].source_evidence_id, edges[0].target_evidence_id), ("E-1", "E-2"))
            self.assertEqual(edges[0].correlation_score, 0.9)

    def test_score_threshold_filters_edges(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            records = self._records(directory)
            self.assertEqual(correlate(records, min_score=0.91), [])

    def test_case_partition_prevents_cross_case_links(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            write_inventory(inventory, [row("E-1"), row("E-2", case_id="CASE-2")])
            self.assertEqual(correlate(load_inventory(inventory)), [])

    def test_report_contains_caution_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            records = self._records(directory)
            report = build_report(records, correlate(records))
            self.assertEqual(report["summary"]["evidence_count"], 4)
            self.assertEqual(report["summary"]["correlation_count"], 1)
            self.assertIn("do not establish identity", report["disclaimer"])


class ArtifactTests(unittest.TestCase):
    def test_verifies_artifact_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "artifact.bin"
            artifact.write_bytes(b"forensic artifact")
            digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
            inventory = root / "evidence.csv"
            write_inventory(inventory, [row("E-1", sha256=digest, artifact_path="artifact.bin")])
            records = load_inventory(inventory)
            self.assertEqual(verify_artifacts(records, inventory), {"E-1": "verified"})

    def test_detects_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "artifact.bin").write_bytes(b"changed")
            inventory = root / "evidence.csv"
            write_inventory(inventory, [row("E-1", artifact_path="artifact.bin")])
            with self.assertRaisesRegex(ArtifactVerificationError, "SHA-256 mismatch"):
                verify_artifacts(load_inventory(inventory), inventory)

    def test_blocks_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir()
            (Path(directory) / "outside.bin").write_bytes(b"outside")
            inventory = root / "evidence.csv"
            write_inventory(inventory, [row("E-1", artifact_path="../outside.bin")])
            with self.assertRaises(ArtifactVerificationError):
                verify_artifacts(load_inventory(inventory), inventory)

    def test_verify_requires_artifact_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            write_inventory(inventory, [row("E-1")])
            with self.assertRaisesRegex(ArtifactVerificationError, "no artifact_path"):
                verify_artifacts(load_inventory(inventory), inventory)

    def test_rejects_symbolic_link_artifact_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "real.bin"
            artifact.write_bytes(b"actual evidence")
            link = root / "linked.bin"
            try:
                link.symlink_to(artifact)
            except (OSError, NotImplementedError):
                self.skipTest("symbolic links are unavailable on this platform")
            digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
            inventory = root / "evidence.csv"
            write_inventory(inventory, [row("E-1", sha256=digest, artifact_path="linked.bin")])
            with self.assertRaisesRegex(ArtifactVerificationError, "symbolic link"):
                verify_artifacts(load_inventory(inventory), inventory)


class OutputAndCliTests(unittest.TestCase):
    def test_output_does_not_overwrite_input(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            write_inventory(inventory, [row("E-1")])
            with self.assertRaises(OutputError):
                write_json_report(inventory, {}, input_path=inventory)

    def test_cli_analyze_creates_json(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            output = Path(directory) / "report.json"
            write_inventory(inventory, [row("E-1"), row("E-2")])
            code = main(["analyze", "--input", str(inventory), "--output", str(output)])
            self.assertEqual(code, EXIT_SUCCESS)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["correlation_count"], 1)

    def test_cli_returns_validation_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            write_inventory(inventory, [row("E-1", confidence="-1")])
            self.assertEqual(main(["validate", "--input", str(inventory)]), EXIT_VALIDATION)

    def test_cli_hash_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "artifact.bin"
            artifact.write_bytes(b"hash me")
            self.assertEqual(main(["hash", str(artifact)]), EXIT_SUCCESS)

    def test_cli_reports_output_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "evidence.csv"
            output = Path(directory) / "missing" / "report.json"
            write_inventory(inventory, [row("E-1")])
            self.assertEqual(
                main(["analyze", "--input", str(inventory), "--output", str(output)]),
                EXIT_OPERATIONAL,
            )


if __name__ == "__main__":
    unittest.main()
