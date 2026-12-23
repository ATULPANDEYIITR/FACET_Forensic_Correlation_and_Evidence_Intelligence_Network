from __future__ import annotations

import csv
import hashlib
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from facet.correlation import build_report, correlate
from facet.errors import ArtifactVerificationError, InputValidationError
from facet.models import EvidenceRecord
from facet.validation import (
    load_inventory,
    load_inventory_with_digest,
    normalize_observable,
    parse_timestamp,
    sha256_file,
)

HEADER = [
    "evidence_id", "case_id", "source", "artifact_type", "observable_type",
    "observable_value", "observed_at_utc", "sha256", "confidence", "artifact_path",
]


def make_row(evidence_id: str, **overrides: str) -> dict[str, str]:
    values = {
        "evidence_id": evidence_id,
        "case_id": "CASE-1",
        "source": "sensor-a",
        "artifact_type": "log",
        "observable_type": "email",
        "observable_value": "Analyst@example.org",
        "observed_at_utc": "2026-10-01T09:15:00Z",
        "sha256": "a" * 64,
        "confidence": "0.81",
        "artifact_path": "",
    }
    values.update(overrides)
    return values


def write_csv(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=HEADER)
        writer.writeheader()
        writer.writerows(rows)


class ConservativeNormalizationTests(unittest.TestCase):
    def test_email_local_part_case_is_preserved(self) -> None:
        self.assertNotEqual(
            normalize_observable("email", "Analyst@example.org"),
            normalize_observable("email", "analyst@example.org"),
        )

    def test_email_domain_uses_idna(self) -> None:
        self.assertEqual(
            normalize_observable("email", "Analyst@BÜCHER.example"),
            "Analyst@xn--bcher-kva.example",
        )

    def test_username_case_is_preserved(self) -> None:
        self.assertNotEqual(
            normalize_observable("username", "@Analyst"),
            normalize_observable("username", "analyst"),
        )

    def test_generic_value_case_is_preserved(self) -> None:
        self.assertNotEqual(
            normalize_observable("generic", "CaseSensitive"),
            normalize_observable("generic", "casesensitive"),
        )

    def test_domain_rejects_invalid_dns_labels(self) -> None:
        for value in ("bad_name.example", "-bad.example", "bad-.example", "example.org.."):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_observable("domain", value)

    def test_url_fragment_is_not_discarded(self) -> None:
        self.assertNotEqual(
            normalize_observable("url", "https://example.org/path#one"),
            normalize_observable("url", "https://example.org/path#two"),
        )

    def test_unknown_rfc3339_offset_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "unknown local offset"):
            parse_timestamp("2026-10-01T09:15:00-00:00")


class InventorySnapshotTests(unittest.TestCase):
    def test_digest_is_for_exact_parsed_byte_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.csv"
            raw = (
                ",".join(HEADER) + "\r\n"
                + ",".join(make_row("E-1")[key] for key in HEADER) + "\r\n"
            ).encode("utf-8")
            path.write_bytes(raw)
            records, digest = load_inventory_with_digest(path)
            self.assertEqual(len(records), 1)
            self.assertEqual(digest, hashlib.sha256(raw).hexdigest())

    def test_input_symlink_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.csv"
            write_csv(target, [make_row("E-1")])
            link = Path(directory) / "linked.csv"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symbolic links are unavailable on this platform")
            with self.assertRaisesRegex(InputValidationError, "symbolic link"):
                load_inventory(link)

    @unittest.skipUnless(hasattr(os, "mkfifo") and os.name == "posix", "named pipes are POSIX-only")
    def test_fifo_inventory_is_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.pipe"
            os.mkfifo(path)
            with self.assertRaisesRegex(InputValidationError, "not a regular file"):
                load_inventory(path)


class CorrelationBoundaryTests(unittest.TestCase):
    def _record(self, evidence_id: str) -> EvidenceRecord:
        return EvidenceRecord(
            evidence_id=evidence_id,
            case_id="CASE-1",
            source="source",
            artifact_type="log",
            observable_type="generic",
            observable_value="token",
            normalized_observable="token",
            observed_at_utc=parse_timestamp("2026-10-01T09:15:00Z"),
            sha256="a" * 64,
            confidence=0.8,
        )

    def test_direct_api_rejects_duplicate_evidence_ids(self) -> None:
        record = self._record("E-1")
        with self.assertRaisesRegex(InputValidationError, "duplicate or empty evidence_id"):
            correlate([record, record])

    def test_oversized_correlation_group_is_rejected(self) -> None:
        seed = self._record("E-0000")
        group = [replace(seed, evidence_id=f"E-{index:04d}") for index in range(1001)]
        with self.assertRaisesRegex(InputValidationError, "safety limit"):
            correlate(group)

    def test_report_verification_count_only_counts_included_evidence(self) -> None:
        record = self._record("E-1")
        report = build_report([record], [], {"E-1": "verified", "not-in-report": "verified"})
        self.assertEqual(report["summary"]["verified_artifact_count"], 1)
        self.assertEqual(report["schema_version"], "1.2")
        self.assertEqual(report["analysis"]["normalization_method"], "typed_conservative_case_sensitive_v2")


class StandaloneHashSafetyTests(unittest.TestCase):
    def test_regular_file_hash_is_correct(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "artifact.bin"
            artifact.write_bytes(b"FACET hash safety")
            self.assertEqual(
                sha256_file(artifact),
                hashlib.sha256(b"FACET hash safety").hexdigest(),
            )

    def test_symbolic_link_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.bin"
            target.write_bytes(b"target bytes")
            link = Path(directory) / "link.bin"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symbolic links are unavailable on this platform")
            with self.assertRaisesRegex(ArtifactVerificationError, "symbolic link"):
                sha256_file(link)

    def test_directory_is_rejected_as_non_regular(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ArtifactVerificationError, "not a regular file"):
                sha256_file(Path(directory))

    def test_named_pipe_is_rejected_without_blocking(self) -> None:
        if not (hasattr(os, "mkfifo") and os.name == "posix"):
            self.skipTest("named pipes are POSIX-only")
        with tempfile.TemporaryDirectory() as directory:
            pipe = Path(directory) / "artifact.pipe"
            os.mkfifo(pipe)
            with self.assertRaisesRegex(ArtifactVerificationError, "not a regular file"):
                sha256_file(pipe)

    def test_missing_file_is_reported_as_operation_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ArtifactVerificationError, "cannot safely read artifact"):
                sha256_file(Path(directory) / "missing.bin")


if __name__ == "__main__":
    unittest.main()
