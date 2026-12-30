from __future__ import annotations

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
import xml.etree.ElementTree as ET
from pathlib import Path

from facet.cli import EXIT_SUCCESS, EXIT_VALIDATION, main
from facet.correlation import build_report, correlate
from facet.errors import InputValidationError, OutputError
from facet.graphml import GRAPHML_NAMESPACE, export_graphml
from facet.models import EvidenceRecord
from facet.validation import parse_timestamp

NS = {"g": GRAPHML_NAMESPACE}


def make_record(evidence_id: str, *, case_id: str = "CASE-1", value: str = "analyst<&>@example.org") -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=evidence_id,
        case_id=case_id,
        source="endpoint<&>collector",
        artifact_type="event-log",
        observable_type="generic",
        observable_value=value,
        normalized_observable=value,
        observed_at_utc=parse_timestamp("2026-10-01T09:15:00Z"),
        sha256="a" * 64,
        confidence=0.81,
    )


def make_report() -> dict:
    records = [make_record("E-2"), make_record("E-1")]
    return build_report(records, correlate(records))


def write_report(path: Path, report: dict) -> None:
    path.write_text(json.dumps(report), encoding="utf-8")


class GraphMLExportTests(unittest.TestCase):
    def test_exports_nodes_edges_and_escaped_text(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "report.json"
            output = root / "graph.graphml"
            write_report(source, make_report())

            result = export_graphml(source, output)
            document = ET.parse(output)
            nodes = document.findall(".//g:node", NS)
            edges = document.findall(".//g:edge", NS)
            self.assertEqual(result, {"node_count": 2, "edge_count": 1})
            self.assertEqual(len(nodes), 2)
            self.assertEqual(len(edges), 1)
            node_text = {
                data.attrib["key"]: data.text
                for data in nodes[0].findall("g:data", NS)
            }
            self.assertIn(node_text["n_source"], {"endpoint<&>collector"})
            self.assertEqual(edges[0].attrib["source"], "n000000")
            self.assertEqual(edges[0].attrib["target"], "n000001")

    def test_export_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "report.json"
            first = root / "first.graphml"
            second = root / "second.graphml"
            write_report(source, make_report())

            export_graphml(source, first)
            export_graphml(source, second)
            self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_rejects_unknown_schema_version(self) -> None:
        report = make_report()
        report["schema_version"] = "9.0"
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            write_report(source, report)
            with self.assertRaisesRegex(InputValidationError, "unsupported FACET report schema"):
                export_graphml(source, Path(directory) / "graph.graphml")

    def test_rejects_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            source.write_text("{not json}", encoding="utf-8")
            with self.assertRaisesRegex(InputValidationError, "valid UTF-8 JSON"):
                export_graphml(source, Path(directory) / "graph.graphml")

    def test_rejects_duplicate_evidence_ids(self) -> None:
        report = make_report()
        report["evidence"].append(copy.deepcopy(report["evidence"][0]))
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            write_report(source, report)
            with self.assertRaisesRegex(InputValidationError, "duplicate evidence_id"):
                export_graphml(source, Path(directory) / "graph.graphml")

    def test_rejects_orphan_correlation(self) -> None:
        report = make_report()
        report["correlations"][0]["source_evidence_id"] = "UNKNOWN"
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            write_report(source, report)
            with self.assertRaisesRegex(InputValidationError, "unknown evidence_id"):
                export_graphml(source, Path(directory) / "graph.graphml")

    def test_rejects_cross_case_correlation(self) -> None:
        report = make_report()
        report["evidence"][1]["case_id"] = "CASE-2"
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            write_report(source, report)
            with self.assertRaisesRegex(InputValidationError, "crosses case boundaries"):
                export_graphml(source, Path(directory) / "graph.graphml")

    def test_rejects_non_finite_correlation_score(self) -> None:
        report = make_report()
        report["correlations"][0]["correlation_score"] = float("nan")
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            write_report(source, report)
            with self.assertRaisesRegex(InputValidationError, "valid UTF-8 JSON"):
                export_graphml(source, Path(directory) / "graph.graphml")

    def test_rejects_xml_forbidden_control_characters(self) -> None:
        report = make_report()
        report["evidence"][0]["observable_value"] = "bad\u0001value"
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            write_report(source, report)
            with self.assertRaisesRegex(InputValidationError, "forbidden by XML 1.0"):
                export_graphml(source, Path(directory) / "graph.graphml")

    def test_does_not_overwrite_input_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            write_report(source, make_report())
            original = source.read_bytes()
            with self.assertRaisesRegex(OutputError, "must not overwrite"):
                export_graphml(source, source)
            self.assertEqual(source.read_bytes(), original)

    def test_rejects_symbolic_link_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "report.json"
            linked = root / "linked.json"
            write_report(source, make_report())
            try:
                linked.symlink_to(source)
            except (OSError, NotImplementedError):
                self.skipTest("symbolic links are unavailable on this platform")
            with self.assertRaisesRegex(InputValidationError, "must not be a symbolic link"):
                export_graphml(linked, root / "graph.graphml")

    def test_cli_exports_graphml(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            output = Path(directory) / "graph.graphml"
            write_report(source, make_report())
            with redirect_stdout(io.StringIO()):
                result = main(["export", "--input", str(source), "--output", str(output)])
            self.assertEqual(result, EXIT_SUCCESS)
            graph = ET.parse(output)
            self.assertEqual(len(graph.findall(".//g:node", NS)), 2)
            self.assertEqual(len(graph.findall(".//g:edge", NS)), 1)

    def test_cli_returns_validation_code_for_invalid_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            output = Path(directory) / "graph.graphml"
            source.write_text("{invalid}", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                result = main(["export", "--input", str(source), "--output", str(output)])
            self.assertEqual(result, EXIT_VALIDATION)
            self.assertFalse(output.exists())

    def test_missing_output_directory_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            write_report(source, make_report())
            with self.assertRaisesRegex(OutputError, "output directory does not exist"):
                export_graphml(source, Path(directory) / "missing" / "graph.graphml")


if __name__ == "__main__":
    unittest.main()
