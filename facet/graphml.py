"""Validated, deterministic GraphML export for FACET evidence reports."""

from __future__ import annotations

import json
import math
import os
import re
import stat
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .errors import InputValidationError, OutputError

GRAPHML_NAMESPACE = "http://graphml.graphdrawing.org/xmlns"
MAX_REPORT_BYTES = 100 * 1024 * 1024
MAX_GRAPH_NODES = 100_000
MAX_GRAPH_EDGES = 250_000
SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")

NODE_KEYS = (
    ("n_evidence_id", "evidence_id", "string"),
    ("n_case_id", "case_id", "string"),
    ("n_source", "source", "string"),
    ("n_artifact_type", "artifact_type", "string"),
    ("n_observable_type", "observable_type", "string"),
    ("n_observable_value", "observable_value", "string"),
    ("n_observed_at_utc", "observed_at_utc", "string"),
    ("n_sha256", "sha256", "string"),
    ("n_confidence", "confidence", "double"),
    ("n_artifact_verification", "artifact_verification", "string"),
)
EDGE_KEYS = (
    ("e_case_id", "case_id", "string"),
    ("e_observable_type", "observable_type", "string"),
    ("e_normalized_observable", "normalized_observable", "string"),
    ("e_correlation_score", "correlation_score", "double"),
    ("e_score_method", "score_method", "string"),
)

ET.register_namespace("", GRAPHML_NAMESPACE)


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number is not permitted: {value}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _read_report(path: Path) -> dict[str, Any]:
    """Read a bounded JSON report through a checked regular-file descriptor."""
    requested_path = path.expanduser().absolute()
    if requested_path.is_symlink():
        raise InputValidationError(f"report input must not be a symbolic link: {requested_path}")

    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC

    file_descriptor: int | None = None
    try:
        file_descriptor = os.open(requested_path, flags)
        file_info = os.fstat(file_descriptor)
        if not stat.S_ISREG(file_info.st_mode):
            raise InputValidationError(f"report input is not a regular file: {requested_path}")
        if file_info.st_size > MAX_REPORT_BYTES:
            raise InputValidationError(
                f"report input exceeds the {MAX_REPORT_BYTES // (1024 * 1024)} MiB limit"
            )
        stream = os.fdopen(file_descriptor, "rb")
        file_descriptor = None
        with stream:
            raw = stream.read(MAX_REPORT_BYTES + 1)
    except InputValidationError:
        raise
    except OSError as exc:
        raise InputValidationError(f"cannot safely read report input '{requested_path}': {exc}") from exc
    finally:
        if file_descriptor is not None:
            os.close(file_descriptor)

    if len(raw) > MAX_REPORT_BYTES:
        raise InputValidationError(
            f"report input exceeds the {MAX_REPORT_BYTES // (1024 * 1024)} MiB limit"
        )
    try:
        report = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_object,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise InputValidationError(f"report input is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(report, dict):
        raise InputValidationError("report JSON root must be an object")
    return report


def _xml_text(value: Any, field: str, *, required: bool = True) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise InputValidationError(f"report field '{field}' must be a string")
    if required and not value:
        raise InputValidationError(f"report field '{field}' must not be empty")
    for character in value:
        codepoint = ord(character)
        if not (
            codepoint in (0x09, 0x0A, 0x0D)
            or 0x20 <= codepoint <= 0xD7FF
            or 0xE000 <= codepoint <= 0xFFFD
            or 0x10000 <= codepoint <= 0x10FFFF
        ):
            raise InputValidationError(f"report field '{field}' contains a character forbidden by XML 1.0")
    return value


def _validate_report(report: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if report.get("schema_version") != "1.2":
        raise InputValidationError("unsupported FACET report schema; expected schema_version '1.2'")

    evidence = report.get("evidence")
    correlations = report.get("correlations")
    if not isinstance(evidence, list) or not evidence:
        raise InputValidationError("report field 'evidence' must be a non-empty array")
    if not isinstance(correlations, list):
        raise InputValidationError("report field 'correlations' must be an array")
    if len(evidence) > MAX_GRAPH_NODES:
        raise InputValidationError(f"report exceeds the {MAX_GRAPH_NODES} node export limit")
    if len(correlations) > MAX_GRAPH_EDGES:
        raise InputValidationError(f"report exceeds the {MAX_GRAPH_EDGES} edge export limit")

    nodes_by_id: dict[str, dict[str, Any]] = {}
    required_node_fields = (
        "evidence_id", "case_id", "source", "artifact_type", "observable_type",
        "observable_value", "observed_at_utc", "sha256", "artifact_verification",
    )
    for index, item in enumerate(evidence):
        if not isinstance(item, dict):
            raise InputValidationError(f"report evidence item {index} must be an object")
        for field in required_node_fields:
            _xml_text(item.get(field), f"evidence[{index}].{field}")
        evidence_id = item["evidence_id"]
        if evidence_id in nodes_by_id:
            raise InputValidationError(f"report contains duplicate evidence_id '{evidence_id}'")
        digest = item["sha256"]
        if not SHA256_PATTERN.fullmatch(digest):
            raise InputValidationError(f"report evidence '{evidence_id}' has an invalid SHA-256 digest")
        confidence = item.get("confidence")
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            raise InputValidationError(f"report evidence '{evidence_id}' confidence must be numeric")
        if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
            raise InputValidationError(f"report evidence '{evidence_id}' confidence must be finite and between 0 and 1")
        nodes_by_id[evidence_id] = item

    seen_edges: set[tuple[str, str, str, str]] = set()
    for index, edge in enumerate(correlations):
        if not isinstance(edge, dict):
            raise InputValidationError(f"report correlation item {index} must be an object")
        source_id = _xml_text(edge.get("source_evidence_id"), f"correlations[{index}].source_evidence_id")
        target_id = _xml_text(edge.get("target_evidence_id"), f"correlations[{index}].target_evidence_id")
        case_id = _xml_text(edge.get("case_id"), f"correlations[{index}].case_id")
        observable_type = _xml_text(edge.get("observable_type"), f"correlations[{index}].observable_type")
        normalized = _xml_text(
            edge.get("normalized_observable"), f"correlations[{index}].normalized_observable"
        )
        score_method = _xml_text(edge.get("score_method"), f"correlations[{index}].score_method")
        if source_id not in nodes_by_id or target_id not in nodes_by_id:
            raise InputValidationError(f"report correlation {index} references an unknown evidence_id")
        if source_id == target_id:
            raise InputValidationError(f"report correlation {index} must connect two distinct evidence records")
        if nodes_by_id[source_id]["case_id"] != case_id or nodes_by_id[target_id]["case_id"] != case_id:
            raise InputValidationError(f"report correlation {index} crosses case boundaries")
        if (
            nodes_by_id[source_id]["observable_type"] != observable_type
            or nodes_by_id[target_id]["observable_type"] != observable_type
        ):
            raise InputValidationError(f"report correlation {index} has an inconsistent observable_type")
        score = edge.get("correlation_score")
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise InputValidationError(f"report correlation {index} score must be numeric")
        if not math.isfinite(score) or not 0.0 <= score <= 1.0:
            raise InputValidationError(f"report correlation {index} score must be finite and between 0 and 1")
        identity = (source_id, target_id, observable_type, normalized)
        if identity in seen_edges:
            raise InputValidationError(f"report contains duplicate correlation {index}")
        seen_edges.add(identity)
    return evidence, correlations


def _add_data(parent: ET.Element, key: str, value: Any) -> None:
    child = ET.SubElement(parent, f"{{{GRAPHML_NAMESPACE}}}data", {"key": key})
    child.text = str(value)


def _build_graphml(report: dict[str, Any]) -> tuple[bytes, int, int]:
    evidence, correlations = _validate_report(report)
    root = ET.Element(f"{{{GRAPHML_NAMESPACE}}}graphml")
    for key_id, attribute, data_type in NODE_KEYS:
        ET.SubElement(
            root,
            f"{{{GRAPHML_NAMESPACE}}}key",
            {"id": key_id, "for": "node", "attr.name": attribute, "attr.type": data_type},
        )
    for key_id, attribute, data_type in EDGE_KEYS:
        ET.SubElement(
            root,
            f"{{{GRAPHML_NAMESPACE}}}key",
            {"id": key_id, "for": "edge", "attr.name": attribute, "attr.type": data_type},
        )

    graph = ET.SubElement(
        root,
        f"{{{GRAPHML_NAMESPACE}}}graph",
        {"id": "FACET", "edgedefault": "undirected"},
    )
    node_ids: dict[str, str] = {}
    for index, item in enumerate(sorted(evidence, key=lambda value: value["evidence_id"])):
        node_id = f"n{index:06d}"
        node_ids[item["evidence_id"]] = node_id
        node = ET.SubElement(graph, f"{{{GRAPHML_NAMESPACE}}}node", {"id": node_id})
        for key_id, attribute, _ in NODE_KEYS:
            _add_data(node, key_id, item[attribute])

    ordered_edges = sorted(
        correlations,
        key=lambda item: (
            item["case_id"], item["source_evidence_id"], item["target_evidence_id"],
            item["observable_type"], item["normalized_observable"],
        ),
    )
    for index, item in enumerate(ordered_edges):
        edge = ET.SubElement(
            graph,
            f"{{{GRAPHML_NAMESPACE}}}edge",
            {
                "id": f"e{index:06d}",
                "source": node_ids[item["source_evidence_id"]],
                "target": node_ids[item["target_evidence_id"]],
            },
        )
        for key_id, attribute, _ in EDGE_KEYS:
            _add_data(edge, key_id, item[attribute])

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), len(evidence), len(correlations)


def export_graphml(input_path: Path, output_path: Path) -> dict[str, int]:
    """Validate a FACET JSON report and atomically write a GraphML evidence graph."""
    source = input_path.expanduser().absolute()
    target = output_path.expanduser().absolute()
    try:
        if source.resolve(strict=True) == target.resolve(strict=False):
            raise OutputError("GraphML output path must not overwrite the input report")
    except OSError as exc:
        raise InputValidationError(f"cannot resolve report or output path: {exc}") from exc

    report = _read_report(source)
    graphml_bytes, node_count, edge_count = _build_graphml(report)
    parent = target.parent
    if not parent.exists() or not parent.is_dir():
        raise OutputError(f"output directory does not exist: {parent}")

    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_name = stream.name
            stream.write(graphml_bytes)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, target)
    except OSError as exc:
        if temporary_name:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
        raise OutputError(f"cannot write GraphML output '{target}': {exc}") from exc

    return {"node_count": node_count, "edge_count": edge_count}
