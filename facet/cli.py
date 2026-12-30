"""Command-line interface for FACET."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .correlation import build_report, correlate
from .errors import ArtifactVerificationError, FacetError, InputValidationError, OutputError
from .graphml import export_graphml
from .io import write_json_report
from .validation import load_inventory_with_digest, sha256_file, verify_artifacts

EXIT_SUCCESS = 0
EXIT_VALIDATION = 2
EXIT_OPERATIONAL = 3


def _add_inventory_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--input", required=True, type=Path, help="CSV evidence inventory")
    parser.add_argument("--verify-artifacts", action="store_true", help="recalculate and verify every referenced artifact SHA-256")
    parser.add_argument("--artifact-root", type=Path, help="approved root for relative artifact_path values (default: inventory directory)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="facet",
        description="Validate evidence inventories and generate case-scoped forensic correlation leads.",
        epilog="FACET does not establish identity, intent, causation, authenticity, or guilt.",
    )
    parser.add_argument("--version", action="version", version=f"FACET {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    validate_parser = commands.add_parser("validate", help="validate an evidence CSV inventory")
    _add_inventory_options(validate_parser)

    analyze_parser = commands.add_parser("analyze", help="build a JSON evidence graph report")
    _add_inventory_options(analyze_parser)
    analyze_parser.add_argument("--output", required=True, type=Path, help="output JSON report path")
    analyze_parser.add_argument("--min-score", type=float, default=0.0, help="minimum heuristic correlation score (0 to 1; default: 0)")

    hash_parser = commands.add_parser("hash", help="calculate the SHA-256 digest of one artifact")
    hash_parser.add_argument("path", type=Path, help="artifact file to hash")

    export_parser = commands.add_parser("export", help="export a FACET JSON report as a GraphML evidence graph")
    export_parser.add_argument("--input", required=True, type=Path, help="FACET JSON report")
    export_parser.add_argument("--output", required=True, type=Path, help="output GraphML graph path")
    return parser


def run(args: argparse.Namespace) -> int:
    if args.command == "export":
        result = export_graphml(args.input, args.output)
        print(json.dumps({
            "status": "complete",
            "format": "graphml",
            "output": str(args.output),
            **result,
        }, sort_keys=True))
        return EXIT_SUCCESS

    if args.command == "hash":
        path = args.path.expanduser()
        if not path.exists() or not path.is_file():
            raise ArtifactVerificationError(f"artifact does not exist or is not a file: {path}")
        print(sha256_file(path))
        return EXIT_SUCCESS

    records, inventory_digest = load_inventory_with_digest(args.input)
    verification = verify_artifacts(records, args.input, args.artifact_root) if args.verify_artifacts else {}
    if args.command == "validate":
        print(json.dumps({
            "status": "valid",
            "evidence_count": len(records),
            "case_count": len({record.case_id for record in records}),
            "verified_artifact_count": len(verification),
        }, sort_keys=True))
        return EXIT_SUCCESS

    edges = correlate(records, args.min_score)
    report = build_report(
        records,
        edges,
        verification,
        min_score=args.min_score,
        input_inventory_sha256=inventory_digest,
    )
    write_json_report(args.output, report, input_path=args.input)
    print(json.dumps({
        "status": "complete",
        "evidence_count": len(records),
        "correlation_count": len(edges),
        "output": str(args.output),
    }, sort_keys=True))
    return EXIT_SUCCESS


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except InputValidationError as exc:
        print(f"FACET validation error: {exc}", file=sys.stderr)
        return EXIT_VALIDATION
    except (ArtifactVerificationError, OutputError) as exc:
        print(f"FACET operation error: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL
    except FacetError as exc:
        print(f"FACET error: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL
    except KeyboardInterrupt:
        print("FACET interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
