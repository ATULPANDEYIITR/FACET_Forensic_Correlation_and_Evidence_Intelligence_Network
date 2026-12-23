"""Compatibility entry point for running FACET from a source checkout."""

from facet.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
