"""Safe report output helpers."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .errors import OutputError


def write_json_report(output_path: Path, report: dict[str, Any], input_path: Path | None = None) -> None:
    """Write JSON atomically and refuse to overwrite the source inventory."""
    target = output_path.expanduser().absolute()
    if input_path is not None:
        try:
            if target.resolve() == input_path.expanduser().resolve():
                raise OutputError("output path must not overwrite the input inventory")
        except OSError:
            pass
    parent = target.parent
    if not parent.exists() or not parent.is_dir():
        raise OutputError(f"output directory does not exist: {parent}")
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=parent,
            prefix=f".{target.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary_name = stream.name
            json.dump(report, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, target)
    except (OSError, TypeError, ValueError) as exc:
        if temporary_name:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
        raise OutputError(f"cannot write report '{target}': {exc}") from exc
