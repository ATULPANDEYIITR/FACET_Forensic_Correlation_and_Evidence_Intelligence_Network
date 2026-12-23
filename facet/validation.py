"""Evidence inventory parsing, validation, and artifact integrity checks."""

from __future__ import annotations

import csv
import hashlib
import io
import hmac
import ipaddress
import math
import os
import re
import stat
import unicodedata
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Iterable
from urllib.parse import urlsplit, urlunsplit

from .errors import ArtifactVerificationError, InputValidationError
from .models import EvidenceRecord

REQUIRED_COLUMNS = (
    "evidence_id",
    "case_id",
    "source",
    "artifact_type",
    "observable_type",
    "observable_value",
    "observed_at_utc",
    "sha256",
    "confidence",
)
OPTIONAL_COLUMNS = ("artifact_path",)
SUPPORTED_OBSERVABLE_TYPES = {"email", "ip", "domain", "phone", "hash", "username", "url", "generic"}
MAX_INVENTORY_BYTES = 100 * 1024 * 1024
MAX_RECORDS = 100_000
MAX_GROUP_SIZE = 1_000
MAX_EDGES = 250_000
MAX_TEXT_LENGTH = 4_096
SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
RFC3339_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def _clean_text(value: str | None, field: str, line_number: int) -> str:
    text = (value or "").strip()
    if not text:
        raise InputValidationError(f"line {line_number}: '{field}' must not be empty")
    if len(text) > MAX_TEXT_LENGTH:
        raise InputValidationError(f"line {line_number}: '{field}' exceeds {MAX_TEXT_LENGTH} characters")
    if any(unicodedata.category(char) == "Cc" and char != "\t" for char in text):
        raise InputValidationError(f"line {line_number}: '{field}' contains control characters")
    return text


def _normalize_domain_name(value: str) -> str:
    """Normalize a DNS name and reject labels that are not valid host labels."""
    candidate = value.casefold()
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate or len(candidate) > 253 or any(part == "" for part in candidate.split(".")):
        raise ValueError("domain observable is malformed")
    try:
        ascii_name = candidate.encode("idna").decode("ascii").casefold()
    except UnicodeError as exc:
        raise ValueError("domain observable contains an invalid IDNA label") from exc
    labels = ascii_name.split(".")
    if len(ascii_name) > 253 or any(
        len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("domain observable contains an invalid DNS label")
    return ascii_name


def normalize_observable(observable_type: str, value: str) -> str:
    """Return a conservative comparison key without changing the stored value.

    Email local parts, usernames, and generic values remain case-sensitive because
    their semantics depend on the source system. DNS names and cryptographic hashes
    are case-insensitive and are normalized accordingly.
    """
    kind = observable_type.casefold().strip()
    raw = value.strip()
    if kind == "email":
        if raw.count("@") != 1 or any(char.isspace() for char in raw):
            raise ValueError("email observable must contain one '@' and no whitespace")
        local, domain = raw.rsplit("@", 1)
        if (
            not local or local.startswith(".") or local.endswith(".") or ".." in local
            or any(char.isspace() for char in local)
        ):
            raise ValueError("email observable has an unsupported local part")
        return f"{local}@{_normalize_domain_name(domain)}"
    if kind == "ip":
        return str(ipaddress.ip_address(raw))
    if kind == "domain":
        return _normalize_domain_name(raw)
    if kind == "phone":
        digits = re.sub(r"[\s()+.-]", "", raw)
        if not all("0" <= char <= "9" for char in digits) or not 7 <= len(digits) <= 15:
            raise ValueError("phone observable must contain 7 to 15 ASCII digits")
        return digits
    if kind == "hash":
        candidate = raw.casefold()
        if not re.fullmatch(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})", candidate):
            raise ValueError("hash observable must be a 32, 40, 64, 96, or 128 character hexadecimal digest")
        return candidate
    if kind == "username":
        if any(char.isspace() for char in raw):
            raise ValueError("username observable must not contain whitespace")
        normalized = raw[1:] if raw.startswith("@") else raw
        if not normalized or "@" in normalized:
            raise ValueError("username observable must contain at most one leading '@'")
        return normalized
    if kind == "url":
        parts = urlsplit(raw)
        if parts.scheme.casefold() not in {"http", "https"} or not parts.hostname:
            raise ValueError("URL observable must be an absolute HTTP or HTTPS URL")
        if parts.username or parts.password:
            raise ValueError("URL observable must not embed credentials")
        scheme = parts.scheme.casefold()
        hostname_raw = parts.hostname
        try:
            address = ipaddress.ip_address(hostname_raw)
        except ValueError:
            hostname = _normalize_domain_name(hostname_raw)
        else:
            hostname = str(address)
            if address.version == 6:
                hostname = f"[{hostname}]"
        port = parts.port
        netloc = hostname if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443) else f"{hostname}:{port}"
        path = parts.path or "/"
        # Fragments are retained: they can identify client-side routes or evidence tokens.
        return urlunsplit((scheme, netloc, path, parts.query, parts.fragment))
    if kind == "generic":
        return raw
    raise ValueError(f"unsupported observable type '{observable_type}'")

def parse_timestamp(value: str) -> datetime:
    """Parse a timezone-explicit RFC 3339 timestamp and normalize it to UTC."""
    candidate = value.strip()
    if not RFC3339_PATTERN.fullmatch(candidate):
        raise ValueError("timestamp must use RFC 3339 format with seconds and an explicit timezone")
    if candidate.endswith("-00:00"):
        raise ValueError("timestamp offset -00:00 denotes an unknown local offset")
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    timestamp = datetime.fromisoformat(candidate)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("timestamp must include a timezone, preferably UTC (Z)")
    return timestamp.astimezone(timezone.utc)


def load_inventory_with_digest(csv_path: Path) -> tuple[list[EvidenceRecord], str]:
    """Load a bounded UTF-8 CSV inventory and validate every row."""
    requested_path = csv_path.expanduser().absolute()
    if requested_path.is_symlink():
        raise InputValidationError(f"input inventory must not be a symbolic link: {requested_path}")
    path = requested_path.resolve()
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    file_descriptor: int | None = None
    try:
        file_descriptor = os.open(path, flags)
        file_info = os.fstat(file_descriptor)
        if not stat.S_ISREG(file_info.st_mode):
            raise InputValidationError(f"input inventory is not a regular file: {path}")
        if file_info.st_size > MAX_INVENTORY_BYTES:
            raise InputValidationError(
                f"input inventory exceeds the {MAX_INVENTORY_BYTES // (1024 * 1024)} MiB limit"
            )
        binary_stream = os.fdopen(file_descriptor, "rb")
        file_descriptor = None
        with binary_stream:
            raw_inventory = binary_stream.read(MAX_INVENTORY_BYTES + 1)
    except InputValidationError:
        raise
    except OSError as exc:
        raise InputValidationError(f"cannot safely read input inventory '{path}': {exc}") from exc
    finally:
        if file_descriptor is not None:
            os.close(file_descriptor)
    if len(raw_inventory) > MAX_INVENTORY_BYTES:
        raise InputValidationError(f"input inventory exceeds the {MAX_INVENTORY_BYTES // (1024 * 1024)} MiB limit")
    inventory_digest = hashlib.sha256(raw_inventory).hexdigest()
    try:
        inventory_text = raw_inventory.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputValidationError("input inventory must be valid UTF-8") from exc

    records: list[EvidenceRecord] = []
    seen_ids: set[str] = set()
    try:
        with io.StringIO(inventory_text, newline="") as stream:
            reader = csv.DictReader(stream, strict=True)
            headers = reader.fieldnames
            if not headers:
                raise InputValidationError("input inventory is empty or has no header row")
            if any(not isinstance(header, str) or not header.strip() for header in headers):
                raise InputValidationError("input inventory contains an empty column name")
            if any(header != header.strip() for header in headers):
                raise InputValidationError("column names must not contain leading or trailing whitespace")
            if len(headers) != len(set(headers)):
                raise InputValidationError("input inventory contains duplicate column names")
            missing = [column for column in REQUIRED_COLUMNS if column not in headers]
            unexpected = [column for column in headers if column not in REQUIRED_COLUMNS + OPTIONAL_COLUMNS]
            if missing:
                raise InputValidationError("missing required columns: " + ", ".join(missing))
            if unexpected:
                raise InputValidationError("unsupported columns: " + ", ".join(unexpected))

            for line_number, row in enumerate(reader, start=2):
                if len(records) >= MAX_RECORDS:
                    raise InputValidationError(f"inventory exceeds the {MAX_RECORDS} record limit")
                if None in row:
                    raise InputValidationError(f"line {line_number}: row has more values than the header")
                if all(not (value or "").strip() for value in row.values()):
                    continue
                evidence_id = _clean_text(row.get("evidence_id"), "evidence_id", line_number)
                if evidence_id in seen_ids:
                    raise InputValidationError(f"line {line_number}: duplicate evidence_id '{evidence_id}'")
                seen_ids.add(evidence_id)
                case_id = _clean_text(row.get("case_id"), "case_id", line_number)
                source = _clean_text(row.get("source"), "source", line_number)
                artifact_type = _clean_text(row.get("artifact_type"), "artifact_type", line_number)
                observable_type = _clean_text(row.get("observable_type"), "observable_type", line_number).casefold()
                if observable_type not in SUPPORTED_OBSERVABLE_TYPES:
                    raise InputValidationError(
                        f"line {line_number}: unsupported observable_type '{observable_type}'; "
                        f"choose from {', '.join(sorted(SUPPORTED_OBSERVABLE_TYPES))}"
                    )
                observable_value = _clean_text(row.get("observable_value"), "observable_value", line_number)
                try:
                    normalized = normalize_observable(observable_type, observable_value)
                except (ValueError, UnicodeError) as exc:
                    raise InputValidationError(f"line {line_number}: invalid {observable_type} observable: {exc}") from exc
                try:
                    timestamp = parse_timestamp(_clean_text(row.get("observed_at_utc"), "observed_at_utc", line_number))
                except ValueError as exc:
                    raise InputValidationError(f"line {line_number}: invalid observed_at_utc: {exc}") from exc
                digest = _clean_text(row.get("sha256"), "sha256", line_number).casefold()
                if not SHA256_PATTERN.fullmatch(digest):
                    raise InputValidationError(f"line {line_number}: sha256 must be exactly 64 hexadecimal characters")
                confidence_text = _clean_text(row.get("confidence"), "confidence", line_number)
                try:
                    confidence = float(confidence_text)
                except ValueError as exc:
                    raise InputValidationError(f"line {line_number}: confidence must be a number between 0 and 1") from exc
                if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
                    raise InputValidationError(f"line {line_number}: confidence must be a finite number between 0 and 1 inclusive")
                artifact_path_raw = (row.get("artifact_path") or "").strip()
                artifact_path_value = (
                    _clean_text(artifact_path_raw, "artifact_path", line_number) if artifact_path_raw else ""
                )
                records.append(EvidenceRecord(
                    evidence_id=evidence_id,
                    case_id=case_id,
                    source=source,
                    artifact_type=artifact_type,
                    observable_type=observable_type,
                    observable_value=observable_value,
                    normalized_observable=normalized,
                    observed_at_utc=timestamp,
                    sha256=digest,
                    confidence=confidence,
                    artifact_path=artifact_path_value or None,
                ))
    except UnicodeDecodeError as exc:
        raise InputValidationError("input inventory must be valid UTF-8") from exc
    except csv.Error as exc:
        raise InputValidationError(f"malformed CSV near line {getattr(reader, 'line_num', '?')}: {exc}") from exc
    except OSError as exc:
        raise InputValidationError(f"cannot read input inventory: {exc}") from exc

    if not records:
        raise InputValidationError("input inventory contains no evidence records")
    return records, inventory_digest


def load_inventory(csv_path: Path) -> list[EvidenceRecord]:
    """Load and validate a CSV inventory, without returning its source digest."""
    records, _ = load_inventory_with_digest(csv_path)
    return records


def sha256_file(path: Path) -> str:
    """Hash a regular file without following a symbolic link or blocking on special files."""
    requested_path = path.expanduser().absolute()
    if requested_path.is_symlink():
        raise ArtifactVerificationError(f"artifact must not be a symbolic link: {requested_path}")
    if requested_path.is_dir():
        raise ArtifactVerificationError(f"artifact is not a regular file: {requested_path}")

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
            raise ArtifactVerificationError(f"artifact is not a regular file: {requested_path}")
        descriptor, file_descriptor = file_descriptor, None
        return _sha256_open_file_descriptor(descriptor)
    except ArtifactVerificationError:
        raise
    except OSError as exc:
        raise ArtifactVerificationError(f"cannot safely read artifact '{requested_path}': {exc}") from exc
    finally:
        if file_descriptor is not None:
            os.close(file_descriptor)


def _sha256_open_file_descriptor(file_descriptor: int) -> str:
    digest = hashlib.sha256()
    with os.fdopen(file_descriptor, "rb", closefd=True) as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_beneath_root(root: Path, relative_path: Path, evidence_id: str) -> str:
    """Hash a file through no-follow directory descriptors where the OS supports it.

    On POSIX, each path component is opened relative to the already-open parent
    directory with O_NOFOLLOW. This prevents symlink swaps between path checking
    and opening the file. The portable fallback still checks every path component
    and resolves the final path beneath the approved root.
    """
    parts = relative_path.parts
    if not parts:
        raise ArtifactVerificationError(f"evidence '{evidence_id}' artifact_path must name a file")

    supports_safe_openat = (
        os.name == "posix"
        and hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and os.open in os.supports_dir_fd
    )
    if supports_safe_openat:
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        file_flags = os.O_RDONLY | os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            file_flags |= os.O_NONBLOCK
        if hasattr(os, "O_CLOEXEC"):
            directory_flags |= os.O_CLOEXEC
            file_flags |= os.O_CLOEXEC
        directory_fd: int | None = None
        file_fd: int | None = None
        try:
            directory_fd = os.open(root, directory_flags)
            for component in parts[:-1]:
                next_fd = os.open(component, directory_flags, dir_fd=directory_fd)
                os.close(directory_fd)
                directory_fd = next_fd
            file_fd = os.open(parts[-1], file_flags, dir_fd=directory_fd)
            file_stat = os.fstat(file_fd)
            if not stat.S_ISREG(file_stat.st_mode):
                raise ArtifactVerificationError(f"evidence '{evidence_id}' artifact_path is not a regular file")
            descriptor, file_fd = file_fd, None
            return _sha256_open_file_descriptor(descriptor)
        except ArtifactVerificationError:
            raise
        except OSError as exc:
            raise ArtifactVerificationError(
                f"evidence '{evidence_id}' artifact_path could not be opened safely: {exc}"
            ) from exc
        finally:
            if file_fd is not None:
                os.close(file_fd)
            if directory_fd is not None:
                os.close(directory_fd)

    candidate = root / relative_path
    try:
        current = root
        for part in parts:
            current = current / part
            if current.is_symlink():
                raise ArtifactVerificationError(
                    f"evidence '{evidence_id}' artifact_path traverses a symbolic link"
                )
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        if not resolved.is_file():
            raise ArtifactVerificationError(f"evidence '{evidence_id}' artifact_path is not a regular file")
    except ArtifactVerificationError:
        raise
    except (OSError, ValueError) as exc:
        raise ArtifactVerificationError(
            f"evidence '{evidence_id}' artifact_path is missing or outside the artifact root"
        ) from exc
    return sha256_file(resolved)


def verify_artifacts(
    records: Iterable[EvidenceRecord],
    inventory_path: Path,
    artifact_root: Path | None = None,
) -> dict[str, str]:
    """Verify artifact bytes while preventing paths from escaping the approved root."""
    root = (artifact_root or inventory_path.parent).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ArtifactVerificationError(f"artifact root is not a directory: {root}")
    results: dict[str, str] = {}
    for record in records:
        if not record.artifact_path:
            raise ArtifactVerificationError(f"evidence '{record.evidence_id}' has no artifact_path to verify")
        raw_path = record.artifact_path
        windows_path = PureWindowsPath(raw_path)
        relative = Path(raw_path)
        if (
            relative.is_absolute()
            or windows_path.is_absolute()
            or bool(windows_path.drive)
            or "\\" in raw_path
        ):
            raise ArtifactVerificationError(
                f"evidence '{record.evidence_id}' artifact_path must be a relative path using forward slashes"
            )
        if any(part in {"", ".", ".."} for part in relative.parts):
            raise ArtifactVerificationError(
                f"evidence '{record.evidence_id}' artifact_path contains an unsafe path component"
            )
        actual = _sha256_beneath_root(root, relative, record.evidence_id)
        if not hmac.compare_digest(actual, record.sha256):
            raise ArtifactVerificationError(
                f"SHA-256 mismatch for evidence '{record.evidence_id}': expected {record.sha256}, calculated {actual}"
            )
        results[record.evidence_id] = "verified"
    return results
