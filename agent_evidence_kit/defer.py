"""Deferred verification intents for agent-evidence-kit.

Records checks to run at a future date with an oracle command.  Stored in
``.ai/deferred.json`` alongside the ledger.

Schema version 1.
"""

from __future__ import annotations

import datetime as dt
import fcntl
import glob
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .redact import redact_text

DEFERRED_SCHEMA_VERSION = 1
DEFAULT_DEFERRED_REL = ".ai/deferred.json"
DEFAULT_ORACLE_TIMEOUT_S = 120


def _input_patterns(inputs: list[str] | None) -> list[str]:
    patterns: list[str] = []
    for raw in inputs or []:
        for part in str(raw or "").split(","):
            pattern = part.strip()
            if pattern and pattern not in patterns:
                patterns.append(pattern)
    return patterns


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _snapshot_inputs(root: str | Path, inputs: list[str] | None) -> dict[str, str]:
    """Hash regular files matched by deferred input globs under ``root``."""
    root_p = Path(root).expanduser().resolve()
    snapshot: dict[str, str] = {}
    for pattern in _input_patterns(inputs):
        raw_pattern = Path(pattern)
        search_pattern = str(raw_pattern if raw_pattern.is_absolute() else root_p / pattern)
        for raw_path in glob.iglob(search_pattern, recursive=True):
            path = Path(raw_path)
            if not path.is_file():
                continue
            try:
                resolved = path.resolve()
                rel = resolved.relative_to(root_p)
                snapshot[str(rel)] = _hash_file(resolved)
            except (OSError, ValueError):
                continue
    return dict(sorted(snapshot.items()))


# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------


def resolve_deferred_path(root: str | Path = ".", store_path: str | Path | None = None) -> Path:
    """Return the absolute Path to the deferred.json store."""
    if store_path:
        return Path(store_path).expanduser().resolve()
    return Path(root).expanduser().resolve() / DEFAULT_DEFERRED_REL


# ---------------------------------------------------------------------------
# Parse verify_after offsets / ISO dates
# ---------------------------------------------------------------------------

_OFFSET_UNITS: dict[str, int] = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
    "w": 7 * 86400,
}


def _parse_verify_after(value: str, _now: dt.datetime | None = None) -> dt.datetime:
    """Parse ``value`` as an ISO date/datetime or an ``Nd``/``Nh``/``Nm`` offset.

    Returns a timezone-aware :class:`datetime` in UTC.
    """
    base = (_now or dt.datetime.now(tz=dt.timezone.utc))

    # Offset: "7d", "2h", "30m", "1w"
    if (
        len(value) >= 2
        and value[-1] in _OFFSET_UNITS
        and value[:-1].lstrip("0123456789") == ""
    ):
        try:
            amount = int(value[:-1])
        except ValueError:
            pass
        else:
            return base + dt.timedelta(seconds=amount * _OFFSET_UNITS[value[-1]])

    # ISO date only: "2026-01-07" → start of that day UTC
    if len(value) == 10 and value[4] == "-" and value[7] == "-":
        try:
            d = dt.date.fromisoformat(value)
            return dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc)
        except ValueError:
            pass

    # Full ISO datetime — normalise to UTC
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        pass

    raise ValueError(
        f"Cannot parse verify_after value {value!r}. "
        "Expected ISO date (YYYY-MM-DD), ISO datetime, or an offset like 7d / 2h / 30m."
    )


# ---------------------------------------------------------------------------
# Atomic IO
# ---------------------------------------------------------------------------


def _load_raw(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"schema_version": DEFERRED_SCHEMA_VERSION, "records": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"schema_version": DEFERRED_SCHEMA_VERSION, "records": []}
    if not isinstance(data, dict):
        return {"schema_version": DEFERRED_SCHEMA_VERSION, "records": []}
    if not isinstance(data.get("records"), list):
        data["records"] = []
    return data


def _save(data: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=".deferred.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp = tf.name
            json.dump(data, tf, indent=2, ensure_ascii=False)
            tf.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, str(path))
        tmp = None
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _flock_path(path: Path) -> str:
    return str(path.parent / f".{path.name}.lock")


# ---------------------------------------------------------------------------
# Record ID
# ---------------------------------------------------------------------------


def _make_id(label: str, created_at: str) -> str:
    h = hashlib.sha256(f"{label}\x00{created_at}".encode()).hexdigest()
    return f"d_{h[:8]}"


# ---------------------------------------------------------------------------
# CRUD operations
# ---------------------------------------------------------------------------


def add_deferred(
    label: str,
    verify_after: str,
    oracle_cmd: str,
    *,
    note: str = "",
    inputs: list[str] | None = None,
    root: str | Path = ".",
    store_path: str | Path | None = None,
    _now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Add a deferred verification intent; returns the new record.

    Raises :class:`ValueError` if a pending record with the same label already exists.
    """
    path = resolve_deferred_path(root, store_path)
    created_dt = _now or dt.datetime.now(tz=dt.timezone.utc)
    created_at = created_dt.isoformat()
    verify_after_dt = _parse_verify_after(verify_after, _now=created_dt)
    record: dict[str, Any] = {
        "id": _make_id(label, created_at),
        "label": label,
        "created_at": created_at,
        "verify_after": verify_after_dt.isoformat(),
        "oracle_cmd": oracle_cmd,
        "note": note,
        "inputs": inputs or [],
        "input_snapshot": _snapshot_inputs(root, inputs),
        "status": "pending",
    }
    lock_path = _flock_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        data = _load_raw(path)
        # Guard: reject duplicate pending labels.
        for existing in data["records"]:
            if existing.get("label") == label and existing.get("status") == "pending":
                raise ValueError(
                    f"A pending deferred record with label {label!r} already exists "
                    f"(id={existing['id']}). Run it first or use a different label."
                )
        data["records"].append(record)
        _save(data, path)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    return record


def list_deferred(
    root: str | Path = ".",
    store_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return all records (sorted by verify_after)."""
    path = resolve_deferred_path(root, store_path)
    data = _load_raw(path)
    return sorted(data.get("records", []), key=lambda r: r.get("verify_after", ""))


def get_pending_deferred(
    root: str | Path = ".",
    store_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return only records with status=pending, sorted by verify_after."""
    return [r for r in list_deferred(root, store_path) if r.get("status") == "pending"]


def run_due(
    root: str | Path = ".",
    store_path: str | Path | None = None,
    *,
    dry_run: bool = False,
    oracle_timeout_s: int = DEFAULT_ORACLE_TIMEOUT_S,
    _now: dt.datetime | None = None,
) -> list[dict[str, Any]]:
    """Run all pending records whose ``verify_after <= now``.

    Returns the list of records that were due (each updated with status/exit_code).
    When ``dry_run=True``, no changes are written and each result carries ``dry_run=True``.
    """
    effective_now = _now or dt.datetime.now(tz=dt.timezone.utc)
    root_p = Path(root).expanduser().resolve()
    path = resolve_deferred_path(root_p, store_path)
    lock_path = _flock_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    ran: list[dict[str, Any]] = []
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        data = _load_raw(path)
        records = data.get("records", [])
        for rec in records:
            if rec.get("status") != "pending":
                continue
            verify_after_str = rec.get("verify_after", "")
            try:
                va_dt = dt.datetime.fromisoformat(verify_after_str.replace("Z", "+00:00"))
                if va_dt.tzinfo is None:
                    va_dt = va_dt.replace(tzinfo=dt.timezone.utc)
            except (ValueError, AttributeError):
                continue

            if va_dt > effective_now:
                continue

            if dry_run:
                ran.append({**rec, "dry_run": True})
                continue

            expected_inputs = rec.get("input_snapshot")
            if isinstance(expected_inputs, dict):
                current_inputs = _snapshot_inputs(root_p, rec.get("inputs") if isinstance(rec.get("inputs"), list) else [])
                if {str(k): str(v) for k, v in expected_inputs.items()} != current_inputs:
                    rec["verified_at"] = effective_now.isoformat()
                    rec["exit_code"] = -3
                    rec["stderr"] = "deferred input snapshot changed"
                    rec["status"] = "fail"
                    ran.append(rec)
                    continue

            # Run oracle via shell (oracle_cmd may contain pipes and redirects).
            oracle_cmd = str(rec.get("oracle_cmd", ""))
            rec["verified_at"] = effective_now.isoformat()
            stderr_text = ""
            try:
                result = subprocess.run(
                    oracle_cmd,
                    shell=True,
                    cwd=str(root_p),
                    capture_output=True,
                    timeout=oracle_timeout_s,
                    stdin=subprocess.DEVNULL,
                )
                exit_code = result.returncode
                stderr_text = result.stderr.decode(errors="replace") if isinstance(result.stderr, bytes) else str(result.stderr or "")
            except subprocess.TimeoutExpired:
                exit_code = -1
                stderr_text = "timeout"
            except Exception as exc:
                exit_code = -2
                stderr_text = str(exc)

            rec["exit_code"] = exit_code
            if stderr_text:
                rec["stderr"] = redact_text(stderr_text)[:500]
            rec["status"] = "pass" if exit_code == 0 else "fail"
            ran.append(rec)

        if not dry_run:
            data["records"] = records
            _save(data, path)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    return ran


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def format_deferred_summary(records: list[dict[str, Any]]) -> str:
    """Format a list of deferred records as a human-readable multi-line summary."""
    if not records:
        return ""
    lines: list[str] = []
    for rec in records:
        status = rec.get("status", "pending")
        label = rec.get("label", rec.get("id", "?"))
        note = rec.get("note", "")
        verify_after = rec.get("verify_after", "")
        try:
            va_dt = dt.datetime.fromisoformat(verify_after.replace("Z", "+00:00"))
            date_s = va_dt.strftime("%Y-%m-%d")
        except (ValueError, AttributeError):
            date_s = verify_after[:10]

        if status == "pending":
            line = f"[DEFERRED until {date_s}] {label}"
        elif status == "pass":
            line = f"[PASS] {label}"
        elif status == "fail":
            exit_code = rec.get("exit_code", "?")
            line = f"[FAIL] {label}  exit={exit_code}"
        elif status == "expired":
            line = f"[EXPIRED] {label}"
        else:
            line = f"[{status.upper()}] {label}"

        if note:
            line += f"\n  {note}"
        lines.append(line)
    return "\n".join(lines)


def format_deferred_line(rec: dict[str, Any]) -> str:
    """Format a single pending record as a one-line verify notice."""
    verify_after = rec.get("verify_after", "?")
    try:
        va_dt = dt.datetime.fromisoformat(verify_after.replace("Z", "+00:00"))
        date_s = va_dt.strftime("%Y-%m-%d")
    except (ValueError, AttributeError):
        date_s = verify_after[:10]
    label = rec.get("label", rec.get("id", "?"))
    return f"[DEFERRED until {date_s}] {label}"
