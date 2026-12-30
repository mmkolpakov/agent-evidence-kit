"""Deferred verification intents for agent-evidence-kit.

Records checks to run at a future date with an oracle command.  Stored in
``.ai/deferred.json`` alongside the ledger.

Schema version 1.
"""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

DEFERRED_SCHEMA_VERSION = 1
DEFAULT_DEFERRED_REL = ".ai/deferred.json"
DEFAULT_ORACLE_TIMEOUT_S = 120
EXPIRE_AFTER_DAYS = 30  # Pending records this many days past verify_after are marked expired.


# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------


def resolve_deferred_path(root: str = ".", file: str | None = None) -> str:
    """Return the absolute path to the deferred.json store."""
    if file:
        return str(Path(file).expanduser().resolve())
    return str(Path(root).expanduser().resolve() / DEFAULT_DEFERRED_REL)


# ---------------------------------------------------------------------------
# IO helpers (atomic write)
# ---------------------------------------------------------------------------


def _load_raw(path: str) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {"schema_version": DEFERRED_SCHEMA_VERSION, "records": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {"schema_version": DEFERRED_SCHEMA_VERSION, "records": []}
    if not isinstance(data, dict):
        return {"schema_version": DEFERRED_SCHEMA_VERSION, "records": []}
    if not isinstance(data.get("records"), list):
        data["records"] = []
    return data


def _save(data: dict[str, Any], path: str) -> None:
    abs_path = str(Path(path).resolve())
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, exist_ok=True)
    tmp: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=parent, prefix=".deferred.", suffix=".tmp", delete=False
        ) as tf:
            tmp = tf.name
            json.dump(data, tf, indent=2, ensure_ascii=False)
            tf.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, abs_path)
        tmp = None
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _flock_path(path: str) -> str:
    abs_path = str(Path(path).resolve())
    return os.path.join(os.path.dirname(abs_path), f".{os.path.basename(abs_path)}.lock")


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


def parse_verify_after(value: str, now: dt.datetime | None = None) -> str:
    """Parse ``value`` as an ISO date/datetime or a ``Nd``/``Nh``/``Nm`` offset.

    Returns an ISO-8601 datetime string in UTC.
    """
    base = now if now is not None else dt.datetime.now(tz=dt.timezone.utc)

    # Offset: "7d", "2h", "30m", "1w"
    if len(value) >= 2 and value[:-1].lstrip("0123456789").strip() == "" and value[-1] in _OFFSET_UNITS:
        try:
            amount = int(value[:-1])
        except ValueError:
            pass
        else:
            delta = dt.timedelta(seconds=amount * _OFFSET_UNITS[value[-1]])
            result = base + delta
            return result.isoformat()

    # ISO date only: "2026-01-07" → start of that day UTC
    if len(value) == 10 and value[4] == "-" and value[7] == "-":
        try:
            d = dt.date.fromisoformat(value)
            return dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc).isoformat()
        except ValueError:
            pass

    # Full ISO datetime — normalise to UTC representation
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc).isoformat()
    except ValueError:
        raise ValueError(f"Cannot parse verify_after value {value!r}. "
                         "Expected ISO date (YYYY-MM-DD), ISO datetime, or offset like 7d / 2h / 30m.")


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
    root: str = ".",
    file: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Add a deferred verification intent; returns the new record."""
    path = resolve_deferred_path(root, file)
    created_at = (now or dt.datetime.now(tz=dt.timezone.utc)).isoformat()
    verify_after_iso = parse_verify_after(verify_after, now=now or dt.datetime.now(tz=dt.timezone.utc))
    record: dict[str, Any] = {
        "id": _make_id(label, created_at),
        "label": label,
        "created_at": created_at,
        "verify_after": verify_after_iso,
        "oracle_cmd": oracle_cmd,
        "note": note,
        "inputs": inputs or [],
        "status": "pending",
    }
    lock_path = _flock_path(path)
    os.makedirs(os.path.dirname(str(Path(path).resolve())), exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        data = _load_raw(path)
        data["records"].append(record)
        _save(data, path)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    return record


def load_deferred(root: str = ".", file: str | None = None) -> list[dict[str, Any]]:
    """Return all records (mutable; sorted by verify_after)."""
    path = resolve_deferred_path(root, file)
    data = _load_raw(path)
    return sorted(data.get("records", []), key=lambda r: r.get("verify_after", ""))


def get_pending_deferred(root: str = ".", file: str | None = None) -> list[dict[str, Any]]:
    """Return records with status=pending, sorted by verify_after."""
    return [r for r in load_deferred(root, file) if r.get("status") == "pending"]


def run_due(
    root: str = ".",
    file: str | None = None,
    *,
    now: dt.datetime | None = None,
    oracle_timeout_s: int = DEFAULT_ORACLE_TIMEOUT_S,
) -> tuple[list[dict[str, Any]], bool]:
    """Run all pending records whose verify_after <= now.

    Returns (updated_records, any_failed).  Updated records are written back atomically.
    """
    effective_now = now or dt.datetime.now(tz=dt.timezone.utc)
    path = resolve_deferred_path(root, file)
    lock_path = _flock_path(path)
    os.makedirs(os.path.dirname(str(Path(path).resolve())), exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    ran: list[dict[str, Any]] = []
    any_failed = False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        data = _load_raw(path)
        records = data.get("records", [])
        for rec in records:
            if rec.get("status") != "pending":
                continue
            verify_after = rec.get("verify_after", "")
            try:
                va_dt = dt.datetime.fromisoformat(verify_after.replace("Z", "+00:00"))
                if va_dt.tzinfo is None:
                    va_dt = va_dt.replace(tzinfo=dt.timezone.utc)
            except (ValueError, AttributeError):
                continue

            # Auto-expire very stale pending records (past verify_after + EXPIRE_AFTER_DAYS).
            if effective_now > va_dt + dt.timedelta(days=EXPIRE_AFTER_DAYS):
                rec["status"] = "expired"
                rec["verified_at"] = effective_now.isoformat()
                ran.append(rec)
                continue

            if va_dt > effective_now:
                continue

            # Run oracle.
            oracle_cmd: str = rec.get("oracle_cmd", "")
            rec["verified_at"] = effective_now.isoformat()
            try:
                result = subprocess.run(
                    oracle_cmd,
                    shell=True,
                    capture_output=True,
                    timeout=oracle_timeout_s,
                )
                exit_code = result.returncode
            except subprocess.TimeoutExpired:
                exit_code = -1
            except Exception:
                exit_code = -2

            rec["exit_code"] = exit_code
            rec["status"] = "pass" if exit_code == 0 else "fail"
            if exit_code != 0:
                any_failed = True
            ran.append(rec)

        data["records"] = records
        _save(data, path)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    return ran, any_failed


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
