"""Observation-fed contradiction register for agent-evidence-kit.

Records pairs of conflicting claims observed during a session, and the resolution
once the conflict is settled.  Stored as an append-only JSON Lines file in
``.ai/contradictions.jsonl`` alongside the ledger.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Iterator

DEFAULT_CONTRADICTIONS_REL = ".ai/contradictions.jsonl"
VALID_STATUSES = ("open", "resolved")


# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------


def resolve_contradictions_path(root: str | Path = ".", path: str | Path | None = None) -> Path:
    """Return the absolute Path to the contradictions.jsonl store."""
    if path:
        return Path(path).expanduser().resolve()
    return Path(root).expanduser().resolve() / DEFAULT_CONTRADICTIONS_REL


# ---------------------------------------------------------------------------
# Append-only JSONL store
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def _store_lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.parent / f".{path.name}.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _write_event(path: Path, event: dict[str, Any]) -> None:
    """Append one JSON event line (caller must hold the store lock)."""
    line = json.dumps(event, ensure_ascii=False) + "\n"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def _load_merged(path: Path) -> dict[str, dict[str, Any]]:
    """Read the JSONL event log and merge open/resolve events per id."""
    merged: dict[str, dict[str, Any]] = {}
    if not path.is_file():
        return merged
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return merged
    for raw in text.splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            event = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        cid = event.get("id")
        if not isinstance(cid, str) or not cid:
            continue
        kind = event.get("event")
        if kind == "open":
            merged[cid] = {**event, "status": "open"}
        elif kind == "resolve":
            rec = merged.get(cid)
            if rec is None:
                continue
            rec["status"] = "resolved"
            rec["resolved_at"] = event.get("resolved_at", "")
            rec["resolution"] = event.get("resolution", "")
            if event.get("evidence"):
                rec["resolution_evidence"] = event["evidence"]
    return merged


# ---------------------------------------------------------------------------
# Record ID
# ---------------------------------------------------------------------------


def _make_id(claim_a: str, claim_b: str, created_at: str) -> str:
    h = hashlib.sha256(f"{claim_a}{claim_b}{created_at}".encode("utf-8")).hexdigest()
    return f"c_{h[:8]}"


# ---------------------------------------------------------------------------
# CRUD operations
# ---------------------------------------------------------------------------


def add_contradiction(
    claim_a: str,
    claim_b: str,
    *,
    source_a: str = "",
    source_b: str = "",
    note: str = "",
    evidence: str = "",
    root: str | Path = ".",
    store_path: str | Path | None = None,
    _now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Record a new open contradiction; returns the open event record."""
    path = resolve_contradictions_path(root, store_path)
    created_at = (_now or dt.datetime.now(tz=dt.timezone.utc)).isoformat()
    event: dict[str, Any] = {
        "id": _make_id(claim_a, claim_b, created_at),
        "event": "open",
        "claim_a": claim_a,
        "claim_b": claim_b,
        "source_a": source_a,
        "source_b": source_b,
        "note": note,
        "evidence": evidence,
        "created_at": created_at,
        "status": "open",
    }
    with _store_lock(path):
        _write_event(path, event)
    return dict(event)


def list_contradictions(
    *,
    root: str | Path = ".",
    store_path: str | Path | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    """Return merged contradiction records (open first, then by created_at)."""
    if status is not None and status not in VALID_STATUSES:
        raise ValueError(
            f"Unknown contradiction status {status!r}. Expected one of: {', '.join(VALID_STATUSES)}."
        )
    path = resolve_contradictions_path(root, store_path)
    records = list(_load_merged(path).values())
    if status is not None:
        records = [r for r in records if r.get("status") == status]
    records.sort(
        key=lambda r: (
            0 if r.get("status") == "open" else 1,
            str(r.get("created_at") or ""),
            str(r.get("id") or ""),
        )
    )
    return records


def resolve_contradiction(
    contradiction_id: str,
    resolution: str,
    *,
    evidence: str = "",
    root: str | Path = ".",
    store_path: str | Path | None = None,
    _now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Append a resolve event for ``contradiction_id``; returns the merged record.

    Raises :class:`ValueError` for an unknown id or an already-resolved contradiction.
    """
    path = resolve_contradictions_path(root, store_path)
    with _store_lock(path):
        merged = _load_merged(path)
        if contradiction_id not in merged:
            raise ValueError(f"Unknown contradiction id: {contradiction_id!r}")
        rec = merged[contradiction_id]
        if rec.get("status") == "resolved":
            raise ValueError(f"Contradiction {contradiction_id!r} is already resolved.")
        resolved_at = (_now or dt.datetime.now(tz=dt.timezone.utc)).isoformat()
        _write_event(
            path,
            {
                "id": contradiction_id,
                "event": "resolve",
                "resolved_at": resolved_at,
                "resolution": resolution,
                "evidence": evidence,
            },
        )
        rec["status"] = "resolved"
        rec["resolved_at"] = resolved_at
        rec["resolution"] = resolution
        if evidence:
            rec["resolution_evidence"] = evidence
    return rec


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def format_contradiction_line(rec: dict[str, Any]) -> str:
    """Format a single contradiction record as a one-line verify notice."""
    status = rec.get("status", "open")
    claim_a = rec.get("claim_a", "?")
    claim_b = rec.get("claim_b", "?")
    cid = rec.get("id", "?")
    return f"[CONTRADICTION {status}] {claim_a} ⇄ {claim_b}  ({cid})"


def format_contradictions_summary(records: list[dict[str, Any]]) -> str:
    """Format a list of contradiction records as a human-readable multi-line summary."""
    if not records:
        return ""
    return "\n".join(format_contradiction_line(rec) for rec in records)
