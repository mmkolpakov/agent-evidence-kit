"""Offline JSON Schema v1 validation for agent-evidence-kit envelopes (zero third-party deps)."""

from __future__ import annotations

import importlib.resources
import json
import re
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
_RECEIPT_ID_RE = re.compile(r"\A[a-z]_[0-9a-f]{8,64}\Z")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX_HASH_RE = re.compile(r"\A[0-9a-f]{16,128}\Z")
_RECEIPT_KINDS = frozenset({"quorum", "oracle", "tool", "handoff"})
_VENDOR_KIND_RE = re.compile(r"\Ax-[a-z0-9][a-z0-9._-]{1,62}\Z")
_QUORUM_STATUSES = frozenset({"COMPLETE", "DEGRADED", "INCONCLUSIVE"})
_LEDGER_TIERS = frozenset({"OBSERVED", "VERIFIED", "TESTED", "PROVEN"})
_LEDGER_STATUSES = frozenset({"ACTIVE", "REFUTED", "INVALIDATED"})
_LEDGER_SOURCES = frozenset({"oracle", "human", "synthetic_audience", "stale_cache"})
_LEDGER_SCOPES = frozenset({"author_internal", "world_grounding"})
_HOOK_EVENTS = frozenset({"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"})
_NOTICE_TAGS = frozenset({"observation", "release", "decision", "policy", "warning"})
_PACKAGED_SCHEMAS = frozenset({
    "receipt",
    "ledger",
    "hook-envelope",
    "notice",
})


def is_valid_receipt_kind(kind: Any) -> bool:
    return isinstance(kind, str) and (kind in _RECEIPT_KINDS or bool(_VENDOR_KIND_RE.match(kind)))


def schemas_dir() -> Path:
    pkg_dir = Path(__file__).resolve().parent / "schemas" / "v1"
    if pkg_dir.is_dir():
        return pkg_dir
    return Path(__file__).resolve().parent.parent / "schemas" / "v1"


def load_schema(name: str) -> dict[str, Any]:
    """Load a packaged v1 JSON Schema by short name (`receipt|ledger|hook-envelope|notice`) or filename."""
    clean = str(name or "").strip()
    if clean.endswith(".schema.json"):
        short = clean[: -len(".schema.json")]
    else:
        short = clean
    if short not in _PACKAGED_SCHEMAS:
        raise ValueError(f"Unknown v1 schema {name!r}; expected one of {sorted(_PACKAGED_SCHEMAS)}")
    filename = f"{short}.schema.json"
    try:
        res = importlib.resources.files("agent_evidence_kit").joinpath("schemas", "v1", filename)
        return json.loads(res.read_text(encoding="utf-8"))
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        p = schemas_dir() / filename
        return json.loads(p.read_text(encoding="utf-8"))


def validate_receipt_v1(obj: Any) -> list[str]:
    """Validate a `receipt/v1` object; returns list of violation strings (empty == valid)."""
    errs: list[str] = []
    if not isinstance(obj, dict):
        return ["receipt must be a JSON object"]
    if obj.get("schema_version") != 1:
        errs.append(f"schema_version must be 1 (got {obj.get('schema_version')!r})")
    rid = obj.get("receipt_id")
    if not isinstance(rid, str) or not _RECEIPT_ID_RE.match(rid):
        errs.append(f"invalid receipt_id: {rid!r}")
    kind = obj.get("kind")
    if not is_valid_receipt_kind(kind):
        errs.append(f"invalid kind: {kind!r} (expected one of {sorted(_RECEIPT_KINDS)} or vendor 'x-*')")
    if "assertion_type" in obj and obj["assertion_type"] is not None:
        at = obj["assertion_type"]
        if not isinstance(at, str) or not at.strip() or len(at) > 128:
            errs.append(f"invalid assertion_type: {at!r}")
    if "digest_sha256" in obj and obj["digest_sha256"] is not None:
        dg = obj["digest_sha256"]
        if not isinstance(dg, str) or not _SHA256_RE.match(dg):
            errs.append(f"invalid digest_sha256: {dg!r}")
    if "source_ref" in obj and obj["source_ref"] is not None:
        sr = obj["source_ref"]
        if not isinstance(sr, dict) or not str(sr.get("system") or "").strip():
            errs.append("source_ref must be an object with non-empty 'system'")
        else:
            if "record_hash" in sr and sr["record_hash"] is not None:
                rh = sr["record_hash"]
                if not isinstance(rh, str) or not _HEX_HASH_RE.match(rh):
                    errs.append(f"source_ref.record_hash invalid: {rh!r}")
            if "offset" in sr and sr["offset"] is not None:
                off = sr["offset"]
                if isinstance(off, bool) or not isinstance(off, int) or off < 0:
                    errs.append(f"source_ref.offset must be non-negative int (got {off!r})")
    rec_utc = obj.get("recorded_utc")
    if not isinstance(rec_utc, str) or len(rec_utc.strip()) < 10:
        errs.append("missing or invalid recorded_utc")
    prod = obj.get("producer")
    if not isinstance(prod, dict) or not str(prod.get("id") or "").strip() or not str(prod.get("transport") or "").strip():
        errs.append("producer must be an object with non-empty 'id' and 'transport'")
    subj = obj.get("subject")
    if subj is not None:
        if not isinstance(subj, list):
            errs.append("subject must be a list")
        else:
            for idx, item in enumerate(subj):
                if not isinstance(item, dict) or not str(item.get("path") or "").strip() or not _SHA256_RE.match(str(item.get("sha256") or "")):
                    errs.append(f"subject[{idx}] requires non-empty path and 64-hex sha256")
    quorum = obj.get("quorum")
    if quorum is not None:
        if not isinstance(quorum, dict):
            errs.append("quorum must be an object")
        else:
            if quorum.get("status") not in _QUORUM_STATUSES:
                errs.append(f"quorum.status invalid: {quorum.get('status')!r}")
            q_met = quorum.get("quorum_met")
            if not isinstance(q_met, bool):
                errs.append("quorum.quorum_met must be boolean")
            vals: dict[str, int] = {}
            for k in ("succeeded", "total", "min_quorum"):
                v = quorum.get(k)
                if isinstance(v, bool) or not isinstance(v, int) or v < (0 if k == "succeeded" else 1):
                    errs.append(f"quorum.{k} invalid: {v!r}")
                else:
                    vals[k] = v
            if len(vals) == 3:
                if vals["succeeded"] > vals["total"]:
                    errs.append(f"quorum.succeeded ({vals['succeeded']}) > quorum.total ({vals['total']})")
                if vals["min_quorum"] > vals["total"]:
                    errs.append(f"quorum.min_quorum ({vals['min_quorum']}) > quorum.total ({vals['total']})")
                if q_met is True and vals["succeeded"] < vals["min_quorum"]:
                    errs.append(f"quorum_met=true but succeeded ({vals['succeeded']}) < min_quorum ({vals['min_quorum']})")
    ind = obj.get("independence")
    if ind is not None:
        if not isinstance(ind, dict):
            errs.append("independence must be an object")
        else:
            for k in ("providers", "families"):
                if k in ind:
                    v = ind[k]
                    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                        errs.append(f"independence.{k} must be non-negative int (got {v!r})")
            if "shared_prefix" in ind and not isinstance(ind["shared_prefix"], bool):
                errs.append("independence.shared_prefix must be boolean")
            if "effective_n" in ind:
                en = ind["effective_n"]
                if isinstance(en, bool) or not isinstance(en, (int, float)) or en < 0:
                    errs.append(f"independence.effective_n must be non-negative number (got {en!r})")
    return errs


def validate_ledger_v1(obj: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(obj, dict):
        return ["ledger must be a JSON object"]
    if obj.get("schema_version", 1) != 1:
        errs.append(f"schema_version must be 1 (got {obj.get('schema_version')!r})")
    entries = obj.get("entries")
    if not isinstance(entries, list):
        errs.append("entries must be a list")
    else:
        for i, e in enumerate(entries):
            if not isinstance(e, dict):
                errs.append(f"entries[{i}] must be object")
                continue
            if not str(e.get("id") or "").strip():
                errs.append(f"entries[{i}] missing id")
            if e.get("status") not in _LEDGER_STATUSES:
                errs.append(f"entries[{i}] invalid status {e.get('status')!r}")
            if e.get("tier") not in _LEDGER_TIERS:
                errs.append(f"entries[{i}] invalid tier {e.get('tier')!r}")
            src = e.get("source", "oracle")
            if src not in _LEDGER_SOURCES:
                errs.append(f"entries[{i}] invalid source {src!r}")
            sc = e.get("scope", "author_internal")
            if sc not in _LEDGER_SCOPES:
                errs.append(f"entries[{i}] invalid scope {sc!r}")
            if src in ("synthetic_audience", "stale_cache"):
                if e.get("tier") != "OBSERVED":
                    errs.append(f"entries[{i}] source={src!r} exceeds OBSERVED tier")
                if sc == "world_grounding":
                    errs.append(f"entries[{i}] source={src!r} forbidden in world_grounding")
    return errs


def validate_hook_envelope_v1(obj: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(obj, dict):
        return ["hook envelope must be a JSON object"]
    ev = obj.get("event")
    if ev not in _HOOK_EVENTS:
        errs.append(f"invalid event {ev!r}; expected one of {sorted(_HOOK_EVENTS)}")
    return errs


def validate_notice_v1(obj: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(obj, dict):
        return ["notice must be a JSON object"]
    for req in ("id", "namespace", "message", "created_utc"):
        if not str(obj.get(req) or "").strip():
            errs.append(f"missing {req}")
    if obj.get("tag") not in _NOTICE_TAGS:
        errs.append(f"invalid tag {obj.get('tag')!r}")
    if obj.get("authority") not in ("agent", "human"):
        errs.append(f"invalid authority {obj.get('authority')!r}")
    return errs


def validate_file(path: str | Path, *, kind: str = "auto") -> tuple[bool, list[str]]:
    """Validate a `.json` or `.jsonl` file against v1 schemas."""
    p = Path(path)
    if not p.is_file():
        return False, [f"File not found: {p}"]
    raw = p.read_text(encoding="utf-8")
    if p.suffix == ".jsonl":
        jsonl_validators = {
            "auto": validate_receipt_v1,
            "receipt": validate_receipt_v1,
            "hook-envelope": validate_hook_envelope_v1,
            "notice": validate_notice_v1,
            "ledger": validate_ledger_v1,
        }
        line_fn = jsonl_validators.get(kind)
        if line_fn is None:
            return False, [f"Unsupported schema kind for JSONL: {kind!r}"]
        errs: list[str] = []
        count = 0
        for idx, line in enumerate(raw.splitlines(), 1):
            s = line.strip()
            if not s:
                continue
            count += 1
            try:
                obj = json.loads(s)
            except json.JSONDecodeError as exc:
                errs.append(f"line {idx}: invalid JSON ({exc})")
                continue
            for e in line_fn(obj):
                errs.append(f"line {idx}: {e}")
        if count == 0:
            return False, ["empty JSONL file"]
        return len(errs) == 0, errs
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return False, [f"invalid JSON: {exc}"]
    eff_kind = kind
    if eff_kind == "auto" and isinstance(data, dict):
        if "receipt_id" in data and "kind" in data:
            eff_kind = "receipt"
        elif "entries" in data:
            eff_kind = "ledger"
        elif "event" in data:
            eff_kind = "hook-envelope"
        elif "tag" in data and "namespace" in data:
            eff_kind = "notice"
        elif "notices" in data and isinstance(data["notices"], list):
            errs = []
            for idx, n in enumerate(data["notices"]):
                for e in validate_notice_v1(n):
                    errs.append(f"notices[{idx}]: {e}")
            return len(errs) == 0, errs
    if eff_kind == "notice" and isinstance(data, dict) and isinstance(data.get("notices"), list):
        errs = []
        for idx, n in enumerate(data["notices"]):
            for e in validate_notice_v1(n):
                errs.append(f"notices[{idx}]: {e}")
        return len(errs) == 0, errs
    validators = {
        "receipt": validate_receipt_v1,
        "ledger": validate_ledger_v1,
        "hook-envelope": validate_hook_envelope_v1,
        "notice": validate_notice_v1,
    }
    fn = validators.get(eff_kind)
    if fn is None:
        return False, [f"Could not infer schema kind for {p} (pass --kind receipt|ledger|notice|hook-envelope)"]
    errs = fn(data)
    return len(errs) == 0, errs
