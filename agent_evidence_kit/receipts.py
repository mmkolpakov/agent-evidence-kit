"""Self-describing receipt/v1 store, independence scoring, SARIF 2.1.0, and in-toto Statement v1 export.

Strictly offline — zero network, zero model calls, zero sibling repo imports.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
from typing import Any

from . import __version__
from .schema import validate_receipt_v1

DEFAULT_AGENT_RECEIPTS_REL = ".agent/receipts"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
AEK_PREDICATE_TYPE = "https://github.com/mmkolpakov/agent-evidence-kit/predicates/verification/v1"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def compute_independence(
    models: list[dict[str, Any]],
    *,
    shared_prefix: bool = True,
) -> dict[str, Any]:
    """Compute epistemic independence metrics (`providers`, `families`, `effective_n`) for a quorum.

    Rewards distinct model families and providers; discounts duplicate families/providers and
    applies a conservative correlation discount when all models share the exact same framing prefix.
    """
    ok_models = [m for m in models if isinstance(m, dict) and m.get("ok", True)]
    if not ok_models:
        return {"providers": 0, "families": 0, "shared_prefix": bool(shared_prefix), "effective_n": 0.0}

    fam_counts: dict[str, int] = {}
    provs: set[str] = set()
    for m in ok_models:
        prov = str(m.get("provider") or "").strip().lower()
        if not prov and "/" in str(m.get("model") or ""):
            prov = str(m["model"]).split("/", 1)[0].strip().lower()
        if prov:
            provs.add(prov)
        fam = str(m.get("family") or "").strip().lower()
        if not fam:
            raw_m = str(m.get("model") or m.get("target") or "unknown").strip().lower()
            # Strip provider prefix (e.g. 'openai/gpt-4o' and 'azure/gpt-4o' share model family 'gpt-4o')
            fam = raw_m.split("/", 1)[1].strip() if "/" in raw_m else raw_m
        fam_counts[fam] = fam_counts.get(fam, 0) + 1

    # Effective independent witnesses: each unique family contributes 1.0 for its first member,
    # diminishing logarithmically for additional models from the same family.
    raw_eff = sum(1.0 + 0.25 * math.log2(cnt) for cnt in fam_counts.values())
    if shared_prefix and raw_eff > 1.0:
        # Shared framing/prompt induces residual correlation across families (~0.85 multiplier on marginal witnesses)
        raw_eff = 1.0 + (raw_eff - 1.0) * 0.85
    return {
        "providers": len(provs),
        "families": len(fam_counts),
        "shared_prefix": bool(shared_prefix),
        "effective_n": round(raw_eff, 2),
    }


def normalize_legacy_quorum_record(raw: dict[str, Any]) -> dict[str, Any]:
    """Upgrade a legacy flat quorum-receipts.jsonl record into canonical `receipt/v1` shape."""
    if raw.get("schema_version") == 1 and isinstance(raw.get("producer"), dict) and isinstance(raw.get("quorum"), dict):
        return raw
    targets = [str(t) for t in (raw.get("targets") or [])]
    models_raw = raw.get("models")
    if isinstance(models_raw, list) and models_raw:
        models = models_raw
    else:
        models = [{"target": t, "ok": True} for t in targets]
    raw_qm = raw.get("quorum_met")
    return {
        "schema_version": 1,
        "receipt_id": str(raw.get("receipt_id") or ""),
        "kind": "quorum",
        "recorded_utc": str(raw.get("recorded_utc") or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
        "producer": {
            "id": str(raw.get("producer_id") or "legacy-quorum"),
            "version": str(raw.get("producer_version") or raw.get("server_version") or ""),
            "transport": str(raw.get("transport") or "unknown"),
        },
        "prompt_sha256": str(raw.get("prompt_sha256") or raw.get("prompt_sha256_prefix") or ""),
        "quorum": {
            "status": str(raw.get("status") or "INCONCLUSIVE"),
            # Never coerce string "false" via bool(); preserve raw value so schema validation fails closed on non-bools
            "quorum_met": raw_qm if isinstance(raw_qm, bool) else raw_qm,
            "succeeded": raw.get("succeeded") if isinstance(raw.get("succeeded"), int) and not isinstance(raw.get("succeeded"), bool) else -1,
            "total": raw.get("total") if isinstance(raw.get("total"), int) and not isinstance(raw.get("total"), bool) else (len(targets) or -1),
            "min_quorum": raw.get("min_quorum") if isinstance(raw.get("min_quorum"), int) and not isinstance(raw.get("min_quorum"), bool) else -1,
            "targets": targets,
        },
        "models": models,
        "independence": raw.get("independence") if raw.get("independence") is not None else compute_independence(models),
    }


def find_receipt(
    receipt_id: str,
    *,
    root: str | Path = ".",
    extra_paths: list[str | Path] | None = None,
) -> tuple[dict[str, Any] | None, str]:
    """Look up a `receipt_id` across `.agent/receipts/*.jsonl` and optional explicit/env paths.

    Returns `(normalized_receipt, source_label)` or `(None, 'not_found')`.
    Never imports any external gateway module.
    """
    rid = str(receipt_id or "").strip()
    if not rid:
        return None, "empty"
    candidates: list[tuple[Path, str]] = []
    root_p = Path(os.path.expanduser(str(root))).resolve()
    rdir = root_p / DEFAULT_AGENT_RECEIPTS_REL
    if rdir.is_dir():
        for jf in sorted(rdir.glob("*.jsonl")):
            candidates.append((jf, f".agent/receipts/{jf.name}"))
    env_paths = os.environ.get("AEK_RECEIPTS_PATHS", "").strip()
    for part in env_paths.split(os.pathsep):
        if part.strip():
            p = Path(os.path.expanduser(part.strip()))
            if p.is_file():
                candidates.append((p, str(p)))
    for ep in extra_paths or []:
        p = Path(os.path.expanduser(str(ep)))
        if p.is_file():
            candidates.append((p, str(p)))
    # Neutral XDG state receipts directory (`$AGENT_RECEIPTS_DIR` or `$AGENT_STATE_HOME/receipts/*.jsonl`)
    state_receipts_raw = os.environ.get("AGENT_RECEIPTS_DIR", "").strip()
    if state_receipts_raw:
        sr_dir = Path(os.path.expanduser(state_receipts_raw))
    else:
        state_home = os.environ.get("AGENT_STATE_HOME") or os.environ.get("XDG_STATE_HOME")
        sr_dir = (
            Path(os.path.expanduser(state_home)) / ("receipts" if os.environ.get("AGENT_STATE_HOME") else "agent/receipts")
            if state_home
            else Path.home() / ".local" / "state" / "agent" / "receipts"
        )
    if sr_dir.is_dir():
        for jf in sorted(sr_dir.glob("*.jsonl")):
            candidates.append((jf, f"state-receipts/{jf.name}"))

    seen: set[Path] = set()
    for p, label in candidates:
        rp = p.resolve()
        if rp in seen:
            continue
        seen.add(rp)
        try:
            text = rp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in reversed(text.splitlines()):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and str(obj.get("receipt_id") or "").strip() == rid:
                return normalize_legacy_quorum_record(obj), label
    return None, "not_found"


def verify_quorum_receipt(
    receipt_id: str,
    *,
    root: str | Path = ".",
    extra_paths: list[str | Path] | None = None,
    min_families: int = 1,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Fail-closed verification of a quorum receipt by ID."""
    rec, src = find_receipt(receipt_id, root=root, extra_paths=extra_paths)
    if rec is None:
        return False, "not_found", None
    errs = validate_receipt_v1(rec)
    if errs:
        return False, f"schema_invalid:{errs[0]}", rec
    if rec.get("kind") != "quorum":
        return False, f"wrong_kind:{rec.get('kind')}", rec
    tr = str((rec.get("producer") or {}).get("transport") or "unknown")
    if tr not in ("mcp-stdio", "mcp-http"):
        return False, f"untrusted_transport:{tr}", rec
    q = rec.get("quorum")
    if not isinstance(q, dict) or q.get("quorum_met") is not True:
        return False, f"quorum_not_met:{(q or {}).get('status', 'INCONCLUSIVE') if isinstance(q, dict) else 'missing'}", rec
    models = rec.get("models")
    if not isinstance(models, list) or not models:
        if min_families > 1:
            return False, "missing_models_metadata", rec
        recomputed_fams = 0
    else:
        recomputed = compute_independence(models)
        recomputed_fams = int(recomputed["families"])
        decl_ind = rec.get("independence")
        if isinstance(decl_ind, dict) and "families" in decl_ind:
            if decl_ind["families"] != recomputed_fams:
                return False, f"independence_mismatch:declared={decl_ind['families']}!=recomputed={recomputed_fams}", rec
    if min_families > 1 and recomputed_fams < min_families:
        return False, f"insufficient_families:{recomputed_fams}<{min_families}", rec
    return True, f"verified:{src}", rec


def build_sarif_report(audit_results: list[dict[str, Any]], *, tool_name: str = "agent-evidence-kit") -> dict[str, Any]:
    """Convert `check_audits()` results into a GitHub Code Scanning compatible SARIF 2.1.0 document."""
    sarif_results: list[dict[str, Any]] = []
    for r in audit_results:
        st = str(r.get("status") or "UNKNOWN")
        vd = str(r.get("verdict") or "UNVERIFIED")
        ok = st == "FRESH" and vd == "PASS" and bool(r.get("oracle_verified")) and not r.get("issues")
        if ok:
            continue
        level = "error" if st in ("INVALID", "STALE", "STALE-CACHE") or vd == "FAIL" else "warning"
        rule_id = f"AEK/{st}" if st != "FRESH" else f"AEK/{vd}"
        issues = ", ".join(r.get("issues") or [])
        delta = ", ".join((r.get("changed") or []) + (r.get("missing") or []) + (r.get("added") or []))
        msg_parts = [f"Audit '{r.get('name')}' (T{r.get('tier')}) is {st}/{vd}."]
        if issues:
            msg_parts.append(f"Issues: {issues}.")
        if delta:
            msg_parts.append(f"Changed/missing/new inputs: {delta}.")
        target_uri = (r.get("changed") or r.get("missing") or [".ai/audits.json"])[0]
        sarif_results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": " ".join(msg_parts)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(target_uri)},
                }
            }],
            "properties": {
                "receipt_id": r.get("receipt_id", ""),
                "status": st,
                "verdict": vd,
                "tier": r.get("tier"),
            },
        })
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "version": __version__,
                    "informationUri": "https://github.com/mmkolpakov/agent-evidence-kit",
                }
            },
            "results": sarif_results,
        }],
    }


def build_in_toto_statement(
    audit_results: list[dict[str, Any]],
    *,
    root: str | Path = ".",
    git_commit: str = "",
) -> dict[str, Any]:
    """Emit a standard in-toto Statement v1 predicate summarizing offline verification results."""
    subjects: list[dict[str, Any]] = []
    seen: set[str] = set()
    root_p = Path(root).resolve()
    for r in audit_results:
        rid = str(r.get("receipt_id") or "")
        nm = str(r.get("name") or "")
        if nm and nm not in seen:
            seen.add(nm)
            digest_src = json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            subjects.append({
                "name": f"audit:{nm}",
                "digest": {"sha256": hashlib.sha256(digest_src).hexdigest()},
                "annotations": {"receipt_id": rid, "status": r.get("status"), "verdict": r.get("verdict")},
            })
    passed = bool(audit_results) and all(
        r.get("status") == "FRESH" and r.get("verdict") == "PASS" and r.get("oracle_verified") and not r.get("issues")
        for r in audit_results
    )
    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": AEK_PREDICATE_TYPE,
        "predicate": {
            "tool": {"name": "agent-evidence-kit", "version": __version__},
            "verified_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "root_name": root_p.name,
            "git_commit": git_commit,
            "all_passed": passed,
            "summary": {
                "total": len(audit_results),
                "fresh_pass": sum(
                    1 for r in audit_results
                    if r.get("status") == "FRESH" and r.get("verdict") == "PASS" and r.get("oracle_verified") and not r.get("issues")
                ),
                "stale": sum(1 for r in audit_results if r.get("status") == "STALE"),
                "stale_cache": sum(1 for r in audit_results if r.get("status") == "STALE-CACHE"),
                "legacy": sum(1 for r in audit_results if r.get("status") == "LEGACY"),
                "invalid": sum(1 for r in audit_results if r.get("status") == "INVALID"),
                "fail": sum(1 for r in audit_results if r.get("verdict") == "FAIL"),
            },
            "audits": [
                {
                    "name": r.get("name"),
                    "tier": r.get("tier"),
                    "audit_class": r.get("audit_class"),
                    "status": r.get("status"),
                    "verdict": r.get("verdict"),
                    "receipt_id": r.get("receipt_id"),
                    "issues": r.get("issues") or [],
                }
                for r in audit_results
            ],
        },
    }
