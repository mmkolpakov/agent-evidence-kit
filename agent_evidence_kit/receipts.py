"""Self-describing receipt/v1 store, independence scoring, SARIF 2.1.0, and in-toto Statement v1 export.

Strictly offline — zero network, zero model calls, zero sibling repo imports.
"""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import math
import os
import secrets
from pathlib import Path
from typing import Any

from . import __version__
from .schema import is_valid_receipt_kind, validate_receipt_v1

DEFAULT_AGENT_RECEIPTS_REL = ".agent/receipts"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
AEK_PREDICATE_TYPE = "https://github.com/mmkolpakov/agent-evidence-kit/predicates/verification/v1"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def canonical_receipt_bytes(receipt: dict[str, Any]) -> bytes:
    """Return deterministic UTF-8 canonical JSON bytes for a receipt (excluding `digest_sha256`).

    Uses sorted keys, compact separators (`,`, `:`), `ensure_ascii=False`, and `allow_nan=False`
    so Python and non-Python verifiers can reproduce byte-identical digests offline.
    """
    if not isinstance(receipt, dict):
        raise TypeError("receipt must be a dict")
    payload = {k: v for k, v in receipt.items() if k != "digest_sha256"}
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_safe_subject_path(rel_or_path: str, root_p: Path) -> Path:
    raw = str(rel_or_path or "").strip()
    if not raw or "\x00" in raw:
        raise ValueError(f"Invalid subject path: {rel_or_path!r}")
    cand = Path(raw)
    if cand.is_absolute():
        raise ValueError(f"Absolute subject path not allowed under root verification: {raw!r}")
    resolved = (root_p / cand).resolve()
    try:
        resolved.relative_to(root_p)
    except ValueError as exc:
        raise ValueError(f"Subject path escapes root directory: {raw!r}") from exc
    return resolved


def emit_receipt(
    *,
    kind: str,
    producer_id: str,
    transport: str = "python-api",
    producer_version: str = "",
    subject: list[dict[str, str]] | None = None,
    subject_paths: list[str | Path] | None = None,
    root: str | Path | None = None,
    assertion_type: str | None = None,
    source_ref: dict[str, Any] | None = None,
    quorum: dict[str, Any] | None = None,
    models: list[dict[str, Any]] | None = None,
    independence: dict[str, Any] | None = None,
    traceparent: str | None = None,
    extra: dict[str, Any] | None = None,
    receipt_id: str | None = None,
    recorded_utc: str | None = None,
    include_digest: bool = True,
    out_jsonl: str | Path | None = None,
) -> dict[str, Any]:
    """Build, validate, and optionally append a canonical `receipt/v1` provenance envelope.

    Raises `ValueError` on invalid schema fields (fail-closed).
    """
    if not is_valid_receipt_kind(kind):
        raise ValueError(f"Invalid receipt kind {kind!r}; expected core kind or 'x-*' vendor namespace")
    prefix = kind[0] if kind in ("quorum", "oracle", "tool", "handoff") else "x"
    rid = str(receipt_id or f"{prefix}_{secrets.token_hex(8)}").strip()
    ts = str(recorded_utc or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")).strip()

    subj_list: list[dict[str, str]] = []
    if subject:
        for item in subject:
            subj_list.append({"path": str(item["path"]), "sha256": str(item["sha256"])})
    if subject_paths:
        root_p = Path(root).resolve() if root is not None else Path.cwd().resolve()
        for sp in subject_paths:
            sp_p = Path(sp)
            if sp_p.is_absolute():
                resolved = sp_p.resolve()
                try:
                    rel_str = resolved.relative_to(root_p).as_posix()
                except ValueError as exc:
                    raise ValueError(f"Subject file {sp_p} is outside root {root_p}") from exc
            else:
                resolved = _resolve_safe_subject_path(str(sp), root_p)
                rel_str = resolved.relative_to(root_p).as_posix()
            if not resolved.is_file():
                raise FileNotFoundError(f"Subject file not found: {resolved}")
            subj_list.append({"path": rel_str, "sha256": _sha256_file(resolved)})

    rec: dict[str, Any] = {
        "schema_version": 1,
        "receipt_id": rid,
        "kind": kind,
        "recorded_utc": ts,
        "producer": {
            "id": str(producer_id or "").strip(),
            "version": str(producer_version or __version__).strip(),
            "transport": str(transport or "").strip(),
        },
    }
    if assertion_type:
        rec["assertion_type"] = str(assertion_type).strip()
    if subj_list:
        rec["subject"] = subj_list
    if source_ref is not None:
        rec["source_ref"] = dict(source_ref)
    if quorum is not None:
        rec["quorum"] = dict(quorum)
    if models is not None:
        rec["models"] = list(models)
        if independence is None:
            rec["independence"] = compute_independence(rec["models"])
    if independence is not None:
        rec["independence"] = dict(independence)
    if traceparent:
        rec["trace"] = {"traceparent": str(traceparent).strip()}
    if extra:
        reserved = {
            "schema_version", "receipt_id", "kind", "recorded_utc", "producer",
            "assertion_type", "subject", "source_ref", "quorum", "models",
            "independence", "trace", "digest_sha256",
        }
        for k, v in extra.items():
            if k in reserved:
                raise ValueError(f"extra may not override reserved receipt/v1 field {k!r}")
            rec[k] = v

    try:
        canon_bytes = canonical_receipt_bytes(rec)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Receipt is not canonically JSON-serializable: {exc}") from exc

    if include_digest:
        rec["digest_sha256"] = hashlib.sha256(canon_bytes).hexdigest()

    errs = validate_receipt_v1(rec)
    if errs:
        raise ValueError(f"Invalid receipt/v1: {'; '.join(errs)}")
    if isinstance(rec.get("models"), list) and rec["models"] and isinstance(rec.get("independence"), dict):
        sp = rec["independence"].get("shared_prefix", True)
        recomp = compute_independence(rec["models"], shared_prefix=bool(sp))
        for k in ("families", "providers", "effective_n"):
            if k in rec["independence"] and rec["independence"][k] != recomp[k]:
                raise ValueError(
                    f"Inconsistent independence.{k}: declared={rec['independence'][k]} != computed={recomp[k]}"
                )

    if out_jsonl is not None:
        out_p = Path(os.path.expanduser(str(out_jsonl)))
        out_p.parent.mkdir(parents=True, exist_ok=True)
        line = (
            json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
        ).encode("utf-8")
        fd = os.open(str(out_p), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "ab") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.write(line)
                fh.flush()
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        try:
            os.chmod(out_p, 0o600)
        except OSError:
            pass
    return rec


def verify_receipt(
    receipt: dict[str, Any],
    *,
    root: str | Path | None = None,
    check_subjects: bool = False,
    require_digest: bool = False,
    expected_kind: str | None = None,
    min_families: int = 0,
) -> dict[str, Any]:
    """Offline fail-closed verifier for any `receipt/v1` provenance envelope.

    Checks schema validity, canonical `digest_sha256` integrity (catching field tampering),
    quorum/independence consistency, and optionally on-disk `subject[].sha256` hashes.
    Returns `{"ok": bool, "issues": list[str], "canonical_sha256": str}`.
    """
    issues = list(validate_receipt_v1(receipt))
    canonical_sha = ""
    if isinstance(receipt, dict):
        try:
            canonical_sha = hashlib.sha256(canonical_receipt_bytes(receipt)).hexdigest()
        except Exception as exc:
            issues.append(f"non_canonical_json:{exc}")

    if expected_kind is not None and isinstance(receipt, dict) and receipt.get("kind") != expected_kind:
        issues.append(f"wrong_kind:expected={expected_kind!r},got={receipt.get('kind')!r}")

    if isinstance(receipt, dict):
        decl_digest = receipt.get("digest_sha256")
        if decl_digest is not None:
            if canonical_sha and decl_digest != canonical_sha:
                issues.append("digest_mismatch:receipt payload was modified after emission")
        elif require_digest:
            issues.append("missing_digest_sha256")

        q = receipt.get("quorum")
        if isinstance(q, dict):
            if q.get("quorum_met") is not True:
                issues.append(f"quorum_not_met:{q.get('status', 'INCONCLUSIVE')}")
        elif receipt.get("kind") == "quorum":
            issues.append("missing_quorum_block")

        models = receipt.get("models")
        if isinstance(models, list) and models:
            decl_ind = receipt.get("independence")
            sp = bool(decl_ind.get("shared_prefix", True)) if isinstance(decl_ind, dict) else True
            recomputed = compute_independence(models, shared_prefix=sp)
            if isinstance(decl_ind, dict):
                for key in ("families", "providers", "effective_n"):
                    if key in decl_ind and decl_ind[key] != recomputed[key]:
                        issues.append(
                            f"independence_mismatch:{key}:declared={decl_ind[key]}!=recomputed={recomputed[key]}"
                        )
            if min_families > 0 and int(recomputed["families"]) < min_families:
                issues.append(f"insufficient_families:{recomputed['families']}<{min_families}")
        elif min_families > 0:
            issues.append("missing_models_for_min_families")

        if check_subjects:
            subj = receipt.get("subject")
            if not isinstance(subj, list) or not subj:
                issues.append("missing_subjects_for_check")
            else:
                root_p = Path(root).resolve() if root is not None else Path.cwd().resolve()
                for idx, item in enumerate(subj):
                    if not isinstance(item, dict):
                        continue
                    spath = str(item.get("path") or "")
                    want = str(item.get("sha256") or "")
                    try:
                        resolved = _resolve_safe_subject_path(spath, root_p)
                    except ValueError as exc:
                        issues.append(f"subject[{idx}]:{exc}")
                        continue
                    if not resolved.is_file():
                        issues.append(f"subject[{idx}]:missing:{spath}")
                        continue
                    got = _sha256_file(resolved)
                    if got != want:
                        issues.append(f"subject[{idx}]:sha256_mismatch:{spath}")

    return {
        "ok": len(issues) == 0,
        "issues": issues,
        "canonical_sha256": canonical_sha,
    }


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
