"""Stateless native hook responder & subagent inheritance brief (`aek hook`, `aek brief`).

Implements the universal 5-event stdin/stdout JSON hook envelope across Claude Code, Codex CLI,
OpenCode, and future harnesses — zero vendor config parsing, zero background daemons.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .audit import check_audits, format_hook_audit_hint
from .guard import evaluate_pretool_guard
from .ledger import (
    format_rollover_index,
    ledger_counts,
    list_invariants,
    load_ledger,
    resolve_default_ledger_path,
)
from .notice import DEFAULT_NOTICES_PATH, list_notices
from .otel import emit_genai_span

DEFAULT_HOOK_MAX_CHARS = 640
DEFAULT_BRIEF_MAX_CHARS = 1800
DEFAULT_MAX_TOOL_OUTPUT_BYTES = 24576


def _estimate_tool_output_bytes(envelope: dict[str, Any]) -> int:
    """Estimate serialized payload size of tool output in a `PostToolUse` hook envelope."""
    total = 0
    for key in ("tool_response", "tool_output", "output", "response", "result"):
        val = envelope.get(key)
        if val is None:
            continue
        if isinstance(val, str):
            total += len(val.encode("utf-8", errors="replace"))
        elif isinstance(val, (dict, list)):
            try:
                total += len(json.dumps(val, ensure_ascii=False).encode("utf-8", errors="replace"))
            except Exception:
                total += len(str(val).encode("utf-8", errors="replace"))
    return total


def build_brief(
    cwd: str | Path = ".",
    *,
    ledger_path: str | Path | None = None,
    audits_path: str | Path | None = None,
    notices_path: str | Path | None = None,
    scope: str | None = None,
    max_chars: int = DEFAULT_BRIEF_MAX_CHARS,
) -> str:
    """Emit a compact, secret-redacted inheritance brief (pins + audits + refuted + grounded facts)."""
    lp = resolve_default_ledger_path(cwd, ledger_path)
    sections: list[str] = []
    if lp.is_file():
        invs = list_invariants(lp, active_only=True, scope=scope)
        if invs:
            lines = ["### Pinned Invariants (NEVER / MUST)"]
            for inv in invs[:10]:
                sc = f" ({inv['scope']})" if inv.get("scope") and inv["scope"] != "global" else ""
                lines.append(f"- [{inv['kind']}:{inv['authority']}]{sc} {inv['rule']}")
            sections.append("\n".join(lines))
        data = load_ledger(lp)
        refuted = [e for e in (data.get("entries") or []) if e.get("status") == "REFUTED"]
        if refuted:
            lines = ["### Refuted (Do Not Re-Propose)"]
            for e in refuted[:6]:
                rsn = f" ({e['reason']})" if e.get("reason") else ""
                lines.append(f"- `{e['id']}` {e['claim']}{rsn}")
            sections.append("\n".join(lines))

    hint = format_hook_audit_hint(cwd, audits_path=audits_path, max_chars=260)
    if hint:
        sections.append(f"### Audit Alerts\n- {hint}")

    if notices_path:
        items = list_notices(notices_path, limit=4)
        if items:
            lines = ["### Active Notices"]
            for n in items:
                lines.append(f"- [{str(n.get('tag') or '').upper()}] {n.get('message')}")
            sections.append("\n".join(lines))

    out = "\n\n".join(sections).strip()
    if len(out) > max_chars:
        out = out[: max(0, max_chars - 3)].rstrip() + "..."
    return out


def build_one_line_context(
    cwd: str | Path = ".",
    *,
    ledger_path: str | Path | None = None,
    audits_path: str | Path | None = None,
    notices_path: str | Path | None = DEFAULT_NOTICES_PATH,
    max_chars: int = DEFAULT_HOOK_MAX_CHARS,
) -> str:
    """Build a bounded 1-line recency context string for `UserPromptSubmit` / `SessionStart`."""
    parts: list[str] = []
    lp = resolve_default_ledger_path(cwd, ledger_path)
    if lp.is_file():
        try:
            invs = list_invariants(lp, active_only=True)
            for inv in invs[:4]:
                parts.append(f"{inv['kind']}:{inv['rule']}")
            cnt = ledger_counts(load_ledger(lp))
            if cnt["proven"] or cnt["tested"] or cnt["refuted"]:
                parts.append(f"ledger(P={cnt['proven']},T={cnt['tested']},R={cnt['refuted']})")
        except Exception:
            pass

    ahint = format_hook_audit_hint(cwd, audits_path=audits_path, max_chars=160)
    if ahint:
        parts.insert(0, ahint)

    if notices_path:
        try:
            n_items = list_notices(notices_path, limit=2)
            for n in n_items:
                parts.append(f"notice[{n.get('tag')}]:{str(n.get('message') or '')[:80]}")
        except Exception:
            pass

    if not parts:
        return ""
    body = " | ".join(parts)
    out = f"[aek] {body}"
    if len(out) > max_chars:
        out = out[: max(0, max_chars - 3)].rstrip() + "..."
    return out


def handle_hook_envelope(
    envelope: dict[str, Any],
    *,
    strict_stop: bool = False,
    ledger_path: str | Path | None = None,
    audits_path: str | Path | None = None,
    notices_path: str | Path | None = DEFAULT_NOTICES_PATH,
    policy_path: str | Path | None = None,
) -> tuple[dict[str, Any], int]:
    """Process a universal hook envelope (`SessionStart|UserPromptSubmit|PreToolUse|PostToolUse|Stop`).

    Returns `(response_json, exit_code)` where `exit_code` is `0` (allow/context) or `2` (block).
    Fails open on `PreToolUse` when no command policy is configured; blocks on `PreToolUse` when an
    active/explicit policy denies or fails to parse, and on `Stop` when `strict_stop=True` and audits fail.
    """
    t0 = time.time_ns()
    event = str(envelope.get("event") or "UserPromptSubmit").strip()
    cwd = str(envelope.get("cwd") or os.getcwd())
    traceparent = str(envelope.get("traceparent") or "")

    resp: dict[str, Any]
    rc = 0

    if event in ("SessionStart", "UserPromptSubmit"):
        text = build_one_line_context(
            cwd,
            ledger_path=ledger_path,
            audits_path=audits_path,
            notices_path=notices_path,
        )
        resp = {"schema": "aek.hook/v1", "event": event, "action": "context" if text else "allow", "text": text}
    elif event == "PreToolUse":
        # Opt-in data-driven command policy guard (`~/.config/agent/command-policy.json`).
        # Fail-open no-op when no policy file is configured.
        res = evaluate_pretool_guard(envelope, policy_path=policy_path)
        if res["decision"] == "deny":
            resp = {
                "schema": "aek.hook/v1",
                "event": event,
                "action": "block",
                "reason_code": res["reason_code"],
                "text": f"[aek:guard:{res['reason_code']}] {res['detail']}",
            }
            rc = 2
        else:
            resp = {"schema": "aek.hook/v1", "event": event, "action": "allow", "text": ""}
    elif event == "PostToolUse":
        hints: list[str] = []
        ahint = format_hook_audit_hint(cwd, audits_path=audits_path, max_chars=160)
        if ahint:
            hints.append(ahint)
        raw_cap = os.environ.get("AEK_MAX_TOOL_OUTPUT_BYTES", "").strip()
        try:
            cap_bytes = int(raw_cap) if raw_cap else DEFAULT_MAX_TOOL_OUTPUT_BYTES
        except ValueError:
            cap_bytes = DEFAULT_MAX_TOOL_OUTPUT_BYTES
        if cap_bytes > 0:
            out_bytes = _estimate_tool_output_bytes(envelope)
            if out_bytes > cap_bytes:
                tname = str(envelope.get("tool_name") or envelope.get("tool") or "tool").strip()
                hints.append(
                    f"[aek:context-guard] {tname} output ~{out_bytes // 1024}KB (> {cap_bytes // 1024}KB) — "
                    "redirect verbose logs to a scratch file and tail to prevent >240K subagent bloat"
                )
        text = " | ".join(hints)
        resp = {"schema": "aek.hook/v1", "event": event, "action": "context" if text else "allow", "text": text}
    elif event == "Stop":
        results = check_audits(root=cwd, audits_path=audits_path, fast_hook=True)
        bad = [
            r for r in results
            if r.get("status") != "FRESH" or r.get("verdict") != "PASS" or not r.get("oracle_verified") or r.get("issues")
        ]
        if strict_stop and bad:
            summary = ", ".join(f"{r['name']}:{r['status']}/{r['verdict']}" for r in bad[:4])
            resp = {
                "schema": "aek.hook/v1",
                "event": event,
                "action": "block",
                "text": f"Blocking Stop: unverified/stale audits ({summary})",
            }
            rc = 2
        else:
            ahint = format_hook_audit_hint(cwd, audits_path=audits_path, max_chars=160)
            resp = {"schema": "aek.hook/v1", "event": event, "action": "context" if ahint else "allow", "text": ahint}
    else:
        resp = {"schema": "aek.hook/v1", "event": event, "action": "allow", "text": ""}

    emit_genai_span(
        operation=f"hook.{event}",
        attributes={"aek.hook.action": resp["action"], "aek.hook.exit_code": rc},
        start_ns=t0,
        end_ns=time.time_ns(),
        traceparent=traceparent,
        status_ok=(rc == 0),
    )
    return resp, rc
