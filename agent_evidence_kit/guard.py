"""ADVISORY opt-in PreToolUse command policy linter (`aek guard`, `aek hook --event PreToolUse`).

Evaluates shell commands before execution against a user-authored JSON policy file
(`~/.config/agent/command-policy.json` or `$AEK_COMMAND_POLICY`):
  - No policy file or `enabled: false` -> fail-open no-op (`allow`, exit 0).
  - Never executes shell code, makes no network calls, and never echoes secret values.
  - SECURITY BOUNDARY WARNING: This is strictly an advisory pre-execution linter for
    developer workstations — NOT an OS sandbox or security isolation boundary. For server
    or untrusted code/solver execution, enforce OS-level isolation (containers, read-only
    rootfs, non-root UID, seccomp/AppArmor, cgroups, and egress-deny networking).
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def resolve_default_policy_path(explicit: str | Path | None = None) -> Path:
    if explicit:
        return Path(os.path.expanduser(str(explicit)))
    env_p = os.environ.get("AEK_COMMAND_POLICY", "").strip()
    if env_p:
        return Path(os.path.expanduser(env_p))
    cfg_home = os.environ.get("AGENT_CONFIG_HOME", "").strip()
    if cfg_home:
        return Path(os.path.expanduser(cfg_home)) / "command-policy.json"
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(os.path.expanduser(xdg_cfg)) if xdg_cfg else Path(os.path.expanduser("~/.config"))
    return base / "agent" / "command-policy.json"


def load_command_policy(policy_path: str | Path | None = None) -> tuple[dict[str, Any] | None, str | None]:
    """Load command policy JSON if present. Returns `(policy_dict | None, error | None)`."""
    p = resolve_default_policy_path(policy_path)
    if not p.is_file():
        if policy_path is not None:
            return None, f"Policy file not found: {p}"
        return None, None
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"Invalid policy JSON ({p}): {exc}"
    if not isinstance(raw, dict):
        return None, f"Policy file must contain a JSON object: {p}"
    return raw, None


def extract_command_from_envelope(envelope: dict[str, Any]) -> str:
    """Extract a shell command string from common harness PreToolUse hook envelopes."""
    for key in ("command", "cmd", "CommandLine"):
        val = envelope.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for container in ("tool_input", "input", "arguments", "args"):
        sub = envelope.get(container)
        if isinstance(sub, dict):
            for key in ("command", "cmd", "CommandLine", "script"):
                val = sub.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    return ""


def _tokenize_safe(command: str) -> list[str]:
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return command.split()


def _match_glob(candidate: str, pattern: str) -> bool:
    norm = candidate.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    pat = pattern.replace("\\", "/")
    if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(candidate, pat):
        return True
    if pat.startswith("**/"):
        tail = pat[3:]
        if (
            fnmatch.fnmatch(norm, tail)
            or fnmatch.fnmatch(norm, "*/" + tail)
            or fnmatch.fnmatch(os.path.basename(norm), tail)
        ):
            return True
    return False


_CMD_SEPARATORS = frozenset({"&&", "||", ";", "|", "&", "(", ")", "\n"})
_CMD_WRAPPERS = frozenset({"env", "nohup", "nice", "time", "command", "exec", "sudo"})


def evaluate_command(
    command: str,
    policy: dict[str, Any] | None,
    *,
    cwd: str | Path | None = None,
) -> dict[str, str]:
    """Evaluate `command` against `policy` without executing it or echoing secret values."""
    if not policy or not policy.get("enabled", True):
        return {"decision": "allow", "reason_code": "no_policy", "detail": ""}
    cmd = (command or "").strip()
    if not cmd:
        return {"decision": "allow", "reason_code": "empty_command", "detail": ""}

    # 1) Blocked regex/literal patterns (e.g. curl|sh, wget|bash) — never echoes pattern/secret text
    for idx, raw_pat in enumerate(policy.get("blocked_patterns") or []):
        pat = str(raw_pat or "").strip()
        if not pat:
            continue
        try:
            if re.search(pat, cmd, re.IGNORECASE):
                return {
                    "decision": "deny",
                    "reason_code": "blocked_pattern",
                    "detail": f"Command matched blocked policy rule blocked_patterns[{idx}]",
                }
        except re.error:
            if pat.lower() in cmd.lower():
                return {
                    "decision": "deny",
                    "reason_code": "blocked_pattern",
                    "detail": f"Command matched blocked literal rule blocked_patterns[{idx}]",
                }

    # 2) External URL host allowlist (when explicitly configured)
    raw_hosts = policy.get("approved_url_hosts")
    if isinstance(raw_hosts, list) and raw_hosts:
        allowed = {str(h).strip().lower() for h in raw_hosts if str(h).strip()}
        for m in _URL_RE.finditer(cmd):
            url = m.group(0).rstrip(".,;)]}")
            host = (urlparse(url).hostname or "").strip().lower()
            if not host or host in _LOOPBACK_HOSTS:
                continue
            ok = any(
                host == a or (a.startswith("*.") and host.endswith(a[1:]))
                for a in allowed
            )
            if not ok:
                return {
                    "decision": "deny",
                    "reason_code": "unapproved_url_host",
                    "detail": f"External URL host '{host}' is not in approved_url_hosts",
                }

    tokens = _tokenize_safe(cmd)

    # 3) Sensitive path globs in command tokens (never echoes full command/secret values)
    raw_globs = policy.get("sensitive_path_globs")
    if isinstance(raw_globs, list) and raw_globs:
        globs = [str(g).strip() for g in raw_globs if str(g).strip()]
        # Scan both shlex tokens and path-like substrings inside inline scripts
        path_candidates: list[str] = []
        for tok in tokens:
            if "/" in tok or "." in tok:
                path_candidates.append(tok.strip("'\"=,;:()[]{}"))
        for m in re.finditer(r"[~./A-Za-z0-9_-]+/[A-Za-z0-9_./*-]+", cmd):
            path_candidates.append(m.group(0))
        for cand in path_candidates:
            if not cand or cand.startswith(("http://", "https://")):
                continue
            exp = os.path.expanduser(cand) if cand.startswith("~") else cand
            for g in globs:
                if _match_glob(cand, g) or _match_glob(exp, g):
                    return {
                        "decision": "deny",
                        "reason_code": "sensitive_path_ref",
                        "detail": f"Command references sensitive path matching '{g}'",
                    }

    # 4) Approved executable roots (tracks `cd`, shell separators `;`/`&&`/`||`/`|`, and common wrappers)
    raw_roots = policy.get("approved_exec_roots")
    if isinstance(raw_roots, list) and raw_roots:
        roots = [os.path.abspath(os.path.expanduser(str(r).strip())).rstrip("/") for r in raw_roots if str(r).strip()]
        cur_cwd = os.path.abspath(os.path.expanduser(str(cwd))) if cwd else os.getcwd()
        segments: list[list[str]] = []
        cur_seg: list[str] = []
        for tok in tokens:
            if tok in _CMD_SEPARATORS:
                if cur_seg:
                    segments.append(cur_seg)
                    cur_seg = []
                continue
            cur_seg.append(tok)
        if cur_seg:
            segments.append(cur_seg)

        for seg in segments:
            i = 0
            while i < len(seg):
                tok = seg[i]
                if "=" in tok and not tok.startswith(("/", ".", "~")):
                    i += 1
                    continue
                if tok in _CMD_WRAPPERS:
                    i += 1
                    # Skip wrapper flags (e.g. `env -i`, `sudo -E`) and wrapper env vars
                    while i < len(seg) and (
                        seg[i].startswith("-")
                        or ("=" in seg[i] and not seg[i].startswith(("/", ".", "~")))
                    ):
                        i += 1
                    continue
                break
            if i >= len(seg):
                continue
            exe = seg[i]
            if exe == "cd" and i + 1 < len(seg):
                target_dir = os.path.expanduser(seg[i + 1])
                cur_cwd = os.path.abspath(target_dir if os.path.isabs(target_dir) else os.path.join(cur_cwd, target_dir))
                continue
            if not (exe.startswith("/") or exe.startswith("~") or exe.startswith("./") or exe.startswith("../")):
                continue
            exp_exe = os.path.expanduser(exe)
            resolved = os.path.abspath(exp_exe if os.path.isabs(exp_exe) else os.path.join(cur_cwd, exp_exe))
            if not any(resolved == rt or resolved.startswith(rt + "/") for rt in roots):
                return {
                    "decision": "deny",
                    "reason_code": "unapproved_exec_root",
                    "detail": f"Executable path '{os.path.dirname(resolved)}' is outside approved_exec_roots",
                }

    return {"decision": "allow", "reason_code": "allowed", "detail": ""}


def evaluate_pretool_guard(
    envelope: dict[str, Any],
    *,
    policy_path: str | Path | None = None,
) -> dict[str, str]:
    policy, err = load_command_policy(policy_path)
    if err:
        return {"decision": "deny", "reason_code": "invalid_policy", "detail": err}
    if not policy:
        return {"decision": "allow", "reason_code": "no_policy", "detail": ""}
    cmd = extract_command_from_envelope(envelope)
    return evaluate_command(cmd, policy, cwd=envelope.get("cwd"))
