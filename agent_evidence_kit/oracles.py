"""Default-FAIL deterministic domain oracles (`aek assert`, `aek capture`).

Zero-dependency primitives that eliminate human-as-visual-QA and human-as-SSH-terminal:
- `evaluate_assertions`: safe (no `eval`, rejects NaN/Inf and bool/int coercion)
  numeric/boolean/string assertions on JSON metrics artifacts plus non-empty
  required artifact file checks.
- `capture_command`: argv-tokenized (shell=False, no shell-injection bypass)
  action-boundary guarded command/SSH runner with process-group timeout cleanup
  and redacted `0600` artifact capture under Default-FAIL.
"""

from __future__ import annotations

import datetime as dt
import json
import math
import os
import re
import shlex
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence

from .redact import redact_text

DEFAULT_ORACLE_TIMEOUT_S = 120
_ASSERT_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)\s*(==|!=|>=|<=|>|<)\s*(.+?)\s*$"
)
_SHELL_META_RE = re.compile(r"(?:[;&|`<>]|\$\(|\n|\r)")


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {token!r}")


def _resolve_dot_path(data: Any, dotted: str) -> tuple[bool, Any]:
    cur = data
    for seg in dotted.split("."):
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit() and int(seg) < len(cur):
            cur = cur[int(seg)]
        else:
            return False, None
    return True, cur


def _parse_literal(raw: str) -> Any:
    try:
        val = json.loads(raw, parse_constant=_reject_non_finite)
        if isinstance(val, float) and not math.isfinite(val):
            raise ValueError("non-finite literal")
        return val
    except json.JSONDecodeError:
        return raw.strip().strip('"').strip("'")


def _is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _compare(actual: Any, op: str, expected: Any) -> bool:
    # Reject bool <-> int/float coercion (Python treats True == 1) and non-finite numbers
    if isinstance(actual, float) and not math.isfinite(actual):
        return False
    if isinstance(expected, float) and not math.isfinite(expected):
        return False
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    if op == "==":
        return actual == expected
    if op == "!=":
        return actual != expected
    if _is_finite_number(actual) and _is_finite_number(expected):
        if op == ">=":
            return actual >= expected
        if op == "<=":
            return actual <= expected
        if op == ">":
            return actual > expected
        if op == "<":
            return actual < expected
    return False


def evaluate_assertions(
    metrics_path: str | Path,
    assertions: Sequence[str],
    *,
    require_files: Sequence[str | Path] = (),
    cwd: str | Path = ".",
) -> dict[str, Any]:
    """Evaluate declarative assertions against a JSON metrics file under Default-FAIL.

    Missing files, empty required files, malformed/NaN JSON, missing keys,
    bool/int type mismatches, or zero checks all fail closed (`verdict == "FAIL"`).
    """
    root = Path(cwd).resolve()
    mp = Path(metrics_path)
    if not mp.is_absolute():
        mp = root / mp

    checks: list[dict[str, Any]] = []
    errors: list[str] = []

    if not assertions and not require_files:
        errors.append("no assertions or required files specified (Default-FAIL)")

    metrics_data: Any = None
    if assertions:
        if not mp.is_file():
            errors.append(f"metrics file not found: {mp}")
        else:
            try:
                metrics_data = json.loads(
                    mp.read_text(encoding="utf-8"),
                    parse_constant=_reject_non_finite,
                )
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                errors.append(f"failed to parse metrics JSON {mp}: {exc}")

    for expr in assertions:
        m = _ASSERT_RE.match(str(expr))
        if not m:
            checks.append({"expr": expr, "passed": False, "reason": "invalid assertion syntax"})
            continue
        path_key, op, rhs_raw = m.group(1), m.group(2), m.group(3)
        try:
            expected = _parse_literal(rhs_raw)
        except ValueError as exc:
            checks.append({"expr": expr, "path": path_key, "passed": False, "reason": str(exc)})
            continue
        if metrics_data is None:
            checks.append({"expr": expr, "path": path_key, "passed": False, "reason": "metrics unavailable"})
            continue
        found, actual = _resolve_dot_path(metrics_data, path_key)
        if not found:
            checks.append({"expr": expr, "path": path_key, "passed": False, "reason": "key not found"})
            continue
        ok = _compare(actual, op, expected)
        checks.append({
            "expr": expr,
            "path": path_key,
            "op": op,
            "expected": expected,
            "actual": actual,
            "passed": ok,
        })

    file_checks: list[dict[str, Any]] = []
    for rf in require_files:
        fp = Path(rf)
        if not fp.is_absolute():
            fp = root / fp
        exists = fp.is_file()
        size = fp.stat().st_size if exists else 0
        passed = exists and size > 0
        file_checks.append({
            "path": str(rf),
            "exists": exists,
            "bytes": size,
            "passed": passed,
        })

    all_passed = (
        not errors
        and all(c["passed"] for c in checks)
        and all(f["passed"] for f in file_checks)
    )
    return {
        "verdict": "PASS" if all_passed else "FAIL",
        "metrics_path": str(metrics_path),
        "checks": checks,
        "required_files": file_checks,
        "errors": errors,
        "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    }


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_name = tf.name
            tf.write(text)
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
        tmp_name = None
    finally:
        if tmp_name and os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _is_destructive_argv(argv: list[str]) -> str | None:
    """Token-level destructive command check (resistant to extra spaces / quoting)."""
    if not argv:
        return "empty argv"
    prog = os.path.basename(argv[0]).lower()
    rest = argv[1:]
    rest_low = [a.lower() for a in rest]

    if prog == "rm":
        has_recursive = any(
            a in ("-r", "--recursive") or (a.startswith("-") and not a.startswith("--") and "r" in a[1:])
            for a in rest_low
        )
        if has_recursive:
            for a in rest:
                norm = a.rstrip("/") if a != "/" else "/"
                if a in ("/", "/*", "~", "$HOME") or norm in ("", "/"):
                    return f"destructive recursive rm target: {a!r}"
    if prog.startswith("mkfs"):
        return f"destructive filesystem formatter: {prog!r}"
    if prog == "dd" and any(a.startswith("if=") or a.startswith("of=/dev/") for a in rest_low):
        return "destructive raw disk dd operation"
    if prog == "git" and rest_low:
        sub = rest_low[0]
        if sub == "push" and any(
            a in ("-f", "--force", "--force-with-lease") or a.startswith("+")
            for a in rest_low[1:]
        ):
            return "destructive git force push"
        if sub == "reset" and "--hard" in rest_low[1:]:
            return "destructive git reset --hard"
    return None


def _matches_allow_prefixes(argv: list[str], allow_prefixes: Sequence[str]) -> bool:
    for pref in allow_prefixes:
        if not pref or not str(pref).strip():
            continue
        try:
            p_argv = shlex.split(str(pref).strip())
        except ValueError:
            continue
        if p_argv and len(argv) >= len(p_argv) and argv[: len(p_argv)] == p_argv:
            return True
    return False


def capture_command(
    cmd: str,
    out_path: str | Path,
    *,
    cwd: str | Path = ".",
    timeout_s: int = DEFAULT_ORACLE_TIMEOUT_S,
    allow_prefixes: Sequence[str] = (),
) -> dict[str, Any]:
    """Execute a single command via `shell=False` under token-level action-boundary checks.

    - Rejects shell control/metacharacters (`;`, `&&`, `||`, `|`, backticks, `$(`, redirects).
    - Prevents relative `out_path` from escaping `cwd`.
    - Overwrites `out_path` with a `FAIL` artifact even when blocked (prevents stale PASS reuse).
    - Runs in its own process group (`start_new_session=True`) and kills the full group on timeout.
    """
    cmd_s = str(cmd or "").strip()
    root = Path(cwd).resolve()
    raw_out = Path(out_path)
    out_p = raw_out.resolve() if raw_out.is_absolute() else (root / raw_out).resolve()
    if not raw_out.is_absolute() and not out_p.is_relative_to(root):
        return {
            "verdict": "FAIL",
            "blocked": True,
            "reason": f"out_path escapes cwd root: {out_path!r}",
            "out_path": str(out_path),
            "exit_code": None,
        }

    def _fail_blocked(reason: str) -> dict[str, Any]:
        ts = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        _atomic_write_text(
            out_p,
            f"# aek capture ({ts})\nverdict: FAIL\nblocked: true\nreason: {reason}\n",
        )
        return {
            "verdict": "FAIL",
            "blocked": True,
            "reason": reason,
            "out_path": str(out_p),
            "exit_code": None,
        }

    if not cmd_s:
        return _fail_blocked("empty command")

    if _SHELL_META_RE.search(cmd_s):
        return _fail_blocked("shell metacharacters/operators are disallowed in action-boundary capture")

    try:
        argv = shlex.split(cmd_s)
    except ValueError as exc:
        return _fail_blocked(f"invalid command quoting: {exc}")

    destructive = _is_destructive_argv(argv)
    if destructive:
        return _fail_blocked(f"blocked by action-boundary policy: {destructive}")

    if allow_prefixes and not _matches_allow_prefixes(argv, allow_prefixes):
        return _fail_blocked("command argv does not match any allowed action-boundary prefix")

    t0 = time.monotonic()
    timed_out = False
    exit_code: int | None = None
    stdout_s = ""
    stderr_s = ""
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            argv,
            shell=False,
            cwd=str(root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
            start_new_session=True,
        )
        out_raw, err_raw = proc.communicate(timeout=max(1, int(timeout_s)))
        exit_code = proc.returncode
        stdout_s = redact_text(out_raw or "")
        stderr_s = redact_text(err_raw or "")
    except subprocess.TimeoutExpired:
        timed_out = True
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                out_raw, err_raw = proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                out_raw, err_raw = proc.communicate()
            stdout_s = redact_text(out_raw or "")
            stderr_s = redact_text(err_raw or "")
    except OSError as exc:
        stderr_s = redact_text(f"{type(exc).__name__}: {exc}")
        exit_code = 127

    duration_ms = int((time.monotonic() - t0) * 1000)
    verdict = "PASS" if (not timed_out and exit_code == 0) else "FAIL"
    ts = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    artifact_text = (
        f"# aek capture ({ts})\n"
        f"verdict: {verdict}\n"
        f"exit_code: {exit_code}\n"
        f"timed_out: {timed_out}\n"
        f"duration_ms: {duration_ms}\n"
        f"cmd: {redact_text(cmd_s)}\n"
        f"\n--- STDOUT ---\n{stdout_s}\n"
        f"\n--- STDERR ---\n{stderr_s}\n"
    )
    _atomic_write_text(out_p, artifact_text)

    return {
        "verdict": verdict,
        "blocked": False,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "out_path": str(out_p),
        "stdout_bytes": len(stdout_s.encode("utf-8")),
        "stderr_bytes": len(stderr_s.encode("utf-8")),
        "captured_at": ts,
    }
