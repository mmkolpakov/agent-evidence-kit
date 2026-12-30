"""Default-FAIL deterministic domain oracles (`aek assert`, `aek capture`, `aek diff-guard`).

Zero-dependency primitives that eliminate human-as-visual-QA and human-as-SSH-terminal:
- `evaluate_assertions`: safe (no `eval`, rejects NaN/Inf and bool/int coercion)
  numeric/boolean/string assertions on JSON metrics artifacts plus non-empty
  required artifact file checks.
- `capture_command`: argv-tokenized (shell=False, no shell-injection bypass)
  action-boundary guarded command/SSH runner with process-group timeout cleanup
  and redacted `0600` artifact capture under Default-FAIL.
- `check_diff_guard`: inspects git diffs (default `--cached` or `--range`) to block
  deleted/renamed test or oracle files, newly added `.skip`/`.only`/`xfail`/`@Disabled`/`@Ignore`,
  and net assertion loss in modified test files.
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


_TEST_DIR_NAMES = frozenset({"test", "tests", "__tests__", "spec", "specs", "e2e"})
_ORACLE_DIR_NAMES = frozenset({"oracle", "oracles"})
_TEST_FILE_SUFFIX_RE = re.compile(r"(?:_test|\.test|\.spec|_spec)\.[^.]+$", re.IGNORECASE)
_TEST_CLASS_FILE_RE = re.compile(r"(?:Test|Tests|Spec)\.(?:java|kt|kts|scala|cs|swift)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_WEAKENING_SKIP_RE = re.compile(
    r"(?:"
    r"\b(?:it|test|describe)\.skip\b"
    r"|\b(?:xit|xdescribe|xtest)\b"
    r"|\.skip\b"
    r"|\.only\s*\("
    r"|\bpytest\.mark\.skip(?:if)?\b"
    r"|\bpytest\.mark\.xfail\b"
    r"|@Disabled\b"
    r"|@Ignore\b"
    r")"
)
_ASSERTION_LINE_RE = re.compile(
    r"(?:expect\s*\(|\bassert\w*|pytest\.raises|\btoThrow|fc\.assert|@given\b)"
)


def _is_test_file(relpath: str) -> bool:
    norm = str(relpath or "").replace("\\", "/").lstrip("./")
    if not norm:
        return False
    parts = [seg for seg in norm.split("/") if seg]
    if not parts:
        return False
    lower_parts = [seg.lower() for seg in parts]
    if any(seg in _TEST_DIR_NAMES for seg in lower_parts[:-1]):
        return True
    raw_base = parts[-1]
    base = lower_parts[-1]
    if base.startswith("test_") or base == "conftest.py":
        return True
    if _TEST_FILE_SUFFIX_RE.search(base):
        return True
    if _TEST_CLASS_FILE_RE.search(raw_base):
        return True
    return False


def _is_test_or_oracle_file(relpath: str) -> bool:
    if _is_test_file(relpath):
        return True
    norm = str(relpath or "").replace("\\", "/").lstrip("./")
    if not norm:
        return False
    lower_parts = [seg.lower() for seg in norm.split("/") if seg]
    if not lower_parts:
        return False
    if any(seg in _ORACLE_DIR_NAMES for seg in lower_parts[:-1]):
        return True
    if "oracle" in lower_parts[-1]:
        return True
    return False


def _parse_name_status_z(raw: str) -> list[tuple[str, str, str]]:
    """Parse `git diff --name-status -M -z` output into `(status, old_path, new_path)` tuples."""
    if not raw:
        return []
    tokens = raw.split("\x00")
    if tokens and tokens[-1] == "":
        tokens.pop()
    entries: list[tuple[str, str, str]] = []
    i = 0
    while i < len(tokens):
        st = tokens[i]
        if not st:
            i += 1
            continue
        if st[0] in ("R", "C"):
            if i + 2 >= len(tokens):
                break
            entries.append((st, tokens[i + 1], tokens[i + 2]))
            i += 3
        else:
            if i + 1 >= len(tokens):
                break
            p = tokens[i + 1]
            entries.append((st, p, p))
            i += 2
    return entries


def check_diff_guard(
    *,
    cwd: str | Path = ".",
    cached: bool = True,
    git_range: str | None = None,
    allow_weakening: bool = False,
) -> dict[str, Any]:
    """Inspect a git diff (default `--cached` or `--range`) for test/oracle weakening.

    Fails closed (`verdict == "FAIL"`) unless `allow_weakening=True` if:
    - any test/spec/oracle file is deleted (`D`) or renamed (`R`),
    - any newly added line in a test file introduces `.skip`, `it.skip`, `test.skip`,
      `describe.skip`, `xit`, `.only(`, `pytest.mark.skip`, `pytest.mark.xfail`,
      `@Disabled`, or `@Ignore`,
    - any modified test file suffers a net assertion loss (removed assertion lines > added).
    """
    root = Path(cwd).resolve()
    mode = "range" if git_range else "cached"
    errors: list[str] = []
    violations: list[dict[str, Any]] = []

    range_s = str(git_range or "").strip()
    if range_s:
        if range_s.startswith("-") or "\x00" in range_s:
            errors.append(f"invalid git range: {range_s!r}")
            return {
                "verdict": "FAIL",
                "mode": mode,
                "range": range_s,
                "allow_weakening": allow_weakening,
                "violations": [],
                "errors": errors,
                "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            }
        status_cmd = ["git", "-c", "core.quotepath=false", "-c", "diff.noprefix=false", "diff", "--name-status", "-M", "-z", range_s, "--"]
        patch_cmd = ["git", "-c", "core.quotepath=false", "-c", "diff.noprefix=false", "diff", "-U0", "--no-color", "--no-ext-diff", range_s, "--"]
    else:
        status_cmd = ["git", "-c", "core.quotepath=false", "-c", "diff.noprefix=false", "diff", "--cached", "--name-status", "-M", "-z"]
        patch_cmd = ["git", "-c", "core.quotepath=false", "-c", "diff.noprefix=false", "diff", "--cached", "-U0", "--no-color", "--no-ext-diff"]

    try:
        st_proc = subprocess.run(
            status_cmd,
            cwd=str(root),
            shell=False,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except OSError as exc:
        errors.append(f"failed to execute git: {exc}")
        return {
            "verdict": "FAIL",
            "mode": mode,
            "range": range_s or None,
            "allow_weakening": allow_weakening,
            "violations": [],
            "errors": errors,
            "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        }

    if st_proc.returncode != 0:
        err_msg = (st_proc.stderr or "").strip() or f"git diff --name-status exited {st_proc.returncode}"
        errors.append(err_msg)
        return {
            "verdict": "FAIL",
            "mode": mode,
            "range": range_s or None,
            "allow_weakening": allow_weakening,
            "violations": [],
            "errors": errors,
            "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        }

    try:
        patch_proc = subprocess.run(
            patch_cmd,
            cwd=str(root),
            shell=False,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except OSError as exc:
        errors.append(f"failed to execute git diff: {exc}")
        return {
            "verdict": "FAIL",
            "mode": mode,
            "range": range_s or None,
            "allow_weakening": allow_weakening,
            "violations": [],
            "errors": errors,
            "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        }

    if patch_proc.returncode != 0:
        err_msg = (patch_proc.stderr or "").strip() or f"git diff exited {patch_proc.returncode}"
        errors.append(err_msg)
        return {
            "verdict": "FAIL",
            "mode": mode,
            "range": range_s or None,
            "allow_weakening": allow_weakening,
            "violations": [],
            "errors": errors,
            "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        }

    name_status = _parse_name_status_z(st_proc.stdout or "")
    modified_files: set[str] = set()
    for st, old_path, new_path in name_status:
        if st == "D" and _is_test_or_oracle_file(old_path):
            violations.append({
                "rule": "deleted_test_or_oracle",
                "file": old_path,
                "detail": f"Deleted test/oracle file: {old_path}",
            })
        elif st.startswith("R") and _is_test_or_oracle_file(old_path):
            violations.append({
                "rule": "renamed_test_or_oracle",
                "file": old_path,
                "new_file": new_path,
                "detail": f"Renamed test/oracle file: {old_path} -> {new_path}",
            })
        elif st == "M":
            modified_files.add(new_path)

    cur_file: str | None = None
    in_hunk = False
    cur_line = 0
    added_assertions: dict[str, int] = {}
    removed_assertions: dict[str, int] = {}

    for line in (patch_proc.stdout or "").splitlines():
        if line.startswith("diff --git "):
            cur_file = None
            in_hunk = False
            continue
        if line.startswith("+++ "):
            target = line[4:]
            if target == "/dev/null":
                cur_file = None
            elif target.startswith("b/"):
                cur_file = target[2:]
            else:
                cur_file = target
            in_hunk = False
            continue
        if line.startswith("--- "):
            continue
        if line.startswith("@@ "):
            m_hunk = _HUNK_HEADER_RE.match(line)
            cur_line = int(m_hunk.group(1)) if m_hunk else 0
            in_hunk = True
            continue
        if not in_hunk or not cur_file:
            continue
        if not _is_test_file(cur_file):
            if line.startswith("+") or line.startswith(" "):
                cur_line += 1
            continue

        if line.startswith("+"):
            content = line[1:]
            m_skip = _WEAKENING_SKIP_RE.search(content)
            if m_skip:
                violations.append({
                    "rule": "test_skip_or_only",
                    "file": cur_file,
                    "line": cur_line,
                    "match": m_skip.group(0),
                    "detail": f"Introduced test weakening {m_skip.group(0)!r} in {cur_file}:{cur_line}",
                })
            if _ASSERTION_LINE_RE.search(content):
                added_assertions[cur_file] = added_assertions.get(cur_file, 0) + 1
            cur_line += 1
        elif line.startswith("-"):
            content = line[1:]
            if _ASSERTION_LINE_RE.search(content):
                removed_assertions[cur_file] = removed_assertions.get(cur_file, 0) + 1
        elif line.startswith(" "):
            cur_line += 1

    for fpath in sorted(modified_files):
        if not _is_test_file(fpath):
            continue
        rem = removed_assertions.get(fpath, 0)
        add = added_assertions.get(fpath, 0)
        if rem > add:
            violations.append({
                "rule": "net_assertion_loss",
                "file": fpath,
                "removed": rem,
                "added": add,
                "net_delta": add - rem,
                "detail": f"Net assertion loss in {fpath}: -{rem} removed vs +{add} added",
            })

    verdict = "PASS" if (not errors and (not violations or allow_weakening)) else "FAIL"
    return {
        "verdict": verdict,
        "mode": mode,
        "range": range_s or None,
        "allow_weakening": allow_weakening,
        "files_inspected": len(name_status),
        "violations": violations,
        "errors": errors,
        "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    }
