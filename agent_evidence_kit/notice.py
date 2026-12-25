"""Portable cross-session notice bulletin board (offline JSON store, zero private crypto)."""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Iterator

from .redact import redact_text

NOTICE_SCHEMA_VERSION = 1
def _default_notices_path() -> str:
    explicit = (os.environ.get("AEK_NOTICES_PATH") or os.environ.get("AGENT_NOTICES_FILE") or "").strip()
    if explicit:
        return os.path.expanduser(explicit)
    state_home = os.environ.get("AGENT_STATE_HOME", "").strip()
    if state_home:
        return os.path.expanduser(os.path.join(state_home, "notices.json"))
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg_state:
        return os.path.expanduser(os.path.join(xdg_state, "agent", "notices.json"))
    return os.path.expanduser("~/.local/state/agent/notices.json")


DEFAULT_NOTICES_PATH = _default_notices_path()
VALID_TAGS = ("observation", "release", "decision", "policy", "warning")
VALID_AUTHORITIES = ("agent", "human")
AGENT_ALLOWED_TAGS = frozenset({"observation", "release"})
DEFAULT_TTL_HOURS = 72
_NS_RE = re.compile(r"\A[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){0,3}\Z")
_WS_RE = re.compile(r"\s+")


def _now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _fmt_utc(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(raw: str | None) -> dt.datetime | None:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        parsed = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(dt.timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


@contextlib.contextmanager
def _notices_lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_p = path.parent / f".{path.name}.lock"
    fd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def load_notices(path: str | Path = DEFAULT_NOTICES_PATH) -> dict[str, Any]:
    p = Path(os.path.expanduser(str(path)))
    if not p.is_file():
        return {"schema_version": NOTICE_SCHEMA_VERSION, "updated_utc": _fmt_utc(_now_utc()), "notices": []}
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("notices"), list):
        raise ValueError(f"Corrupt notices store: {p}")
    return data


def _save_unlocked(path: Path, data: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data["schema_version"] = NOTICE_SCHEMA_VERSION
    data["updated_utc"] = _fmt_utc(_now_utc())
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".notices.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return path


def post_notice(
    message: str,
    *,
    path: str | Path = DEFAULT_NOTICES_PATH,
    tag: str = "observation",
    authority: str = "agent",
    namespace: str = "local/default",
    ttl_hours: int = DEFAULT_TTL_HOURS,
    source: str = "",
    ref: str = "",
) -> dict[str, Any]:
    clean_msg = redact_text(_WS_RE.sub(" ", str(message or "").strip()))
    if not clean_msg:
        raise ValueError("Notice message must be non-empty.")
    tag_l = str(tag or "observation").strip().lower()
    if tag_l not in VALID_TAGS:
        raise ValueError(f"Invalid tag {tag!r}; expected one of {', '.join(VALID_TAGS)}")
    auth_l = str(authority or "agent").strip().lower()
    if auth_l not in VALID_AUTHORITIES:
        raise ValueError(f"Invalid authority {authority!r}; expected one of {', '.join(VALID_AUTHORITIES)}")
    if auth_l == "agent" and tag_l not in AGENT_ALLOWED_TAGS:
        raise ValueError(f"authority='agent' may only post tags {sorted(AGENT_ALLOWED_TAGS)} (got {tag_l!r}).")
    ns = str(namespace or "local/default").strip()
    if not _NS_RE.match(ns):
        raise ValueError(f"Invalid namespace {namespace!r}")
    if isinstance(ttl_hours, bool) or not isinstance(ttl_hours, int) or ttl_hours < 1 or ttl_hours > 24 * 365:
        raise ValueError(f"Invalid ttl_hours {ttl_hours!r}; expected int in [1, 8760].")

    now = _now_utc()
    exp = now + dt.timedelta(hours=ttl_hours)
    nid = "n_" + hashlib.sha256(f"{ns}|{tag_l}|{clean_msg}|{_fmt_utc(now)}".encode("utf-8")).hexdigest()[:10]
    rec: dict[str, Any] = {
        "id": nid,
        "tag": tag_l,
        "authority": auth_l,
        "namespace": ns,
        "message": clean_msg,
        "source": redact_text(str(source or "").strip())[:64],
        "ref": redact_text(str(ref or "").strip())[:160],
        "created_utc": _fmt_utc(now),
        "expires_utc": _fmt_utc(exp),
    }
    store_p = Path(os.path.expanduser(str(path))).resolve()
    with _notices_lock(store_p):
        data = load_notices(store_p)
        data["notices"].append(rec)
        _save_unlocked(store_p, data)
    return rec


def list_notices(
    path: str | Path = DEFAULT_NOTICES_PATH,
    *,
    limit: int = 12,
    tag: str | None = None,
    namespace: str | None = None,
    include_expired: bool = False,
) -> list[dict[str, Any]]:
    p = Path(os.path.expanduser(str(path)))
    if not p.is_file():
        return []
    data = load_notices(p)
    now = _now_utc()
    out: list[dict[str, Any]] = []
    for rec in reversed(data.get("notices") or []):
        if not isinstance(rec, dict):
            continue
        if tag and rec.get("tag") != tag.strip().lower():
            continue
        if namespace and rec.get("namespace") != namespace.strip():
            continue
        if not include_expired:
            exp_dt = _parse_utc(rec.get("expires_utc"))
            if exp_dt is not None and exp_dt <= now:
                continue
        out.append(rec)
        if len(out) >= max(1, limit):
            break
    return out


def format_notices_markdown(
    path: str | Path = DEFAULT_NOTICES_PATH,
    *,
    limit: int = 10,
    tag: str | None = None,
    namespace: str | None = None,
) -> str:
    items = list_notices(path, limit=limit, tag=tag, namespace=namespace)
    if not items:
        return ""
    lines: list[str] = []
    for n in items:
        badge = "UNTRUSTED-PEER" if n.get("authority") == "agent" else "human"
        src = f" ({n['source']})" if n.get("source") else ""
        ref = f" — `{n['ref']}`" if n.get("ref") else ""
        ts = str(n.get("created_utc") or "")[:16]
        lines.append(
            f"- `{n['id']}` **[{str(n.get('tag') or '').upper()}]** [{badge}] `[ns:{n.get('namespace')}]`{src} "
            f"{n.get('message')}{ref} _({ts})_"
        )
    return "\n".join(lines) + "\n"
