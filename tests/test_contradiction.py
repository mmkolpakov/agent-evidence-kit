"""Tests for aek contradiction register (unittest, no pytest dependency)."""
from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
import tempfile
import unittest
from pathlib import Path

from agent_evidence_kit.cli import main as cli_main
from agent_evidence_kit.contradiction import (
    DEFAULT_CONTRADICTIONS_REL,
    add_contradiction,
    format_contradictions_summary,
    list_contradictions,
    resolve_contradiction,
    resolve_contradictions_path,
)


def _make_root() -> tuple[Path, tempfile.TemporaryDirectory]:  # type: ignore[type-arg]
    td = tempfile.TemporaryDirectory()
    root = Path(td.name)
    (root / ".ai").mkdir(parents=True, exist_ok=True)
    return root, td


class TestAddAndList(unittest.TestCase):

    def test_add_and_list(self):
        root, td = _make_root()
        with td:
            rec = add_contradiction(
                "the cache is warm",
                "the cache is cold",
                source_a="oracle:cache",
                source_b="human:ops",
                note="observed after restart",
                evidence="log.txt:12",
                root=root,
            )
            self.assertTrue(rec["id"].startswith("c_"))
            self.assertEqual(len(rec["id"]), 10)
            self.assertEqual(rec["event"], "open")
            self.assertEqual(rec["status"], "open")
            self.assertEqual(rec["claim_a"], "the cache is warm")
            self.assertEqual(rec["claim_b"], "the cache is cold")
            self.assertEqual(rec["source_a"], "oracle:cache")
            self.assertEqual(rec["source_b"], "human:ops")
            self.assertEqual(rec["note"], "observed after restart")
            self.assertEqual(rec["evidence"], "log.txt:12")
            records = list_contradictions(root=root)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["id"], rec["id"])

    def test_default_store_path_and_jsonl_event(self):
        root, td = _make_root()
        with td:
            rec = add_contradiction("A", "B", root=root)
            store = resolve_contradictions_path(root=root)
            self.assertEqual(store, (root / DEFAULT_CONTRADICTIONS_REL).resolve())
            lines = [ln for ln in store.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1)
            event = json.loads(lines[0])
            self.assertEqual(event["id"], rec["id"])
            self.assertEqual(event["event"], "open")
            self.assertEqual(event["status"], "open")

    def test_custom_store_path(self):
        root, td = _make_root()
        with td:
            custom = root / "custom.jsonl"
            add_contradiction("A", "B", root=root, store_path=custom)
            self.assertEqual(resolve_contradictions_path(root=root, path=custom), custom.resolve())
            self.assertEqual(len(list_contradictions(root=root, store_path=custom)), 1)
            self.assertEqual(list_contradictions(root=root), [])


class TestResolve(unittest.TestCase):

    def test_resolve_appends_and_merges(self):
        root, td = _make_root()
        with td:
            rec = add_contradiction("A", "B", root=root)
            resolved = resolve_contradiction(rec["id"], "A wins", evidence="proof.txt", root=root)
            self.assertEqual(resolved["status"], "resolved")
            self.assertEqual(resolved["resolution"], "A wins")
            self.assertEqual(resolved["resolved_at"] is not None, True)
            records = list_contradictions(root=root)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["status"], "resolved")
            self.assertEqual(records[0]["resolution"], "A wins")
            # Append-only: open event still first, resolve event second.
            store = resolve_contradictions_path(root=root)
            events = [json.loads(ln) for ln in store.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual([e["event"] for e in events], ["open", "resolve"])
            self.assertEqual(events[1]["id"], rec["id"])
            self.assertEqual(events[1]["resolution"], "A wins")

    def test_resolve_unknown_raises(self):
        root, td = _make_root()
        with td:
            add_contradiction("A", "B", root=root)
            with self.assertRaises(ValueError):
                resolve_contradiction("c_deadbeef", "nope", root=root)

    def test_resolve_twice_raises(self):
        root, td = _make_root()
        with td:
            rec = add_contradiction("A", "B", root=root)
            resolve_contradiction(rec["id"], "done", root=root)
            with self.assertRaises(ValueError):
                resolve_contradiction(rec["id"], "again", root=root)


class TestListFiltering(unittest.TestCase):

    def test_status_filter_and_order(self):
        root, td = _make_root()
        with td:
            t0 = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
            r1 = add_contradiction("open-late", "x", root=root, _now=t0 + dt.timedelta(hours=2))
            r2 = add_contradiction("resolved-first", "y", root=root, _now=t0)
            add_contradiction("open-early", "z", root=root, _now=t0 + dt.timedelta(hours=1))
            resolve_contradiction(r2["id"], "settled", root=root)

            all_recs = list_contradictions(root=root)
            self.assertEqual(len(all_recs), 3)
            # Open first (by created_at), resolved last.
            self.assertEqual(
                [r["claim_a"] for r in all_recs],
                ["open-early", "open-late", "resolved-first"],
            )
            open_recs = list_contradictions(root=root, status="open")
            self.assertEqual(len(open_recs), 2)
            self.assertTrue(all(r["status"] == "open" for r in open_recs))
            resolved_recs = list_contradictions(root=root, status="resolved")
            self.assertEqual([r["id"] for r in resolved_recs], [r2["id"]])
            self.assertNotEqual(r1["id"], r2["id"])

    def test_missing_and_empty_file(self):
        root, td = _make_root()
        with td:
            self.assertEqual(list_contradictions(root=root), [])
            store = resolve_contradictions_path(root=root)
            store.write_text("", encoding="utf-8")
            self.assertEqual(list_contradictions(root=root), [])
            store.write_text("\n\n", encoding="utf-8")
            self.assertEqual(list_contradictions(root=root), [])
            store.write_text("not json\n" + json.dumps({
                "id": "c_00000001", "event": "open", "claim_a": "A", "claim_b": "B",
                "created_at": "2026-01-01T00:00:00+00:00", "status": "open",
            }) + "\n", encoding="utf-8")
            recs = list_contradictions(root=root)
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["id"], "c_00000001")


class TestFormat(unittest.TestCase):

    def test_line_format(self):
        records = [{
            "id": "c_12345678", "event": "open", "status": "open",
            "claim_a": "cache is warm", "claim_b": "cache is cold",
            "created_at": "2026-01-01T00:00:00+00:00",
        }]
        s = format_contradictions_summary(records)
        self.assertEqual(s, "[CONTRADICTION open] cache is warm ⇄ cache is cold  (c_12345678)")

    def test_empty(self):
        self.assertEqual(format_contradictions_summary([]), "")


class TestCli(unittest.TestCase):

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_add_list_resolve(self):
        root, td = _make_root()
        with td:
            code, out, _ = self._run([
                "contradiction", "add", "--a", "cache is warm", "--b", "cache is cold",
                "--source-a", "oracle", "--note", "n1", "--root", str(root), "--json",
            ])
            self.assertEqual(code, 0)
            rec = json.loads(out)
            self.assertEqual(rec["status"], "open")

            code, out, _ = self._run(["contradiction", "list", "--root", str(root), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(len(json.loads(out)), 1)

            code, out, _ = self._run([
                "contradiction", "resolve", rec["id"], "--by", "cache is cold",
                "--evidence", "e.txt", "--root", str(root), "--json",
            ])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["status"], "resolved")

            code, out, _ = self._run(["contradiction", "list", "--status", "open", "--root", str(root), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out), [])

            code, out, _ = self._run(["contradiction", "list", "--status", "resolved", "--root", str(root), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(len(json.loads(out)), 1)

    def test_cli_resolve_unknown_returns_nonzero(self):
        root, td = _make_root()
        with td:
            code, _out, err = self._run([
                "contradiction", "resolve", "c_deadbeef", "--by", "nope", "--root", str(root),
            ])
            self.assertEqual(code, 1)
            self.assertIn("Error", err)

    def test_cli_add_with_custom_file(self):
        root, td = _make_root()
        with td:
            custom = root / "alt.jsonl"
            code, out, _ = self._run([
                "contradiction", "add", "--a", "A", "--b", "B",
                "--file", str(custom), "--root", str(root), "--json",
            ])
            self.assertEqual(code, 0)
            self.assertTrue(custom.exists())
            self.assertEqual(len(list_contradictions(root=root)), 0)

    def test_verify_shows_open_contradictions_only(self):
        root, td = _make_root()
        with td:
            rec = add_contradiction("cache is warm", "cache is cold", root=root)
            other = add_contradiction("A", "B", root=root)
            resolve_contradiction(other["id"], "resolved", root=root)
            code, out, _ = self._run(["verify", "--root", str(root)])
            self.assertEqual(code, 0)
            expected = f"[CONTRADICTION open] cache is warm ⇄ cache is cold  ({rec['id']})"
            self.assertIn(expected, out)
            self.assertNotIn(other["id"], out)

    def test_verify_json_includes_contradictions(self):
        root, td = _make_root()
        with td:
            add_contradiction("A", "B", root=root)
            code, out, _ = self._run(["verify", "--root", str(root), "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(len(payload["contradictions"]), 1)
            self.assertEqual(payload["contradictions"][0]["claim_a"], "A")

    def test_verify_no_contradictions_no_line(self):
        root, td = _make_root()
        with td:
            code, out, _ = self._run(["verify", "--root", str(root)])
            self.assertEqual(code, 0)
            self.assertNotIn("CONTRADICTION", out)


if __name__ == "__main__":
    unittest.main()
