"""Tests for aek defer subcommand (unittest, no pytest dependency)."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agent_evidence_kit.defer import (
    _parse_verify_after,
    add_deferred,
    format_deferred_summary,
    list_deferred,
    resolve_deferred_path,
    run_due,
)


def _make_root() -> tuple[Path, tempfile.TemporaryDirectory]:  # type: ignore[type-arg]
    td = tempfile.TemporaryDirectory()
    root = Path(td.name)
    (root / ".ai").mkdir(parents=True, exist_ok=True)
    return root, td


def _set_verify_after_past(root: Path, label: str) -> None:
    store_p = resolve_deferred_path(root)
    data = json.loads(store_p.read_text())
    for rec in data["records"]:
        if rec.get("label") == label:
            rec["verify_after"] = "2000-01-01T00:00:00+00:00"
    store_p.write_text(json.dumps(data))


class TestParseVerifyAfter(unittest.TestCase):

    def test_offset_days(self):
        before = datetime.now(timezone.utc)
        dt = _parse_verify_after("7d")
        self.assertGreater(dt, before + timedelta(days=6, hours=23))
        self.assertLessEqual(dt, before + timedelta(days=7, seconds=5))

    def test_offset_hours(self):
        before = datetime.now(timezone.utc)
        dt = _parse_verify_after("2h")
        self.assertGreater(dt, before + timedelta(hours=1, minutes=59))
        self.assertLessEqual(dt, before + timedelta(hours=2, seconds=5))

    def test_offset_minutes(self):
        before = datetime.now(timezone.utc)
        dt = _parse_verify_after("30m")
        self.assertGreater(dt, before + timedelta(minutes=29))
        self.assertLessEqual(dt, before + timedelta(minutes=30, seconds=5))

    def test_iso_date(self):
        dt = _parse_verify_after("2027-01-07")
        self.assertEqual(dt.year, 2027)
        self.assertEqual(dt.month, 1)
        self.assertEqual(dt.day, 7)
        self.assertIsNotNone(dt.tzinfo)

    def test_iso_datetime(self):
        dt = _parse_verify_after("2027-03-15T12:00:00")
        self.assertEqual(dt.hour, 12)
        self.assertIsNotNone(dt.tzinfo)

    def test_invalid_raises(self):
        with self.assertRaises(ValueError):
            _parse_verify_after("tomorrow")


class TestAddAndList(unittest.TestCase):

    def test_add_and_list(self):
        root, td = _make_root()
        with td:
            rec = add_deferred("dropcache-oom-test", "7d", "exit 0", note="test note", root=root)
            self.assertTrue(rec["id"].startswith("d_"))
            self.assertEqual(rec["status"], "pending")
            records = list_deferred(root=root)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["label"], "dropcache-oom-test")

    def test_duplicate_pending_raises(self):
        root, td = _make_root()
        with td:
            add_deferred("my-check", "7d", "exit 0", root=root)
            with self.assertRaises(ValueError):
                add_deferred("my-check", "7d", "exit 0", root=root)

    def test_duplicate_after_pass_allowed(self):
        root, td = _make_root()
        with td:
            add_deferred("my-check", "1m", "exit 0", root=root)
            store_p = resolve_deferred_path(root)
            data = json.loads(store_p.read_text())
            data["records"][0]["status"] = "pass"
            store_p.write_text(json.dumps(data))
            # Should not raise
            add_deferred("my-check", "7d", "exit 0", root=root)
            records = list_deferred(root=root)
            self.assertEqual(len(records), 2)


class TestRunDue(unittest.TestCase):

    def test_run_due_pass(self):
        root, td = _make_root()
        with td:
            add_deferred("past-check", "1m", "exit 0", root=root)
            _set_verify_after_past(root, "past-check")
            updated = run_due(root=root)
            self.assertEqual(len(updated), 1)
            self.assertEqual(updated[0]["status"], "pass")
            self.assertEqual(updated[0]["exit_code"], 0)

    def test_run_due_fail(self):
        root, td = _make_root()
        with td:
            add_deferred("fail-check", "1m", "exit 1", root=root)
            _set_verify_after_past(root, "fail-check")
            updated = run_due(root=root)
            self.assertEqual(updated[0]["status"], "fail")
            self.assertEqual(updated[0]["exit_code"], 1)

    def test_run_due_not_yet(self):
        root, td = _make_root()
        with td:
            add_deferred("future-check", "7d", "exit 0", root=root)
            updated = run_due(root=root)
            self.assertEqual(updated, [])

    def test_run_due_dry_run(self):
        root, td = _make_root()
        with td:
            add_deferred("dry-check", "1m", "exit 0", root=root)
            _set_verify_after_past(root, "dry-check")
            updated = run_due(root=root, dry_run=True)
            self.assertEqual(len(updated), 1)
            self.assertTrue(updated[0].get("dry_run"))
            # Status must NOT have been updated on disk
            store_p = resolve_deferred_path(root)
            persisted = json.loads(store_p.read_text())
            self.assertEqual(persisted["records"][0]["status"], "pending")

    def test_run_due_uses_root_and_redacts_stderr(self):
        root, td = _make_root()
        with td:
            add_deferred(
                "root-check",
                "1m",
                "pwd > cwd.txt; printf 'sk-1234567890123456\\n' >&2",
                root=root,
            )
            _set_verify_after_past(root, "root-check")
            updated = run_due(root=root)
            self.assertEqual(updated[0]["status"], "pass")
            self.assertTrue((root / "cwd.txt").is_file())
            self.assertNotIn("sk-1234567890123456", updated[0].get("stderr", ""))
            self.assertIn("[REDACTED_SK]", updated[0].get("stderr", ""))

    def test_run_due_fails_when_declared_inputs_changed(self):
        root, td = _make_root()
        with td:
            input_p = root / "input.txt"
            input_p.write_text("before\n", encoding="utf-8")
            add_deferred("input-check", "1m", "touch oracle-ran", inputs=["input.txt"], root=root)
            input_p.write_text("after\n", encoding="utf-8")
            _set_verify_after_past(root, "input-check")
            updated = run_due(root=root)
            self.assertEqual(updated[0]["status"], "fail")
            self.assertEqual(updated[0]["exit_code"], -3)
            self.assertFalse((root / "oracle-ran").exists())


class TestFormatSummary(unittest.TestCase):

    def test_pending(self):
        records = [{"id": "d_abc", "label": "my-check", "note": "some note",
                    "status": "pending", "verify_after": "2027-01-07T00:00:00+00:00"}]
        s = format_deferred_summary(records)
        self.assertIn("[DEFERRED until 2027-01-07]", s)
        self.assertIn("my-check", s)
        self.assertIn("some note", s)

    def test_pass(self):
        records = [{"id": "d_xyz", "label": "done", "note": "",
                    "status": "pass", "verify_after": "2026-12-31T00:00:00+00:00"}]
        s = format_deferred_summary(records)
        self.assertIn("PASS", s)

    def test_empty(self):
        self.assertEqual(format_deferred_summary([]), "")


if __name__ == "__main__":
    unittest.main()
