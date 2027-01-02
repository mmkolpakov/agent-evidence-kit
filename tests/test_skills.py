"""Contract tests for bundled SKILL.md files in agent-evidence-kit."""

from __future__ import annotations

from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestBundledSkills(unittest.TestCase):
    SKILLS = (
        ("agent-evidence", ("## When NOT to use", "## Commands", "## Anti-Rationalizations", "aek diff-guard")),
        (
            "property-and-oracle-testing",
            ("## When to use", "## When NOT to use", "Tautology", "Vacuity", "## Anti-Rationalizations", "aek record"),
        ),
    )

    def test_skills_follow_concise_contract(self) -> None:
        for name, markers in self.SKILLS:
            skill_p = REPO_ROOT / "skills" / name / "SKILL.md"
            self.assertTrue(skill_p.is_file(), f"Missing {skill_p}")
            text = skill_p.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\n"), name)
            self.assertIn(f"name: {name}", text)
            self.assertIn("description:", text)
            self.assertLess(len(text.splitlines()), 120, f"{name} exceeded concise budget")
            for marker in markers:
                self.assertIn(marker, text, f"{name} missing {marker}")


if __name__ == "__main__":
    unittest.main()
