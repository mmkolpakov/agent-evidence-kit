"""Comprehensive offline, golden-corpus, and DAG import-boundary tests for agent-evidence-kit."""

from __future__ import annotations

import ast
import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent_evidence_kit.audit import (
    _compute_receipt_id,
    check_audits,
    prune_legacy_audits,
    record_audit,
)
from agent_evidence_kit.cli import main as cli_main
from agent_evidence_kit.hooks import build_brief, handle_hook_envelope
from agent_evidence_kit.ledger import add_entry, add_invariant
from agent_evidence_kit.notice import post_notice
from agent_evidence_kit.receipts import (
    build_in_toto_statement,
    build_sarif_report,
    compute_independence,
    verify_quorum_receipt,
)
from agent_evidence_kit.schema import validate_file, validate_receipt_v1

FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"


class TestAgentEvidenceKit(unittest.TestCase):
    def test_import_boundary_dag_zero_sibling_imports(self) -> None:
        """CI DAG invariant: agent_evidence_kit must NEVER import bifrost* or agent_session_kit*."""
        pkg_dir = REPO_ROOT / "agent_evidence_kit"
        forbidden_prefixes = ("bifrost", "agent_session_kit", "openai", "anthropic")
        for py in sorted(pkg_dir.glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for bad in forbidden_prefixes:
                            self.assertFalse(
                                alias.name.startswith(bad),
                                f"Forbidden DAG import {alias.name!r} in {py.name}",
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    for bad in forbidden_prefixes:
                        self.assertFalse(
                            node.module.startswith(bad),
                            f"Forbidden DAG import-from {node.module!r} in {py.name}",
                        )

    def test_golden_receipts_and_independence_effective_n(self) -> None:
        golden = FIXTURES_DIR / "golden_receipts_v1.jsonl"
        # First line is canonical v1 schema
        first = json.loads(golden.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(validate_receipt_v1(first), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rdir = root / ".agent" / "receipts"
            rdir.mkdir(parents=True)
            (rdir / "quorum.jsonl").write_text(golden.read_text(encoding="utf-8"), encoding="utf-8")

            ok1, det1, rec1 = verify_quorum_receipt("q_1111aaaa2222", root=root, min_families=2)
            self.assertTrue(ok1, det1)
            self.assertEqual(rec1["independence"]["families"], 3)

            # Legacy flat record upgrades cleanly
            ok2, det2, _ = verify_quorum_receipt("q_2222bbbb3333", root=root)
            self.assertTrue(ok2, det2)

            # Untrusted inproc transport fails closed
            ok3, det3, _ = verify_quorum_receipt("q_3333cccc4444", root=root)
            self.assertFalse(ok3)
            self.assertIn("untrusted_transport:inproc", det3)

            # quorum_met=false fails closed
            ok4, det4, _ = verify_quorum_receipt("q_4444dddd5555", root=root)
            self.assertFalse(ok4)
            self.assertIn("quorum_not_met", det4)

        # Independence math: 3 identical families < 3 distinct families!
        same_fam = compute_independence([
            {"model": "p1/gpt-a", "provider": "p1", "family": "openai", "ok": True},
            {"model": "p2/gpt-b", "provider": "p2", "family": "openai", "ok": True},
            {"model": "p3/gpt-c", "provider": "p3", "family": "openai", "ok": True},
        ])
        diff_fam = compute_independence([
            {"model": "p1/gpt", "provider": "p1", "family": "openai", "ok": True},
            {"model": "p2/qwen", "provider": "p2", "family": "qwen", "ok": True},
            {"model": "p3/claude", "provider": "p3", "family": "anthropic", "ok": True},
        ])
        self.assertEqual(same_fam["families"], 1)
        self.assertEqual(diff_fam["families"], 3)
        self.assertLess(same_fam["effective_n"], diff_fam["effective_n"])

    def test_golden_corpus_parity_prune_legacy_and_sarif_intoto_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('hi')\n", encoding="utf-8")
            (root / "mirror.json").write_text('{"pr": 7}\n', encoding="utf-8")
            rdir = root / ".agent" / "receipts"
            rdir.mkdir(parents=True)
            (rdir / "quorum.jsonl").write_text(
                (FIXTURES_DIR / "golden_receipts_v1.jsonl").read_text(encoding="utf-8"),
                encoding="utf-8",
            )

            # 1) Valid T3 code audit bound to golden receipt q_1111aaaa2222
            rec_ok = record_audit(
                "code-t3",
                ["app.py"],
                root=root,
                tier=3,
                audit_class="code",
                verdict="PASS",
                oracle_cmd=f"{sys.executable} -c \"print('ok')\"",
                run_oracle=True,
                coverage=["unit", "disprover"],
                council_receipt="q_1111aaaa2222",
            )
            self.assertEqual(rec_ok["verdict"], "PASS")

            # 2) Inject legacy pre-v1.11 receipt + stale-cache receipt
            h_app = hashlib.sha256((root / "app.py").read_bytes()).hexdigest()
            leg_rid = _compute_receipt_id(
                name="legacy-night",
                tier=3,
                verdict="PASS",
                inputs=["app.py"],
                excludes=[],
                file_hashes={"app.py": h_app},
                coverage=[],
                oracle_digest="",
                oracle_exit=0,
                audit_class="code",
            )
            af = root / ".ai" / "audits.json"
            store = json.loads(af.read_text(encoding="utf-8"))
            store["audits"]["legacy-night"] = {
                "receipt_id": leg_rid,
                "name": "legacy-night",
                "tier": 3,
                "verdict": "PASS",
                "inputs": ["app.py"],
                "files": {"app.py": h_app},
                "recorded_utc": "2026-12-24T22:00:00Z",
                "oracle": {"cmd": "pytest", "exit_code": 0, "executed": False},
            }
            af.write_text(json.dumps(store), encoding="utf-8")

            old_ts = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
            record_audit(
                "mirror-ops",
                ["mirror.json"],
                root=root,
                tier=2,
                audit_class="ops",
                verdict="PASS",
                oracle_cmd=f"{sys.executable} -c \"print('ok')\"",
                run_oracle=True,
                snapshot_ts=old_ts,
                max_input_age_hours=24,
            )

            checked = check_audits(root=root)
            by_name = {r["name"]: r for r in checked}
            self.assertEqual(by_name["code-t3"]["status"], "FRESH")
            self.assertEqual(by_name["legacy-night"]["status"], "LEGACY")
            self.assertEqual(by_name["mirror-ops"]["status"], "STALE-CACHE")

            # SARIF 2.1.0 & in-toto Statement v1 exports
            sarif = build_sarif_report(checked)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 2)  # legacy-night + mirror-ops

            stmt = build_in_toto_statement(checked, root=root, git_commit="deadbeef")
            self.assertEqual(stmt["_type"], "https://in-toto.io/Statement/v1")
            self.assertFalse(stmt["predicate"]["all_passed"])
            self.assertEqual(stmt["predicate"]["summary"]["legacy"], 1)
            self.assertEqual(stmt["predicate"]["summary"]["stale_cache"], 1)

            # One-command prune-legacy archives legacy-night into tombstones!
            dry = prune_legacy_audits(root=root, dry_run=True)
            self.assertEqual(dry, ["legacy-night"])
            pruned = prune_legacy_audits(root=root)
            self.assertEqual(pruned, ["legacy-night"])
            store_after = json.loads(af.read_text(encoding="utf-8"))
            self.assertNotIn("legacy-night", store_after["audits"])
            self.assertEqual(len(store_after["tombstones"]), 1)

    def test_stateless_hooks_brief_and_schema_validate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src.py").write_text("x = 1\n", encoding="utf-8")
            lp = root / ".ai" / "ledger.json"
            np = root / "notices.json"

            add_invariant(lp, kind="NEVER", rule="Never bypass offline verifier", authority="agent", human_authorized=False)
            add_entry(lp, claim="Local mirror is from Dec 12", tier="OBSERVED", source="stale_cache", evidence="mirror")
            post_notice("Released v0.1.0", path=np, tag="release", authority="agent", namespace="local/test")

            # Validate ledger against v1 schema
            ok_l, errs_l = validate_file(lp, kind="ledger")
            self.assertTrue(ok_l, errs_l)
            ok_n, errs_n = validate_file(np, kind="notice")
            self.assertTrue(ok_n, errs_n)

            # UserPromptSubmit hook emits 1-line context
            resp_u, rc_u = handle_hook_envelope(
                {"event": "UserPromptSubmit", "cwd": str(root)},
                ledger_path=lp,
                notices_path=np,
            )
            self.assertEqual(rc_u, 0)
            self.assertEqual(resp_u["action"], "context")
            self.assertIn("Never bypass offline verifier", resp_u["text"])

            # PreToolUse is fail-open (rc=0)
            resp_p, rc_p = handle_hook_envelope({"event": "PreToolUse", "cwd": str(root)}, ledger_path=lp, notices_path=np)
            self.assertEqual(rc_p, 0)
            self.assertEqual(resp_p["action"], "allow")

            # PostToolUse context-bloat guard warns (fail-open, rc=0) when tool output exceeds 24KB
            resp_post, rc_post = handle_hook_envelope(
                {"event": "PostToolUse", "cwd": str(root), "tool_name": "run_command", "tool_output": "x" * 30000},
                ledger_path=lp,
                notices_path=np,
            )
            self.assertEqual(rc_post, 0)
            self.assertEqual(resp_post["action"], "context")
            self.assertIn("[aek:context-guard]", resp_post["text"])
            self.assertIn("run_command", resp_post["text"])

            # Stop with --strict-stop blocks (rc=2) when an audit is FAIL
            record_audit("gate-fail", ["src.py"], root=root, tier=2, verdict="FAIL")
            resp_s, rc_s = handle_hook_envelope(
                {"event": "Stop", "cwd": str(root)},
                strict_stop=True,
                ledger_path=lp,
                notices_path=np,
            )
            self.assertEqual(rc_s, 2)
            self.assertEqual(resp_s["action"], "block")

            # Brief contains pinned invariant and audit alert
            br = build_brief(root, ledger_path=lp, notices_path=np)
            self.assertIn("Never bypass offline verifier", br)
            self.assertIn("audit:FAIL(gate-fail)", br)

            # CLI validate & export smoke
            out_sarif = root / "out.sarif"
            self.assertEqual(cli_main(["export", "--format", "sarif", "--root", str(root), "--out", str(out_sarif)]), 0)
            self.assertTrue(out_sarif.is_file())
            self.assertEqual(cli_main(["validate", str(lp), "--kind", "ledger"]), 0)

    def test_disprover_adversarial_receipt_and_jsonl_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rdir = root / ".agent" / "receipts"
            rdir.mkdir(parents=True)
            lines = [
                # 1) Wrong kind ('tool') with quorum_met=true -> rejected!
                {"schema_version": 1, "receipt_id": "a_0123456789abcdef", "kind": "tool", "recorded_utc": "2026-12-25T10:00:00Z", "producer": {"id": "x", "transport": "mcp-http"}, "quorum": {"status": "COMPLETE", "quorum_met": True, "succeeded": 1, "total": 1, "min_quorum": 1}, "models": [{"model": "a", "family": "f1", "ok": True}, {"model": "b", "family": "f2", "ok": True}], "independence": {"families": 2}},
                # 2) Non-int independence.families -> fails closed (no crash!)
                {"schema_version": 1, "receipt_id": "q_aa0000000001", "kind": "quorum", "recorded_utc": "2026-12-25T10:00:00Z", "producer": {"id": "x", "transport": "mcp-stdio"}, "quorum": {"status": "COMPLETE", "quorum_met": True, "succeeded": 1, "total": 1, "min_quorum": 1}, "independence": {"families": "not-an-int"}},
                # 3) Impossible quorum counts (succeeded > total, or quorum_met=true with succeeded < min_quorum)
                {"schema_version": 1, "receipt_id": "q_aa0000000002", "kind": "quorum", "recorded_utc": "2026-12-25T10:00:00Z", "producer": {"id": "x", "transport": "mcp-stdio"}, "quorum": {"status": "COMPLETE", "quorum_met": True, "succeeded": 2, "total": 1, "min_quorum": 1}},
                {"schema_version": 1, "receipt_id": "q_aa0000000003", "kind": "quorum", "recorded_utc": "2026-12-25T10:00:00Z", "producer": {"id": "x", "transport": "mcp-stdio"}, "quorum": {"status": "COMPLETE", "quorum_met": True, "succeeded": 0, "total": 1, "min_quorum": 1}},
                # 4) Forged independence.families=2 when models only has 1 family -> rejected!
                {"schema_version": 1, "receipt_id": "q_aa0000000004", "kind": "quorum", "recorded_utc": "2026-12-25T10:00:00Z", "producer": {"id": "x", "transport": "mcp-stdio"}, "models": [{"provider": "openai", "model": "gpt-6", "family": "openai", "ok": True}], "independence": {"providers": 1, "families": 2, "shared_prefix": True, "effective_n": 1.85}, "quorum": {"status": "COMPLETE", "quorum_met": True, "succeeded": 1, "total": 1, "min_quorum": 1}},
                # 5) Legacy string quorum_met="false" -> must NOT coerce to True!
                {"receipt_id": "q_aa0000000005", "recorded_utc": "2026-12-25T10:00:00Z", "producer_id": "legacy", "transport": "mcp-stdio", "status": "COMPLETE", "quorum_met": "false", "succeeded": 2, "total": 2, "min_quorum": 2, "targets": ["a", "b"]},
            ]
            (rdir / "adv.jsonl").write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")

            ok1, d1, _ = verify_quorum_receipt("a_0123456789abcdef", root=root, min_families=2)
            self.assertFalse(ok1)
            self.assertIn("wrong_kind", d1)

            ok2, d2, _ = verify_quorum_receipt("q_aa0000000001", root=root)
            self.assertFalse(ok2)
            self.assertIn("schema_invalid", d2)

            ok3, _, _ = verify_quorum_receipt("q_aa0000000002", root=root)
            self.assertFalse(ok3)
            ok4, _, _ = verify_quorum_receipt("q_aa0000000003", root=root)
            self.assertFalse(ok4)

            ok5, d5, _ = verify_quorum_receipt("q_aa0000000004", root=root, min_families=2)
            self.assertFalse(ok5)
            self.assertIn("independence_mismatch", d5)

            ok6, d6, _ = verify_quorum_receipt("q_aa0000000005", root=root)
            self.assertFalse(ok6)
            self.assertIn("schema_invalid", d6)

            # 6) Provider-prefixed same model across two providers -> families=1 (not 2!)
            ind_same = compute_independence([
                {"provider": "openai", "model": "openai/gpt-6.3-astra", "ok": True},
                {"provider": "azure", "model": "azure/gpt-6.3-astra", "ok": True},
            ])
            self.assertEqual(ind_same["providers"], 2)
            self.assertEqual(ind_same["families"], 1)

            # 7) validate_file dispatches explicit kind on .jsonl
            hooks_jl = root / "hooks.jsonl"
            hooks_jl.write_text('{"event":"SessionStart"}\n', encoding="utf-8")
            ok_h, errs_h = validate_file(hooks_jl, kind="hook-envelope")
            self.assertTrue(ok_h, errs_h)

    def test_zero_sibling_coupling_and_empty_home(self) -> None:
        """CI sterilizer: zero textual or env references to bifrost / askit / agent-session-kit in core package."""
        import re
        from unittest import mock

        pkg_dir = REPO_ROOT / "agent_evidence_kit"
        forbidden = re.compile(r"\b(bifrost|askit|agent-session-kit|agent_session_kit)\b", re.IGNORECASE)
        for py in sorted(pkg_dir.glob("*.py")):
            txt = py.read_text(encoding="utf-8")
            hits = forbidden.findall(txt)
            self.assertEqual(hits, [], f"Sibling coupling leak {hits!r} in {py.name}")

        # Full end-to-end record + verify inside an isolated empty HOME with neutral AGENT_STATE_HOME
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            fake_home = td / "empty_home"
            fake_home.mkdir()
            state_dir = td / "agent_state"
            rdir = state_dir / "receipts"
            rdir.mkdir(parents=True)
            (rdir / "council.jsonl").write_text(
                (FIXTURES_DIR / "golden_receipts_v1.jsonl").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            proj = td / "proj"
            proj.mkdir()
            (proj / "main.py").write_text("print('isolated')\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"HOME": str(fake_home), "AGENT_STATE_HOME": str(state_dir)}, clear=False):
                os.environ.pop("AGENT_RECEIPTS_DIR", None)
                os.environ.pop("AEK_RECEIPTS_PATHS", None)
                rec = record_audit(
                    "isolated-ok",
                    ["main.py"],
                    root=proj,
                    tier=3,
                    verdict="PASS",
                    oracle_cmd=f"{sys.executable} -c \"print('ok')\"",
                    run_oracle=True,
                    coverage=["unit"],
                    council_receipt="q_1111aaaa2222",
                )
                self.assertEqual(rec["verdict"], "PASS")
                self.assertEqual(cli_main(["verify", "--root", str(proj), "--strict"]), 0)

    def test_ssh_signing_round_trip_and_tamper_fail_closed(self) -> None:
        import shutil
        import subprocess
        from agent_evidence_kit import (
            canonical_payload_bytes,
            sign_canonical_payload,
            verify_human_authority,
        )

        # Solo mode (no allowed_signers) returns unsigned-local
        solo = verify_human_authority(kind="pin", fields={"rule": "no force push"})
        self.assertEqual(solo["status"], "unsigned-local")
        with self.assertRaises(ValueError):
            verify_human_authority(kind="pin", fields={"rule": "no force push"}, require_verified=True)

        if not shutil.which("ssh-keygen"):
            return
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            key = td / "id_ed25519"
            proc = subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            pub = Path(f"{key}.pub").read_text(encoding="utf-8").strip()
            signers = td / "allowed_signers"
            signers.write_text(f"alice@example.com {pub}\n", encoding="utf-8")

            sig = sign_canonical_payload(
                key,
                kind="release",
                fields={"tag": "v0.5.0", "sha": "abc123"},
                out_sig_path=td / "release.sig",
            )
            self.assertEqual(
                canonical_payload_bytes("release", {"sha": "abc123", "tag": "v0.5.0"}),
                canonical_payload_bytes("release", {"tag": "v0.5.0", "sha": "abc123"}),
            )
            ok = verify_human_authority(
                kind="release",
                fields={"tag": "v0.5.0", "sha": "abc123"},
                principal="alice@example.com",
                signature_file=str(sig),
                allowed_signers=str(signers),
            )
            self.assertEqual(ok["status"], "ssh-verified")
            self.assertEqual(ok["principal"], "alice@example.com")

            # Tampered field must fail closed
            with self.assertRaises(ValueError):
                verify_human_authority(
                    kind="release",
                    fields={"tag": "v0.5.1", "sha": "abc123"},
                    principal="alice@example.com",
                    signature_file=str(sig),
                    allowed_signers=str(signers),
                )

            # Disprover regression: blank/whitespace explicit allowed_signers MUST NOT bypass AEK_ALLOWED_SIGNERS!
            from unittest import mock
            with mock.patch.dict(os.environ, {"AEK_ALLOWED_SIGNERS": str(signers)}, clear=False):
                for blank in ("", "   "):
                    with self.assertRaises(ValueError):
                        verify_human_authority(
                            kind="release",
                            fields={"tag": "v0.5.0"},
                            allowed_signers=blank,
                        )

    def test_v040_public_api_tamper_vendor_kind_and_packaged_schemas(self) -> None:
        import agent_evidence_kit as aek_pkg
        from agent_evidence_kit import (
            canonical_receipt_bytes,
            emit_receipt,
            load_schema,
            verify_receipt,
        )

        # 1) Public provenance API exports signing + receipts without removed guard/otel modules
        self.assertIn("emit_receipt", aek_pkg.__all__)
        self.assertIn("verify_receipt", aek_pkg.__all__)
        self.assertIn("verify_human_authority", aek_pkg.__all__)

        # 2) Packaged schemas inside agent_evidence_kit/schemas/v1/ match root schemas/v1/ byte-for-byte
        root_sdir = REPO_ROOT / "schemas" / "v1"
        pkg_sdir = REPO_ROOT / "agent_evidence_kit" / "schemas" / "v1"
        root_files = sorted(p.name for p in root_sdir.glob("*.json"))
        pkg_files = sorted(p.name for p in pkg_sdir.glob("*.json"))
        self.assertEqual(root_files, pkg_files)
        for fname in root_files:
            self.assertEqual((root_sdir / fname).read_bytes(), (pkg_sdir / fname).read_bytes())
        rec_schema = load_schema("receipt")
        self.assertEqual(rec_schema["title"], "Agent Evidence Receipt v1")
        with self.assertRaises(ValueError):
            load_schema("nonexistent-schema")

        # 3) emit_receipt -> verify_receipt round-trip with vendor kind, assertion_type, source_ref, and on-disk subjects
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            f1 = td / "mesh.step"
            f1.write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
            out_jl = td / ".agent" / "receipts" / "sim.jsonl"

            rec = emit_receipt(
                kind="x-demo.simulation",
                assertion_type="demo.fea-dossier/v1",
                producer_id="demo-compute",
                producer_version="1.2.3",
                transport="python-api",
                subject_paths=["mesh.step"],
                root=td,
                source_ref={"system": "worm-audit-chain", "record_hash": "a" * 64, "offset": 42},
                extra={"solver": "calculix", "converged": True},
                out_jsonl=out_jl,
            )
            self.assertTrue(out_jl.is_file())
            self.assertEqual(os.stat(out_jl).st_mode & 0o777, 0o600)
            self.assertEqual(rec["kind"], "x-demo.simulation")
            self.assertEqual(rec["source_ref"]["offset"], 42)
            self.assertIn("digest_sha256", rec)

            ok_res = verify_receipt(rec, root=td, check_subjects=True, require_digest=True, expected_kind="x-demo.simulation")
            self.assertTrue(ok_res["ok"], ok_res)
            self.assertEqual(ok_res["issues"], [])
            self.assertEqual(ok_res["canonical_sha256"], rec["digest_sha256"])

            # Canonical bytes exclude digest_sha256 and stay deterministic across key orderings
            reordered = {k: rec[k] for k in reversed(list(rec.keys()))}
            self.assertEqual(canonical_receipt_bytes(rec), canonical_receipt_bytes(reordered))

            # 4) Tamper tests: mutating any field OR mutating subject file on disk MUST fail closed!
            tampered_field = dict(rec)
            tampered_field["converged"] = False
            t_res = verify_receipt(tampered_field, require_digest=True)
            self.assertFalse(t_res["ok"])
            self.assertTrue(any("digest_mismatch" in i for i in t_res["issues"]), t_res)

            f1.write_text("MODIFIED STEP CONTENT\n", encoding="utf-8")
            s_res = verify_receipt(rec, root=td, check_subjects=True)
            self.assertFalse(s_res["ok"])
            self.assertTrue(any("sha256_mismatch" in i for i in s_res["issues"]), s_res)

            # 5) Negative tests: invalid kinds, path traversal, reserved field override, NaN, bad source_ref
            for bad_kind in ("simulation", "x-UPPER", "x-bad space", "x-", ""):
                with self.assertRaises(ValueError, msg=f"Should reject kind={bad_kind!r}"):
                    emit_receipt(kind=bad_kind, producer_id="demo")

            with self.assertRaises(ValueError):
                emit_receipt(kind="oracle", producer_id="demo", extra={"schema_version": 2})

            with self.assertRaises(ValueError):
                emit_receipt(kind="oracle", producer_id="demo", extra={"score": float("nan")})

            # Disprover regressions: include_digest=False still enforces canonical JSON (rejects NaN & set),
            # and verify_receipt catches inflated independence providers/effective_n even if digest is recomputed!
            with self.assertRaises(ValueError):
                emit_receipt(kind="oracle", producer_id="demo", extra={"score": float("nan")}, include_digest=False)
            with self.assertRaises(ValueError):
                emit_receipt(kind="oracle", producer_id="demo", extra={"bad": {1, 2}}, include_digest=False)

            q_rec = emit_receipt(
                kind="quorum",
                producer_id="demo",
                quorum={"status": "COMPLETE", "quorum_met": True, "succeeded": 2, "total": 2, "min_quorum": 2},
                models=[
                    {"target": "a", "provider": "p1", "family": "f1"},
                    {"target": "b", "provider": "p2", "family": "f2"},
                ],
            )
            q_rec["independence"]["providers"] = 999
            q_rec["independence"]["effective_n"] = 999.0
            import hashlib
            q_rec["digest_sha256"] = hashlib.sha256(canonical_receipt_bytes(q_rec)).hexdigest()
            q_bad = verify_receipt(q_rec, require_digest=True)
            self.assertFalse(q_bad["ok"])
            self.assertTrue(any("providers" in i for i in q_bad["issues"]), q_bad)
            self.assertTrue(any("effective_n" in i for i in q_bad["issues"]), q_bad)

            with self.assertRaises(ValueError):
                emit_receipt(kind="oracle", producer_id="demo", source_ref={"system": "worm", "record_hash": "not-hex"})

            trav_rec = emit_receipt(
                kind="oracle",
                producer_id="demo",
                subject=[{"path": "../etc/passwd", "sha256": "0" * 64}],
            )
            trav_res = verify_receipt(trav_rec, root=td, check_subjects=True)
            self.assertFalse(trav_res["ok"])
            self.assertTrue(any("escapes root" in i for i in trav_res["issues"]), trav_res)

    def test_default_fail_assertions_and_action_boundary_capture(self) -> None:
        from agent_evidence_kit import capture_command, evaluate_assertions

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            metrics = root / "scene_metrics.json"
            metrics.write_text(
                json.dumps({"scene": {"pendulums": 3, "min_distance": 1.25}, "empty_frame": False}),
                encoding="utf-8",
            )
            render = root / "front.png"
            render.write_bytes(b"\x89PNG\r\n\x1a\nfake-render")

            # Passing assertions + required non-empty render file
            ok = evaluate_assertions(
                metrics,
                ["scene.pendulums == 3", "scene.min_distance >= 0.5", "empty_frame == false"],
                require_files=["front.png"],
                cwd=root,
            )
            self.assertEqual(ok["verdict"], "PASS")

            # Failing numeric invariant (e.g. pendulums collapsed to 2) -> FAIL
            bad = evaluate_assertions(
                metrics,
                ["scene.pendulums == 4"],
                require_files=["front.png"],
                cwd=root,
            )
            self.assertEqual(bad["verdict"], "FAIL")

            # Empty required artifact -> Default-FAIL
            empty_png = root / "empty.png"
            empty_png.write_bytes(b"")
            bad_file = evaluate_assertions(
                metrics,
                ["scene.pendulums == 3"],
                require_files=["empty.png"],
                cwd=root,
            )
            self.assertEqual(bad_file["verdict"], "FAIL")

            # Zero assertions & zero files -> Default-FAIL
            self.assertEqual(evaluate_assertions(metrics, [], cwd=root)["verdict"], "FAIL")

            # Capture command: succeeds, redacts secrets, writes 0600 log
            log_path = root / "ssh_diag.log"
            cap_ok = capture_command(
                "printf 'uptime ok key=sk-abcdefghijklmnopqrstuvwxyz123456\\n'",
                log_path,
                cwd=root,
                allow_prefixes=["printf "],
            )
            self.assertEqual(cap_ok["verdict"], "PASS")
            self.assertTrue(log_path.is_file())
            txt = log_path.read_text(encoding="utf-8")
            self.assertIn("uptime ok", txt)
            self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz123456", txt)

            # Capture command: blocked by deny pattern or outside allowlist -> Default-FAIL
            cap_deny = capture_command("rm -rf /tmp/foo && rm -rf /", root / "nope.log", cwd=root)
            self.assertEqual(cap_deny["verdict"], "FAIL")
            self.assertTrue(cap_deny["blocked"])
            cap_allow = capture_command("echo hi", root / "nope2.log", cwd=root, allow_prefixes=["ssh"])
            self.assertEqual(cap_allow["verdict"], "FAIL")
            self.assertTrue(cap_allow["blocked"])

            # Disprover regressions: bool/int coercion, NaN rejection, shell metachar bypass, git push -f, path escape, stale PASS overwrite
            bad_bool = root / "bool_metrics.json"
            bad_bool.write_text(json.dumps({"pendulums": True}), encoding="utf-8")
            self.assertEqual(evaluate_assertions(bad_bool, ["pendulums == 1"], cwd=root)["verdict"], "FAIL")

            bad_nan = root / "nan_metrics.json"
            bad_nan.write_text('{"min_distance": NaN}', encoding="utf-8")
            self.assertEqual(evaluate_assertions(bad_nan, ["min_distance != 0"], cwd=root)["verdict"], "FAIL")

            self.assertTrue(capture_command("echo ok; id", root / "meta.log", cwd=root, allow_prefixes=["echo"])["blocked"])
            self.assertTrue(capture_command("git push -f origin main", root / "gf.log", cwd=root)["blocked"])
            self.assertTrue(capture_command("echo hi", "../escape.log", cwd=root)["blocked"])
            # Blocked run must overwrite prior PASS log at same path
            overwrite_log = root / "reuse.log"
            self.assertEqual(capture_command("echo first", overwrite_log, cwd=root)["verdict"], "PASS")
            self.assertEqual(capture_command("git reset --hard", overwrite_log, cwd=root)["verdict"], "FAIL")
            self.assertIn("verdict: FAIL", overwrite_log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
