# agent-evidence-kit (`aek`)

Offline, content-addressed evidence, epistemic claim ledger, and stateless native-hook verification plane for AI coding harnesses.

**No models. No agent loop. No background daemon. No network required to verify.**

## Why this exists

Coding harnesses (Claude Code, Codex CLI, Antigravity, OpenCode, Cursor) already own execution loops, sandboxing, tool dispatch, and native hooks. `agent-evidence-kit` does not compete with them — it is the **leaf evidence plane** they plug into:

```mermaid
flowchart TB
  subgraph Leaf["agent-evidence-kit (Offline Leaf — Zero Upstream Imports)"]
    S["schemas/v1/ (receipt, ledger, notice, hook-envelope)"]
    V["aek record/verify/assert/capture/prune-legacy + ledger/pin/notice + stateless hooks + SARIF/in-toto + SSH sign"]
  end
  M["Model / Council Gateways\n(e.g. bifrost-agent-kit, LiteLLM, CI)"] -- "write .agent/receipts/*.jsonl" --> S
  H["Any Coding Harness\n(Claude Code, Codex CLI, Antigravity, OpenCode)"] -- "AGENTS.md + SKILL.md + native hooks" --> V
```

## Plug into any harness in <5 minutes

1. **Install (`aek` / `agent-evidence-kit`, Python 3.11+ stdlib only):**
   ```bash
   ./install.sh
   aek --version
   ```
2. **Add the portable skill & instructions:**
   - Copy `skills/agent-evidence/SKILL.md` (`agentskills.io`) into your repo's `.agents/skills/agent-evidence/`.
   - Append `fragments/AGENTS.fragment.md` to your `AGENTS.md`.
3. **Wire native hooks (no dispatcher required):**
   - Drop the ~20-line snippet from `fragments/hooks/` (`claude-code.json` or `codex-cli.json`) into your harness settings. For OpenCode v2, use `AGENTS.fragment.md` + `skills/agent-evidence/SKILL.md` (or an `.opencode/plugins/` module), as OpenCode v2 does not use a JSON `"hooks"` block in `opencode.json`.
4. **Enforce offline in GitHub Actions (with SARIF + in-toto Statement v1):**
   ```yaml
   - uses: mmkolpakov/agent-evidence-kit/.github/actions/verify@v0.7.0
     with:
       strict: "true"
   ```

## Templates & recipes

- `skills/agent-evidence/SKILL.md` & `skills/property-and-oracle-testing/SKILL.md` — portable `agentskills.io` skills for offline receipt/diff-guard gates and non-tautological property/reference-oracle testing across Claude Code, Codex CLI, Antigravity, OpenCode, or Cursor.
- `fragments/AGENTS.fragment.md` & `fragments/hooks/` — minimal `AGENTS.md` snippet and ~20-line native hook configs (Claude Code, Codex CLI).
- `examples/skip-ledger.example.json` — starter fail-closed skip ledger for explicit waived checks.
- `examples/recipes/independent-auditor-and-blind-qa.md` — reusable Independent Auditor & Blind Consumer QA protocol.
- `examples/recipes/crosshair-contracts.md` — zero-install CrossHair symbolic contracts for Python, bound to `aek record`.
- `examples/ci/evidence-gate.yml` — copy-paste GitHub Actions gate publishing SARIF + in-toto attestations.

## Core commands

- `aek record <name> --inputs src/** --class code --tier 3 --coverage unit --oracle-cmd "python3 -m unittest"`
- `aek assert --metrics metrics.json --assert "err <= 1e-6" [--require-file out.bin] [--json]` — Default-FAIL numeric/boolean/string JSON metric assertions (no `eval`, rejects `NaN`/`Infinity` and `bool`/`int` coercion) and non-empty artifact checks.
- `aek capture --cmd "python3 -V" --out probe.json [--allow-prefix python3] [--json]` — non-shell (`shell=False`) command capture with process-group timeout cleanup, optional `--allow-prefix`, destructive-command refusal, and secret redaction.
- `aek verify --strict [--max-input-age-hours 24]` — offline SHA-256 freshness, `receipt_id` integrity (`INVALID`), pre-v1.11 detection (`LEGACY`), and snapshot freshness (`STALE-CACHE`).
- `aek prune-legacy [--dry-run]` — archive legacy pre-v1.11 receipts into append-only `tombstones` in one pass.
- `aek archive [--stale] [--legacy] [--dry-run]` — move `STALE`/`LEGACY` receipts from the active audits JSON into an append-only archive JSON.
- `aek diff-guard [--range A..B] [--allow-weakening]` — fail when a git diff deletes/renames tests or oracles, adds `.skip`/`.only`, or causes net assertion loss.
- `aek export --format sarif|in-toto --out report.json` — emit SARIF 2.1.0 or an `in-toto` Statement v1 predicate.
- `aek ledger add|refute|index|show` — `PROVEN`/`TESTED`/`VERIFIED`/`OBSERVED`/`REFUTED` claims with transitive `depends_on` invalidation and `synthetic_audience`/`stale_cache` caps.
- `aek pin add|list|remove` — durable `NEVER`/`MUST` invariants (autonomous `agent` default; human-owned pins immutable).
- `aek notice post|list` & `aek brief` — cross-session notice board and bounded subagent inheritance briefs.
- `aek hook --event UserPromptSubmit|PreToolUse|PostToolUse|Stop|SessionStart` — stateless stdin/stdout JSON hook responder (`exit 0` or `exit 2`).
- `aek validate <file.json|jsonl>` — validate artifacts offline against `schemas/v1/`.

## Python Library API (`pip install`)

`agent-evidence-kit` can also be imported directly as a zero-dependency MIT provenance library (with `schemas/v1/*.json` bundled inside the package wheel):

```python
from agent_evidence_kit import emit_receipt, verify_receipt, load_schema

rec = emit_receipt(
    kind="x-demo.simulation",
    assertion_type="demo.solver-dossier/v1",
    producer_id="demo-compute",
    subject_paths=["input.step", "result.json"],
    root=".",
    source_ref={"system": "worm-audit", "record_hash": "a" * 64, "offset": 42},
    out_jsonl=".agent/receipts/demo.jsonl",
)
verdict = verify_receipt(rec, root=".", check_subjects=True, require_digest=True)
assert verdict["ok"]
schema = load_schema("receipt")
```

## Security Boundaries & Companion Tools

- **`receipt/v1` is a provenance/attestation envelope**, not a replacement for an authoritative WORM audit log (use `source_ref` to link an exported receipt back to an external WORM record hash and offset).
- **Pre-execution shell command guards & OS isolation are intentionally out of scope** (removed in `v0.5.0`): pair `aek` with [cc-safety-net](https://github.com/kenryu42/cc-safety-net) for destructive command interception and OS-level sandboxes (containers, read-only rootfs, seccomp/AppArmor, egress-deny) for untrusted execution.
- **Optional SSH sign-off (`agent_evidence_kit.signing`):** `sign_canonical_payload` / `verify_human_authority` support `ssh-keygen -Y sign|verify` against `AEK_ALLOWED_SIGNERS` for multi-team approval without third-party crypto packages.

## License & Authors

MIT License — Maxim Kolpakov, Fedor Kolpakov.
