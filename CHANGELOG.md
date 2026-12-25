# Changelog

All notable changes to `agent-evidence-kit` are documented in this file.

## [0.2.1] - 2026-12-25

- **Non-destructive `PostToolUse` context-bloat guard (`[aek:context-guard]`):** warns (fail-open, `exit 0`, zero truncation) when serialized tool output exceeds `AEK_MAX_TOOL_OUTPUT_BYTES` (default `24576`), directing agents to redirect verbose command output to a scratch file and tail it to prevent `>240K` subagent context bloat.

## [0.2.0] - 2026-12-25

- **100% sibling-free XDG neutrality:** removed all residual `bifrost` and `askit`/`agent-session-kit` path defaults and docstring mentions (`receipts.py` reads `.agent/receipts/*.jsonl`, `$AGENT_RECEIPTS_DIR`, `$AGENT_STATE_HOME/receipts`, and `AEK_RECEIPTS_PATHS`; `notice.py` defaults to `$AGENT_STATE_HOME/notices.json`). Enforced by a CI test (`test_zero_sibling_coupling_and_empty_home`) verifying zero occurrences of sibling names across `agent_evidence_kit/*.py` and full operation inside an isolated empty `$HOME`.
- **Self-contained domain templates & examples:** added `examples/skip-ledger.example.json`, `examples/recipes/independent-auditor-and-blind-qa.md`, and `examples/ci/evidence-gate.yml` (SARIF + in-toto CI workflow).

## [0.1.0] - 2026-12-25

- **Initial leaf-plane extraction:** standalone offline evidence, claim ledger, notice board, and universal hook responder with zero third-party dependencies and zero sibling-repo imports (enforced by CI AST boundary check).
- **Frozen `schemas/v1/`:** self-describing `receipt.schema.json` (with `independence: {providers, families, shared_prefix, effective_n}`), `ledger.schema.json`, `notice.schema.json`, and `hook-envelope.schema.json`, plus `aek validate`.
- **Fail-closed offline verification (`aek record|verify|prune-legacy`):** content-addressed receipts, `--oracle-cmd` subprocess interface, `LEGACY`/`INVALID`/`STALE-CACHE` read-path gates, `.agent/receipts/*.jsonl` + legacy receipt lookup, and one-shot `aek prune-legacy` archival to tombstones.
- **Standards-native harness integration:** `aek hook` (5-event stateless responder), `aek export --format sarif|in-toto`, reusable `.github/actions/verify/action.yml`, opt-in OpenTelemetry `gen_ai.*` OTLP/HTTP exporter, `skills/agent-evidence/SKILL.md` (`agentskills.io`), `fragments/AGENTS.fragment.md`, and native hook snippets for Claude Code, Codex CLI, and OpenCode.
