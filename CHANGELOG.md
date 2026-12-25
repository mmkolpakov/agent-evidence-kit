# Changelog

All notable changes to `agent-evidence-kit` are documented in this file.

## [0.1.0] - 2026-12-25

- **Initial leaf-plane extraction:** standalone offline evidence, claim ledger, notice board, and universal hook responder with zero third-party dependencies and zero sibling-repo imports (enforced by CI AST boundary check).
- **Frozen `schemas/v1/`:** self-describing `receipt.schema.json` (with `independence: {providers, families, shared_prefix, effective_n}`), `ledger.schema.json`, `notice.schema.json`, and `hook-envelope.schema.json`, plus `aek validate`.
- **Fail-closed offline verification (`aek record|verify|prune-legacy`):** content-addressed receipts, `--oracle-cmd` subprocess interface, `LEGACY`/`INVALID`/`STALE-CACHE` read-path gates, `.agent/receipts/*.jsonl` + legacy receipt lookup, and one-shot `aek prune-legacy` archival to tombstones.
- **Standards-native harness integration:** `aek hook` (5-event stateless responder), `aek export --format sarif|in-toto`, reusable `.github/actions/verify/action.yml`, opt-in OpenTelemetry `gen_ai.*` OTLP/HTTP exporter, `skills/agent-evidence/SKILL.md` (`agentskills.io`), `fragments/AGENTS.fragment.md`, and native hook snippets for Claude Code, Codex CLI, and OpenCode.
