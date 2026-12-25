# Contributing & Anti-Harness-Creep Guardrail

`agent-evidence-kit` is strictly an **offline evidence and claim verification plane** — a leaf of the dependency DAG.

## Non-Negotiable Architectural Boundaries

Any pull request proposing any of the following is **rejected by default**:

1. **No LLM or model-provider calls:** this repository never imports model SDKs, never contacts model gateways, and never runs prompts. External oracles plug in via `--oracle-cmd` or drop self-describing `receipt/v1` files into `.agent/receipts/*.jsonl`.
2. **No agent loop, scheduler, or background daemon:** execution loops, convergence heuristics, and subagent scheduling belong to the host harness (Claude Code, Codex CLI, Antigravity, OpenCode, Cursor).
3. **No vendor-internal config or session parsers:** never parse or mutate vendor-private session stores or config files. Integration uses standard surfaces only (`AGENTS.md`, `agentskills.io` `SKILL.md`, native stdin/stdout hooks, `.agent/` JSON/JSONL, GitHub Actions, OpenTelemetry OTLP).
4. **No sibling repository imports:** `agent_evidence_kit` must never import `bifrost*` or `agent_session_kit*`. Enforced by CI (`test_import_boundary_dag`).
5. **No silent secrets or raw transcripts in evidence:** receipts and ledger entries store digests, hashes, paths, and bounded redacted metadata only.

## Schema Stability Policy

- Schemas under `schemas/v1/` are **additive-only** within `v1`.
- Breaking schema changes require a new `schemas/v2/` namespace and a dual-read transition window.
- Every bug fix or schema update must pass `python3 -W error -m unittest discover -s tests`.
