# Changelog

All notable changes to `agent-evidence-kit` are documented in this file.

## [0.7.4] - 2027-01-02

### Added
- **`property-and-oracle-testing` skill (`skills/property-and-oracle-testing/SKILL.md`):** guides non-tautological property-based, roundtrip, idempotence, and reference/differential oracle tests plus boundary-mutant checks across Python, TypeScript, Kotlin, Go, and Rust while preserving zero-dependency repository rules.
- Added contract test suite `tests/test_skills.py` covering bundled `SKILL.md` frontmatter, conciseness budgets, and required sections.

### Changed
- **Hardened `agent-evidence` skill (`skills/agent-evidence/SKILL.md`):** added router exclusions in YAML frontmatter, `command -v aek` prerequisites and fail-closed degradation, `--allow-weakening` waiver constraints, `>=2` independent-family `--council-receipt` rules, `INCONCLUSIVE`/`quorum_met=false` blocks, `authority=human` vs `authority=agent` pin precedence, and an anti-rationalization table.

## [0.7.3] - 2027-01-02

### Fixed
- **`aek defer` input snapshotting and execution hardening (`agent_evidence_kit/defer.py`):**
  - Snapshots SHA-256 digests of declared `--inputs` globs at registration time and fails closed (`status="fail"`, `exit_code=-3`) during `--run-due` if any declared input file changed before deferred verification.
  - Executes deferred oracle commands with `cwd` anchored to the repository `root` and `stdin=subprocess.DEVNULL`.
  - Redacts secrets in captured `stderr` via `redact_text` before persisting to `.ai/deferred.json`.

### Documentation
- Added CrossHair symbolic-contract recipe bound to `aek record`.

## [0.7.2] - 2026-12-31

### Added
- **`aek contradiction`**: durable, observation-fed contradiction register stored as an append-only JSON Lines file `.ai/contradictions.jsonl`. `aek contradiction add --a "<claim A>" --b "<claim B>" [--source-a ...] [--source-b ...] [--note ...] [--evidence ...]` records an open conflict as an `open` event with id `c_<8hex>` (sha256 of `claim_a + claim_b + created_at`). `aek contradiction resolve <id> --by "<resolution>" [--evidence ...]` appends a `resolve` event (unknown or already-resolved ids fail with `ValueError` / exit 1). `aek contradiction list [--status open|resolved]` merges events per id, open first then by `created_at`. `aek verify` now shows open contradictions after the deferred lines as `[CONTRADICTION open] <claim_a> ⇄ <claim_b>  (<id>)` (and `contradictions` in `--json`). New module `agent_evidence_kit/contradiction.py`.

## [0.7.1] - 2026-12-31

### Added
- **`aek defer`**: record infra changes as falsifiable hypotheses with a future verification date. `aek defer <label> --verify-after <ISO|Nd|Nh> --oracle-cmd "<cmd>" [--note <text>]` stores a pending record in `.ai/deferred.json`. `aek defer --run-due` executes all due checks and exits non-zero on any failure. `aek verify` now shows pending deferred checks inline, so the full evidence picture is visible in one command.

## [0.7.0] - 2026-12-31

- **Diff guard (`aek diff-guard` / `check_diff_guard`):** fails when the git diff deletes or renames tests/oracles, adds `.skip`/`.only`, or causes net assertion loss (`--allow-weakening` waives with explicit reporting; `--range` checks a commit range instead of the index).
- **Receipt archive (`aek archive`):** moves `STALE`/`LEGACY` receipts from the active audits JSON into an append-only archive JSON (`--dry-run`, `--to`, `--reason`), keeping active verification output small.
- **`aek verify --active-only`:** skips historical `LEGACY` receipts and receipts whose recorded files are all missing.
- **Hardened `--class code` oracles:** stricter oracle-command handling for code receipts.
- **Lefthook template (`fragments/lefthook.yml`):** pre-commit hook wiring `aek diff-guard` into git hooks.

## [0.6.0] - 2026-12-26

- **Default-FAIL deterministic domain oracles (`agent_evidence_kit/oracles.py`, `aek assert`, `aek capture`):**
  - Added `evaluate_assertions` / `aek assert` for safe (no-`eval`) numeric, boolean, and string assertions against JSON metrics artifacts (3D physics/geometry invariants, UI checks) plus non-empty required artifact file verification under a strict Default-FAIL contract.
  - Added `capture_command` / `aek capture` for action-boundary guarded shell/SSH execution that writes redacted `stdout`/`stderr`/`exit_code` into a `0600` artifact file and fails closed on policy blocks, timeouts, or non-zero exit codes.
  - Exported `evaluate_assertions` and `capture_command` from `agent_evidence_kit.__all__`.

## [0.5.0] - 2026-12-26

- **Absorbed SSH signing seam (`agent_evidence_kit/signing.py`):** moved `canonical_payload_bytes`, `sign_canonical_payload`, and `verify_human_authority` (`ssh-keygen -Y sign|verify`, `AEK_ALLOWED_SIGNERS`, namespace `aek`) here so `agent-session-kit` no longer carries any evidence/signing code.
- **Removed commodity modules (`guard.py`, `otel.py`, `examples/command-policy.example.json`):** removed `aek guard` and `PreToolUse` command-policy linting (superseded by dedicated MIT tools such as `cc-safety-net` + OS sandboxing; `PreToolUse` is now a clean fail-open no-op) and removed unused custom OTLP exporter (`otel.py`), keeping `agent-evidence-kit` strictly focused on offline content-addressed evidence, claim ledger, and provenance.

## [0.4.0] - 2026-12-25

- **Public Python provenance API (`agent_evidence_kit/__init__.py`, `receipts.py`, `schema.py`):** exported `emit_receipt`, `verify_receipt`, `canonical_receipt_bytes`, `load_schema`, `validate_receipt_v1`, `compute_independence`, `build_in_toto_statement`, and `build_sarif_report` as a clean zero-dependency MIT library API.
- **Bundled `schemas/v1/*.json` inside the Python package & wheel (`pyproject.toml`):** packaged `agent_evidence_kit/schemas/v1/*.json` via `package-data` and `importlib.resources` (`load_schema()`), with CI byte-parity checks against root `schemas/v1/*.json`.
- **Extensible `receipt/v1` provenance envelope:** added vendor-namespaced `kind` (`x-[a-z0-9][a-z0-9._-]{1,62}` alongside core `quorum|oracle|tool|handoff`), optional `assertion_type`, lossless `source_ref` (`system`, `uri`, `record_hash`, `offset`) for linking external WORM audit logs without replacing them, and deterministic `digest_sha256` canonical integrity check (`canonical_receipt_bytes`).
- **Explicit security boundaries:** kept advisory `agent_evidence_kit.guard` outside root `__all__` and documented clearly that `receipt/v1` is a provenance envelope (not a WORM log) and `aek guard` is an advisory linter (not an OS sandbox).

## [0.3.0] - 2026-12-25

- **Opt-in `PreToolUse` command policy guard (`agent_evidence_kit/guard.py`, `aek guard --dry-run`):** stdlib-only, zero-network, data-driven pre-execution guardrail reading `~/.config/agent/command-policy.json` (or `$AEK_COMMAND_POLICY`). Backwards-compatible no-op allow when absent; deterministically blocks (`exit 2`) configured download-to-shell pipelines, unapproved external URL hosts, sensitive path globs in CLI arguments (without echoing secret values), and execution outside `approved_exec_roots`. Added starter template `examples/command-policy.example.json`.
- **Unified `PREFIX` installation portability (`install.sh`):** supports `PREFIX` / `AEK_PREFIX` / `AGENT_BIN_DIR` (e.g. `PREFIX=/opt/agent-tools ./install.sh` or `PREFIX="$WORK/.local" ./install.sh`) alongside existing `AEK_BIN_DIR` / `AEK_LIB_DIR`.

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
