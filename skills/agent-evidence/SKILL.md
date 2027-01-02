---
name: agent-evidence
description: >-
  Records and verifies offline content-addressed audit receipts, grounded claim
  ledgers, deferred hypotheses, contradiction registers, NEVER/MUST pins, and
  SARIF/in-toto CI gates using the aek CLI. Use only when a repository or
  session uses .ai/ evidence receipts to close a milestone, check test-weakening
  diffs, or gate a release. Not a substitute for general pre-commit test running
  in repos without aek (use verification-before-completion).
---

# Agent Evidence Workflow (`aek`)

Use this skill when a repository or harness uses `agent-evidence-kit` (`aek`) to
bind milestone completion, anti-tamper diff checks, grounded ledgers, or release
gates to content-addressed receipts.

## Prerequisites & Fail-Closed Degradation

- Check `command -v aek` first. If `aek` is not installed or declared in the
  environment, report **`UNAVAILABLE` / `DEFER`** for `aek` receipts (do not
  hand-write `.ai/audits.json` by hand and do not install tools into a
  repository without user approval).

## When NOT to use

- Repositories or tasks that do not use `.ai/` receipts (run native tests via
  `verification-before-completion` instead).
- Mid-edit exploration before a runnable deterministic oracle command exists.

## Commands

1. **Guard against test tampering before commit:**
   ```bash
   aek diff-guard
   ```
   Fails closed (non-zero exit) on deleted/renamed test files, `.skip`/`.only`,
   or net assertion count drops. Never pass `--allow-weakening` on security,
   schema, or release gates without an explicit recorded human `GO` and written
   waiver reason.
2. **Bind verification to an executed deterministic oracle:**
   ```bash
   aek record code-gate --class code --tier 3 --coverage unit \
     --inputs "src/**,tests/**" \
     --oracle-cmd "python3 -W error -m unittest discover -s tests"
   ```
   - Exclude `.env`, secrets, and credentials from `--inputs` globs.
   - Pass `--council-receipt <q_...>` only for validated `receipt/v1` council
     records where `quorum_met=true` across >=2 independent model families.
   - Pass `--snapshot-ts <ISO-UTC|unknown> --max-input-age-hours <N>` on
     external mirrors so outdated snapshots fail closed as `STALE-CACHE`.
3. **Run Default-FAIL metric assertions or shell-free redacted captures:**
   ```bash
   aek assert --metrics metrics.json --assert "err <= 1e-6" --require-file out.bin
   aek capture --cmd "python3 -V" --out probe.json --allow-prefix python3
   ```
4. **Verify freshness offline & inspect deferred/contradiction gates:**
   ```bash
   aek verify --strict
   aek defer <label> --verify-after 24h --inputs "cfg/**" --oracle-cmd "<cmd>"
   aek contradiction list --status open
   ```
   Check the exit code: never treat `STALE`, `STALE-CACHE`, `LEGACY`, `INVALID`,
   `UNVERIFIED`, `INCONCLUSIVE`, or `quorum_met=false` as `PASS`. Archive
   superseded receipts via `aek archive`.
5. **Maintain grounded facts, authority-scoped pins & CI exports:**
   - `aek ledger add "<claim>" --tier TESTED --evidence "<cmd/path:line>"`
   - `aek ledger add "<claim>" --tier OBSERVED --source stale_cache --evidence "<mirror-date>"`
   - `aek pin add --kind NEVER "<rule>"` (`authority=agent` pins are operational
     agent notes and never override immutable `authority=human` Policy Plane
     pins).
   - `aek export --format in-toto --out evidence.intoto.jsonl` / `--format sarif`
     (treat unsigned exports as local audit artifacts; sign via `AEK_ALLOWED_SIGNERS`
     when cryptographic provenance is required).

## Anti-Rationalizations

| Excuse | Why it fails | Required action |
|---|---|---|
| "`aek verify --strict` exited non-zero (`STALE`), but I only edited a comment." | Content-addressed receipts bind exact SHA-256 digests; any byte change invalidates the proof. | Re-run `aek record` so the oracle executes against the current file digests. |
| "Tests were refactored, so I added `--allow-weakening` on my own." | Unapproved waivers defeat the anti-tamper gate. | Restore assertion parity or obtain and record an explicit human waiver. |
| "Upstream timed out, so I recorded the local mirror as `VERIFIED`." | Conflates stale cache with live endpoint truth. | Record `--tier OBSERVED --source stale_cache` with snapshot timestamp; keep live claim `UNVERIFIED`. |
| "Council returned `quorum_met=false` (`INCONCLUSIVE`), so I recorded `PASS` anyway." | Violates fail-closed multi-family verification. | Re-run with cross-family fallback or mark `DEFER` / `BLOCK`. |
