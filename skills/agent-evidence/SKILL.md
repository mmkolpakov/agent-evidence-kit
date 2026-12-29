---
name: agent-evidence
description: Record and verify offline content-addressed audit receipts, grounded claim ledgers, NEVER/MUST pins, and SARIF/in-toto CI gates across any coding harness.
---

# Agent Evidence Workflow (`aek`)

Use this skill when closing a code milestone, auditing coupled files, pinning durable invariants, or preparing a release gate.

## Commands

1. **Bind verification to an executed deterministic oracle:**
   ```bash
   aek record code-gate --class code --tier 3 --coverage unit \
     --inputs "src/**,tests/**" \
     --oracle-cmd "python3 -W error -m unittest discover -s tests"
   ```
   - Pass `--council-receipt <q_...>` when attaching a multi-model quorum receipt from `.agent/receipts/*.jsonl`.
   - Pass `--snapshot-ts <ISO-UTC|unknown> --max-input-age-hours 24` when auditing external mirrors/snapshots so stale caches fail closed as `STALE-CACHE`.
2. **Run Default-FAIL metric assertions or redacted command captures:**
   ```bash
   aek assert --metrics metrics.json --assert "err <= 1e-6" --require-file out.bin
   aek capture --cmd "python3 -V" --out probe.json --allow-prefix python3
   ```
   `aek assert` rejects `NaN`/`Infinity` and `bool`/`int` coercion; `aek capture` runs without a shell (`shell=False`) and redacts secret patterns.
3. **Verify freshness offline before declaring completion:**
   ```bash
   aek verify --strict
   ```
   Never treat `STALE`, `STALE-CACHE`, `LEGACY`, `INVALID`, or `UNVERIFIED` as `PASS`. Archive pre-v1.11 receipts cleanly via `aek prune-legacy`.
4. **Maintain grounded facts & negative memory:**
   - Record verified facts: `aek ledger add "<claim>" --tier TESTED --evidence "<cmd/path:line>"`
   - Record stale cache observations honestly: `aek ledger add "<claim>" --tier OBSERVED --source stale_cache --evidence "<mirror-date>"`
   - Pin operational rules without stalling for human approval: `aek pin add --kind NEVER "<rule>"` (default `authority=agent`).
5. **Emit CI artifacts:**
   ```bash
   aek export --format in-toto --out evidence.intoto.jsonl
   aek export --format sarif --out evidence.sarif
   ```
