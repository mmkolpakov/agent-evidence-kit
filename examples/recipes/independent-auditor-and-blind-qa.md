# Optional Recipe: Independent Auditor Council & L4 Blind QA Gate (`aek`)

Drop-in operational playbook for high-stakes releases using `agent-evidence-kit` (`aek`) without bloating core CLI logic.

## 1. L4 Blind Exploratory QA Gate (Web / Interactive Products)
Run an isolated blind tester against the live UI/artifact (stripped of author chat history) and verify 5 concrete axes (`V-01..V-05`):
- **V-01 (Visual & Semantic Copy):** zero broken layouts, zero self-justifying AI buzzwords (name the exact artifact/method instead of claiming *"real"*, *"honest"*, *"smart"*, *"seamless"*, *"next-generation"*).
- **V-02 (Interactive Flows):** every primary user action succeeds with observable state transitions and zero console/5xx errors.
- **V-03 (Data / Domain Fidelity):** outputs match real solver/backend calculations (no mocked fixtures leaking into production builds).
- **V-04 (Accessibility & Themes):** dark/light parity, keyboard focus, contrast, zero WCAG violations on primary screens.
- **V-05 (External Endpoint Scope):** verify every public URL/alias explicitly; never mark unchecked aliases `VERIFIED`.

Record the result strictly bound to an executed oracle + multi-family quorum receipt:
```bash
aek record l4-blind-qa --class code --tier 3 \
  --coverage visual,flows,a11y,endpoints \
  --inputs "src/**,tests/**" \
  --skip-ledger .ai/skip-ledger.json \
  --council-receipt q_REPLACE_WITH_RECEIPT_ID \
  --oracle-cmd "npm test"
```

## 2. 6-Dimension Independent Auditor Charter
Score each dimension (`0–10`) with reproducible `path:line` evidence (no summary-only passes):
1. **Correctness & Determinism** (real oracles, zero vacuous-pass tests)
2. **Security & Isolation** (secrets hygiene, permissions, blast radius)
3. **Architecture & Boundaries** (zero circular dependencies, zero dead configs)
4. **UX / Prose Clarity** (semantic anti-slop review on rendered outputs)
5. **Observability & Provenance** (exact URLs, `STALE-CACHE` markings on mirrors, OTel traces)
6. **Release & Rollback Readiness** (clean CI, attested artifacts, rollback runbook)

## 3. Fail-Closed Skip Ledger (`--skip-ledger`)
Any `skip` / `assumeTrue` / `xfail` in test suites must be tracked in `skip-ledger.json` (see `examples/skip-ledger.example.json`). Expired or unowned skips automatically force `aek record` to `FAIL`.
