---
name: property-and-oracle-testing
description: >-
  Designs and audits non-tautological property-based tests, reference/differential
  oracle checks, and boundary mutation assertions across Python, TypeScript,
  Kotlin, Go, and Rust. Use when testing serializers, canonicalizers, parsers,
  validators, numerical kernels, or state invariants where example tests leave
  blind spots. Not a replacement for general red-green workflow
  (complements test-driven-development on invariant-rich code) and not for thin
  UI layout glue.
---

# Property, Differential & Non-Tautological Oracle Testing

AI-generated example tests routinely hit 90%+ line coverage while asserting weak
or tautological expectations that survive real regressions. Use algebraic
properties and independent reference oracles whenever code has structural
invariants.

## Prerequisites & Zero-Dependency Rule

- Use **only** the test and property runners already declared in the repository
  (or stdlib randomized/seeded vector tests in zero-dependency packages).
- Never add a new testing library or external binary (`hypothesis`, `fast-check`,
  `reverify`, `aek`, etc.) to a repository without explicit user approval. If an
  optional differential or evidence CLI is not installed, run the repository's
  native test runner and state what was executed.

## When to use

- Testing encode/decode or serialize/deserialize pairs, canonicalizers (e.g.
  RFC 8785 JCS), parsers, normalizers, schema validators, and sort/order logic.
- Refactoring or optimizing an algorithm, numerical kernel, or physics solver
  against a reference implementation or specification vectors.
- Auditing an AI-written test suite for tautologies, vacuous filters, or
  surviving boundary mutations.

## When NOT to use

- General feature/bugfix sequencing where no algebraic invariant exists (use
  standard unit/integration tests).
- Thin UI layout wiring, static configuration declarations, or pass-through glue.

## Procedure

1. **Choose the strongest property the code supports** (weakest → strongest):
   `no crash` → `type/range bounds` → `structural invariant` →
   `idempotence: f(f(x)) == f(x)` → `roundtrip: decode(encode(x)) == x` →
   `differential / reference oracle: candidate(x) == reference(x)`.
   *"Does not crash" alone is rarely sufficient — extract a pure function seam
   first if I/O hides the invariant.*
2. **Run with the repository's declared toolchain (keep seeds reproducible):**
   - Use existing repo frameworks (`hypothesis` / `crosshair` in Python,
     `fast-check` in TS/JS, `jqwik` / `kotest-property` in Kotlin, `rapid` /
     `testing/quick` in Go, `proptest` in Rust) or deterministic seeded corpus +
     official conformance vectors when stdlib-only.
   - *Optional:* if `reverify` is already installed and trusted in a sandboxed
     C/Python kernel refactor, differential equivalence can be checked via
     `reverify equiv`; otherwise write a direct reference-oracle test in the
     repo's native test suite.
3. **Eliminate the two classic AI test defects:**
   - **Tautology:** the assertion recomputes the exact same formula as the code
     under test (`assert f(a, b) == <body of f>`). Replace with an inverse,
     conservation law, independent reference, or official spec vector.
   - **Vacuity:** `assume(...)` rejects almost every generated input and passes
     after testing near-zero valid cases. Push constraints into the generator
     strategy and assert non-trivial sample counts.
4. **Execute boundary-mutant checks on changed branches:** write explicit
   assertions (or run the repo's mutation runner if configured) that fail when
   `<` flips to `<=`, `-0.0` vs `0.0`, `NaN`/`Infinity`, empty inputs, or
   timezone offsets (`+03:00` vs `Z`).
5. **Verify with the repository's gate:** run the test suite under strict
   warnings/errors; if the repository uses `agent-evidence` (`aek`), record the
   executed oracle with `aek record` and check `aek diff-guard` (which guards
   against deleted tests, `.skip`/`.only`, and net assertion count drops).

## Anti-Rationalizations

| Excuse | Why it fails | Required action |
|---|---|---|
| "Line coverage is 96% with 4 example tests." | Coverage proves execution, not assertion strength; boundary mutants still survive. | Add a roundtrip, idempotence, or spec-vector property covering edge domains. |
| "I tested the formula against the same formula in the test." | Tautological oracle shares every conceptual bug with the implementation. | Check an independent invariant, inverse relation, or external reference/table. |
| "Adding `assume(is_valid(x))` was easier than writing a valid generator." | High rejection rates silently turn a 100-case property run into 1–2 trivial cases. | Construct valid inputs directly in the generator strategy and assert sample count. |
