# Optional Recipe: CrossHair Symbolic Contracts for Python (`aek`)

Zero-install companion to `aek record`: check a pure Python function against an
explicit property for *all* inputs (not just the test cases you wrote).

## Run

```bash
uvx --from crosshair-tool crosshair check --analysis_kind asserts path/to/file.py
uvx --from crosshair-tool crosshair check --analysis_kind asserts --list_targets path/to/file.py
```

`--list_targets` answers "would this function be analysed and why not" before
spending CPU. Exit code `0` = no counterexample; `1` = counterexample (one line
per failing condition: `file:line: error: AssertionError: ... when calling f(...)`).

## Contract forms that work

- **Top-level `assert` in the function body** (`--analysis_kind asserts`). The
  assertion is checked for symbolic arguments of the declared types.
- **Implication form** — `assert not condition or property`; the `if cond: assert
  prop` form is reported as "no conditions" (`assert` must lead the body).
- `icontract` / `deal` decorators (default analysis kinds) for a real
  precondition/postcondition pair instead of `assert`.

```python
def literal_pattern_matches_itself(relpath: str, pattern: str) -> None:
    assert ("/" in relpath or "/" in pattern or _is_glob(pattern)
            or _match_glob(relpath, pattern) == (relpath == pattern))
```

## What it found in this repo (pilot, 2026-12-31)

Three properties over `agent_evidence_kit.audit._match_glob`:
literal pattern ⇒ exact match; `*` ⇒ single non-empty segment; `**` prefix.
3/3 analysed, no counterexample. A first draft also surfaced
`_match_glob("", "*") is True` — the empty string counts as a segment for
`*` (harmless: `""` is not a valid relpath) — and showed that a "counterexample"
can simply be a domain assumption to state.

## Bind to `aek`

```bash
aek record crosshair-match-glob --class code --tier 2 --coverage unit \
  --inputs "agent_evidence_kit/audit.py,props.py" \
  --oracle-cmd "uvx --from crosshair-tool crosshair check --analysis_kind asserts props.py"
```

## Limits

- Only functions you give a condition to are analysed.
- Side effect free functions only (it executes the code symbolically).
- `--max_uninteresting_iterations` / `--per_condition_timeout` bound the cost;
  start with `--list_targets` to confirm the target is checked.
