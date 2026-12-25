## Verification & Evidence Contract (`aek`)

- Run `aek record --class code --oracle-cmd "<test-cmd>" --inputs "<paths>"` (with `--coverage` on Tier 3) to bind verification claims to real command exit codes and SHA-256 file hashes.
- Run `aek verify --strict` before declaring a release/milestone green. Never treat `STALE`, `STALE-CACHE`, `LEGACY`, `INVALID`, or `UNVERIFIED` receipts as `PASS`.
- Every live deployment status claim must cite the exact URL observed; upstream timeouts report `UNVERIFIED` (cached fallbacks must use `--source stale_cache` and stay capped at `OBSERVED`).
- Pin operational invariants with `aek pin add --kind NEVER|MUST "<rule>"` (default `authority=agent`; human pins are immutable). Keep routine code/test work autonomous.
