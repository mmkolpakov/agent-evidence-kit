"""agent-evidence-kit: offline, content-addressed evidence and provenance plane.

Public Python API exposes provenance/attestation primitives (`emit_receipt`, `verify_receipt`,
`canonical_receipt_bytes`, `load_schema`, `validate_receipt_v1`, `compute_independence`,
`build_in_toto_statement`, `build_sarif_report`).

Security boundaries:
- `receipt/v1` is a provenance/attestation envelope, NOT a replacement for a WORM audit log.
- `agent_evidence_kit.guard` is an advisory pre-execution policy linter kept outside this root
  namespace — it is NOT an OS sandbox or security isolation boundary.
"""

from __future__ import annotations

__version__ = "0.4.0"

from .receipts import (
    build_in_toto_statement,
    build_sarif_report,
    canonical_receipt_bytes,
    compute_independence,
    emit_receipt,
    verify_receipt,
)
from .schema import load_schema, validate_receipt_v1

__all__ = [
    "__version__",
    "canonical_receipt_bytes",
    "emit_receipt",
    "verify_receipt",
    "load_schema",
    "validate_receipt_v1",
    "compute_independence",
    "build_in_toto_statement",
    "build_sarif_report",
]
