"""agent-evidence-kit: offline, content-addressed evidence and provenance plane.

Public Python API exposes provenance/attestation primitives (`emit_receipt`, `verify_receipt`,
`canonical_receipt_bytes`, `load_schema`, `validate_receipt_v1`, `compute_independence`,
`build_in_toto_statement`, `build_sarif_report`, `canonical_payload_bytes`,
`sign_canonical_payload`, `verify_human_authority`).

Security boundary:
- `receipt/v1` is a provenance/attestation envelope, NOT a replacement for a WORM audit log.
"""

from __future__ import annotations

__version__ = "0.7.4"

from .oracles import capture_command, check_diff_guard, evaluate_assertions
from .receipts import (
    build_in_toto_statement,
    build_sarif_report,
    canonical_receipt_bytes,
    compute_independence,
    emit_receipt,
    verify_receipt,
)
from .schema import load_schema, validate_receipt_v1
from .signing import (
    canonical_payload_bytes,
    sign_canonical_payload,
    verify_human_authority,
)

__all__ = [
    "__version__",
    "capture_command",
    "check_diff_guard",
    "evaluate_assertions",
    "canonical_receipt_bytes",
    "emit_receipt",
    "verify_receipt",
    "load_schema",
    "validate_receipt_v1",
    "compute_independence",
    "build_in_toto_statement",
    "build_sarif_report",
    "canonical_payload_bytes",
    "sign_canonical_payload",
    "verify_human_authority",
]
