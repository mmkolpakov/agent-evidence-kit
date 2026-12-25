"""Opt-in OpenTelemetry GenAI (`gen_ai.*`) OTLP/HTTP JSON span exporter (zero external SDK required).

Activates ONLY when `OTEL_EXPORTER_OTLP_ENDPOINT` (or explicit `endpoint`) is configured.
Propagates W3C `traceparent` when present and never ships raw prompt/code content.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import time
import urllib.error
import urllib.request
from typing import Any

from . import __version__

_TRACEPARENT_RE = re.compile(r"\A00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}\Z")


def parse_traceparent(raw: str | None) -> tuple[str, str]:
    """Return `(trace_id, parent_span_id)` from a W3C traceparent header, or fresh IDs."""
    m = _TRACEPARENT_RE.match(str(raw or "").strip().lower())
    if m:
        return m.group(1), m.group(2)
    return secrets.token_hex(16), ""


def build_otlp_span_payload(
    *,
    name: str,
    attributes: dict[str, Any],
    start_ns: int | None = None,
    end_ns: int | None = None,
    traceparent: str | None = None,
    status_ok: bool = True,
    service_name: str = "agent-evidence-kit",
) -> dict[str, Any]:
    """Build a standard OTLP/HTTP JSON `ExportTraceServiceRequest` with `gen_ai.*` attributes."""
    now_ns = time.time_ns()
    s_ns = start_ns if start_ns is not None else now_ns
    e_ns = end_ns if end_ns is not None else max(s_ns, now_ns)
    trace_id, parent_span_id = parse_traceparent(traceparent)
    span_id = secrets.token_hex(8)

    otel_attrs: list[dict[str, Any]] = []
    for k, v in sorted(attributes.items()):
        if v is None:
            continue
        if isinstance(v, bool):
            val: dict[str, Any] = {"boolValue": v}
        elif isinstance(v, int):
            val = {"intValue": str(v)}
        elif isinstance(v, float):
            val = {"doubleValue": v}
        else:
            val = {"stringValue": str(v)}
        otel_attrs.append({"key": str(k), "value": val})

    span: dict[str, Any] = {
        "traceId": trace_id,
        "spanId": span_id,
        "name": name,
        "kind": 1,  # SPAN_KIND_INTERNAL
        "startTimeUnixNano": str(s_ns),
        "endTimeUnixNano": str(e_ns),
        "attributes": otel_attrs,
        "status": {"code": 1 if status_ok else 2},
    }
    if parent_span_id:
        span["parentSpanId"] = parent_span_id

    return {
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": service_name}},
                    {"key": "service.version", "value": {"stringValue": __version__}},
                ]
            },
            "scopeSpans": [{
                "scope": {"name": "agent_evidence_kit", "version": __version__},
                "spans": [span],
            }],
        }]
    }


def emit_genai_span(
    *,
    operation: str,
    attributes: dict[str, Any],
    start_ns: int | None = None,
    end_ns: int | None = None,
    traceparent: str | None = None,
    status_ok: bool = True,
    endpoint: str | None = None,
    timeout_s: float = 2.0,
) -> bool:
    """Best-effort, fail-silent OTLP/HTTP JSON span emission (no-op if endpoint unset)."""
    base = (endpoint if endpoint is not None else os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")).strip()
    if not base:
        return False
    url = base.rstrip("/")
    if not url.endswith("/v1/traces"):
        url = f"{url}/v1/traces"
    merged_attrs = {"gen_ai.operation.name": operation, **attributes}
    payload = build_otlp_span_payload(
        name=f"aek.{operation}",
        attributes=merged_attrs,
        start_ns=start_ns,
        end_ns=end_ns,
        traceparent=traceparent,
        status_ok=status_ok,
    )
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s):
            return True
    except (urllib.error.URLError, OSError, ValueError):
        return False
