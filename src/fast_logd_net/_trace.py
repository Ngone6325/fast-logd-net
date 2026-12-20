"""W3C Trace Context (`traceparent` / `tracestate`) and deterministic sampling helpers."""

from __future__ import annotations

import hashlib
import os
from contextvars import ContextVar
from typing import Any, Optional

_HEX_LOWER: frozenset[str] = frozenset("0123456789abcdef")
_ZERO_TRACE_ID = "0" * 32
_ZERO_SPAN_ID = "0" * 16
_U64_MOD = float(1 << 64)


def _is_lower_hex(value: str) -> bool:
    return bool(value) and all(ch in _HEX_LOWER for ch in value)


def new_w3c_trace_id() -> str:
    """Generate a non-zero 32-character lowercase hex W3C trace-id."""
    while True:
        tid = os.urandom(16).hex()
        if tid != _ZERO_TRACE_ID:
            return tid


def new_span_id() -> str:
    """Generate a non-zero 16-character lowercase hex W3C span-id / parent-id."""
    while True:
        sid = os.urandom(8).hex()
        if sid != _ZERO_SPAN_ID:
            return sid


def parse_traceparent(value: str) -> Optional[tuple[str, str, int]]:
    """Parse a W3C `traceparent` header into `(trace_id, parent_span_id, trace_flags)`.

    Follows W3C Trace Context Level 1:
    - Version `00` must have exactly 4 `-`-separated fields of lengths `2-32-16-2`.
    - Version `ff` is forbidden.
    - Future versions (`01`..`fe`) allow trailing `-...` fields.
    - `trace_id` and `parent_id` must be lowercase hex and not all zeros.
    """
    if not value:
        return None
    text = value.strip()
    if len(text) < 55:
        return None
    parts = text.split("-")
    if len(parts) < 4:
        return None
    version, trace_id, parent_id, flags = parts[0], parts[1], parts[2], parts[3]
    if len(version) != 2 or not _is_lower_hex(version) or version == "ff":
        return None
    if version == "00" and len(parts) != 4:
        return None
    if len(trace_id) != 32 or trace_id == _ZERO_TRACE_ID or not _is_lower_hex(trace_id):
        return None
    if len(parent_id) != 16 or parent_id == _ZERO_SPAN_ID or not _is_lower_hex(parent_id):
        return None
    if len(flags) != 2 or not _is_lower_hex(flags):
        return None
    return (trace_id, parent_id, int(flags, 16))


def format_traceparent(trace_id: str, span_id: str, sampled: bool = True) -> str:
    """Format a W3C Trace Context version `00` `traceparent` header value."""
    return f"00-{trace_id}-{span_id}-{'01' if sampled else '00'}"


class TraceContext:
    """Active W3C Trace Context bound to the current request/task via `TRACE_CONTEXT`."""

    __slots__ = ("trace_id", "span_id", "parent_span_id", "sampled", "tracestate")

    def __init__(
        self,
        trace_id: str,
        span_id: str,
        parent_span_id: Optional[str] = None,
        sampled: bool = True,
        tracestate: Optional[str] = None,
    ) -> None:
        self.trace_id = trace_id
        self.span_id = span_id
        self.parent_span_id = parent_span_id
        self.sampled = sampled
        self.tracestate = tracestate or None

    def to_traceparent(self) -> str:
        return format_traceparent(self.trace_id, self.span_id, self.sampled)

    def child_traceparent(self, span_id: Optional[str] = None) -> str:
        return format_traceparent(self.trace_id, span_id or new_span_id(), self.sampled)

    def __repr__(self) -> str:
        return (
            f"TraceContext(trace_id={self.trace_id!r}, span_id={self.span_id!r}, "
            f"parent_span_id={self.parent_span_id!r}, sampled={self.sampled!r})"
        )


TRACE_CONTEXT: ContextVar[Optional[TraceContext]] = ContextVar(
    "fast_logd_trace_context", default=None
)


def normalize_sample_rate(sample_rate: float) -> float:
    """Validate and coerce `sample_rate` into `[0.0, 1.0]`."""
    rate = float(sample_rate)
    if rate < 0.0 or rate > 1.0:
        raise ValueError(f"sample_rate must be between 0.0 and 1.0, got {sample_rate!r}")
    return rate


def should_sample_trace_id(trace_id: str, sample_rate: float) -> bool:
    """Deterministically sample a trace id in `[0.0, 1.0]` using BLAKE2b-64.

    Deterministic hashing ensures all services sharing the same `trace_id` and
    `sample_rate` agree on whether to keep or drop the trace.
    """
    if sample_rate >= 1.0:
        return True
    if sample_rate <= 0.0:
        return False
    if not trace_id:
        return int.from_bytes(os.urandom(8), "big") / _U64_MOD < sample_rate
    digest = hashlib.blake2b(trace_id.encode("latin-1", errors="replace"), digest_size=8).digest()
    return (int.from_bytes(digest, "big") / _U64_MOD) < sample_rate


def should_emit_audit(
    *,
    sample_rate: float,
    always_log_errors: bool,
    always_log_slow: bool,
    respect_trace_sampled: bool,
    trace_id: str,
    trace_ctx: Optional[TraceContext],
    is_error: bool,
    is_slow: bool,
) -> bool:
    """Decide whether to emit an audit record under the configured sampling policy."""
    if is_error and always_log_errors:
        return True
    if is_slow and always_log_slow:
        return True
    if respect_trace_sampled and trace_ctx is not None and not trace_ctx.sampled:
        return False
    if sample_rate >= 1.0:
        return True
    if sample_rate <= 0.0:
        return False
    effective_tid = trace_ctx.trace_id if trace_ctx is not None else trace_id
    return should_sample_trace_id(effective_tid, sample_rate)


def build_inbound_trace_context(
    *,
    w3c_enabled: bool,
    generate_w3c: bool,
    traceparent_raw: Optional[str],
    tracestate_raw: Optional[str],
    sample_rate: float,
) -> Optional[TraceContext]:
    """Parse incoming `traceparent`/`tracestate` or mint a root `TraceContext` if requested."""
    if not w3c_enabled:
        return None
    if traceparent_raw:
        parsed = parse_traceparent(traceparent_raw)
        if parsed is not None:
            w3c_tid, parent_span_id, flags = parsed
            return TraceContext(
                trace_id=w3c_tid,
                span_id=new_span_id(),
                parent_span_id=parent_span_id,
                sampled=bool(flags & 0x01),
                tracestate=tracestate_raw.strip() if tracestate_raw else None,
            )
    if generate_w3c:
        w3c_tid = new_w3c_trace_id()
        return TraceContext(
            trace_id=w3c_tid,
            span_id=new_span_id(),
            parent_span_id=None,
            sampled=should_sample_trace_id(w3c_tid, sample_rate),
            tracestate=tracestate_raw.strip() if tracestate_raw else None,
        )
    return None


def attach_trace_fields(
    fields: dict[str, Any],
    log_trace_id: str,
    trace_ctx: Optional[TraceContext],
) -> None:
    """Attach W3C span correlation fields to an audit event dictionary when active."""
    if trace_ctx is None:
        return
    fields["span_id"] = trace_ctx.span_id
    if trace_ctx.parent_span_id:
        fields["parent_span_id"] = trace_ctx.parent_span_id
    fields["trace_flags"] = "01" if trace_ctx.sampled else "00"
    if trace_ctx.trace_id != log_trace_id:
        fields["w3c_trace_id"] = trace_ctx.trace_id
    if trace_ctx.tracestate:
        fields["tracestate"] = trace_ctx.tracestate


def resolve_outbound_w3c_headers(
    *,
    w3c_enabled: bool,
    generate_w3c: bool,
    sample_rate: float,
    has_traceparent: bool,
    has_tracestate: bool,
) -> tuple[Optional[TraceContext], list[tuple[str, str]]]:
    """Return `(active_trace_context, extra_w3c_headers)` for an outbound HTTP or gRPC call.

    When `TRACE_CONTEXT` is already active, propagates a **child** `span_id` on `traceparent`
    while preserving `trace_id`, `sampled` flag, and `tracestate`.
    """
    if not w3c_enabled:
        return (None, [])
    ctx = TRACE_CONTEXT.get()
    if ctx is None and generate_w3c:
        w3c_tid = new_w3c_trace_id()
        ctx = TraceContext(
            trace_id=w3c_tid,
            span_id=new_span_id(),
            parent_span_id=None,
            sampled=should_sample_trace_id(w3c_tid, sample_rate),
        )
    if ctx is None:
        return (None, [])
    headers: list[tuple[str, str]] = []
    if not has_traceparent:
        headers.append(("traceparent", ctx.child_traceparent()))
    if ctx.tracestate and not has_tracestate:
        headers.append(("tracestate", ctx.tracestate))
    return (ctx, headers)
