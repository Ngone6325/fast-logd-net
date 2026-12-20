"""Shared gRPC metadata normalization, protobuf payload redaction, status mapping, and emitter."""

from __future__ import annotations

import json
import logging
from contextvars import ContextVar
from typing import Any, Iterable, Optional, Sequence, Union

import fast_logd

from ._common import (
    DEFAULT_REDACT_KEYS,
    DEFAULT_TRACE_ID_HEADERS,
    capture_bytes_payload,
    make_redactor,
    normalize_header_selector,
    select_raw_headers,
)
from ._trace import (
    TRACE_CONTEXT,
    TraceContext,
    attach_trace_fields,
    build_inbound_trace_context,
    normalize_sample_rate,
    resolve_outbound_w3c_headers,
    should_emit_audit,
)

DEFAULT_GRPC_EXCLUDE_METHODS: tuple[str, ...] = (
    "/grpc.health.v1.Health/Check",
    "/grpc.health.v1.Health/Watch",
)

# Client-side / expected application error codes escalated to WARNING rather than ERROR.
_CLIENT_ERROR_CODES: frozenset[str] = frozenset(
    {
        "CANCELLED",
        "INVALID_ARGUMENT",
        "NOT_FOUND",
        "ALREADY_EXISTS",
        "PERMISSION_DENIED",
        "FAILED_PRECONDITION",
        "OUT_OF_RANGE",
        "UNAUTHENTICATED",
    }
)

# Optional protobuf MessageToJson helper loaded lazily with zero hard runtime dependency.
_MESSAGE_TO_JSON: Any = None
_PROTOBUF_CHECKED = False


def _get_message_to_json() -> Any:
    global _MESSAGE_TO_JSON, _PROTOBUF_CHECKED
    if _PROTOBUF_CHECKED:
        return _MESSAGE_TO_JSON
    _PROTOBUF_CHECKED = True
    try:
        from google.protobuf.json_format import MessageToJson

        _MESSAGE_TO_JSON = MessageToJson
    except ImportError:
        _MESSAGE_TO_JSON = None
    return _MESSAGE_TO_JSON


def extract_service_method(full_method: str) -> tuple[str, str]:
    """Split `'/pkg.Service/Method'` into `('pkg.Service', 'Method')`."""
    cleaned = full_method.lstrip("/")
    if "/" in cleaned:
        service, method = cleaned.split("/", 1)
        return service, method
    return "", cleaned


def parse_grpc_peer(peer: Optional[str]) -> str:
    """Extract clean IP/host from gRPC peer strings like `'ipv4:127.0.0.1:54321'`."""
    if not peer:
        return "unknown"
    if peer.startswith("ipv4:"):
        rest = peer[5:]
        return rest.rsplit(":", 1)[0] if ":" in rest else rest
    if peer.startswith("ipv6:"):
        rest = peer[5:]
        if rest.startswith("[") and "]:" in rest:
            return rest[1 : rest.index("]:")]
        return rest
    return peer


def normalize_grpc_metadata(metadata: Any) -> list[tuple[bytes, bytes]]:
    """Convert gRPC metadata tuples/mappings into raw `(bytes, bytes)` pairs.

    Binary metadata keys ending with `'-bin'` are replaced with a size placeholder
    so arbitrary binary bytes never pollute text or JSONL audit logs.
    """
    if not metadata:
        return []
    iterator = metadata.items() if hasattr(metadata, "items") else metadata
    out: list[tuple[bytes, bytes]] = []
    for k, v in iterator:
        ks = k.decode("latin-1", errors="replace") if isinstance(k, bytes) else str(k)
        kl = ks.lower()
        kb = kl.encode("latin-1", errors="replace")
        if kl.endswith("-bin"):
            length = len(v) if isinstance(v, (bytes, bytearray, memoryview)) else len(str(v))
            vb = f"<binary {length}B>".encode("ascii")
        elif isinstance(v, bytes):
            vb = v
        elif isinstance(v, (bytearray, memoryview)):
            vb = bytes(v)
        else:
            vb = str(v).encode("utf-8", errors="replace")
        out.append((kb, vb))
    return out


def status_info_from_code(code: Any) -> tuple[str, int]:
    """Normalize a `grpc.StatusCode` (or `None`) into `(status_name, numeric_value)`."""
    if code is None:
        return ("OK", 0)
    name = getattr(code, "name", None)
    value = getattr(code, "value", None)
    if isinstance(value, tuple) and value:
        num = int(value[0])
    elif isinstance(value, int):
        num = value
    else:
        num = -1
    return (str(name) if name else "UNKNOWN", num)


def serialize_grpc_payload(
    message: Any,
    max_bytes: int,
    redact_sensitive: bool,
) -> tuple[Optional[bytes], Optional[str]]:
    """Safely convert a gRPC message (protobuf, dict, bytes, or str) into bounded UTF-8 bytes."""
    if message is None:
        return (None, None)

    # Protobuf Message (duck-typed so we never require `google.protobuf` at import time).
    if hasattr(message, "DESCRIPTOR") and hasattr(message, "ByteSize"):
        if max_bytes > 0 and redact_sensitive:
            try:
                if int(message.ByteSize()) > max_bytes:
                    return (None, f"exceeds max_body_bytes ({max_bytes})")
            except Exception:
                pass
        to_json = _get_message_to_json()
        if to_json is None:
            return (None, "protobuf json_format unavailable")
        try:
            text = to_json(
                message,
                preserving_proto_field_name=True,
                always_print_fields_with_no_presence=False,
            )
        except TypeError:
            text = to_json(message, preserving_proto_field_name=True)
        except Exception:
            return (None, "protobuf serialization failed")
        payload, omitted = capture_bytes_payload(text, max_bytes, redact_sensitive)
        if omitted:
            return (None, f"exceeds max_body_bytes ({max_bytes})")
        return (payload, None)

    if isinstance(message, (dict, list)):
        try:
            raw = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        except Exception:
            return (None, "json serialization failed")
        payload, omitted = capture_bytes_payload(raw, max_bytes, redact_sensitive)
        if omitted:
            return (None, f"exceeds max_body_bytes ({max_bytes})")
        return (payload, None)

    if isinstance(message, str):
        payload, omitted = capture_bytes_payload(message, max_bytes, redact_sensitive)
        if omitted:
            return (None, f"exceeds max_body_bytes ({max_bytes})")
        return (payload, None)

    if isinstance(message, (bytes, bytearray, memoryview)):
        data = bytes(message)
        if not data:
            return (None, None)
        if max_bytes > 0 and len(data) > max_bytes and redact_sensitive:
            return (None, f"exceeds max_body_bytes ({max_bytes})")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return (None, f"binary payload ({len(data)}B)")
        payload, omitted = capture_bytes_payload(data, max_bytes, redact_sensitive)
        if omitted:
            return (None, f"exceeds max_body_bytes ({max_bytes})")
        return (payload, None)

    return (None, None)


class GRPCAuditConfig:
    """Shared configuration & off-GIL event emitter for sync and async gRPC interceptors."""

    def __init__(
        self,
        *,
        client: Optional[fast_logd.LogClient] = None,
        logger_name: str = "grpc.access",
        trace_id_var: Optional[ContextVar[str]] = None,
        trace_id_headers: Sequence[str] = DEFAULT_TRACE_ID_HEADERS,
        propagate_trace_header: Optional[str] = "x-request-id",
        generate_trace_id_if_missing: bool = False,
        log_metadata: Union[bool, Iterable[str]] = False,
        log_response_metadata: Union[bool, Iterable[str]] = False,
        log_payload: bool = False,
        log_response_payload: bool = False,
        max_payload_bytes: int = 4096,
        max_response_payload_bytes: Optional[int] = None,
        redact_sensitive: bool = True,
        redact_keys: Sequence[str] = DEFAULT_REDACT_KEYS,
        redact_mask: str = "******",
        slow_request_ms: Optional[float] = None,
        warn_on_client_error: bool = True,
        exclude_methods: Iterable[str] = DEFAULT_GRPC_EXCLUDE_METHODS,
        exclude_prefixes: Iterable[str] = (),
        clean_traceback: bool = True,
        w3c_trace_context: bool = True,
        generate_w3c_trace: bool = False,
        sample_rate: float = 1.0,
        always_log_errors: bool = True,
        always_log_slow: bool = True,
        respect_trace_sampled: bool = False,
    ) -> None:
        self.explicit_client = client
        self.logger_name = logger_name
        self.trace_id_var: ContextVar[str] = (
            trace_id_var if trace_id_var is not None else fast_logd.TRACE_ID
        )
        self.trace_id_headers_bytes: tuple[bytes, ...] = tuple(
            h.strip().lower().encode("latin-1") for h in trace_id_headers if h and h.strip()
        )
        self.propagate_trace_header: Optional[str] = (
            propagate_trace_header.strip().lower() if propagate_trace_header else None
        )
        self.generate_trace_id_if_missing = generate_trace_id_if_missing

        self.log_all_meta, self.meta_whitelist = normalize_header_selector(log_metadata)
        self.log_all_resp_meta, self.resp_meta_whitelist = normalize_header_selector(
            log_response_metadata
        )
        self.log_payload = log_payload
        self.log_response_payload = log_response_payload
        self.max_payload_bytes = max(0, int(max_payload_bytes))
        self.max_response_payload_bytes = (
            max(0, int(max_response_payload_bytes))
            if max_response_payload_bytes is not None
            else self.max_payload_bytes
        )
        self.redact_sensitive = redact_sensitive
        self.redact_keys_list: Optional[list[str]] = (
            [k.lower() for k in redact_keys if k] if redact_sensitive else None
        )
        self.redact_mask = redact_mask
        self.redactor = make_redactor(self.redact_keys_list, self.redact_mask)
        self.slow_request_ms = slow_request_ms
        self.warn_on_client_error = warn_on_client_error
        self.exclude_methods: frozenset[str] = frozenset(exclude_methods)
        self.exclude_prefixes: tuple[str, ...] = tuple(exclude_prefixes)
        self.clean_traceback = clean_traceback
        self.w3c_trace_context = w3c_trace_context
        self.generate_w3c_trace = generate_w3c_trace
        self.sample_rate = normalize_sample_rate(sample_rate)
        self.always_log_errors = always_log_errors
        self.always_log_slow = always_log_slow
        self.respect_trace_sampled = respect_trace_sampled

    @classmethod
    def coerce(
        cls,
        config: Optional["GRPCAuditConfig"] = None,
        *,
        default_logger_name: str = "grpc.access",
        default_exclude_methods: Iterable[str] = DEFAULT_GRPC_EXCLUDE_METHODS,
        **kwargs: Any,
    ) -> "GRPCAuditConfig":
        if config is not None:
            if kwargs:
                raise TypeError("Pass either `config` or keyword arguments, not both")
            return config
        kwargs.setdefault("logger_name", default_logger_name)
        kwargs.setdefault("exclude_methods", default_exclude_methods)
        return cls(**kwargs)

    @property
    def wants_metadata(self) -> bool:
        return self.log_all_meta or bool(self.meta_whitelist)

    @property
    def wants_response_metadata(self) -> bool:
        return self.log_all_resp_meta or bool(self.resp_meta_whitelist)

    def is_excluded(self, full_method: str) -> bool:
        return full_method in self.exclude_methods or bool(
            self.exclude_prefixes and full_method.startswith(self.exclude_prefixes)
        )

    def resolve_incoming_trace_id(self, raw_meta: Sequence[tuple[bytes, bytes]]) -> str:
        trace_id, _trace_ctx = self.resolve_incoming_trace(raw_meta)
        return trace_id

    def resolve_incoming_trace(
        self, raw_meta: Sequence[tuple[bytes, bytes]]
    ) -> tuple[str, Optional[TraceContext]]:
        incoming_tid: Optional[str] = None
        traceparent_raw: Optional[str] = None
        tracestate_raw: Optional[str] = None
        for k, v in raw_meta:
            kl = k.lower()
            if incoming_tid is None and kl in self.trace_id_headers_bytes:
                decoded = v.decode("latin-1", errors="replace").strip()
                if decoded:
                    incoming_tid = decoded
            elif self.w3c_trace_context and kl == b"traceparent" and traceparent_raw is None:
                traceparent_raw = v.decode("latin-1", errors="replace")
            elif self.w3c_trace_context and kl == b"tracestate" and tracestate_raw is None:
                tracestate_raw = v.decode("latin-1", errors="replace")
        trace_ctx = build_inbound_trace_context(
            w3c_enabled=self.w3c_trace_context,
            generate_w3c=self.generate_w3c_trace,
            traceparent_raw=traceparent_raw,
            tracestate_raw=tracestate_raw,
            sample_rate=self.sample_rate,
        )
        trace_id = (
            incoming_tid
            or (trace_ctx.trace_id if trace_ctx is not None else None)
            or fast_logd.next_trace_id()
        )
        return trace_id, trace_ctx

    def bind_trace(self, trace_id: str, trace_ctx: Optional[TraceContext]) -> tuple[Any, Any]:
        tid_token = self.trace_id_var.set(trace_id)
        ctx_token = TRACE_CONTEXT.set(trace_ctx) if trace_ctx is not None else None
        return (tid_token, ctx_token)

    def reset_trace(self, tokens: Any) -> None:
        if tokens is None:
            return
        tid_token, ctx_token = tokens
        if ctx_token is not None:
            try:
                TRACE_CONTEXT.reset(ctx_token)
            except ValueError:
                pass
        if tid_token is not None:
            try:
                self.trace_id_var.reset(tid_token)
            except ValueError:
                pass

    def resolve_outgoing_trace_id(self, raw_meta: Sequence[tuple[bytes, bytes]]) -> tuple[str, bool]:
        """Return `(trace_id, already_present_in_metadata)`."""
        hdr_b = self.propagate_trace_header.encode("latin-1") if self.propagate_trace_header else None
        tid = self.trace_id_var.get()
        if hdr_b is not None:
            for k, v in raw_meta:
                if k.lower() == hdr_b:
                    existing = v.decode("latin-1", errors="replace").strip()
                    if existing:
                        return (tid or existing, True)
        if not tid and self.generate_trace_id_if_missing:
            tid = fast_logd.next_trace_id()
        return (tid, False)

    def outbound_w3c_metadata(
        self,
        raw_meta: Sequence[tuple[bytes, bytes]],
        trace_id: str,
    ) -> tuple[str, list[tuple[str, str]]]:
        """Return `(effective_trace_id, w3c_metadata_pairs)` for an outgoing gRPC call."""
        has_tp = False
        has_ts = False
        for k, _v in raw_meta:
            kl = k.lower()
            if kl == b"traceparent":
                has_tp = True
            elif kl == b"tracestate":
                has_ts = True
        ctx, extra = resolve_outbound_w3c_headers(
            w3c_enabled=self.w3c_trace_context,
            generate_w3c=self.generate_w3c_trace,
            sample_rate=self.sample_rate,
            has_traceparent=has_tp,
            has_tracestate=has_ts,
        )
        if not trace_id and ctx is not None:
            trace_id = ctx.trace_id
        return (trace_id, extra)

    def emit(
        self,
        *,
        direction: str,
        library: str,
        full_method: str,
        rpc_type: str,
        status_code: Any,
        duration_ms: float,
        trace_id: str,
        peer: Optional[str] = None,
        request_metadata: Optional[Sequence[tuple[bytes, bytes]]] = None,
        response_metadata: Optional[Sequence[tuple[bytes, bytes]]] = None,
        trailing_metadata: Optional[Sequence[tuple[bytes, bytes]]] = None,
        request_payload: Optional[bytes] = None,
        request_payload_omitted: Optional[str] = None,
        response_payload: Optional[bytes] = None,
        response_payload_omitted: Optional[str] = None,
        request_msg_count: Optional[int] = None,
        response_msg_count: Optional[int] = None,
        exc: Optional[BaseException] = None,
        exc_text: Optional[str] = None,
        status_details: Optional[str] = None,
    ) -> None:
        duration_ms = round(duration_ms, 3)
        status_name, status_num = status_info_from_code(status_code)
        is_slow = self.slow_request_ms is not None and duration_ms >= self.slow_request_ms
        is_error = status_name != "OK" or exc is not None or exc_text is not None
        trace_ctx: Optional[TraceContext] = TRACE_CONTEXT.get() if self.w3c_trace_context else None
        if not should_emit_audit(
            sample_rate=self.sample_rate,
            always_log_errors=self.always_log_errors,
            always_log_slow=self.always_log_slow,
            respect_trace_sampled=self.respect_trace_sampled,
            trace_id=trace_id,
            trace_ctx=trace_ctx,
            is_error=is_error,
            is_slow=is_slow,
        ):
            return

        if status_name == "OK" and exc is None and exc_text is None:
            levelno, levelname = (30, "WARNING") if is_slow else (20, "INFO")
        elif status_name in _CLIENT_ERROR_CODES and exc_text is None:
            levelno, levelname = (
                (30, "WARNING") if (self.warn_on_client_error or is_slow) else (20, "INFO")
            )
        else:
            levelno, levelname = (40, "ERROR")

        service, method_name = extract_service_method(full_method)
        client_ip = parse_grpc_peer(peer) if peer else ""
        slow_suffix = " [SLOW]" if is_slow else ""
        peer_suffix = f" peer={client_ip}" if (direction == "inbound" and client_ip) else ""
        summary = (
            f"{library} {full_method} [{rpc_type}] {status_name} "
            f"{duration_ms:.2f}ms{peer_suffix}{slow_suffix}"
        )

        fields: dict[str, Any] = {
            "direction": direction,
            "protocol": "grpc",
            "library": library,
            "rpc_type": rpc_type,
            "service": service,
            "grpc_method": method_name,
            "full_method": full_method,
            "status_code": status_name,
            "status": status_num,
            "duration_ms": duration_ms,
        }
        if client_ip:
            fields["peer"] = client_ip
        if is_slow:
            fields["slow"] = True
        if status_details:
            fields["status_details"] = status_details
        if request_msg_count is not None:
            fields["request_stream_count"] = request_msg_count
        if response_msg_count is not None:
            fields["response_stream_count"] = response_msg_count
        if exc is not None:
            fields["error_type"] = type(exc).__name__
        attach_trace_fields(fields, trace_id, trace_ctx)

        if request_payload_omitted:
            fields["request_body_omitted"] = request_payload_omitted
            summary = f"{summary} request_body=<omitted: {request_payload_omitted}>"
        if response_payload_omitted:
            fields["response_body_omitted"] = response_payload_omitted
            summary = f"{summary} response_body=<omitted: {response_payload_omitted}>"

        selected_req_meta = (
            select_raw_headers(request_metadata, self.log_all_meta, self.meta_whitelist)
            if request_metadata
            else None
        )
        extra_pairs: dict[str, Any] = {}
        if response_metadata:
            sel_resp = select_raw_headers(
                response_metadata, self.log_all_resp_meta, self.resp_meta_whitelist
            )
            if sel_resp:
                extra_pairs["response_metadata"] = sel_resp
        if trailing_metadata:
            sel_trail = select_raw_headers(
                trailing_metadata, self.log_all_resp_meta, self.resp_meta_whitelist
            )
            if sel_trail:
                extra_pairs["trailing_metadata"] = sel_trail

        extra_payloads: dict[str, bytes] = {}
        max_bytes_map: dict[str, int] = {}
        if request_payload:
            extra_payloads["request_body"] = request_payload
            max_bytes_map["request_body"] = self.max_payload_bytes
        if response_payload:
            extra_payloads["response_body"] = response_payload
            max_bytes_map["response_body"] = self.max_response_payload_bytes

        resolved_exc_text = exc_text
        if resolved_exc_text is None and exc is not None and status_name not in _CLIENT_ERROR_CODES:
            resolved_exc_text = fast_logd.format_exc_info(exc, clean_traceback=self.clean_traceback)

        client = self.explicit_client or fast_logd.get_client()
        if client is not None:
            if self.redactor is not None:
                client.emit_event(
                    levelno,
                    levelname,
                    self.logger_name,
                    summary,
                    trace_id=trace_id,
                    fields=fields,
                    include_fields_in_text=False,
                    raw_pairs=selected_req_meta,
                    raw_pairs_key="metadata",
                    extra_pairs=extra_pairs if extra_pairs else None,
                    extra_payloads=extra_payloads if extra_payloads else None,
                    max_payload_bytes=self.max_payload_bytes,
                    max_payload_bytes_map=max_bytes_map if max_bytes_map else None,
                    redactor=self.redactor,
                    exc_text=resolved_exc_text,
                )
            else:
                client.emit_event(
                    levelno,
                    levelname,
                    self.logger_name,
                    summary,
                    trace_id=trace_id,
                    fields=fields,
                    include_fields_in_text=False,
                    raw_pairs=selected_req_meta,
                    raw_pairs_key="metadata",
                    extra_pairs=extra_pairs if extra_pairs else None,
                    extra_payloads=extra_payloads if extra_payloads else None,
                    max_payload_bytes=self.max_payload_bytes,
                    max_payload_bytes_map=max_bytes_map if max_bytes_map else None,
                    redact_keys=self.redact_keys_list,
                    redact_mask=self.redact_mask,
                    exc_text=resolved_exc_text,
                )
            return

        fallback_logger = logging.getLogger(self.logger_name)
        msg = f"{summary}\n{resolved_exc_text}" if resolved_exc_text else summary
        fallback_logger.log(levelno, "%s", msg)
