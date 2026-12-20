"""Shared inbound audit configuration, event emitter, and `fast-logd` auto-setup helper."""

from __future__ import annotations

import logging
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence, Union

import fast_logd

from .._common import (
    DEFAULT_BODY_CONTENT_TYPES,
    DEFAULT_REDACT_KEYS,
    DEFAULT_TRACE_ID_HEADERS,
    BoundedBodyBuffer,
    content_type_matches,
    make_redactor,
    normalize_header_selector,
    redact_query_fast,
    select_raw_headers,
)
from .._multipart import MAX_MULTIPART_SUMMARY_JSON_BYTES, MultipartSummaryTap
from .._semantic import apply_semantic_audit
from .._trace import (
    TRACE_CONTEXT,
    TraceContext,
    attach_trace_fields,
    build_inbound_trace_context,
    normalize_sample_rate,
    should_emit_audit,
)


def maybe_configure_fast_logd(
    *,
    client: Optional[fast_logd.LogClient] = None,
    configure_logging: Optional[bool] = None,
    addr: Optional[str] = None,
    auto_spawn: bool = False,
    daemon_allowed_dirs: Optional[Sequence[Union[str, Path]]] = None,
    daemon_parent_pid: Optional[int] = None,
    console: Union[bool, str] = True,
    file: Optional[Union[str, Path]] = None,
    error_file: Optional[Union[str, Path]] = None,
    level: Union[str, int] = "INFO",
    colorize: bool = True,
    format: Optional[str] = None,
    serialize: bool = False,
    rotation: Any = None,
    retention: Any = "7 days",
    compression: str = "",
    backup_naming: str = "date",
    filters: Optional[Sequence[str]] = None,
    trace_id_var: Optional[ContextVar[str]] = None,
    clean_traceback: bool = True,
) -> fast_logd.LogClient:
    """Configure `fast-logd` if needed and return the active `LogClient`."""
    active_client = client
    should_configure = (
        configure_logging
        if configure_logging is not None
        else (active_client is None and fast_logd.get_client() is None)
    )

    if should_configure:
        configure_kwargs: dict[str, Any] = {
            "addr": addr,
            "console": console,
            "file": file,
            "error_file": error_file,
            "level": level,
            "colorize": colorize,
            "format": format,
            "serialize": serialize,
            "rotation": rotation,
            "retention": retention,
            "compression": compression,
            "backup_naming": backup_naming,
            "filters": filters,
            "trace_id_var": trace_id_var,
            "clean_traceback": clean_traceback,
        }
        if auto_spawn:
            configure_kwargs["auto_spawn"] = auto_spawn
        if daemon_allowed_dirs is not None:
            configure_kwargs["daemon_allowed_dirs"] = daemon_allowed_dirs
        if daemon_parent_pid is not None:
            configure_kwargs["daemon_parent_pid"] = daemon_parent_pid
        active_client = fast_logd.configure(**configure_kwargs)
    elif active_client is None:
        active_client = fast_logd.get_client()

    if active_client is None:
        raise RuntimeError("No active fast_logd client available")
    return active_client


class InboundAuditConfig:
    """Reusable configuration & off-GIL event emitter for non-ASGI inbound web adapters."""

    def __init__(
        self,
        *,
        client: Optional[fast_logd.LogClient] = None,
        logger_name: str = "asgi.access",
        trace_id_var: Optional[ContextVar[str]] = None,
        trace_id_headers: Sequence[str] = DEFAULT_TRACE_ID_HEADERS,
        response_trace_header: Optional[str] = "x-request-id",
        log_request_headers: Union[bool, Iterable[str]] = False,
        log_response_headers: Union[bool, Iterable[str]] = False,
        log_request_body: bool = False,
        log_response_body: bool = False,
        split_request_response: bool = True,
        log_body_content_types: Sequence[str] = DEFAULT_BODY_CONTENT_TYPES,
        max_body_bytes: int = 4096,
        max_response_body_bytes: Optional[int] = None,
        redact_sensitive: bool = True,
        redact_keys: Sequence[str] = DEFAULT_REDACT_KEYS,
        redact_mask: str = "******",
        slow_request_ms: Optional[float] = None,
        warn_on_4xx: bool = True,
        exclude_paths: Iterable[str] = (),
        exclude_prefixes: Iterable[str] = (),
        exclude_methods: Iterable[str] = (),
        trust_proxy_headers: bool = False,
        clean_traceback: bool = True,
        w3c_trace_context: bool = True,
        generate_w3c_trace: bool = False,
        sample_rate: float = 1.0,
        always_log_errors: bool = True,
        always_log_slow: bool = True,
        respect_trace_sampled: bool = False,
        audit_graphql: bool = False,
        audit_jsonrpc: bool = False,
        semantic_paths: Iterable[str] = (),
        log_multipart_summary: bool = False,
        log_multipart_values: bool = False,
    ) -> None:
        self.explicit_client = client
        self.logger_name = logger_name
        self.trace_id_var: ContextVar[str] = (
            trace_id_var if trace_id_var is not None else fast_logd.TRACE_ID
        )
        self.trace_id_headers_bytes: tuple[bytes, ...] = tuple(
            h.strip().lower().encode("latin-1") for h in trace_id_headers if h and h.strip()
        )
        self.response_trace_header: Optional[str] = (
            response_trace_header.strip() if response_trace_header else None
        )
        self.response_trace_header_lower: Optional[str] = (
            self.response_trace_header.lower() if self.response_trace_header else None
        )
        self.response_trace_header_bytes: Optional[bytes] = (
            self.response_trace_header_lower.encode("latin-1")
            if self.response_trace_header_lower
            else None
        )

        self.log_all_headers, self.header_whitelist = normalize_header_selector(log_request_headers)
        self.log_all_resp_headers, self.resp_header_whitelist = normalize_header_selector(
            log_response_headers
        )
        self.log_request_body = log_request_body
        self.log_response_body = log_response_body
        self.split_request_response = split_request_response
        self.body_content_types_bytes: tuple[bytes, ...] = tuple(
            ct.strip().lower().encode("latin-1") for ct in log_body_content_types if ct and ct.strip()
        )
        self.max_body_bytes = max(0, int(max_body_bytes))
        self.max_response_body_bytes = (
            max(0, int(max_response_body_bytes))
            if max_response_body_bytes is not None
            else self.max_body_bytes
        )
        self.redact_sensitive = redact_sensitive
        self.redact_keys_list: Optional[list[str]] = (
            [k.lower() for k in redact_keys if k] if redact_sensitive else None
        )
        self.redact_mask = redact_mask
        self.redactor = make_redactor(self.redact_keys_list, self.redact_mask)
        self.slow_request_ms = slow_request_ms
        self.warn_on_4xx = warn_on_4xx
        self.exclude_paths: frozenset[str] = frozenset(exclude_paths)
        self.exclude_prefixes: tuple[str, ...] = tuple(exclude_prefixes)
        self.exclude_methods: frozenset[str] = frozenset(
            m.strip().upper() for m in exclude_methods if m and m.strip()
        )
        self.trust_proxy_headers = trust_proxy_headers
        self.clean_traceback = clean_traceback
        self.w3c_trace_context = w3c_trace_context
        self.generate_w3c_trace = generate_w3c_trace
        self.sample_rate = normalize_sample_rate(sample_rate)
        self.always_log_errors = always_log_errors
        self.always_log_slow = always_log_slow
        self.respect_trace_sampled = respect_trace_sampled
        self.audit_graphql = audit_graphql
        self.audit_jsonrpc = audit_jsonrpc
        self._semantic_paths: frozenset[str] = frozenset(semantic_paths)
        self.log_multipart_summary = log_multipart_summary
        self.log_multipart_values = log_multipart_values

    @property
    def wants_headers(self) -> bool:
        return self.log_all_headers or bool(self.header_whitelist)

    @property
    def wants_response_headers(self) -> bool:
        return self.log_all_resp_headers or bool(self.resp_header_whitelist)

    def is_excluded(self, path: str, method: Optional[str] = None) -> bool:
        return (
            path in self.exclude_paths
            or bool(self.exclude_prefixes and path.startswith(self.exclude_prefixes))
            or bool(
                self.exclude_methods
                and method
                and method.upper() in self.exclude_methods
            )
        )

    def should_tap_content_type(self, content_type_raw: Union[bytes, str]) -> bool:
        return content_type_matches(content_type_raw, self.body_content_types_bytes)

    def resolve_request_meta(
        self,
        raw_headers: Sequence[tuple[bytes, bytes]],
        default_ip: str = "unknown",
        default_port: int = 0,
    ) -> tuple[str, str, int, bytes]:
        """Extract `(trace_id, client_ip, client_port, content_type_raw)` from raw headers."""
        trace_id, client_ip, client_port, content_type_raw, _trace_ctx = (
            self.resolve_request_meta_with_trace(
                raw_headers, default_ip=default_ip, default_port=default_port
            )
        )
        return trace_id, client_ip, client_port, content_type_raw

    def resolve_request_meta_with_trace(
        self,
        raw_headers: Sequence[tuple[bytes, bytes]],
        default_ip: str = "unknown",
        default_port: int = 0,
    ) -> tuple[str, str, int, bytes, Optional[TraceContext]]:
        """Extract `(trace_id, client_ip, client_port, content_type_raw, trace_ctx)` from headers."""
        incoming_tid: Optional[str] = None
        content_type_raw = b""
        forwarded_for = b""
        real_ip = b""
        traceparent_raw: Optional[str] = None
        tracestate_raw: Optional[str] = None

        for k, v in raw_headers:
            kl = k.lower()
            if incoming_tid is None and kl in self.trace_id_headers_bytes:
                decoded = v.decode("latin-1", errors="replace").strip()
                if decoded:
                    incoming_tid = decoded
            elif kl == b"content-type":
                content_type_raw = v
            elif self.w3c_trace_context and kl == b"traceparent" and traceparent_raw is None:
                traceparent_raw = v.decode("latin-1", errors="replace")
            elif self.w3c_trace_context and kl == b"tracestate" and tracestate_raw is None:
                tracestate_raw = v.decode("latin-1", errors="replace")
            elif self.trust_proxy_headers:
                if kl == b"x-forwarded-for" and not forwarded_for:
                    forwarded_for = v
                elif kl == b"x-real-ip" and not real_ip:
                    real_ip = v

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
        client_ip = default_ip or "unknown"
        client_port = int(default_port or 0)
        if self.trust_proxy_headers:
            if forwarded_for:
                first_hop = forwarded_for.split(b",", 1)[0].strip().decode("latin-1", errors="replace")
                if first_hop:
                    client_ip = first_hop
            elif real_ip:
                ip_str = real_ip.strip().decode("latin-1", errors="replace")
                if ip_str:
                    client_ip = ip_str
        return trace_id, client_ip, client_port, content_type_raw, trace_ctx

    def bind_trace(self, trace_id: str, trace_ctx: Optional[TraceContext]) -> tuple[Any, Any]:
        """Bind `trace_id_var` and (when active) `TRACE_CONTEXT`."""
        tid_token = self.trace_id_var.set(trace_id)
        ctx_token = TRACE_CONTEXT.set(trace_ctx) if trace_ctx is not None else None
        return (tid_token, ctx_token)

    def reset_trace(self, tokens: Any) -> None:
        """Reset tokens returned by `bind_trace()` safely."""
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

    def emit_request(
        self,
        *,
        method: str,
        path: str,
        query_str_raw: str = "",
        route_path: Optional[str] = None,
        client_ip: str = "unknown",
        client_port: int = 0,
        trace_id: str,
        raw_headers: Optional[Sequence[tuple[bytes, bytes]]] = None,
        req_body_buf: Optional[BoundedBodyBuffer] = None,
        req_body: Optional[bytes] = None,
        req_body_omitted: Optional[str] = None,
        trace_ctx: Optional[TraceContext] = None,
    ) -> None:
        """Emit the request-phase (`-->`) event when `split_request_response=True`."""
        if not should_emit_audit(
            sample_rate=self.sample_rate,
            always_log_errors=False,
            always_log_slow=False,
            respect_trace_sampled=self.respect_trace_sampled,
            trace_id=trace_id,
            trace_ctx=trace_ctx,
            is_error=False,
            is_slow=False,
        ):
            return

        raw_payload: Optional[bytes] = req_body
        req_buf_omitted = False
        if not req_body_omitted and req_body_buf is not None:
            raw_payload, req_buf_omitted = req_body_buf.finish()

        sem_fields: dict[str, Any] = {}
        sem_tags: list[str] = []
        if (self.audit_graphql or self.audit_jsonrpc) and (
            not self._semantic_paths or path in self._semantic_paths
        ):
            _sem_level, sem_tags = apply_semantic_audit(
                sem_fields,
                req_body=raw_payload,
                resp_body=None,
                audit_graphql=self.audit_graphql,
                audit_jsonrpc=self.audit_jsonrpc,
                redact_keys=self.redact_keys_list,
                redact_mask=self.redact_mask,
                redactor=self.redactor,
            )

        query_str = (
            redact_query_fast(query_str_raw, self.redact_keys_list, self.redact_mask, self.redactor)
            if query_str_raw
            else ""
        )
        full_target = f"{path}?{query_str}" if query_str else path
        sem_suffix = (" " + " ".join(sem_tags)) if sem_tags else ""
        summary = f"--> {method} {full_target} client={client_ip}{sem_suffix}"

        fields: dict[str, Any] = {
            "direction": "inbound",
            "phase": "request",
            "method": method,
            "path": path,
            "client_ip": client_ip,
            "client_port": client_port,
        }
        if query_str:
            fields["query"] = query_str
        if isinstance(route_path, str) and route_path:
            fields["route"] = route_path
        if sem_fields:
            fields.update(sem_fields)
        attach_trace_fields(fields, trace_id, trace_ctx)

        if not self.log_request_body:
            raw_payload = None
        elif req_body_omitted:
            fields["request_body_omitted"] = req_body_omitted
            summary = f"{summary} request_body=<omitted: {req_body_omitted}>"
            raw_payload = None
        elif req_buf_omitted:
            fields["request_body_omitted"] = f"exceeds max_body_bytes ({self.max_body_bytes})"
            summary = f"{summary} request_body=<omitted: exceeds {self.max_body_bytes}B>"
            raw_payload = None

        selected_req_headers = (
            select_raw_headers(raw_headers, self.log_all_headers, self.header_whitelist)
            if raw_headers
            else None
        )

        client = self.explicit_client or fast_logd.get_client()
        if client is not None:
            if self.redactor is not None:
                client.emit_event(
                    20,
                    "INFO",
                    self.logger_name,
                    summary,
                    trace_id=trace_id,
                    fields=fields,
                    include_fields_in_text=False,
                    raw_pairs=selected_req_headers,
                    raw_pairs_key="request_headers",
                    raw_payload=raw_payload,
                    raw_payload_key="request_body",
                    max_payload_bytes=self.max_body_bytes,
                    redactor=self.redactor,
                )
            else:
                client.emit_event(
                    20,
                    "INFO",
                    self.logger_name,
                    summary,
                    trace_id=trace_id,
                    fields=fields,
                    include_fields_in_text=False,
                    raw_pairs=selected_req_headers,
                    raw_pairs_key="request_headers",
                    raw_payload=raw_payload,
                    raw_payload_key="request_body",
                    max_payload_bytes=self.max_body_bytes,
                    redact_keys=self.redact_keys_list,
                    redact_mask=self.redact_mask,
                )
            return

        logging.getLogger(self.logger_name).log(20, "%s", summary)

    def emit(
        self,
        *,
        method: str,
        path: str,
        query_str_raw: str = "",
        route_path: Optional[str] = None,
        client_ip: str = "unknown",
        client_port: int = 0,
        status_code: int,
        duration_ms: float,
        trace_id: str,
        raw_headers: Optional[Sequence[tuple[bytes, bytes]]] = None,
        resp_raw_headers: Optional[Sequence[tuple[bytes, bytes]]] = None,
        req_body_buf: Optional[BoundedBodyBuffer] = None,
        req_body: Optional[bytes] = None,
        req_body_omitted: Optional[str] = None,
        resp_body_buf: Optional[BoundedBodyBuffer] = None,
        resp_body: Optional[bytes] = None,
        resp_body_omitted: Optional[str] = None,
        exc_text: Optional[str] = None,
        trace_ctx: Optional[TraceContext] = None,
        multipart_tap: Optional[MultipartSummaryTap] = None,
    ) -> None:
        is_split = self.split_request_response
        duration_ms = round(duration_ms, 3)
        is_slow = self.slow_request_ms is not None and duration_ms >= self.slow_request_ms
        raw_payload: Optional[bytes] = req_body
        req_buf_omitted = False
        if not req_body_omitted and req_body_buf is not None:
            raw_payload, req_buf_omitted = req_body_buf.finish()

        resolved_resp_bytes: Optional[bytes] = resp_body
        resp_buf_omitted = False
        if not resp_body_omitted and resp_body_buf is not None:
            resolved_resp_bytes, resp_buf_omitted = resp_body_buf.finish()

        sem_fields: dict[str, Any] = {}
        sem_level: Optional[str] = None
        sem_tags: list[str] = []
        if (self.audit_graphql or self.audit_jsonrpc) and (
            not self._semantic_paths or path in self._semantic_paths
        ):
            sem_level, sem_tags = apply_semantic_audit(
                sem_fields,
                req_body=raw_payload,
                resp_body=resolved_resp_bytes,
                audit_graphql=self.audit_graphql,
                audit_jsonrpc=self.audit_jsonrpc,
                redact_keys=self.redact_keys_list,
                redact_mask=self.redact_mask,
                redactor=self.redactor,
            )

        is_error = exc_text is not None or status_code >= 400 or sem_level is not None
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
        if exc_text is not None or status_code >= 500 or sem_level == "ERROR":
            levelno, levelname = 40, "ERROR"
        elif is_slow or sem_level == "WARNING" or (self.warn_on_4xx and status_code >= 400):
            levelno, levelname = 30, "WARNING"
        else:
            levelno, levelname = 20, "INFO"

        query_str = (
            redact_query_fast(query_str_raw, self.redact_keys_list, self.redact_mask, self.redactor)
            if query_str_raw
            else ""
        )
        full_target = f"{path}?{query_str}" if query_str else path
        slow_suffix = " [SLOW]" if is_slow else ""
        sem_suffix = (" " + " ".join(sem_tags)) if sem_tags else ""
        prefix = "<-- " if is_split else ""
        summary = (
            f"{prefix}{method} {full_target} {status_code} {duration_ms:.2f}ms "
            f"client={client_ip}{slow_suffix}{sem_suffix}"
        )

        fields: dict[str, Any] = {
            "direction": "inbound",
            "method": method,
            "path": path,
            "status": status_code,
            "duration_ms": duration_ms,
            "client_ip": client_ip,
            "client_port": client_port,
        }
        if is_split:
            fields["phase"] = "response"
        if query_str:
            fields["query"] = query_str
        if isinstance(route_path, str) and route_path:
            fields["route"] = route_path
        if is_slow:
            fields["slow"] = True
        if sem_fields:
            fields.update(sem_fields)
        attach_trace_fields(fields, trace_id, trace_ctx)

        if is_split:
            raw_payload = None
        elif req_body_omitted:
            fields["request_body_omitted"] = req_body_omitted
            summary = f"{summary} request_body=<omitted: {req_body_omitted}>"
        elif req_buf_omitted:
            fields["request_body_omitted"] = f"exceeds max_body_bytes ({self.max_body_bytes})"
            summary = f"{summary} request_body=<omitted: exceeds {self.max_body_bytes}B>"
            raw_payload = None

        extra_pairs: Optional[dict[str, Any]] = None
        if resp_raw_headers:
            selected_resp_headers = select_raw_headers(
                resp_raw_headers, self.log_all_resp_headers, self.resp_header_whitelist
            )
            if selected_resp_headers:
                extra_pairs = {"response_headers": selected_resp_headers}

        extra_payloads: Optional[dict[str, bytes]] = None
        max_bytes_map: Optional[dict[str, int]] = None
        if resp_body_omitted:
            fields["response_body_omitted"] = resp_body_omitted
            summary = f"{summary} response_body=<omitted: {resp_body_omitted}>"
        elif resp_buf_omitted:
            fields["response_body_omitted"] = (
                f"exceeds max_response_body_bytes ({self.max_response_body_bytes})"
            )
            summary = f"{summary} response_body=<omitted: exceeds {self.max_response_body_bytes}B>"
            resolved_resp_bytes = None

        if resolved_resp_bytes:
            extra_payloads = {"response_body": resolved_resp_bytes}
            if self.max_response_body_bytes != self.max_body_bytes:
                max_bytes_map = (
                    {"response_body": self.max_response_body_bytes}
                    if is_split
                    else {
                        "request_body": self.max_body_bytes,
                        "response_body": self.max_response_body_bytes,
                    }
                )

        if multipart_tap is not None:
            mp_bytes, mp_tag = multipart_tap.finish_json_bytes()
            if mp_bytes is not None:
                if extra_payloads is None:
                    extra_payloads = {}
                extra_payloads["multipart"] = mp_bytes
                if max_bytes_map is None:
                    max_bytes_map = {}
                max_bytes_map["multipart"] = max(
                    MAX_MULTIPART_SUMMARY_JSON_BYTES, self.max_body_bytes
                )
                if mp_tag:
                    summary = f"{summary} {mp_tag}"

        selected_req_headers = (
            select_raw_headers(raw_headers, self.log_all_headers, self.header_whitelist)
            if (not is_split and raw_headers)
            else None
        )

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
                    raw_pairs=selected_req_headers,
                    raw_pairs_key="request_headers",
                    raw_payload=raw_payload,
                    raw_payload_key="request_body",
                    max_payload_bytes=self.max_body_bytes,
                    extra_pairs=extra_pairs,
                    extra_payloads=extra_payloads,
                    max_payload_bytes_map=max_bytes_map,
                    redactor=self.redactor,
                    exc_text=exc_text,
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
                    raw_pairs=selected_req_headers,
                    raw_pairs_key="request_headers",
                    raw_payload=raw_payload,
                    raw_payload_key="request_body",
                    max_payload_bytes=self.max_body_bytes,
                    extra_pairs=extra_pairs,
                    extra_payloads=extra_payloads,
                    max_payload_bytes_map=max_bytes_map,
                    redact_keys=self.redact_keys_list,
                    redact_mask=self.redact_mask,
                    exc_text=exc_text,
                )
            return

        fallback_logger = logging.getLogger(self.logger_name)
        msg = f"{summary}\n{exc_text}" if exc_text else summary
        fallback_logger.log(levelno, "%s", msg)
