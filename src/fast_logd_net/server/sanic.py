"""Inbound native Sanic access & bidirectional audit middleware powered by `fast-logd`."""

from __future__ import annotations

import time
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence, Union

import fast_logd

from .._common import (
    BODYLESS_METHODS,
    DEFAULT_BODY_CONTENT_TYPES,
    DEFAULT_REDACT_KEYS,
    DEFAULT_TRACE_ID_HEADERS,
    capture_bytes_payload,
    headers_to_raw_pairs,
)
from ._inbound import InboundAuditConfig, maybe_configure_fast_logd

try:
    from sanic.response import ResponseStream as _ResponseStream
except ImportError:  # pragma: no cover - optional runtime dependency
    _ResponseStream = None  # type: ignore[assignment]


def instrument_sanic(
    app: Any,
    *,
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
    filters: Optional[Sequence[str]] = ("sanic.access",),
    flush_timeout_ms: int = 2000,
    auto_close_on_shutdown: bool = True,
    client: Optional[fast_logd.LogClient] = None,
    logger_name: str = "sanic_web.access",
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
    exclude_paths: Iterable[str] = ("/health", "/metrics"),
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
) -> fast_logd.LogClient:
    """Attach native request/response audit middlewares and shutdown flush to a Sanic app."""
    active_client = maybe_configure_fast_logd(
        client=client,
        configure_logging=configure_logging,
        addr=addr,
        auto_spawn=auto_spawn,
        daemon_allowed_dirs=daemon_allowed_dirs,
        daemon_parent_pid=daemon_parent_pid,
        console=console,
        file=file,
        error_file=error_file,
        level=level,
        colorize=colorize,
        format=format,
        serialize=serialize,
        rotation=rotation,
        retention=retention,
        compression=compression,
        backup_naming=backup_naming,
        filters=filters,
        trace_id_var=trace_id_var,
        clean_traceback=clean_traceback,
    )

    cfg = InboundAuditConfig(
        client=client,
        logger_name=logger_name,
        trace_id_var=trace_id_var,
        trace_id_headers=trace_id_headers,
        response_trace_header=response_trace_header,
        log_request_headers=log_request_headers,
        log_response_headers=log_response_headers,
        log_request_body=log_request_body,
        log_response_body=log_response_body,
        split_request_response=split_request_response,
        log_body_content_types=log_body_content_types,
        max_body_bytes=max_body_bytes,
        max_response_body_bytes=max_response_body_bytes,
        redact_sensitive=redact_sensitive,
        redact_keys=redact_keys,
        redact_mask=redact_mask,
        slow_request_ms=slow_request_ms,
        warn_on_4xx=warn_on_4xx,
        exclude_paths=exclude_paths,
        exclude_prefixes=exclude_prefixes,
        exclude_methods=exclude_methods,
        trust_proxy_headers=trust_proxy_headers,
        clean_traceback=clean_traceback,
        w3c_trace_context=w3c_trace_context,
        generate_w3c_trace=generate_w3c_trace,
        sample_rate=sample_rate,
        always_log_errors=always_log_errors,
        always_log_slow=always_log_slow,
        respect_trace_sampled=respect_trace_sampled,
        audit_graphql=audit_graphql,
        audit_jsonrpc=audit_jsonrpc,
        semantic_paths=semantic_paths,
    )

    async def _on_request(request: Any) -> None:
        path = str(request.path or "")
        method = str(request.method or "GET").upper()
        if cfg.is_excluded(path, method):
            request.ctx._fast_logd_excluded = True
            return

        raw_headers = headers_to_raw_pairs(request.headers)
        client_ip_default = str(getattr(request, "ip", None) or "unknown")
        try:
            client_port_default = int(getattr(request, "port", 0) or 0)
        except (TypeError, ValueError):
            client_port_default = 0

        trace_id, client_ip, client_port, content_type_raw, trace_ctx = (
            cfg.resolve_request_meta_with_trace(
                raw_headers, default_ip=client_ip_default, default_port=client_port_default
            )
        )
        tokens = cfg.bind_trace(trace_id, trace_ctx)

        req_body: Optional[bytes] = None
        req_body_omitted: Optional[str] = None
        if cfg.log_request_body and method not in BODYLESS_METHODS and cfg.should_tap_content_type(content_type_raw):
            body_bytes = getattr(request, "body", b"")
            payload, omitted = capture_bytes_payload(
                body_bytes, cfg.max_body_bytes, cfg.redact_sensitive
            )
            if omitted:
                req_body_omitted = f"exceeds max_body_bytes ({cfg.max_body_bytes})"
            else:
                req_body = payload

        request.ctx._fast_logd_excluded = False
        request.ctx._fast_logd_start = time.perf_counter()
        request.ctx._fast_logd_trace_id = trace_id
        request.ctx._fast_logd_trace_ctx = trace_ctx
        request.ctx._fast_logd_token = tokens
        request.ctx._fast_logd_client_ip = client_ip
        request.ctx._fast_logd_client_port = client_port
        request.ctx._fast_logd_raw_headers = raw_headers
        request.ctx._fast_logd_req_body = req_body
        request.ctx._fast_logd_req_body_omitted = req_body_omitted
        request.ctx._fast_logd_req_emitted = False
        if cfg.split_request_response:
            request.ctx._fast_logd_req_emitted = True
            cfg.emit_request(
                method=method,
                path=path,
                query_str_raw=str(getattr(request, "query_string", "") or ""),
                client_ip=client_ip,
                client_port=client_port,
                trace_id=trace_id,
                raw_headers=raw_headers if cfg.wants_headers else None,
                req_body=req_body,
                req_body_omitted=req_body_omitted,
                trace_ctx=trace_ctx,
            )

    async def _on_response(request: Any, response: Any) -> None:
        if getattr(request.ctx, "_fast_logd_excluded", False):
            return
        if getattr(request.ctx, "_fast_logd_emitted", False):
            return
        request.ctx._fast_logd_emitted = True

        token = getattr(request.ctx, "_fast_logd_token", None)
        try:
            start = getattr(request.ctx, "_fast_logd_start", time.perf_counter())
            trace_id = getattr(request.ctx, "_fast_logd_trace_id", "")
            trace_ctx = getattr(request.ctx, "_fast_logd_trace_ctx", None)
            raw_headers = getattr(request.ctx, "_fast_logd_raw_headers", None)
            if not trace_id:
                raw_headers = headers_to_raw_pairs(request.headers)
                trace_id, client_ip, client_port, _ct, trace_ctx = (
                    cfg.resolve_request_meta_with_trace(
                        raw_headers, default_ip=str(getattr(request, "ip", None) or "unknown")
                    )
                )
            else:
                client_ip = getattr(request.ctx, "_fast_logd_client_ip", "unknown")
                client_port = getattr(request.ctx, "_fast_logd_client_port", 0)

            hdr_name = cfg.response_trace_header
            if response is not None and hasattr(response, "headers"):
                if hdr_name and hdr_name not in response.headers:
                    response.headers[hdr_name] = trace_id
                if (
                    cfg.w3c_trace_context
                    and trace_ctx is not None
                    and "traceparent" not in response.headers
                ):
                    response.headers["traceparent"] = trace_ctx.to_traceparent()

            status_code = int(getattr(response, "status", 200) or 200)
            resp_raw_headers = (
                headers_to_raw_pairs(response.headers)
                if cfg.wants_response_headers and response is not None and hasattr(response, "headers")
                else None
            )

            resp_body: Optional[bytes] = None
            resp_body_omitted: Optional[str] = None
            is_stream = _ResponseStream is not None and isinstance(response, _ResponseStream)
            if cfg.log_response_body and response is not None and not is_stream:
                resp_ct = (
                    (response.headers.get("content-type", "") if hasattr(response, "headers") else "")
                    or str(getattr(response, "content_type", "") or "")
                )
                if cfg.should_tap_content_type(resp_ct):
                    raw_resp = getattr(response, "body", None)
                    if isinstance(raw_resp, (bytes, bytearray, memoryview)):
                        payload, omitted = capture_bytes_payload(
                            raw_resp, cfg.max_response_body_bytes, cfg.redact_sensitive
                        )
                        if omitted:
                            resp_body_omitted = (
                                f"exceeds max_response_body_bytes ({cfg.max_response_body_bytes})"
                            )
                        else:
                            resp_body = payload

            route_obj = getattr(request, "route", None)
            route_path = getattr(route_obj, "path", None)
            duration_ms = (time.perf_counter() - start) * 1000.0
            if cfg.split_request_response and not getattr(request.ctx, "_fast_logd_req_emitted", False):
                request.ctx._fast_logd_req_emitted = True
                cfg.emit_request(
                    method=str(request.method or "GET").upper(),
                    path=str(request.path or ""),
                    query_str_raw=str(getattr(request, "query_string", "") or ""),
                    client_ip=client_ip,
                    client_port=client_port,
                    trace_id=trace_id,
                    raw_headers=raw_headers if cfg.wants_headers else None,
                    req_body=getattr(request.ctx, "_fast_logd_req_body", None),
                    req_body_omitted=getattr(request.ctx, "_fast_logd_req_body_omitted", None),
                    trace_ctx=trace_ctx,
                )
            cfg.emit(
                method=str(request.method or "GET").upper(),
                path=str(request.path or ""),
                query_str_raw=str(getattr(request, "query_string", "") or ""),
                route_path=route_path if isinstance(route_path, str) else None,
                client_ip=client_ip,
                client_port=client_port,
                status_code=status_code,
                duration_ms=duration_ms,
                trace_id=trace_id,
                raw_headers=raw_headers if cfg.wants_headers else None,
                resp_raw_headers=resp_raw_headers,
                req_body=getattr(request.ctx, "_fast_logd_req_body", None),
                req_body_omitted=getattr(request.ctx, "_fast_logd_req_body_omitted", None),
                resp_body=resp_body,
                resp_body_omitted=resp_body_omitted,
                trace_ctx=trace_ctx,
            )
        finally:
            cfg.reset_trace(token)

    app.register_middleware(_on_request, attach_to="request")
    app.register_middleware(_on_response, attach_to="response")

    if auto_close_on_shutdown and hasattr(app, "register_listener"):

        async def _flush_on_stop(_app: Any, _loop: Any = None) -> None:
            if client is not None:
                client.close(flush_timeout_ms)
            else:
                fast_logd.close(flush_timeout_ms)

        app.register_listener(_flush_on_stop, "after_server_stop")

    return active_client
