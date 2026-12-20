"""Inbound `aiohttp.web` access & bidirectional audit middleware powered by `fast-logd`."""

from __future__ import annotations

import time
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Optional, Sequence, Union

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
    from aiohttp import web as _web
except ImportError:  # pragma: no cover - optional runtime dependency
    _web = None  # type: ignore[assignment]


def _require_aiohttp_web() -> Any:
    if _web is None:
        raise ImportError(
            "aiohttp is required for aiohttp.web audit middleware: install with `pip install aiohttp`"
        )
    return _web


def _extract_route_canonical(request: Any) -> Optional[str]:
    match_info = getattr(request, "match_info", None)
    route = getattr(match_info, "route", None)
    resource = getattr(route, "resource", None)
    canonical = getattr(resource, "canonical", None)
    return str(canonical) if canonical else None


def _inject_response_trace_header(
    response: Any,
    cfg: InboundAuditConfig,
    trace_id: str,
    trace_ctx: Any = None,
) -> None:
    if not hasattr(response, "headers"):
        return
    hdr_name = cfg.response_trace_header
    if hdr_name and hdr_name not in response.headers:
        response.headers[hdr_name] = trace_id
    if cfg.w3c_trace_context and trace_ctx is not None and "traceparent" not in response.headers:
        response.headers["traceparent"] = trace_ctx.to_traceparent()


def _capture_response_body(
    response: Any,
    cfg: InboundAuditConfig,
    web_mod: Any,
) -> tuple[Optional[bytes], Optional[str]]:
    if not cfg.log_response_body:
        return (None, None)
    if not isinstance(response, web_mod.Response):
        # Skip `StreamResponse`, `FileResponse`, and `WebSocketResponse`.
        return (None, None)
    ct = response.headers.get("Content-Type", "")
    if not cfg.should_tap_content_type(ct):
        return (None, None)
    body = response.body
    if not isinstance(body, (bytes, bytearray, memoryview)):
        return (None, "streaming response")
    payload, omitted = capture_bytes_payload(
        body, cfg.max_response_body_bytes, cfg.redact_sensitive
    )
    if omitted:
        return (None, f"exceeds max_response_body_bytes ({cfg.max_response_body_bytes})")
    return (payload, None)


def create_aiohttp_web_middleware(
    *,
    client: Optional[fast_logd.LogClient] = None,
    logger_name: str = "aiohttp_web.access",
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
) -> Callable[[Any, Callable[[Any], Awaitable[Any]]], Awaitable[Any]]:
    """Create an `aiohttp.web` middleware function backed by `fast-logd` off-GIL workers."""
    web_mod = _require_aiohttp_web()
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

    @web_mod.middleware
    async def _fast_logd_aiohttp_middleware(
        request: Any, handler: Callable[[Any], Awaitable[Any]]
    ) -> Any:
        path = str(request.path or "")
        method = str(request.method or "GET").upper()
        if cfg.is_excluded(path, method):
            return await handler(request)

        raw_headers = headers_to_raw_pairs(request.headers)
        client_ip_default = str(request.remote or "unknown")
        trace_id, client_ip, client_port, content_type_raw, trace_ctx = (
            cfg.resolve_request_meta_with_trace(
                raw_headers, default_ip=client_ip_default, default_port=0
            )
        )
        tokens = cfg.bind_trace(trace_id, trace_ctx)

        query_raw = str(request.query_string or "")
        req_body: Optional[bytes] = None
        req_body_omitted: Optional[str] = None

        if (
            cfg.log_request_body
            and method not in BODYLESS_METHODS
            and getattr(request, "can_read_body", False)
            and cfg.should_tap_content_type(content_type_raw)
        ):
            content_length = request.content_length
            if (
                content_length is not None
                and cfg.max_body_bytes > 0
                and content_length > cfg.max_body_bytes
                and cfg.redact_sensitive
            ):
                req_body_omitted = f"exceeds max_body_bytes ({cfg.max_body_bytes})"
            else:
                # `aiohttp.web.Request.read()` caches bytes in `request._read_bytes` (no double read).
                raw_data = await request.read()
                payload, omitted = capture_bytes_payload(
                    raw_data, cfg.max_body_bytes, cfg.redact_sensitive
                )
                if omitted:
                    req_body_omitted = f"exceeds max_body_bytes ({cfg.max_body_bytes})"
                else:
                    req_body = payload

        if cfg.split_request_response:
            cfg.emit_request(
                method=method,
                path=path,
                query_str_raw=query_raw,
                client_ip=client_ip,
                client_port=client_port,
                trace_id=trace_id,
                raw_headers=raw_headers if cfg.wants_headers else None,
                req_body=req_body,
                req_body_omitted=req_body_omitted,
                trace_ctx=trace_ctx,
            )

        status_code = 500
        resp_raw_headers: Optional[list[tuple[bytes, bytes]]] = None
        resp_body: Optional[bytes] = None
        resp_body_omitted: Optional[str] = None
        exc_text: Optional[str] = None
        start = time.perf_counter()

        try:
            response = await handler(request)
        except web_mod.HTTPException as http_exc:
            _inject_response_trace_header(http_exc, cfg, trace_id, trace_ctx)
            status_code = int(http_exc.status)
            if cfg.wants_response_headers:
                resp_raw_headers = headers_to_raw_pairs(http_exc.headers)
            resp_body, resp_body_omitted = _capture_response_body(http_exc, cfg, web_mod)
            raise
        except BaseException as exc:
            status_code = 500
            exc_text = fast_logd.format_exc_info(exc, clean_traceback=cfg.clean_traceback)
            raise
        else:
            _inject_response_trace_header(response, cfg, trace_id, trace_ctx)
            status_code = int(getattr(response, "status", 200))
            if cfg.wants_response_headers:
                resp_raw_headers = headers_to_raw_pairs(response.headers)
            resp_body, resp_body_omitted = _capture_response_body(response, cfg, web_mod)
            return response
        finally:
            duration_ms = (time.perf_counter() - start) * 1000.0
            cfg.emit(
                method=method,
                path=path,
                query_str_raw=query_raw,
                route_path=_extract_route_canonical(request),
                client_ip=client_ip,
                client_port=client_port,
                status_code=status_code,
                duration_ms=duration_ms,
                trace_id=trace_id,
                raw_headers=raw_headers if cfg.wants_headers else None,
                resp_raw_headers=resp_raw_headers,
                req_body=req_body,
                req_body_omitted=req_body_omitted,
                resp_body=resp_body,
                resp_body_omitted=resp_body_omitted,
                exc_text=exc_text,
                trace_ctx=trace_ctx,
            )
            cfg.reset_trace(tokens)

    return _fast_logd_aiohttp_middleware


def instrument_aiohttp_web(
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
    filters: Optional[Sequence[str]] = ("aiohttp.access",),
    flush_timeout_ms: int = 2000,
    auto_close_on_shutdown: bool = True,
    client: Optional[fast_logd.LogClient] = None,
    logger_name: str = "aiohttp_web.access",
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
    """Attach `fast-logd` audit middleware and cleanup flush hook to an `aiohttp.web.Application`."""
    _require_aiohttp_web()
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

    mw = create_aiohttp_web_middleware(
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
    app.middlewares.insert(0, mw)

    if auto_close_on_shutdown and hasattr(app, "on_cleanup"):

        async def _flush_on_cleanup(_app: Any) -> None:
            if client is not None:
                client.close(flush_timeout_ms)
            else:
                fast_logd.close(flush_timeout_ms)

        app.on_cleanup.append(_flush_on_cleanup)

    return active_client
