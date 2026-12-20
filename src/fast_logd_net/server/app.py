"""One-line ASGI, Starlette, and FastAPI instrumentation helpers for `fast-logd` + `ASGIAccessLogMiddleware`."""

from __future__ import annotations

from contextlib import asynccontextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, Optional, Sequence, Union

if TYPE_CHECKING:
    import sys

    if sys.version_info >= (3, 12):
        from typing import Unpack
    else:
        from typing_extensions import Unpack

    from .._types import InboundAppKwargs

import fast_logd

from .middleware import (
    DEFAULT_BODY_CONTENT_TYPES,
    DEFAULT_REDACT_KEYS,
    DEFAULT_TRACE_ID_HEADERS,
    ASGIAccessLogMiddleware,
)

DEFAULT_STARLETTE_EXCLUDE_PATHS: tuple[str, ...] = ("/health", "/metrics")
DEFAULT_FASTAPI_EXCLUDE_PATHS: tuple[str, ...] = (
    "/health",
    "/metrics",
    "/docs",
    "/redoc",
    "/openapi.json",
)


def instrument_app(
    app: Any,
    *,
    # Optional fast-logd auto-configuration parameters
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
    filters: Optional[Sequence[str]] = ("uvicorn.access",),
    flush_timeout_ms: int = 2000,
    auto_close_on_shutdown: bool = True,
    # ASGIAccessLogMiddleware parameters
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
    exclude_paths: Iterable[str] = DEFAULT_STARLETTE_EXCLUDE_PATHS,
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
    log_sse: bool = True,
    log_websocket: bool = False,
    audit_graphql: bool = False,
    audit_jsonrpc: bool = False,
    semantic_paths: Iterable[str] = (),
    log_multipart_summary: bool = False,
    log_multipart_values: bool = False,
) -> fast_logd.LogClient:
    """Attach `ASGIAccessLogMiddleware` and graceful `fast-logd` shutdown hooks to a Starlette/FastAPI app.

    If `fast_logd.configure()` has not been called yet (or `configure_logging=True`), this helper
    automatically configures `fast-logd` using the supplied sink options and wraps the app's
    existing `lifespan` so all buffered logs are flushed cleanly on server shutdown.
    """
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
        # Only forward auto-spawn options when used so older fast-logd releases remain compatible.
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

    app.add_middleware(
        ASGIAccessLogMiddleware,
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
        log_sse=log_sse,
        log_websocket=log_websocket,
        audit_graphql=audit_graphql,
        audit_jsonrpc=audit_jsonrpc,
        semantic_paths=semantic_paths,
        log_multipart_summary=log_multipart_summary,
        log_multipart_values=log_multipart_values,
    )

    if auto_close_on_shutdown and hasattr(app, "router") and hasattr(app.router, "lifespan_context"):
        original_lifespan = app.router.lifespan_context

        @asynccontextmanager
        async def _wrapped_lifespan(target_app: Any):
            async with original_lifespan(target_app) as state:
                try:
                    yield state
                finally:
                    if client is not None:
                        client.close(flush_timeout_ms)
                    else:
                        fast_logd.close(flush_timeout_ms)

        app.router.lifespan_context = _wrapped_lifespan

    return active_client


def instrument_starlette(
    app: Any,
    *,
    exclude_paths: Iterable[str] = DEFAULT_STARLETTE_EXCLUDE_PATHS,
    **kwargs: Unpack[InboundAppKwargs],
) -> fast_logd.LogClient:
    """One-line instrumentation helper for Starlette applications."""
    return instrument_app(app, exclude_paths=exclude_paths, **kwargs)


def instrument_fastapi(
    app: Any,
    *,
    exclude_paths: Iterable[str] = DEFAULT_FASTAPI_EXCLUDE_PATHS,
    **kwargs: Unpack[InboundAppKwargs],
) -> fast_logd.LogClient:
    """One-line instrumentation helper for FastAPI applications (excludes OpenAPI doc routes by default)."""
    return instrument_app(app, exclude_paths=exclude_paths, **kwargs)
