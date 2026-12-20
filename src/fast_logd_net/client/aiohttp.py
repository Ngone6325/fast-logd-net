"""Async outbound HTTP audit instrumentation for `aiohttp` backed by `fast-logd`."""

from __future__ import annotations

import threading
import time
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    import sys
    from typing import overload

    if sys.version_info >= (3, 12):
        from typing import Unpack
    else:
        from typing_extensions import Unpack

    from .._types import OutboundAuditKwargs

from .._common import (
    BODYLESS_METHODS,
    BoundedBodyBuffer,
    headers_to_raw_pairs,
)
from .config import OutboundAuditConfig

try:
    import aiohttp as _aiohttp
except ImportError:  # pragma: no cover - optional runtime dependency
    _aiohttp = None  # type: ignore[assignment]

_AUDIT_TRACE_ATTR = "_fast_logd_audit_trace_config"
_PATCH_LOCK = threading.RLock()
_ORIG_SESSION_INIT: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None


def _require_aiohttp() -> Any:
    if _aiohttp is None:
        raise ImportError(
            "aiohttp is required for aiohttp audit instrumentation: install with `pip install aiohttp`"
        )
    return _aiohttp


def _header_get_ci(headers: Any, name: str) -> str:
    if not headers:
        return ""
    val = headers.get(name)
    if val is not None:
        return str(val)
    lower = name.lower()
    for k, v in headers.items():
        if str(k).lower() == lower:
            return str(v)
    return ""


def _build_trace_config(get_config: Any) -> Any:
    aiohttp = _require_aiohttp()
    trace_config = aiohttp.TraceConfig()
    setattr(trace_config, _AUDIT_TRACE_ATTR, True)

    async def on_request_start(_session: Any, ctx: Any, params: Any) -> None:
        cfg: Optional[OutboundAuditConfig] = get_config()
        if cfg is None:
            ctx._fl_skip = True
            return

        url = str(params.url)
        host = str(params.url.host or "")
        if cfg.should_skip(url, host):
            ctx._fl_skip = True
            return

        ctx._fl_skip = False
        ctx._fl_cfg = cfg
        ctx._fl_start = time.perf_counter()
        ctx._fl_method = str(params.method)
        ctx._fl_url = url
        ctx._fl_host = host
        ctx._fl_path = str(params.url.path or "/")
        ctx._fl_req_headers = None
        ctx._fl_req_buf = None
        ctx._fl_resp_buf = None
        ctx._fl_emitted = False

        tid = cfg.resolve_trace_id()
        hdr = cfg.propagate_trace_header
        if hdr:
            existing = _header_get_ci(params.headers, hdr)
            if existing:
                tid = tid or existing
            elif tid:
                params.headers[hdr] = tid
        tid, extra = cfg.outbound_w3c_headers(
            tid,
            has_traceparent=bool(_header_get_ci(params.headers, "traceparent")),
            has_tracestate=bool(_header_get_ci(params.headers, "tracestate")),
        )
        for k, v in extra:
            params.headers[k] = v
        ctx._fl_trace_id = tid

    async def on_request_headers_sent(_session: Any, ctx: Any, params: Any) -> None:
        if getattr(ctx, "_fl_skip", True):
            return
        cfg: OutboundAuditConfig = ctx._fl_cfg
        if cfg.wants_request_headers:
            ctx._fl_req_headers = headers_to_raw_pairs(params.headers)
        if cfg.log_request_body and ctx._fl_method.upper() not in BODYLESS_METHODS:
            ct = _header_get_ci(params.headers, "content-type")
            if cfg.matches_body_content_type(ct):
                ctx._fl_req_buf = BoundedBodyBuffer(cfg.max_body_bytes, cfg.redact_sensitive)

    async def on_request_chunk_sent(_session: Any, ctx: Any, params: Any) -> None:
        buf: Optional[BoundedBodyBuffer] = getattr(ctx, "_fl_req_buf", None)
        if buf is not None and params.chunk:
            buf.append(params.chunk)

    async def on_response_chunk_received(_session: Any, ctx: Any, params: Any) -> None:
        buf: Optional[BoundedBodyBuffer] = getattr(ctx, "_fl_resp_buf", None)
        if buf is not None and params.chunk:
            buf.append(params.chunk)

    def _emit_final(
        ctx: Any,
        *,
        status_code: Optional[int],
        resp_headers: Optional[list[tuple[bytes, bytes]]],
        exc: Optional[BaseException] = None,
    ) -> None:
        if getattr(ctx, "_fl_emitted", True):
            return
        ctx._fl_emitted = True
        cfg: OutboundAuditConfig = ctx._fl_cfg
        duration_ms = (time.perf_counter() - ctx._fl_start) * 1000.0

        req_body: Optional[bytes] = None
        req_body_omitted: Optional[str] = None
        req_buf: Optional[BoundedBodyBuffer] = getattr(ctx, "_fl_req_buf", None)
        if req_buf is not None:
            req_body, omitted = req_buf.finish()
            if omitted:
                req_body_omitted = f"exceeds max_body_bytes ({cfg.max_body_bytes})"

        resp_body: Optional[bytes] = None
        resp_body_omitted: Optional[str] = None
        resp_buf: Optional[BoundedBodyBuffer] = getattr(ctx, "_fl_resp_buf", None)
        if resp_buf is not None:
            resp_body, omitted = resp_buf.finish()
            if omitted:
                resp_body_omitted = (
                    f"exceeds max_response_body_bytes ({cfg.max_response_body_bytes})"
                )

        cfg.emit(
            library="aiohttp",
            method=ctx._fl_method,
            url=ctx._fl_url,
            status_code=status_code,
            duration_ms=duration_ms,
            trace_id=ctx._fl_trace_id,
            host=ctx._fl_host,
            path=ctx._fl_path,
            request_headers=ctx._fl_req_headers,
            response_headers=resp_headers,
            request_body=req_body,
            request_body_omitted=req_body_omitted,
            response_body=resp_body,
            response_body_omitted=resp_body_omitted,
            exc=exc,
        )

    async def on_request_end(_session: Any, ctx: Any, params: Any) -> None:
        if getattr(ctx, "_fl_skip", True):
            return
        cfg: OutboundAuditConfig = ctx._fl_cfg
        response = params.response
        status_code = int(response.status)
        resp_headers = (
            headers_to_raw_pairs(response.raw_headers) if cfg.wants_response_headers else None
        )

        should_capture_resp = cfg.log_response_body and cfg.matches_body_content_type(
            _header_get_ci(response.headers, "content-type")
        )
        if not should_capture_resp:
            _emit_final(ctx, status_code=status_code, resp_headers=resp_headers)
            return

        # `on_response_chunk_received` fires while the caller awaits `resp.read()/json()/text()`.
        # Hook `release()` and `close()` so the audit event emits once after body consumption finishes.
        ctx._fl_resp_buf = BoundedBodyBuffer(cfg.max_response_body_bytes, cfg.redact_sensitive)
        orig_release = response.release
        orig_close = response.close

        def _wrapped_release() -> Any:
            try:
                return orig_release()
            finally:
                _emit_final(ctx, status_code=status_code, resp_headers=resp_headers)

        def _wrapped_close() -> Any:
            try:
                return orig_close()
            finally:
                _emit_final(ctx, status_code=status_code, resp_headers=resp_headers)

        response.release = _wrapped_release
        response.close = _wrapped_close

    async def on_request_exception(_session: Any, ctx: Any, params: Any) -> None:
        if getattr(ctx, "_fl_skip", True):
            return
        _emit_final(ctx, status_code=None, resp_headers=None, exc=params.exception)

    trace_config.on_request_start.append(on_request_start)
    trace_config.on_request_headers_sent.append(on_request_headers_sent)
    trace_config.on_request_chunk_sent.append(on_request_chunk_sent)
    trace_config.on_response_chunk_received.append(on_response_chunk_received)
    trace_config.on_request_end.append(on_request_end)
    trace_config.on_request_exception.append(on_request_exception)
    return trace_config


if TYPE_CHECKING:

    @overload
    def create_aiohttp_trace_config(*, config: OutboundAuditConfig) -> Any: ...

    @overload
    def create_aiohttp_trace_config(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> Any: ...


def create_aiohttp_trace_config(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> Any:
    """Create a standalone `aiohttp.TraceConfig` for explicit per-session auditing."""
    cfg = OutboundAuditConfig.coerce(config, **kwargs)
    return _build_trace_config(lambda: cfg)


if TYPE_CHECKING:

    @overload
    def instrument_aiohttp(*, config: OutboundAuditConfig) -> OutboundAuditConfig: ...

    @overload
    def instrument_aiohttp(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_aiohttp(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Globally instrument newly created `aiohttp.ClientSession` instances."""
    aiohttp = _require_aiohttp()
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_SESSION_INIT, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_SESSION_INIT is not None:
            return cfg

        _ORIG_SESSION_INIT = aiohttp.ClientSession.__init__
        shared_trace = _build_trace_config(lambda: _ACTIVE_CONFIG)

        def _patched_init(self: Any, *args: Any, **init_kwargs: Any) -> None:
            existing = list(init_kwargs.get("trace_configs") or ())
            if not any(getattr(tc, _AUDIT_TRACE_ATTR, False) for tc in existing):
                existing.append(shared_trace)
                init_kwargs["trace_configs"] = existing
            _ORIG_SESSION_INIT(self, *args, **init_kwargs)

        aiohttp.ClientSession.__init__ = _patched_init
        return cfg


def uninstrument_aiohttp() -> None:
    """Restore original `aiohttp.ClientSession.__init__`."""
    with _PATCH_LOCK:
        global _ORIG_SESSION_INIT, _ACTIVE_CONFIG
        if _aiohttp is not None and _ORIG_SESSION_INIT is not None:
            _aiohttp.ClientSession.__init__ = _ORIG_SESSION_INIT
        _ORIG_SESSION_INIT = None
        _ACTIVE_CONFIG = None
