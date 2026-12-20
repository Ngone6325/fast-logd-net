"""Sync & async outbound HTTP audit instrumentation for `niquests` backed by `fast-logd`."""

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
    capture_bytes_payload,
    headers_to_raw_pairs,
)
from .config import OutboundAuditConfig

try:
    import niquests as _niquests
except ImportError:  # pragma: no cover - optional runtime dependency
    _niquests = None  # type: ignore[assignment]

_AUDIT_ATTR = "_fast_logd_audited"
_PATCH_LOCK = threading.RLock()
_ORIG_SYNC_SEND: Any = None
_ORIG_ASYNC_SEND: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None

_SyncSessionBase = _niquests.Session if _niquests is not None else object
_AsyncSessionBase = _niquests.AsyncSession if _niquests is not None else object


def _require_niquests() -> Any:
    if _niquests is None:
        raise ImportError(
            "niquests is required for niquests audit instrumentation: install with `pip install niquests`"
        )
    return _niquests


def _inject_trace_header(request: Any, config: OutboundAuditConfig) -> str:
    tid = config.resolve_trace_id()
    hdr = config.propagate_trace_header
    if hdr:
        existing = request.headers.get(hdr)
        if existing:
            tid = tid or str(existing)
        elif tid:
            request.headers[hdr] = tid
    tid, extra = config.outbound_w3c_headers(
        tid,
        has_traceparent=bool(request.headers.get("traceparent")),
        has_tracestate=bool(request.headers.get("tracestate")),
    )
    for k, v in extra:
        request.headers[k] = v
    return tid


def _capture_request_body(
    request: Any, config: OutboundAuditConfig
) -> tuple[Optional[bytes], Optional[str]]:
    method = (request.method or "GET").upper()
    if not config.log_request_body or method in BODYLESS_METHODS:
        return (None, None)
    body = request.body
    if body is None:
        return (None, None)
    ct = request.headers.get("Content-Type", "")
    if not config.matches_body_content_type(ct):
        return (None, None)
    if isinstance(body, (bytes, bytearray, memoryview, str)):
        payload, omitted = capture_bytes_payload(
            body, config.max_body_bytes, config.redact_sensitive
        )
        if omitted:
            return (None, f"exceeds max_body_bytes ({config.max_body_bytes})")
        return (payload, None)
    return (None, "streaming request")


def _capture_response_body(
    response: Any,
    *,
    is_streaming: bool,
    config: OutboundAuditConfig,
) -> tuple[Optional[bytes], Optional[str]]:
    if not config.log_response_body:
        return (None, None)
    ct = response.headers.get("Content-Type", "")
    if not config.matches_body_content_type(ct):
        return (None, None)
    if is_streaming:
        return (None, "streaming response")
    raw_content = getattr(response, "content", None)
    if not isinstance(raw_content, (bytes, bytearray, memoryview)):
        # `niquests.AsyncResponse` returns a coroutine for `.content` when streaming; never block/consume.
        return (None, "streaming response")
    payload, omitted = capture_bytes_payload(
        raw_content, config.max_response_body_bytes, config.redact_sensitive
    )
    if omitted:
        return (None, f"exceeds max_response_body_bytes ({config.max_response_body_bytes})")
    return (payload, None)


def _send_sync_with_audit(
    call_fn: Any,
    request: Any,
    config: OutboundAuditConfig,
    **kwargs: Any,
) -> Any:
    url = str(request.url or "")
    if getattr(request, _AUDIT_ATTR, False) or config.should_skip(url):
        return call_fn(request, **kwargs)

    setattr(request, _AUDIT_ATTR, True)
    method = str(request.method or "GET")
    trace_id = _inject_trace_header(request, config)
    req_headers = headers_to_raw_pairs(request.headers) if config.wants_request_headers else None
    req_body, req_body_omitted = _capture_request_body(request, config)
    is_streaming = bool(kwargs.get("stream", False))

    start = time.perf_counter()
    try:
        response = call_fn(request, **kwargs)
    except BaseException as exc:
        duration_ms = (time.perf_counter() - start) * 1000.0
        config.emit(
            library="niquests",
            method=method,
            url=url,
            status_code=None,
            duration_ms=duration_ms,
            trace_id=trace_id,
            request_headers=req_headers,
            request_body=req_body,
            request_body_omitted=req_body_omitted,
            exc=exc,
        )
        raise

    duration_ms = (time.perf_counter() - start) * 1000.0
    resp_headers = headers_to_raw_pairs(response.headers) if config.wants_response_headers else None
    resp_body, resp_body_omitted = _capture_response_body(
        response, is_streaming=is_streaming, config=config
    )
    config.emit(
        library="niquests",
        method=method,
        url=str(response.url or url),
        status_code=int(response.status_code),
        duration_ms=duration_ms,
        trace_id=trace_id,
        request_headers=req_headers,
        response_headers=resp_headers,
        request_body=req_body,
        request_body_omitted=req_body_omitted,
        response_body=resp_body,
        response_body_omitted=resp_body_omitted,
    )
    return response


async def _send_async_with_audit(
    call_fn: Any,
    request: Any,
    config: OutboundAuditConfig,
    **kwargs: Any,
) -> Any:
    url = str(request.url or "")
    if getattr(request, _AUDIT_ATTR, False) or config.should_skip(url):
        return await call_fn(request, **kwargs)

    setattr(request, _AUDIT_ATTR, True)
    method = str(request.method or "GET")
    trace_id = _inject_trace_header(request, config)
    req_headers = headers_to_raw_pairs(request.headers) if config.wants_request_headers else None
    req_body, req_body_omitted = _capture_request_body(request, config)
    is_streaming = bool(kwargs.get("stream", False))

    start = time.perf_counter()
    try:
        response = await call_fn(request, **kwargs)
    except BaseException as exc:
        duration_ms = (time.perf_counter() - start) * 1000.0
        config.emit(
            library="niquests",
            method=method,
            url=url,
            status_code=None,
            duration_ms=duration_ms,
            trace_id=trace_id,
            request_headers=req_headers,
            request_body=req_body,
            request_body_omitted=req_body_omitted,
            exc=exc,
        )
        raise

    duration_ms = (time.perf_counter() - start) * 1000.0
    resp_headers = headers_to_raw_pairs(response.headers) if config.wants_response_headers else None
    resp_body, resp_body_omitted = _capture_response_body(
        response, is_streaming=is_streaming, config=config
    )
    config.emit(
        library="niquests",
        method=method,
        url=str(response.url or url),
        status_code=int(response.status_code),
        duration_ms=duration_ms,
        trace_id=trace_id,
        request_headers=req_headers,
        response_headers=resp_headers,
        request_body=req_body,
        request_body_omitted=req_body_omitted,
        response_body=resp_body,
        response_body_omitted=resp_body_omitted,
    )
    return response


class AuditNiquestsSession(_SyncSessionBase):  # type: ignore[misc]
    """Drop-in sync `niquests.Session` subclass with off-GIL auditing and trace propagation."""

    if TYPE_CHECKING:

        @overload
        def __init__(self, *, config: OutboundAuditConfig) -> None: ...

        @overload
        def __init__(
            self,
            *,
            config: None = None,
            **kwargs: Unpack[OutboundAuditKwargs],
        ) -> None: ...

    def __init__(
        self,
        *,
        config: Optional[OutboundAuditConfig] = None,
        **kwargs: Any,
    ) -> None:
        _require_niquests()
        super().__init__()
        self._audit_config = OutboundAuditConfig.coerce(config, **kwargs)

    def send(self, request: Any, **kwargs: Any) -> Any:
        base_send = super().send
        return _send_sync_with_audit(
            lambda req, **kw: base_send(req, **kw),
            request,
            self._audit_config,
            **kwargs,
        )


class AsyncAuditNiquestsSession(_AsyncSessionBase):  # type: ignore[misc]
    """Drop-in async `niquests.AsyncSession` subclass with off-GIL auditing and trace propagation."""

    if TYPE_CHECKING:

        @overload
        def __init__(self, *, config: OutboundAuditConfig) -> None: ...

        @overload
        def __init__(
            self,
            *,
            config: None = None,
            **kwargs: Unpack[OutboundAuditKwargs],
        ) -> None: ...

    def __init__(
        self,
        *,
        config: Optional[OutboundAuditConfig] = None,
        **kwargs: Any,
    ) -> None:
        _require_niquests()
        super().__init__()
        self._audit_config = OutboundAuditConfig.coerce(config, **kwargs)

    async def send(self, request: Any, **kwargs: Any) -> Any:
        base_send = super().send

        async def _call(req: Any, **kw: Any) -> Any:
            return await base_send(req, **kw)

        return await _send_async_with_audit(_call, request, self._audit_config, **kwargs)


if TYPE_CHECKING:

    @overload
    def instrument_niquests(*, config: OutboundAuditConfig) -> OutboundAuditConfig: ...

    @overload
    def instrument_niquests(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_niquests(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Globally instrument `niquests.Session.send` and `niquests.AsyncSession.send`."""
    niquests = _require_niquests()
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_SYNC_SEND, _ORIG_ASYNC_SEND, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_SYNC_SEND is not None:
            return cfg

        _ORIG_SYNC_SEND = niquests.Session.send
        _ORIG_ASYNC_SEND = niquests.AsyncSession.send

        def _patched_sync_send(self: Any, request: Any, **send_kwargs: Any) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None:
                return _ORIG_SYNC_SEND(self, request, **send_kwargs)
            return _send_sync_with_audit(
                lambda req, **kw: _ORIG_SYNC_SEND(self, req, **kw),
                request,
                active_cfg,
                **send_kwargs,
            )

        async def _patched_async_send(self: Any, request: Any, **send_kwargs: Any) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None:
                return await _ORIG_ASYNC_SEND(self, request, **send_kwargs)

            async def _call(req: Any, **kw: Any) -> Any:
                return await _ORIG_ASYNC_SEND(self, req, **kw)

            return await _send_async_with_audit(_call, request, active_cfg, **send_kwargs)

        niquests.Session.send = _patched_sync_send
        niquests.AsyncSession.send = _patched_async_send
        return cfg


def uninstrument_niquests() -> None:
    """Restore original `niquests.Session.send` and `niquests.AsyncSession.send`."""
    with _PATCH_LOCK:
        global _ORIG_SYNC_SEND, _ORIG_ASYNC_SEND, _ACTIVE_CONFIG
        if _niquests is not None and _ORIG_SYNC_SEND is not None:
            _niquests.Session.send = _ORIG_SYNC_SEND
            _niquests.AsyncSession.send = _ORIG_ASYNC_SEND
        _ORIG_SYNC_SEND = None
        _ORIG_ASYNC_SEND = None
        _ACTIVE_CONFIG = None
