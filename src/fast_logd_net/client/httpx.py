"""Sync & async outbound HTTP audit instrumentation for `httpx` backed by `fast-logd`."""

from __future__ import annotations

import logging
import threading
import time
from typing import TYPE_CHECKING, Any, AsyncIterator, Iterator, Optional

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
    capture_bytes_payload,
    headers_to_raw_pairs,
)
from .config import OutboundAuditConfig

try:
    import httpx as _httpx
except ImportError:  # pragma: no cover - optional runtime dependency
    _httpx = None  # type: ignore[assignment]

_AUDIT_EXT_KEY = "_fast_logd_audited"
_PATCH_LOCK = threading.RLock()
_ORIG_SYNC_SEND: Any = None
_ORIG_ASYNC_SEND: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None
_SAVED_HTTPX_LOG_LEVEL: Optional[int] = None

_SyncBase = _httpx.BaseTransport if _httpx is not None else object
_AsyncBase = _httpx.AsyncBaseTransport if _httpx is not None else object
_SyncStreamBase = _httpx.SyncByteStream if _httpx is not None else object
_AsyncStreamBase = _httpx.AsyncByteStream if _httpx is not None else object


def _require_httpx() -> Any:
    if _httpx is None:
        raise ImportError(
            "httpx is required for httpx audit instrumentation: install with `pip install httpx`"
        )
    return _httpx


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


def _capture_httpx_request_body(
    request: Any, config: OutboundAuditConfig
) -> tuple[Optional[bytes], Optional[str]]:
    if not config.log_request_body or request.method.upper() in BODYLESS_METHODS:
        return (None, None)
    ct = request.headers.get("content-type", "")
    if not config.matches_body_content_type(ct):
        return (None, None)
    if hasattr(request, "_content"):
        payload, omitted = capture_bytes_payload(
            request._content, config.max_body_bytes, config.redact_sensitive
        )
        if omitted:
            return (None, f"exceeds max_body_bytes ({config.max_body_bytes})")
        return (payload, None)
    return (None, "streaming request")


class _SyncTapStream(_SyncStreamBase):  # type: ignore[misc]
    """Pass-through sync byte stream tapping chunks for bounded off-GIL response auditing."""

    def __init__(self, inner: Any, buf: BoundedBodyBuffer, on_done: Any) -> None:
        self._inner = inner
        self._buf = buf
        self._on_done = on_done
        self._finished = False

    def _finish(self) -> None:
        if not self._finished:
            self._finished = True
            payload, omitted = self._buf.finish()
            self._on_done(payload, omitted)

    def __iter__(self) -> Iterator[bytes]:
        try:
            for chunk in self._inner:
                self._buf.append(chunk)
                yield chunk
        finally:
            self._finish()

    def close(self) -> None:
        try:
            self._inner.close()
        finally:
            self._finish()


class _AsyncTapStream(_AsyncStreamBase):  # type: ignore[misc]
    """Pass-through async byte stream tapping chunks for bounded off-GIL response auditing."""

    def __init__(self, inner: Any, buf: BoundedBodyBuffer, on_done: Any) -> None:
        self._inner = inner
        self._buf = buf
        self._on_done = on_done
        self._finished = False

    def _finish(self) -> None:
        if not self._finished:
            self._finished = True
            payload, omitted = self._buf.finish()
            self._on_done(payload, omitted)

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            async for chunk in self._inner:
                self._buf.append(chunk)
                yield chunk
        finally:
            self._finish()

    async def aclose(self) -> None:
        try:
            await self._inner.aclose()
        finally:
            self._finish()


def _attach_or_emit_response(
    *,
    request: Any,
    response: Any,
    config: OutboundAuditConfig,
    start: float,
    trace_id: str,
    req_headers: Optional[list[tuple[bytes, bytes]]],
    req_body: Optional[bytes],
    req_body_omitted: Optional[str],
    is_async: bool,
    already_read: bool,
) -> Any:
    url = str(request.url)
    host = request.url.netloc.decode("ascii", errors="replace") if isinstance(request.url.netloc, bytes) else str(request.url.host or "")
    path = request.url.path or "/"
    resp_headers = headers_to_raw_pairs(response.headers) if config.wants_response_headers else None

    should_capture_resp = config.log_response_body and config.matches_body_content_type(
        response.headers.get("content-type", "")
    )

    if should_capture_resp and not already_read and not hasattr(response, "_content"):
        buf = BoundedBodyBuffer(config.max_response_body_bytes, config.redact_sensitive)

        def _on_done(resp_payload: Optional[bytes], omitted: bool) -> None:
            duration_ms = (time.perf_counter() - start) * 1000.0
            resp_omitted = (
                f"exceeds max_response_body_bytes ({config.max_response_body_bytes})"
                if omitted
                else None
            )
            config.emit(
                library="httpx",
                method=request.method,
                url=url,
                status_code=response.status_code,
                duration_ms=duration_ms,
                trace_id=trace_id,
                host=host,
                path=path,
                request_headers=req_headers,
                response_headers=resp_headers,
                request_body=req_body,
                request_body_omitted=req_body_omitted,
                response_body=resp_payload,
                response_body_omitted=resp_omitted,
            )

        tap_cls = _AsyncTapStream if is_async else _SyncTapStream
        response.stream = tap_cls(response.stream, buf, _on_done)
        return response

    resp_body: Optional[bytes] = None
    resp_body_omitted: Optional[str] = None
    if should_capture_resp:
        raw_content = getattr(response, "_content", None)
        if raw_content is not None:
            resp_body, omitted = capture_bytes_payload(
                raw_content, config.max_response_body_bytes, config.redact_sensitive
            )
            if omitted:
                resp_body_omitted = (
                    f"exceeds max_response_body_bytes ({config.max_response_body_bytes})"
                )

    duration_ms = (time.perf_counter() - start) * 1000.0
    config.emit(
        library="httpx",
        method=request.method,
        url=url,
        status_code=response.status_code,
        duration_ms=duration_ms,
        trace_id=trace_id,
        host=host,
        path=path,
        request_headers=req_headers,
        response_headers=resp_headers,
        request_body=req_body,
        request_body_omitted=req_body_omitted,
        response_body=resp_body,
        response_body_omitted=resp_body_omitted,
    )
    return response


class AuditTransport(_SyncBase):  # type: ignore[misc]
    """Drop-in sync `httpx.BaseTransport` wrapper with off-GIL auditing and trace propagation."""

    if TYPE_CHECKING:

        @overload
        def __init__(self, transport: Any = None, *, config: OutboundAuditConfig) -> None: ...

        @overload
        def __init__(
            self,
            transport: Any = None,
            *,
            config: None = None,
            **kwargs: Unpack[OutboundAuditKwargs],
        ) -> None: ...

    def __init__(
        self,
        transport: Any = None,
        *,
        config: Optional[OutboundAuditConfig] = None,
        **kwargs: Any,
    ) -> None:
        httpx = _require_httpx()
        self._transport = transport if transport is not None else httpx.HTTPTransport()
        self._config = OutboundAuditConfig.coerce(config, **kwargs)

    def handle_request(self, request: Any) -> Any:
        url = str(request.url)
        host = str(request.url.host or "")
        if request.extensions.get(_AUDIT_EXT_KEY) or self._config.should_skip(url, host):
            return self._transport.handle_request(request)

        request.extensions[_AUDIT_EXT_KEY] = True
        trace_id = _inject_trace_header(request, self._config)
        req_headers = (
            headers_to_raw_pairs(request.headers) if self._config.wants_request_headers else None
        )
        req_body, req_body_omitted = _capture_httpx_request_body(request, self._config)
        start = time.perf_counter()
        try:
            response = self._transport.handle_request(request)
        except BaseException as exc:
            duration_ms = (time.perf_counter() - start) * 1000.0
            self._config.emit(
                library="httpx",
                method=request.method,
                url=url,
                status_code=None,
                duration_ms=duration_ms,
                trace_id=trace_id,
                host=host,
                path=request.url.path or "/",
                request_headers=req_headers,
                request_body=req_body,
                request_body_omitted=req_body_omitted,
                exc=exc,
            )
            raise

        return _attach_or_emit_response(
            request=request,
            response=response,
            config=self._config,
            start=start,
            trace_id=trace_id,
            req_headers=req_headers,
            req_body=req_body,
            req_body_omitted=req_body_omitted,
            is_async=False,
            already_read=False,
        )

    def close(self) -> None:
        self._transport.close()


class AsyncAuditTransport(_AsyncBase):  # type: ignore[misc]
    """Drop-in async `httpx.AsyncBaseTransport` wrapper with off-GIL auditing and trace propagation."""

    if TYPE_CHECKING:

        @overload
        def __init__(self, transport: Any = None, *, config: OutboundAuditConfig) -> None: ...

        @overload
        def __init__(
            self,
            transport: Any = None,
            *,
            config: None = None,
            **kwargs: Unpack[OutboundAuditKwargs],
        ) -> None: ...

    def __init__(
        self,
        transport: Any = None,
        *,
        config: Optional[OutboundAuditConfig] = None,
        **kwargs: Any,
    ) -> None:
        httpx = _require_httpx()
        self._transport = transport if transport is not None else httpx.AsyncHTTPTransport()
        self._config = OutboundAuditConfig.coerce(config, **kwargs)

    async def handle_async_request(self, request: Any) -> Any:
        url = str(request.url)
        host = str(request.url.host or "")
        if request.extensions.get(_AUDIT_EXT_KEY) or self._config.should_skip(url, host):
            return await self._transport.handle_async_request(request)

        request.extensions[_AUDIT_EXT_KEY] = True
        trace_id = _inject_trace_header(request, self._config)
        req_headers = (
            headers_to_raw_pairs(request.headers) if self._config.wants_request_headers else None
        )
        req_body, req_body_omitted = _capture_httpx_request_body(request, self._config)
        start = time.perf_counter()
        try:
            response = await self._transport.handle_async_request(request)
        except BaseException as exc:
            duration_ms = (time.perf_counter() - start) * 1000.0
            self._config.emit(
                library="httpx",
                method=request.method,
                url=url,
                status_code=None,
                duration_ms=duration_ms,
                trace_id=trace_id,
                host=host,
                path=request.url.path or "/",
                request_headers=req_headers,
                request_body=req_body,
                request_body_omitted=req_body_omitted,
                exc=exc,
            )
            raise

        return _attach_or_emit_response(
            request=request,
            response=response,
            config=self._config,
            start=start,
            trace_id=trace_id,
            req_headers=req_headers,
            req_body=req_body,
            req_body_omitted=req_body_omitted,
            is_async=True,
            already_read=False,
        )

    async def aclose(self) -> None:
        await self._transport.aclose()


if TYPE_CHECKING:

    @overload
    def instrument_httpx(
        *,
        config: OutboundAuditConfig,
        suppress_httpx_logger: bool = True,
    ) -> OutboundAuditConfig: ...

    @overload
    def instrument_httpx(
        *,
        config: None = None,
        suppress_httpx_logger: bool = True,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_httpx(
    *,
    config: Optional[OutboundAuditConfig] = None,
    suppress_httpx_logger: bool = True,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Globally instrument all `httpx.Client` and `httpx.AsyncClient` requests.

    When `suppress_httpx_logger=True` (default), raises the stdlib `"httpx"` logger to `WARNING`
    so `httpx`'s built-in INFO request log does not duplicate entries or leak unredacted URLs.
    """
    httpx = _require_httpx()
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_SYNC_SEND, _ORIG_ASYNC_SEND, _ACTIVE_CONFIG, _SAVED_HTTPX_LOG_LEVEL
        _ACTIVE_CONFIG = cfg
        if suppress_httpx_logger:
            hx_logger = logging.getLogger("httpx")
            if _SAVED_HTTPX_LOG_LEVEL is None:
                _SAVED_HTTPX_LOG_LEVEL = hx_logger.level
            if hx_logger.level == logging.NOTSET or hx_logger.level < logging.WARNING:
                hx_logger.setLevel(logging.WARNING)
        if _ORIG_SYNC_SEND is not None:
            return cfg

        _ORIG_SYNC_SEND = httpx.Client.send
        _ORIG_ASYNC_SEND = httpx.AsyncClient.send

        def _patched_sync_send(self: Any, request: Any, *args: Any, **send_kwargs: Any) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None or request.extensions.get(_AUDIT_EXT_KEY):
                return _ORIG_SYNC_SEND(self, request, *args, **send_kwargs)
            url = str(request.url)
            host = str(request.url.host or "")
            if active_cfg.should_skip(url, host):
                return _ORIG_SYNC_SEND(self, request, *args, **send_kwargs)

            request.extensions[_AUDIT_EXT_KEY] = True
            trace_id = _inject_trace_header(request, active_cfg)
            req_headers = (
                headers_to_raw_pairs(request.headers) if active_cfg.wants_request_headers else None
            )
            req_body, req_body_omitted = _capture_httpx_request_body(request, active_cfg)
            start = time.perf_counter()
            try:
                response = _ORIG_SYNC_SEND(self, request, *args, **send_kwargs)
            except BaseException as exc:
                duration_ms = (time.perf_counter() - start) * 1000.0
                active_cfg.emit(
                    library="httpx",
                    method=request.method,
                    url=url,
                    status_code=None,
                    duration_ms=duration_ms,
                    trace_id=trace_id,
                    host=host,
                    path=request.url.path or "/",
                    request_headers=req_headers,
                    request_body=req_body,
                    request_body_omitted=req_body_omitted,
                    exc=exc,
                )
                raise

            is_streaming = bool(send_kwargs.get("stream", False))
            return _attach_or_emit_response(
                request=request,
                response=response,
                config=active_cfg,
                start=start,
                trace_id=trace_id,
                req_headers=req_headers,
                req_body=req_body,
                req_body_omitted=req_body_omitted,
                is_async=False,
                already_read=not is_streaming,
            )

        async def _patched_async_send(
            self: Any, request: Any, *args: Any, **send_kwargs: Any
        ) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None or request.extensions.get(_AUDIT_EXT_KEY):
                return await _ORIG_ASYNC_SEND(self, request, *args, **send_kwargs)
            url = str(request.url)
            host = str(request.url.host or "")
            if active_cfg.should_skip(url, host):
                return await _ORIG_ASYNC_SEND(self, request, *args, **send_kwargs)

            request.extensions[_AUDIT_EXT_KEY] = True
            trace_id = _inject_trace_header(request, active_cfg)
            req_headers = (
                headers_to_raw_pairs(request.headers) if active_cfg.wants_request_headers else None
            )
            req_body, req_body_omitted = _capture_httpx_request_body(request, active_cfg)
            start = time.perf_counter()
            try:
                response = await _ORIG_ASYNC_SEND(self, request, *args, **send_kwargs)
            except BaseException as exc:
                duration_ms = (time.perf_counter() - start) * 1000.0
                active_cfg.emit(
                    library="httpx",
                    method=request.method,
                    url=url,
                    status_code=None,
                    duration_ms=duration_ms,
                    trace_id=trace_id,
                    host=host,
                    path=request.url.path or "/",
                    request_headers=req_headers,
                    request_body=req_body,
                    request_body_omitted=req_body_omitted,
                    exc=exc,
                )
                raise

            is_streaming = bool(send_kwargs.get("stream", False))
            return _attach_or_emit_response(
                request=request,
                response=response,
                config=active_cfg,
                start=start,
                trace_id=trace_id,
                req_headers=req_headers,
                req_body=req_body,
                req_body_omitted=req_body_omitted,
                is_async=True,
                already_read=not is_streaming,
            )

        httpx.Client.send = _patched_sync_send
        httpx.AsyncClient.send = _patched_async_send
        return cfg


def uninstrument_httpx() -> None:
    """Restore original `httpx.Client.send`, `httpx.AsyncClient.send`, and `"httpx"` log level."""
    with _PATCH_LOCK:
        global _ORIG_SYNC_SEND, _ORIG_ASYNC_SEND, _ACTIVE_CONFIG, _SAVED_HTTPX_LOG_LEVEL
        if _httpx is not None and _ORIG_SYNC_SEND is not None:
            _httpx.Client.send = _ORIG_SYNC_SEND
            _httpx.AsyncClient.send = _ORIG_ASYNC_SEND
        if _SAVED_HTTPX_LOG_LEVEL is not None:
            logging.getLogger("httpx").setLevel(_SAVED_HTTPX_LOG_LEVEL)
            _SAVED_HTTPX_LOG_LEVEL = None
        _ORIG_SYNC_SEND = None
        _ORIG_ASYNC_SEND = None
        _ACTIVE_CONFIG = None
