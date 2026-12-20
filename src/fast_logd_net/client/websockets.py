"""Outbound `websockets` (asyncio & sync) lifecycle audit instrumentation backed by `fast-logd`."""

from __future__ import annotations

import logging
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
from urllib.parse import urlsplit

import fast_logd

from .._common import headers_to_raw_pairs, redact_url_fast
from .._realtime import classify_ws_level, ws_msg_size
from .._trace import TRACE_CONTEXT, attach_trace_fields, should_emit_audit
from .config import OutboundAuditConfig

try:
    import websockets as _ws_pkg
    import websockets.asyncio.client as _ws_aio
    import websockets.sync.client as _ws_sync
except ImportError:  # pragma: no cover - optional runtime dependency
    _ws_pkg = None  # type: ignore[assignment]
    _ws_aio = None  # type: ignore[assignment]
    _ws_sync = None  # type: ignore[assignment]

_PATCH_LOCK = threading.RLock()
_ORIG_AIO_CONNECT: Any = None
_ORIG_SYNC_CONNECT: Any = None
_ORIG_PKG_CONNECT: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None


def _require_websockets() -> tuple[Any, Any]:
    if _ws_aio is None or _ws_sync is None:
        raise ImportError(
            "websockets is required for WebSocket client auditing: install with `pip install websockets`"
        )
    return _ws_aio, _ws_sync


def _inject_ws_headers(
    kwargs: dict[str, Any],
    cfg: OutboundAuditConfig,
    header_kw: str = "additional_headers",
) -> tuple[dict[str, Any], str, list[tuple[bytes, bytes]]]:
    orig = kwargs.get(header_kw)
    raw = headers_to_raw_pairs(orig)
    tid = cfg.resolve_trace_id()
    hdr = cfg.propagate_trace_header
    hdr_lower_b = (cfg.propagate_trace_header_lower or hdr.lower()).encode("latin-1") if hdr else b""
    existing = ""
    has_tp = False
    has_ts = False
    for k, v in raw:
        kl = k.lower()
        if hdr and not existing and kl == hdr_lower_b:
            existing = v.decode("latin-1", errors="replace")
        elif kl == b"traceparent":
            has_tp = True
        elif kl == b"tracestate":
            has_ts = True
    to_add: list[tuple[str, str]] = []
    if hdr:
        if existing:
            tid = tid or existing
        elif tid:
            to_add.append((hdr, tid))
    tid, extra = cfg.outbound_w3c_headers(
        tid, has_traceparent=has_tp, has_tracestate=has_ts
    )
    to_add.extend(extra)
    if not to_add:
        return kwargs, tid, raw

    new_kwargs = dict(kwargs)
    if orig is None:
        merged: Any = dict(to_add)
    elif hasattr(orig, "items"):
        merged = dict(orig.items())
        for k, v in to_add:
            merged[k] = v
    else:
        merged = list(orig)
        merged.extend(to_add)
    new_kwargs[header_kw] = merged
    for k, v in to_add:
        raw.append((k.encode("latin-1"), v.encode("latin-1")))
    return new_kwargs, tid, raw


def _emit_ws_event(
    cfg: OutboundAuditConfig,
    *,
    url: str,
    trace_id: str,
    duration_ms: float,
    rx_count: int,
    tx_count: int,
    rx_bytes: int,
    tx_bytes: int,
    close_code: Optional[int],
    close_reason: Optional[str],
    req_headers: list[tuple[bytes, bytes]],
    exc: Optional[BaseException] = None,
) -> None:
    duration_ms = round(duration_ms, 3)
    is_slow = cfg.slow_request_ms is not None and duration_ms >= cfg.slow_request_ms
    levelno, levelname = classify_ws_level(close_code, exc=exc)
    is_error = levelno >= 30
    if levelno == 20 and is_slow:
        levelno, levelname = (30, "WARNING")
    trace_ctx = TRACE_CONTEXT.get() if cfg.w3c_trace_context else None
    if not should_emit_audit(
        sample_rate=cfg.sample_rate,
        always_log_errors=cfg.always_log_errors,
        always_log_slow=cfg.always_log_slow,
        respect_trace_sampled=cfg.respect_trace_sampled,
        trace_id=trace_id,
        trace_ctx=trace_ctx,
        is_error=is_error,
        is_slow=is_slow,
    ):
        return

    redacted_url = redact_url_fast(url, cfg._redact_keys_list, cfg.redact_mask, cfg._redactor)
    parsed = urlsplit(redacted_url)
    host = parsed.netloc or parsed.hostname or ""
    path = parsed.path or "/"
    code_label = str(close_code) if close_code is not None else (f"ERR({type(exc).__name__})" if exc else "CLOSED")
    summary = (
        f"websockets WS {redacted_url} {code_label} {duration_ms:.2f}ms "
        f"tx={tx_count}({tx_bytes}B) rx={rx_count}({rx_bytes}B)"
    )
    fields: dict[str, Any] = {
        "direction": "outbound",
        "protocol": "websocket",
        "library": "websockets",
        "url": redacted_url,
        "host": host,
        "path": path,
        "duration_ms": duration_ms,
        "ws_rx_count": rx_count,
        "ws_tx_count": tx_count,
        "ws_rx_bytes": rx_bytes,
        "ws_tx_bytes": tx_bytes,
    }
    if close_code is not None:
        fields["ws_close_code"] = close_code
    if close_reason:
        fields["ws_close_reason"] = close_reason
    if is_slow:
        fields["slow"] = True
    if exc is not None:
        fields["error_type"] = type(exc).__name__
    attach_trace_fields(fields, trace_id, trace_ctx)

    extra_pairs: dict[str, Any] = {}
    if req_headers:
        sel = cfg.select_request_headers(req_headers)
        if sel:
            extra_pairs["request_headers"] = sel

    exc_text = (
        fast_logd.format_exc_info(exc, clean_traceback=cfg.clean_traceback)
        if exc is not None
        else None
    )
    client = cfg._explicit_client or fast_logd.get_client()
    if client is not None:
        if cfg._redactor is not None:
            client.emit_event(
                levelno,
                levelname,
                cfg.logger_name,
                summary,
                trace_id=trace_id,
                fields=fields,
                include_fields_in_text=False,
                extra_pairs=extra_pairs if extra_pairs else None,
                redactor=cfg._redactor,
                exc_text=exc_text,
            )
        else:
            client.emit_event(
                levelno,
                levelname,
                cfg.logger_name,
                summary,
                trace_id=trace_id,
                fields=fields,
                include_fields_in_text=False,
                extra_pairs=extra_pairs if extra_pairs else None,
                redact_keys=cfg._redact_keys_list,
                redact_mask=cfg.redact_mask,
                exc_text=exc_text,
            )
        return
    fallback = logging.getLogger(cfg.logger_name)
    fallback.log(levelno, "%s", f"{summary}\n{exc_text}" if exc_text else summary)


class _AuditAsyncWSConn:
    def __init__(
        self,
        inner: Any,
        cfg: OutboundAuditConfig,
        url: str,
        trace_id: str,
        req_headers: list[tuple[bytes, bytes]],
        start: float,
    ) -> None:
        self._inner = inner
        self._cfg = cfg
        self._url = url
        self._trace_id = trace_id
        self._req_headers = req_headers
        self._start = start
        self._rx_count = 0
        self._tx_count = 0
        self._rx_bytes = 0
        self._tx_bytes = 0
        self._emitted = False

    def _emit_once(self, exc: Optional[BaseException] = None) -> None:
        if self._emitted:
            return
        self._emitted = True
        close_code = getattr(self._inner, "close_code", None)
        close_reason = getattr(self._inner, "close_reason", None)
        _emit_ws_event(
            self._cfg,
            url=self._url,
            trace_id=self._trace_id,
            duration_ms=(time.perf_counter() - self._start) * 1000.0,
            rx_count=self._rx_count,
            tx_count=self._tx_count,
            rx_bytes=self._rx_bytes,
            tx_bytes=self._tx_bytes,
            close_code=close_code if isinstance(close_code, int) else None,
            close_reason=str(close_reason) if close_reason else None,
            req_headers=self._req_headers,
            exc=exc,
        )

    async def send(self, message: Any, *args: Any, **kwargs: Any) -> Any:
        res = await self._inner.send(message, *args, **kwargs)
        self._tx_count += 1
        self._tx_bytes += ws_msg_size(message)
        return res

    async def recv(self, *args: Any, **kwargs: Any) -> Any:
        msg = await self._inner.recv(*args, **kwargs)
        self._rx_count += 1
        self._rx_bytes += ws_msg_size(msg)
        return msg

    async def close(self, *args: Any, **kwargs: Any) -> Any:
        try:
            return await self._inner.close(*args, **kwargs)
        finally:
            self._emit_once(None)

    def __aiter__(self) -> Any:
        return self._aiter()

    async def _aiter(self) -> Any:
        async for msg in self._inner:
            self._rx_count += 1
            self._rx_bytes += ws_msg_size(msg)
            yield msg

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _AuditAsyncWSConnect:
    def __init__(
        self,
        inner: Any,
        cfg: OutboundAuditConfig,
        url: str,
        trace_id: str,
        req_headers: list[tuple[bytes, bytes]],
    ) -> None:
        self._inner = inner
        self._cfg = cfg
        self._url = url
        self._trace_id = trace_id
        self._req_headers = req_headers
        self._start = time.perf_counter()
        self._proxy: Optional[_AuditAsyncWSConn] = None

    async def __aenter__(self) -> _AuditAsyncWSConn:
        self._start = time.perf_counter()
        try:
            conn = await self._inner.__aenter__()
        except BaseException as exc:
            _emit_ws_event(
                self._cfg,
                url=self._url,
                trace_id=self._trace_id,
                duration_ms=(time.perf_counter() - self._start) * 1000.0,
                rx_count=0,
                tx_count=0,
                rx_bytes=0,
                tx_bytes=0,
                close_code=None,
                close_reason=None,
                req_headers=self._req_headers,
                exc=exc,
            )
            raise
        self._proxy = _AuditAsyncWSConn(
            conn, self._cfg, self._url, self._trace_id, self._req_headers, self._start
        )
        return self._proxy

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        try:
            return await self._inner.__aexit__(exc_type, exc_val, exc_tb)
        finally:
            if self._proxy is not None:
                self._proxy._emit_once(exc_val if exc_type is not None else None)

    def __await__(self) -> Any:
        async def _connect() -> _AuditAsyncWSConn:
            self._start = time.perf_counter()
            try:
                conn = await self._inner
            except BaseException as exc:
                _emit_ws_event(
                    self._cfg,
                    url=self._url,
                    trace_id=self._trace_id,
                    duration_ms=(time.perf_counter() - self._start) * 1000.0,
                    rx_count=0,
                    tx_count=0,
                    rx_bytes=0,
                    tx_bytes=0,
                    close_code=None,
                    close_reason=None,
                    req_headers=self._req_headers,
                    exc=exc,
                )
                raise
            return _AuditAsyncWSConn(
                conn, self._cfg, self._url, self._trace_id, self._req_headers, self._start
            )

        return _connect().__await__()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _AuditSyncWSConn:
    def __init__(
        self,
        inner: Any,
        cfg: OutboundAuditConfig,
        url: str,
        trace_id: str,
        req_headers: list[tuple[bytes, bytes]],
        start: float,
    ) -> None:
        self._inner = inner
        self._cfg = cfg
        self._url = url
        self._trace_id = trace_id
        self._req_headers = req_headers
        self._start = start
        self._rx_count = 0
        self._tx_count = 0
        self._rx_bytes = 0
        self._tx_bytes = 0
        self._emitted = False

    def _emit_once(self, exc: Optional[BaseException] = None) -> None:
        if self._emitted:
            return
        self._emitted = True
        close_code = getattr(self._inner, "close_code", None)
        close_reason = getattr(self._inner, "close_reason", None)
        _emit_ws_event(
            self._cfg,
            url=self._url,
            trace_id=self._trace_id,
            duration_ms=(time.perf_counter() - self._start) * 1000.0,
            rx_count=self._rx_count,
            tx_count=self._tx_count,
            rx_bytes=self._rx_bytes,
            tx_bytes=self._tx_bytes,
            close_code=close_code if isinstance(close_code, int) else None,
            close_reason=str(close_reason) if close_reason else None,
            req_headers=self._req_headers,
            exc=exc,
        )

    def __enter__(self) -> "_AuditSyncWSConn":
        self._inner.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        try:
            return self._inner.__exit__(exc_type, exc_val, exc_tb)
        finally:
            self._emit_once(exc_val if exc_type is not None else None)

    def send(self, message: Any, *args: Any, **kwargs: Any) -> Any:
        res = self._inner.send(message, *args, **kwargs)
        self._tx_count += 1
        self._tx_bytes += ws_msg_size(message)
        return res

    def recv(self, *args: Any, **kwargs: Any) -> Any:
        msg = self._inner.recv(*args, **kwargs)
        self._rx_count += 1
        self._rx_bytes += ws_msg_size(msg)
        return msg

    def close(self, *args: Any, **kwargs: Any) -> Any:
        try:
            return self._inner.close(*args, **kwargs)
        finally:
            self._emit_once(None)

    def __iter__(self) -> Any:
        for msg in self._inner:
            self._rx_count += 1
            self._rx_bytes += ws_msg_size(msg)
            yield msg

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


if TYPE_CHECKING:

    @overload
    def instrument_websockets(*, config: OutboundAuditConfig) -> OutboundAuditConfig: ...

    @overload
    def instrument_websockets(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_websockets(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Globally patch `websockets` asyncio & sync `connect()` for lifecycle auditing."""
    ws_aio, ws_sync = _require_websockets()
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_AIO_CONNECT, _ORIG_SYNC_CONNECT, _ORIG_PKG_CONNECT, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_AIO_CONNECT is not None:
            return cfg

        _ORIG_AIO_CONNECT = ws_aio.connect
        _ORIG_SYNC_CONNECT = ws_sync.connect
        _ORIG_PKG_CONNECT = getattr(_ws_pkg, "connect", None)

        def _patched_aio_connect(uri: str, *args: Any, **conn_kwargs: Any) -> Any:
            active = _ACTIVE_CONFIG
            url = str(uri)
            if active is None or active.should_skip(url):
                return _ORIG_AIO_CONNECT(uri, *args, **conn_kwargs)
            new_kwargs, tid, raw = _inject_ws_headers(conn_kwargs, active, "additional_headers")
            inner = _ORIG_AIO_CONNECT(uri, *args, **new_kwargs)
            return _AuditAsyncWSConnect(inner, active, url, tid, raw)

        def _patched_sync_connect(uri: str, *args: Any, **conn_kwargs: Any) -> Any:
            active = _ACTIVE_CONFIG
            url = str(uri)
            if active is None or active.should_skip(url):
                return _ORIG_SYNC_CONNECT(uri, *args, **conn_kwargs)
            start = time.perf_counter()
            new_kwargs, tid, raw = _inject_ws_headers(conn_kwargs, active, "additional_headers")
            try:
                conn = _ORIG_SYNC_CONNECT(uri, *args, **new_kwargs)
            except BaseException as exc:
                _emit_ws_event(
                    active,
                    url=url,
                    trace_id=tid,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                    rx_count=0,
                    tx_count=0,
                    rx_bytes=0,
                    tx_bytes=0,
                    close_code=None,
                    close_reason=None,
                    req_headers=raw,
                    exc=exc,
                )
                raise
            return _AuditSyncWSConn(conn, active, url, tid, raw, start)

        ws_aio.connect = _patched_aio_connect
        ws_sync.connect = _patched_sync_connect
        if _ORIG_PKG_CONNECT is _ORIG_AIO_CONNECT and _ws_pkg is not None:
            _ws_pkg.connect = _patched_aio_connect
        return cfg


def uninstrument_websockets() -> None:
    """Restore original `websockets` `connect()` callables."""
    with _PATCH_LOCK:
        global _ORIG_AIO_CONNECT, _ORIG_SYNC_CONNECT, _ORIG_PKG_CONNECT, _ACTIVE_CONFIG
        if _ws_aio is not None and _ORIG_AIO_CONNECT is not None:
            _ws_aio.connect = _ORIG_AIO_CONNECT
        if _ws_sync is not None and _ORIG_SYNC_CONNECT is not None:
            _ws_sync.connect = _ORIG_SYNC_CONNECT
        if _ws_pkg is not None and _ORIG_PKG_CONNECT is not None:
            _ws_pkg.connect = _ORIG_PKG_CONNECT
        _ORIG_AIO_CONNECT = None
        _ORIG_SYNC_CONNECT = None
        _ORIG_PKG_CONNECT = None
        _ACTIVE_CONFIG = None
