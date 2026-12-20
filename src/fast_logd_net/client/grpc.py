"""Outbound sync (`grpc`) and async (`grpc.aio`) client interceptors backed by `fast-logd`."""

from __future__ import annotations

import collections
import threading
import time
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    import sys
    from typing import overload

    if sys.version_info >= (3, 12):
        from typing import Unpack
    else:
        from typing_extensions import Unpack

    from .._types import GRPCAuditKwargs

from .._grpc_common import (
    DEFAULT_GRPC_EXCLUDE_METHODS,
    GRPCAuditConfig,
    normalize_grpc_metadata,
    serialize_grpc_payload,
)

try:
    import grpc as _grpc
    import grpc.aio as _grpc_aio
except ImportError:  # pragma: no cover - optional runtime dependency
    _grpc = None  # type: ignore[assignment]
    _grpc_aio = None  # type: ignore[assignment]

_IN_GRPC_CLIENT_AUDIT: ContextVar[bool] = ContextVar("fast_logd_in_grpc_client_audit", default=False)
_PATCH_LOCK = threading.RLock()
_ORIG_INSECURE_CHANNEL: Any = None
_ORIG_SECURE_CHANNEL: Any = None
_ORIG_AIO_INSECURE_CHANNEL: Any = None
_ORIG_AIO_SECURE_CHANNEL: Any = None
_ACTIVE_CONFIG: Optional[GRPCAuditConfig] = None


def _require_grpc() -> tuple[Any, Any]:
    if _grpc is None or _grpc_aio is None:
        raise ImportError(
            "grpcio is required for gRPC client auditing: install with `pip install grpcio`"
        )
    return _grpc, _grpc_aio


_SyncBaseCls = _grpc.ClientCallDetails if _grpc is not None else object
_AioBaseCls = _grpc_aio.ClientCallDetails if _grpc_aio is not None else object

if _grpc is not None:
    _SYNC_INTERCEPTOR_BASES: tuple[type, ...] = (
        _grpc.UnaryUnaryClientInterceptor,
        _grpc.UnaryStreamClientInterceptor,
        _grpc.StreamUnaryClientInterceptor,
        _grpc.StreamStreamClientInterceptor,
    )
else:
    _SYNC_INTERCEPTOR_BASES = (object,)

if _grpc_aio is not None:
    _AIO_INTERCEPTOR_BASES: tuple[type, ...] = (
        _grpc_aio.UnaryUnaryClientInterceptor,
        _grpc_aio.UnaryStreamClientInterceptor,
        _grpc_aio.StreamUnaryClientInterceptor,
        _grpc_aio.StreamStreamClientInterceptor,
    )
else:
    _AIO_INTERCEPTOR_BASES = (object,)


class _SyncCallDetails(
    collections.namedtuple(
        "_SyncCallDetails",
        ("method", "timeout", "metadata", "credentials", "wait_for_ready", "compression"),
    ),
    _SyncBaseCls,  # type: ignore[misc]
):
    pass


class _AioCallDetails(
    collections.namedtuple(
        "_AioCallDetails",
        ("method", "timeout", "metadata", "credentials", "wait_for_ready"),
    ),
    _AioBaseCls,  # type: ignore[misc]
):
    pass


def _decode_method(method: Any) -> str:
    if isinstance(method, (bytes, bytearray)):
        return method.decode("utf-8", errors="replace")
    return str(method or "")


def _inject_metadata_sync(details: Any, cfg: GRPCAuditConfig) -> tuple[Any, list[tuple[bytes, bytes]], str]:
    raw_meta = normalize_grpc_metadata(details.metadata)
    tid, present = cfg.resolve_outgoing_trace_id(raw_meta)
    to_add: list[tuple[str, str]] = []
    hdr = cfg.propagate_trace_header
    if hdr and tid and not present:
        to_add.append((hdr, tid))
    tid, w3c_pairs = cfg.outbound_w3c_metadata(raw_meta, tid)
    to_add.extend(w3c_pairs)
    if to_add:
        items = list(details.metadata) if details.metadata else []
        for k, v in to_add:
            items.append((k, v))
            raw_meta.append((k.encode("latin-1"), v.encode("latin-1")))
        new_details = _SyncCallDetails(
            method=details.method,
            timeout=getattr(details, "timeout", None),
            metadata=tuple(items),
            credentials=getattr(details, "credentials", None),
            wait_for_ready=getattr(details, "wait_for_ready", None),
            compression=getattr(details, "compression", None),
        )
        return new_details, raw_meta, tid
    return details, raw_meta, tid


def _inject_metadata_aio(details: Any, cfg: GRPCAuditConfig) -> tuple[Any, list[tuple[bytes, bytes]], str]:
    raw_meta = normalize_grpc_metadata(details.metadata)
    tid, present = cfg.resolve_outgoing_trace_id(raw_meta)
    to_add: list[tuple[str, str]] = []
    hdr = cfg.propagate_trace_header
    if hdr and tid and not present:
        to_add.append((hdr, tid))
    tid, w3c_pairs = cfg.outbound_w3c_metadata(raw_meta, tid)
    to_add.extend(w3c_pairs)
    if to_add:
        items = list(details.metadata) if details.metadata else []
        for k, v in to_add:
            items.append((k, v))
            raw_meta.append((k.encode("latin-1"), v.encode("latin-1")))
        new_details = _AioCallDetails(
            method=details.method,
            timeout=getattr(details, "timeout", None),
            metadata=tuple(items),
            credentials=getattr(details, "credentials", None),
            wait_for_ready=getattr(details, "wait_for_ready", None),
        )
        return new_details, raw_meta, tid
    return details, raw_meta, tid


def _extract_sync_call_meta(call: Any, cfg: GRPCAuditConfig) -> tuple[Any, Optional[str], Any, Any]:
    code = None
    details = None
    init_meta = None
    trail_meta = None
    try:
        code = call.code()
    except Exception:
        pass
    try:
        det = call.details()
        details = str(det) if det else None
    except Exception:
        pass
    if cfg.wants_response_metadata:
        try:
            init_meta = normalize_grpc_metadata(call.initial_metadata()) or None
        except Exception:
            pass
        try:
            trail_meta = normalize_grpc_metadata(call.trailing_metadata()) or None
        except Exception:
            pass
    return code, details, init_meta, trail_meta


class _SyncStreamCallProxy:
    """Pass-through iterator/call proxy counting streamed responses in O(1) memory."""

    def __init__(
        self,
        call: Any,
        *,
        cfg: GRPCAuditConfig,
        full_method: str,
        rpc_type: str,
        start: float,
        trace_id: str,
        req_meta: Optional[list[tuple[bytes, bytes]]],
        req_pay: Optional[bytes],
        req_omit: Optional[str],
        req_count_getter: Any = None,
    ) -> None:
        self._call = call
        self._iter = iter(call)
        self._cfg = cfg
        self._full_method = full_method
        self._rpc_type = rpc_type
        self._start = start
        self._trace_id = trace_id
        self._req_meta = req_meta
        self._req_pay = req_pay
        self._req_omit = req_omit
        self._req_count_getter = req_count_getter
        self._resp_count = 0
        self._emitted = False

    def _emit_once(self, exc: Optional[BaseException] = None) -> None:
        if self._emitted:
            return
        self._emitted = True
        dur = (time.perf_counter() - self._start) * 1000.0
        code, details, init_m, trail_m = _extract_sync_call_meta(self._call, self._cfg)
        self._cfg.emit(
            direction="outbound",
            library="grpc",
            full_method=self._full_method,
            rpc_type=self._rpc_type,
            status_code=code,
            duration_ms=dur,
            trace_id=self._trace_id,
            request_metadata=self._req_meta,
            response_metadata=init_m,
            trailing_metadata=trail_m,
            request_payload=self._req_pay,
            request_payload_omitted=self._req_omit,
            response_payload_omitted="streaming response" if self._cfg.log_response_payload else None,
            request_msg_count=self._req_count_getter() if self._req_count_getter else None,
            response_msg_count=self._resp_count,
            exc=exc,
            status_details=details,
        )

    def __iter__(self) -> "_SyncStreamCallProxy":
        return self

    def __next__(self) -> Any:
        try:
            item = next(self._iter)
        except StopIteration:
            self._emit_once(None)
            raise
        except BaseException as exc:
            self._emit_once(exc)
            raise
        self._resp_count += 1
        return item

    def cancel(self) -> Any:
        res = self._call.cancel()
        self._emit_once(None)
        return res

    def __getattr__(self, name: str) -> Any:
        return getattr(self._call, name)


class GRPCAuditClientInterceptor(*_SYNC_INTERCEPTOR_BASES):  # type: ignore[misc]
    """Sync gRPC client interceptor for all 4 RPC types with trace propagation and redaction."""

    if TYPE_CHECKING:

        @overload
        def __init__(self, *, config: GRPCAuditConfig) -> None: ...

        @overload
        def __init__(
            self,
            *,
            config: None = None,
            **kwargs: Unpack[GRPCAuditKwargs],
        ) -> None: ...

    def __init__(
        self,
        *,
        config: Optional[GRPCAuditConfig] = None,
        **kwargs: Any,
    ) -> None:
        _require_grpc()
        self._cfg = GRPCAuditConfig.coerce(config, default_logger_name="grpc.client", **kwargs)

    def intercept_unary_unary(self, continuation: Any, client_call_details: Any, request: Any) -> Any:
        cfg = self._cfg
        full_method = _decode_method(client_call_details.method)
        if _IN_GRPC_CLIENT_AUDIT.get() or cfg.is_excluded(full_method):
            return continuation(client_call_details, request)

        new_details, raw_meta, trace_id = _inject_metadata_sync(client_call_details, cfg)
        req_meta = raw_meta if cfg.wants_metadata else None
        req_pay, req_omit = (
            serialize_grpc_payload(request, cfg.max_payload_bytes, cfg.redact_sensitive)
            if cfg.log_payload
            else (None, None)
        )
        start = time.perf_counter()
        tok = _IN_GRPC_CLIENT_AUDIT.set(True)
        try:
            call = continuation(new_details, request)
        except BaseException as exc:
            dur = (time.perf_counter() - start) * 1000.0
            cfg.emit(
                direction="outbound",
                library="grpc",
                full_method=full_method,
                rpc_type="unary_unary",
                status_code=getattr(exc, "code", lambda: None)(),
                duration_ms=dur,
                trace_id=trace_id,
                request_metadata=req_meta,
                request_payload=req_pay,
                request_payload_omitted=req_omit,
                exc=exc,
            )
            raise
        finally:
            _IN_GRPC_CLIENT_AUDIT.reset(tok)

        emitted = False

        def _on_done(done_call: Any) -> None:
            nonlocal emitted
            if emitted:
                return
            emitted = True
            dur = (time.perf_counter() - start) * 1000.0
            code, details, init_m, trail_m = _extract_sync_call_meta(done_call, cfg)
            exc = None
            resp_pay, resp_omit = (None, None)
            try:
                exc = done_call.exception()
            except BaseException as e:
                exc = e
            if exc is None and cfg.log_response_payload:
                try:
                    resp_pay, resp_omit = serialize_grpc_payload(
                        done_call.result(), cfg.max_response_payload_bytes, cfg.redact_sensitive
                    )
                except Exception:
                    pass
            cfg.emit(
                direction="outbound",
                library="grpc",
                full_method=full_method,
                rpc_type="unary_unary",
                status_code=code,
                duration_ms=dur,
                trace_id=trace_id,
                request_metadata=req_meta,
                response_metadata=init_m,
                trailing_metadata=trail_m,
                request_payload=req_pay,
                request_payload_omitted=req_omit,
                response_payload=resp_pay,
                response_payload_omitted=resp_omit,
                exc=exc,
                status_details=details,
            )

        if hasattr(call, "add_done_callback"):
            call.add_done_callback(_on_done)
        return call

    def intercept_unary_stream(self, continuation: Any, client_call_details: Any, request: Any) -> Any:
        cfg = self._cfg
        full_method = _decode_method(client_call_details.method)
        if _IN_GRPC_CLIENT_AUDIT.get() or cfg.is_excluded(full_method):
            return continuation(client_call_details, request)

        new_details, raw_meta, trace_id = _inject_metadata_sync(client_call_details, cfg)
        req_meta = raw_meta if cfg.wants_metadata else None
        req_pay, req_omit = (
            serialize_grpc_payload(request, cfg.max_payload_bytes, cfg.redact_sensitive)
            if cfg.log_payload
            else (None, None)
        )
        start = time.perf_counter()
        tok = _IN_GRPC_CLIENT_AUDIT.set(True)
        try:
            call = continuation(new_details, request)
        except BaseException as exc:
            dur = (time.perf_counter() - start) * 1000.0
            cfg.emit(
                direction="outbound",
                library="grpc",
                full_method=full_method,
                rpc_type="unary_stream",
                status_code=getattr(exc, "code", lambda: None)(),
                duration_ms=dur,
                trace_id=trace_id,
                request_metadata=req_meta,
                request_payload=req_pay,
                request_payload_omitted=req_omit,
                exc=exc,
            )
            raise
        finally:
            _IN_GRPC_CLIENT_AUDIT.reset(tok)

        return _SyncStreamCallProxy(
            call,
            cfg=cfg,
            full_method=full_method,
            rpc_type="unary_stream",
            start=start,
            trace_id=trace_id,
            req_meta=req_meta,
            req_pay=req_pay,
            req_omit=req_omit,
        )

    def intercept_stream_unary(
        self, continuation: Any, client_call_details: Any, request_iterator: Any
    ) -> Any:
        cfg = self._cfg
        full_method = _decode_method(client_call_details.method)
        if _IN_GRPC_CLIENT_AUDIT.get() or cfg.is_excluded(full_method):
            return continuation(client_call_details, request_iterator)

        new_details, raw_meta, trace_id = _inject_metadata_sync(client_call_details, cfg)
        req_meta = raw_meta if cfg.wants_metadata else None
        req_count = 0

        def _counting_iter() -> Any:
            nonlocal req_count
            for item in request_iterator:
                req_count += 1
                yield item

        start = time.perf_counter()
        tok = _IN_GRPC_CLIENT_AUDIT.set(True)
        try:
            call = continuation(new_details, _counting_iter())
        except BaseException as exc:
            dur = (time.perf_counter() - start) * 1000.0
            cfg.emit(
                direction="outbound",
                library="grpc",
                full_method=full_method,
                rpc_type="stream_unary",
                status_code=getattr(exc, "code", lambda: None)(),
                duration_ms=dur,
                trace_id=trace_id,
                request_metadata=req_meta,
                request_payload_omitted="streaming request" if cfg.log_payload else None,
                request_msg_count=req_count,
                exc=exc,
            )
            raise
        finally:
            _IN_GRPC_CLIENT_AUDIT.reset(tok)

        emitted = False

        def _on_done(done_call: Any) -> None:
            nonlocal emitted
            if emitted:
                return
            emitted = True
            dur = (time.perf_counter() - start) * 1000.0
            code, details, init_m, trail_m = _extract_sync_call_meta(done_call, cfg)
            exc = None
            resp_pay, resp_omit = (None, None)
            try:
                exc = done_call.exception()
            except BaseException as e:
                exc = e
            if exc is None and cfg.log_response_payload:
                try:
                    resp_pay, resp_omit = serialize_grpc_payload(
                        done_call.result(), cfg.max_response_payload_bytes, cfg.redact_sensitive
                    )
                except Exception:
                    pass
            cfg.emit(
                direction="outbound",
                library="grpc",
                full_method=full_method,
                rpc_type="stream_unary",
                status_code=code,
                duration_ms=dur,
                trace_id=trace_id,
                request_metadata=req_meta,
                response_metadata=init_m,
                trailing_metadata=trail_m,
                request_payload_omitted="streaming request" if cfg.log_payload else None,
                response_payload=resp_pay,
                response_payload_omitted=resp_omit,
                request_msg_count=req_count,
                exc=exc,
                status_details=details,
            )

        if hasattr(call, "add_done_callback"):
            call.add_done_callback(_on_done)
        return call

    def intercept_stream_stream(
        self, continuation: Any, client_call_details: Any, request_iterator: Any
    ) -> Any:
        cfg = self._cfg
        full_method = _decode_method(client_call_details.method)
        if _IN_GRPC_CLIENT_AUDIT.get() or cfg.is_excluded(full_method):
            return continuation(client_call_details, request_iterator)

        new_details, raw_meta, trace_id = _inject_metadata_sync(client_call_details, cfg)
        req_meta = raw_meta if cfg.wants_metadata else None
        req_count = 0

        def _counting_iter() -> Any:
            nonlocal req_count
            for item in request_iterator:
                req_count += 1
                yield item

        start = time.perf_counter()
        tok = _IN_GRPC_CLIENT_AUDIT.set(True)
        try:
            call = continuation(new_details, _counting_iter())
        except BaseException as exc:
            dur = (time.perf_counter() - start) * 1000.0
            cfg.emit(
                direction="outbound",
                library="grpc",
                full_method=full_method,
                rpc_type="stream_stream",
                status_code=getattr(exc, "code", lambda: None)(),
                duration_ms=dur,
                trace_id=trace_id,
                request_metadata=req_meta,
                request_payload_omitted="streaming request" if cfg.log_payload else None,
                request_msg_count=req_count,
                exc=exc,
            )
            raise
        finally:
            _IN_GRPC_CLIENT_AUDIT.reset(tok)

        return _SyncStreamCallProxy(
            call,
            cfg=cfg,
            full_method=full_method,
            rpc_type="stream_stream",
            start=start,
            trace_id=trace_id,
            req_meta=req_meta,
            req_pay=None,
            req_omit="streaming request" if cfg.log_payload else None,
            req_count_getter=lambda: req_count,
        )


async def _extract_aio_call_meta(call: Any, cfg: GRPCAuditConfig) -> tuple[Any, Optional[str], Any, Any]:
    code = None
    details = None
    init_meta = None
    trail_meta = None
    try:
        code = await call.code()
    except Exception:
        pass
    try:
        det = await call.details()
        details = str(det) if det else None
    except Exception:
        pass
    if cfg.wants_response_metadata:
        try:
            init_meta = normalize_grpc_metadata(await call.initial_metadata()) or None
        except Exception:
            pass
        try:
            trail_meta = normalize_grpc_metadata(await call.trailing_metadata()) or None
        except Exception:
            pass
    return code, details, init_meta, trail_meta


class _AsyncUnaryCallBaseMixin:
    """Shared `grpc.aio.Call` delegations so proxies pass `isinstance(..., UnaryUnaryCall)` checks."""

    _call: Any

    def cancel(self) -> bool:
        return bool(self._call.cancel())

    def cancelled(self) -> bool:
        return bool(self._call.cancelled())

    def done(self) -> bool:
        return bool(self._call.done())

    def add_done_callback(self, callback: Any) -> None:
        self._call.add_done_callback(callback)

    def time_remaining(self) -> Any:
        return self._call.time_remaining()

    async def initial_metadata(self) -> Any:
        return await self._call.initial_metadata()

    async def trailing_metadata(self) -> Any:
        return await self._call.trailing_metadata()

    async def code(self) -> Any:
        return await self._call.code()

    async def details(self) -> str:
        return str(await self._call.details())

    async def wait_for_connection(self) -> None:
        await self._call.wait_for_connection()


class _AsyncUnaryCallProxy(
    _AsyncUnaryCallBaseMixin,
    _grpc_aio.UnaryUnaryCall if _grpc_aio is not None else object,  # type: ignore[misc]
):
    """Async unary-unary call proxy supporting both `await stub.Foo(req)` and metadata access."""

    def __init__(
        self,
        call: Any,
        *,
        cfg: GRPCAuditConfig,
        full_method: str,
        rpc_type: str,
        start: float,
        trace_id: str,
        req_meta: Optional[list[tuple[bytes, bytes]]],
        req_pay: Optional[bytes],
        req_omit: Optional[str],
        req_count_getter: Any = None,
    ) -> None:
        self._call = call
        self._cfg = cfg
        self._full_method = full_method
        self._rpc_type = rpc_type
        self._start = start
        self._trace_id = trace_id
        self._req_meta = req_meta
        self._req_pay = req_pay
        self._req_omit = req_omit
        self._req_count_getter = req_count_getter
        self._emitted = False

    async def _finish(self) -> Any:
        resp_pay, resp_omit = (None, None)
        exc: Optional[BaseException] = None
        try:
            resp = await self._call
            if self._cfg.log_response_payload:
                resp_pay, resp_omit = serialize_grpc_payload(
                    resp, self._cfg.max_response_payload_bytes, self._cfg.redact_sensitive
                )
            return resp
        except BaseException as e:
            exc = e
            raise
        finally:
            if not self._emitted:
                self._emitted = True
                dur = (time.perf_counter() - self._start) * 1000.0
                code, details, init_m, trail_m = await _extract_aio_call_meta(self._call, self._cfg)
                if code is None and exc is not None and hasattr(exc, "code"):
                    code = exc.code()
                if details is None and exc is not None and hasattr(exc, "details"):
                    details = str(exc.details()) or None
                self._cfg.emit(
                    direction="outbound",
                    library="grpc.aio",
                    full_method=self._full_method,
                    rpc_type=self._rpc_type,
                    status_code=code,
                    duration_ms=dur,
                    trace_id=self._trace_id,
                    request_metadata=self._req_meta,
                    response_metadata=init_m,
                    trailing_metadata=trail_m,
                    request_payload=self._req_pay,
                    request_payload_omitted=self._req_omit,
                    response_payload=resp_pay,
                    response_payload_omitted=resp_omit,
                    request_msg_count=self._req_count_getter() if self._req_count_getter else None,
                    exc=exc,
                    status_details=details,
                )

    def __await__(self) -> Any:
        return self._finish().__await__()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._call, name)


class _AsyncStreamUnaryCallProxy(
    _AsyncUnaryCallProxy,
    _grpc_aio.StreamUnaryCall if _grpc_aio is not None else object,  # type: ignore[misc]
):
    """Async stream-unary call proxy."""

    async def write(self, request: Any) -> None:
        await self._call.write(request)

    async def done_writing(self) -> None:
        await self._call.done_writing()


class _AsyncStreamCallProxy(
    _AsyncUnaryCallBaseMixin,
    _grpc_aio.UnaryStreamCall if _grpc_aio is not None else object,  # type: ignore[misc]
):
    """Async streaming call proxy counting streamed messages in O(1) memory."""

    def __init__(
        self,
        call: Any,
        *,
        cfg: GRPCAuditConfig,
        full_method: str,
        rpc_type: str,
        start: float,
        trace_id: str,
        req_meta: Optional[list[tuple[bytes, bytes]]],
        req_pay: Optional[bytes],
        req_omit: Optional[str],
        req_count_getter: Any = None,
    ) -> None:
        self._call = call
        self._cfg = cfg
        self._full_method = full_method
        self._rpc_type = rpc_type
        self._start = start
        self._trace_id = trace_id
        self._req_meta = req_meta
        self._req_pay = req_pay
        self._req_omit = req_omit
        self._req_count_getter = req_count_getter
        self._resp_count = 0
        self._emitted = False

    async def _emit_once(self, exc: Optional[BaseException] = None) -> None:
        if self._emitted:
            return
        self._emitted = True
        dur = (time.perf_counter() - self._start) * 1000.0
        code, details, init_m, trail_m = await _extract_aio_call_meta(self._call, self._cfg)
        if code is None and exc is not None and hasattr(exc, "code"):
            code = exc.code()
        if details is None and exc is not None and hasattr(exc, "details"):
            details = str(exc.details()) or None
        self._cfg.emit(
            direction="outbound",
            library="grpc.aio",
            full_method=self._full_method,
            rpc_type=self._rpc_type,
            status_code=code,
            duration_ms=dur,
            trace_id=self._trace_id,
            request_metadata=self._req_meta,
            response_metadata=init_m,
            trailing_metadata=trail_m,
            request_payload=self._req_pay,
            request_payload_omitted=self._req_omit,
            response_payload_omitted="streaming response" if self._cfg.log_response_payload else None,
            request_msg_count=self._req_count_getter() if self._req_count_getter else None,
            response_msg_count=self._resp_count,
            exc=exc,
            status_details=details,
        )

    async def _aiter(self) -> Any:
        exc: Optional[BaseException] = None
        try:
            async for item in self._call:
                self._resp_count += 1
                yield item
        except BaseException as e:
            exc = e
            raise
        finally:
            await self._emit_once(exc)

    def __aiter__(self) -> Any:
        return self._aiter()

    async def read(self) -> Any:
        try:
            item = await self._call.read()
        except BaseException as exc:
            await self._emit_once(exc)
            raise
        if item == _grpc_aio.EOF:
            await self._emit_once(None)
        else:
            self._resp_count += 1
        return item

    def __getattr__(self, name: str) -> Any:
        return getattr(self._call, name)


class _AsyncStreamStreamCallProxy(
    _AsyncStreamCallProxy,
    _grpc_aio.StreamStreamCall if _grpc_aio is not None else object,  # type: ignore[misc]
):
    """Async bidi stream-stream call proxy."""

    async def write(self, request: Any) -> None:
        await self._call.write(request)

    async def done_writing(self) -> None:
        await self._call.done_writing()


class AsyncGRPCAuditClientInterceptor(*_AIO_INTERCEPTOR_BASES):  # type: ignore[misc]
    """Async `grpc.aio` client interceptor for all 4 RPC types with trace propagation and redaction."""

    if TYPE_CHECKING:

        @overload
        def __init__(self, *, config: GRPCAuditConfig) -> None: ...

        @overload
        def __init__(
            self,
            *,
            config: None = None,
            **kwargs: Unpack[GRPCAuditKwargs],
        ) -> None: ...

    def __init__(
        self,
        *,
        config: Optional[GRPCAuditConfig] = None,
        **kwargs: Any,
    ) -> None:
        _require_grpc()
        self._cfg = GRPCAuditConfig.coerce(config, default_logger_name="grpc.client", **kwargs)

    async def intercept_unary_unary(
        self, continuation: Any, client_call_details: Any, request: Any
    ) -> Any:
        cfg = self._cfg
        full_method = _decode_method(client_call_details.method)
        if _IN_GRPC_CLIENT_AUDIT.get() or cfg.is_excluded(full_method):
            return await continuation(client_call_details, request)

        new_details, raw_meta, trace_id = _inject_metadata_aio(client_call_details, cfg)
        req_meta = raw_meta if cfg.wants_metadata else None
        req_pay, req_omit = (
            serialize_grpc_payload(request, cfg.max_payload_bytes, cfg.redact_sensitive)
            if cfg.log_payload
            else (None, None)
        )
        start = time.perf_counter()
        tok = _IN_GRPC_CLIENT_AUDIT.set(True)
        try:
            call = await continuation(new_details, request)
        finally:
            _IN_GRPC_CLIENT_AUDIT.reset(tok)

        return _AsyncUnaryCallProxy(
            call,
            cfg=cfg,
            full_method=full_method,
            rpc_type="unary_unary",
            start=start,
            trace_id=trace_id,
            req_meta=req_meta,
            req_pay=req_pay,
            req_omit=req_omit,
        )

    async def intercept_unary_stream(
        self, continuation: Any, client_call_details: Any, request: Any
    ) -> Any:
        cfg = self._cfg
        full_method = _decode_method(client_call_details.method)
        if _IN_GRPC_CLIENT_AUDIT.get() or cfg.is_excluded(full_method):
            return await continuation(client_call_details, request)

        new_details, raw_meta, trace_id = _inject_metadata_aio(client_call_details, cfg)
        req_meta = raw_meta if cfg.wants_metadata else None
        req_pay, req_omit = (
            serialize_grpc_payload(request, cfg.max_payload_bytes, cfg.redact_sensitive)
            if cfg.log_payload
            else (None, None)
        )
        start = time.perf_counter()
        tok = _IN_GRPC_CLIENT_AUDIT.set(True)
        try:
            call = await continuation(new_details, request)
        finally:
            _IN_GRPC_CLIENT_AUDIT.reset(tok)

        return _AsyncStreamCallProxy(
            call,
            cfg=cfg,
            full_method=full_method,
            rpc_type="unary_stream",
            start=start,
            trace_id=trace_id,
            req_meta=req_meta,
            req_pay=req_pay,
            req_omit=req_omit,
        )

    async def intercept_stream_unary(
        self, continuation: Any, client_call_details: Any, request_iterator: Any
    ) -> Any:
        cfg = self._cfg
        full_method = _decode_method(client_call_details.method)
        if _IN_GRPC_CLIENT_AUDIT.get() or cfg.is_excluded(full_method):
            return await continuation(client_call_details, request_iterator)

        new_details, raw_meta, trace_id = _inject_metadata_aio(client_call_details, cfg)
        req_meta = raw_meta if cfg.wants_metadata else None
        req_count = 0

        async def _counting_iter() -> Any:
            nonlocal req_count
            if hasattr(request_iterator, "__aiter__"):
                async for item in request_iterator:
                    req_count += 1
                    yield item
            else:
                for item in request_iterator:
                    req_count += 1
                    yield item

        start = time.perf_counter()
        tok = _IN_GRPC_CLIENT_AUDIT.set(True)
        try:
            call = await continuation(new_details, _counting_iter())
        finally:
            _IN_GRPC_CLIENT_AUDIT.reset(tok)

        return _AsyncStreamUnaryCallProxy(
            call,
            cfg=cfg,
            full_method=full_method,
            rpc_type="stream_unary",
            start=start,
            trace_id=trace_id,
            req_meta=req_meta,
            req_pay=None,
            req_omit="streaming request" if cfg.log_payload else None,
            req_count_getter=lambda: req_count,
        )

    async def intercept_stream_stream(
        self, continuation: Any, client_call_details: Any, request_iterator: Any
    ) -> Any:
        cfg = self._cfg
        full_method = _decode_method(client_call_details.method)
        if _IN_GRPC_CLIENT_AUDIT.get() or cfg.is_excluded(full_method):
            return await continuation(client_call_details, request_iterator)

        new_details, raw_meta, trace_id = _inject_metadata_aio(client_call_details, cfg)
        req_meta = raw_meta if cfg.wants_metadata else None
        req_count = 0

        async def _counting_iter() -> Any:
            nonlocal req_count
            if hasattr(request_iterator, "__aiter__"):
                async for item in request_iterator:
                    req_count += 1
                    yield item
            else:
                for item in request_iterator:
                    req_count += 1
                    yield item

        start = time.perf_counter()
        tok = _IN_GRPC_CLIENT_AUDIT.set(True)
        try:
            call = await continuation(new_details, _counting_iter())
        finally:
            _IN_GRPC_CLIENT_AUDIT.reset(tok)

        return _AsyncStreamStreamCallProxy(
            call,
            cfg=cfg,
            full_method=full_method,
            rpc_type="stream_stream",
            start=start,
            trace_id=trace_id,
            req_meta=req_meta,
            req_pay=None,
            req_omit="streaming request" if cfg.log_payload else None,
            req_count_getter=lambda: req_count,
        )


class _AioUUInterceptor(
    _grpc_aio.UnaryUnaryClientInterceptor if _grpc_aio is not None else object  # type: ignore[misc]
):
    def __init__(self, inner: "AsyncGRPCAuditClientInterceptor") -> None:
        self._inner = inner

    async def intercept_unary_unary(
        self, continuation: Any, client_call_details: Any, request: Any
    ) -> Any:
        return await self._inner.intercept_unary_unary(continuation, client_call_details, request)


class _AioUSInterceptor(
    _grpc_aio.UnaryStreamClientInterceptor if _grpc_aio is not None else object  # type: ignore[misc]
):
    def __init__(self, inner: "AsyncGRPCAuditClientInterceptor") -> None:
        self._inner = inner

    async def intercept_unary_stream(
        self, continuation: Any, client_call_details: Any, request: Any
    ) -> Any:
        return await self._inner.intercept_unary_stream(continuation, client_call_details, request)


class _AioSUInterceptor(
    _grpc_aio.StreamUnaryClientInterceptor if _grpc_aio is not None else object  # type: ignore[misc]
):
    def __init__(self, inner: "AsyncGRPCAuditClientInterceptor") -> None:
        self._inner = inner

    async def intercept_stream_unary(
        self, continuation: Any, client_call_details: Any, request_iterator: Any
    ) -> Any:
        return await self._inner.intercept_stream_unary(
            continuation, client_call_details, request_iterator
        )


class _AioSSInterceptor(
    _grpc_aio.StreamStreamClientInterceptor if _grpc_aio is not None else object  # type: ignore[misc]
):
    def __init__(self, inner: "AsyncGRPCAuditClientInterceptor") -> None:
        self._inner = inner

    async def intercept_stream_stream(
        self, continuation: Any, client_call_details: Any, request_iterator: Any
    ) -> Any:
        return await self._inner.intercept_stream_stream(
            continuation, client_call_details, request_iterator
        )


if TYPE_CHECKING:

    @overload
    def create_aio_grpc_client_interceptors(*, config: GRPCAuditConfig) -> list[Any]: ...

    @overload
    def create_aio_grpc_client_interceptors(
        *,
        config: None = None,
        **kwargs: Unpack[GRPCAuditKwargs],
    ) -> list[Any]: ...


def create_aio_grpc_client_interceptors(
    *,
    config: Optional[GRPCAuditConfig] = None,
    **kwargs: Any,
) -> list[Any]:
    """Return 4 single-purpose `grpc.aio` client interceptors covering all RPC types.

    `grpc.aio.Channel` classifies interceptors using `if/elif`, so a single multi-inherited
    interceptor object is only registered for `unary_unary`. Spread this list into
    `grpc.aio.insecure_channel(..., interceptors=[*create_aio_grpc_client_interceptors(...)])`.
    """
    inner = AsyncGRPCAuditClientInterceptor(config=config, **kwargs)
    return [
        _AioUUInterceptor(inner),
        _AioUSInterceptor(inner),
        _AioSUInterceptor(inner),
        _AioSSInterceptor(inner),
    ]


if TYPE_CHECKING:

    @overload
    def instrument_grpc_client(*, config: GRPCAuditConfig) -> GRPCAuditConfig: ...

    @overload
    def instrument_grpc_client(
        *,
        config: None = None,
        **kwargs: Unpack[GRPCAuditKwargs],
    ) -> GRPCAuditConfig: ...


def instrument_grpc_client(
    *,
    config: Optional[GRPCAuditConfig] = None,
    **kwargs: Any,
) -> GRPCAuditConfig:
    """Globally patch sync & async gRPC channel constructors with audit interceptors."""
    grpc_mod, grpc_aio_mod = _require_grpc()
    cfg = GRPCAuditConfig.coerce(
        config,
        default_logger_name="grpc.client",
        default_exclude_methods=DEFAULT_GRPC_EXCLUDE_METHODS,
        **kwargs,
    )

    with _PATCH_LOCK:
        global _ORIG_INSECURE_CHANNEL, _ORIG_SECURE_CHANNEL
        global _ORIG_AIO_INSECURE_CHANNEL, _ORIG_AIO_SECURE_CHANNEL, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_INSECURE_CHANNEL is not None:
            return cfg

        _ORIG_INSECURE_CHANNEL = grpc_mod.insecure_channel
        _ORIG_SECURE_CHANNEL = grpc_mod.secure_channel
        _ORIG_AIO_INSECURE_CHANNEL = grpc_aio_mod.insecure_channel
        _ORIG_AIO_SECURE_CHANNEL = grpc_aio_mod.secure_channel

        def _patched_insecure(*args: Any, **ch_kwargs: Any) -> Any:
            ch = _ORIG_INSECURE_CHANNEL(*args, **ch_kwargs)
            active = _ACTIVE_CONFIG
            if active is None:
                return ch
            return grpc_mod.intercept_channel(ch, GRPCAuditClientInterceptor(config=active))

        def _patched_secure(*args: Any, **ch_kwargs: Any) -> Any:
            ch = _ORIG_SECURE_CHANNEL(*args, **ch_kwargs)
            active = _ACTIVE_CONFIG
            if active is None:
                return ch
            return grpc_mod.intercept_channel(ch, GRPCAuditClientInterceptor(config=active))

        def _patched_aio_insecure(*args: Any, **ch_kwargs: Any) -> Any:
            active = _ACTIVE_CONFIG
            if active is not None:
                existing = list(ch_kwargs.get("interceptors") or ())
                ch_kwargs["interceptors"] = [
                    *create_aio_grpc_client_interceptors(config=active),
                    *existing,
                ]
            return _ORIG_AIO_INSECURE_CHANNEL(*args, **ch_kwargs)

        def _patched_aio_secure(*args: Any, **ch_kwargs: Any) -> Any:
            active = _ACTIVE_CONFIG
            if active is not None:
                existing = list(ch_kwargs.get("interceptors") or ())
                ch_kwargs["interceptors"] = [
                    *create_aio_grpc_client_interceptors(config=active),
                    *existing,
                ]
            return _ORIG_AIO_SECURE_CHANNEL(*args, **ch_kwargs)

        grpc_mod.insecure_channel = _patched_insecure
        grpc_mod.secure_channel = _patched_secure
        grpc_aio_mod.insecure_channel = _patched_aio_insecure
        grpc_aio_mod.secure_channel = _patched_aio_secure
        return cfg


def uninstrument_grpc_client() -> None:
    """Restore original sync & async gRPC channel constructors."""
    with _PATCH_LOCK:
        global _ORIG_INSECURE_CHANNEL, _ORIG_SECURE_CHANNEL
        global _ORIG_AIO_INSECURE_CHANNEL, _ORIG_AIO_SECURE_CHANNEL, _ACTIVE_CONFIG
        if _grpc is not None and _ORIG_INSECURE_CHANNEL is not None:
            _grpc.insecure_channel = _ORIG_INSECURE_CHANNEL
            _grpc.secure_channel = _ORIG_SECURE_CHANNEL
            _grpc_aio.insecure_channel = _ORIG_AIO_INSECURE_CHANNEL
            _grpc_aio.secure_channel = _ORIG_AIO_SECURE_CHANNEL
        _ORIG_INSECURE_CHANNEL = None
        _ORIG_SECURE_CHANNEL = None
        _ORIG_AIO_INSECURE_CHANNEL = None
        _ORIG_AIO_SECURE_CHANNEL = None
        _ACTIVE_CONFIG = None
