"""Inbound sync (`grpc`) and async (`grpc.aio`) server interceptors backed by `fast-logd`."""

from __future__ import annotations

import threading
import time
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, Optional, Sequence, Union

if TYPE_CHECKING:
    import sys
    from typing import overload

    if sys.version_info >= (3, 12):
        from typing import Unpack
    else:
        from typing_extensions import Unpack

    from .._types import GRPCAuditKwargs

import fast_logd

from .._common import DEFAULT_REDACT_KEYS, DEFAULT_TRACE_ID_HEADERS
from .._grpc_common import (
    DEFAULT_GRPC_EXCLUDE_METHODS,
    GRPCAuditConfig,
    normalize_grpc_metadata,
    serialize_grpc_payload,
    status_info_from_code,
)
from ._inbound import maybe_configure_fast_logd

try:
    import grpc as _grpc
    import grpc.aio as _grpc_aio
except ImportError:  # pragma: no cover - optional runtime dependency
    _grpc = None  # type: ignore[assignment]
    _grpc_aio = None  # type: ignore[assignment]

_AUDIT_ATTR = "_fast_logd_grpc_audited"
_IN_GRPC_SERVER_AUDIT: ContextVar[bool] = ContextVar("fast_logd_in_grpc_server_audit", default=False)
_PATCH_LOCK = threading.RLock()
_ORIG_GRPC_SERVER: Any = None
_ORIG_AIO_SERVER: Any = None
_ACTIVE_CONFIG: Optional[GRPCAuditConfig] = None

_SyncServerBase = _grpc.ServerInterceptor if _grpc is not None else object
_AsyncServerBase = _grpc_aio.ServerInterceptor if _grpc_aio is not None else object


def _require_grpc() -> tuple[Any, Any]:
    if _grpc is None or _grpc_aio is None:
        raise ImportError(
            "grpcio is required for gRPC server auditing: install with `pip install grpcio`"
        )
    return _grpc, _grpc_aio


def _append_trace_metadata(
    metadata: Any,
    hdr_name: Optional[str],
    trace_id: str,
    trace_ctx: Any = None,
) -> tuple[Any, bool]:
    items = list(metadata) if metadata else []
    existing_keys = {
        (k.decode("latin-1", errors="replace") if isinstance(k, bytes) else str(k)).lower()
        for k, _v in items
    }
    injected = False
    if hdr_name and trace_id:
        hdr_lower = hdr_name.lower()
        if hdr_lower not in existing_keys:
            items.append((hdr_lower, trace_id))
        injected = True
    if trace_ctx is not None and "traceparent" not in existing_keys:
        items.append(("traceparent", trace_ctx.to_traceparent()))
        injected = True
    return tuple(items), injected


class _SyncContextProxy:
    """Proxy capturing outgoing initial/trailing metadata and injecting `x-request-id` once."""

    def __init__(self, ctx: Any, cfg: GRPCAuditConfig, trace_id: str, trace_ctx: Any = None) -> None:
        self._ctx = ctx
        self._cfg = cfg
        self._trace_id = trace_id
        self._trace_ctx = trace_ctx if cfg.w3c_trace_context else None
        self.initial_metadata: list[tuple[bytes, bytes]] = []
        self.trailing_metadata: list[tuple[bytes, bytes]] = []
        self.trace_injected = False
        self.aborted_code: Any = None
        self.aborted_details: Optional[str] = None

    def send_initial_metadata(self, initial_metadata: Any) -> Any:
        merged, injected = _append_trace_metadata(
            initial_metadata, self._cfg.propagate_trace_header, self._trace_id, self._trace_ctx
        )
        if injected:
            self.trace_injected = True
        if self._cfg.wants_response_metadata:
            self.initial_metadata = normalize_grpc_metadata(merged)
        return self._ctx.send_initial_metadata(merged)

    def set_trailing_metadata(self, trailing_metadata: Any) -> Any:
        if not self.trace_injected:
            merged, injected = _append_trace_metadata(
                trailing_metadata, self._cfg.propagate_trace_header, self._trace_id, self._trace_ctx
            )
            if injected:
                self.trace_injected = True
        else:
            merged = trailing_metadata
        if self._cfg.wants_response_metadata:
            self.trailing_metadata = normalize_grpc_metadata(merged)
        return self._ctx.set_trailing_metadata(merged)

    def abort(self, code: Any, details: str) -> Any:
        self.aborted_code = code
        self.aborted_details = details
        self.ensure_trace_trailing()
        return self._ctx.abort(code, details)

    def abort_with_status(self, status: Any) -> Any:
        self.aborted_code = getattr(status, "code", None)
        self.aborted_details = getattr(status, "details", None)
        self.ensure_trace_trailing()
        return self._ctx.abort_with_status(status)

    def ensure_trace_trailing(self) -> None:
        if not self.trace_injected and (
            (self._cfg.propagate_trace_header and self._trace_id) or self._trace_ctx is not None
        ):
            try:
                self.set_trailing_metadata(())
            except Exception:
                pass

    def resolved_code(self) -> Any:
        if self.aborted_code is not None:
            return self.aborted_code
        try:
            code = self._ctx.code()
            return code
        except Exception:
            return None

    def resolved_details(self) -> Optional[str]:
        if self.aborted_details is not None:
            return self.aborted_details
        try:
            det = self._ctx.details()
            return str(det) if det else None
        except Exception:
            return None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._ctx, name)


class _AsyncContextProxy(_SyncContextProxy):
    """Async counterpart for `grpc.aio.ServicerContext`."""

    async def send_initial_metadata(self, initial_metadata: Any) -> Any:
        merged, injected = _append_trace_metadata(
            initial_metadata, self._cfg.propagate_trace_header, self._trace_id, self._trace_ctx
        )
        if injected:
            self.trace_injected = True
        if self._cfg.wants_response_metadata:
            self.initial_metadata = normalize_grpc_metadata(merged)
        return await self._ctx.send_initial_metadata(merged)

    async def abort(self, code: Any, details: str = "", trailing_metadata: Any = ()) -> Any:
        self.aborted_code = code
        self.aborted_details = details or None
        if not self.trace_injected:
            merged, injected = _append_trace_metadata(
                trailing_metadata, self._cfg.propagate_trace_header, self._trace_id, self._trace_ctx
            )
            if injected:
                self.trace_injected = True
        else:
            merged = trailing_metadata
        if self._cfg.wants_response_metadata and merged:
            self.trailing_metadata = normalize_grpc_metadata(merged)
        return await self._ctx.abort(code, details, trailing_metadata=merged)

    async def abort_with_status(self, status: Any) -> Any:
        self.aborted_code = getattr(status, "code", None)
        self.aborted_details = getattr(status, "details", None)
        self.ensure_trace_trailing()
        return await self._ctx.abort_with_status(status)


def _handle_exc_status(
    grpc_mod: Any,
    proxy: _SyncContextProxy,
    exc: BaseException,
    cfg: GRPCAuditConfig,
) -> tuple[Any, Optional[str]]:
    code = proxy.resolved_code()
    name, _ = status_info_from_code(code)
    if name != "OK":
        return code, None
    return grpc_mod.StatusCode.INTERNAL, fast_logd.format_exc_info(
        exc, clean_traceback=cfg.clean_traceback
    )


class GRPCAccessLogInterceptor(_SyncServerBase):  # type: ignore[misc]
    """Sync `grpc.ServerInterceptor` supporting all 4 RPC types and off-GIL redaction."""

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
        self._cfg = GRPCAuditConfig.coerce(config, default_logger_name="grpc.access", **kwargs)

    def intercept_service(self, continuation: Any, handler_call_details: Any) -> Any:
        grpc_mod, _ = _require_grpc()
        handler = continuation(handler_call_details)
        if handler is None or _IN_GRPC_SERVER_AUDIT.get():
            return handler

        full_method = str(handler_call_details.method or "")
        cfg = self._cfg
        if cfg.is_excluded(full_method):
            return handler

        raw_inv_meta = normalize_grpc_metadata(handler_call_details.invocation_metadata)

        def _prepare(context: Any) -> tuple[_SyncContextProxy, str, Any, str]:
            trace_id, trace_ctx = cfg.resolve_incoming_trace(raw_inv_meta)
            tokens = cfg.bind_trace(trace_id, trace_ctx)
            proxy = _SyncContextProxy(context, cfg, trace_id, trace_ctx)
            peer = ""
            try:
                peer = str(context.peer() or "")
            except Exception:
                pass
            return proxy, trace_id, tokens, peer

        req_deser = handler.request_deserializer
        resp_ser = handler.response_serializer

        if handler.unary_unary is not None:
            orig_uu = handler.unary_unary
            if getattr(orig_uu, _AUDIT_ATTR, False):
                return handler

            def _wrapped_uu(request: Any, context: Any) -> Any:
                proxy, trace_id, token, peer = _prepare(context)
                audit_tok = _IN_GRPC_SERVER_AUDIT.set(True)
                req_pay, req_omit = (
                    serialize_grpc_payload(request, cfg.max_payload_bytes, cfg.redact_sensitive)
                    if cfg.log_payload
                    else (None, None)
                )
                resp_pay, resp_omit = (None, None)
                status_code = None
                exc_text = None
                start = time.perf_counter()
                try:
                    resp = orig_uu(request, proxy)
                    proxy.ensure_trace_trailing()
                    status_code = proxy.resolved_code()
                    if cfg.log_response_payload:
                        resp_pay, resp_omit = serialize_grpc_payload(
                            resp, cfg.max_response_payload_bytes, cfg.redact_sensitive
                        )
                    return resp
                except BaseException as exc:
                    status_code, exc_text = _handle_exc_status(grpc_mod, proxy, exc, cfg)
                    raise
                finally:
                    _IN_GRPC_SERVER_AUDIT.reset(audit_tok)
                    dur = (time.perf_counter() - start) * 1000.0
                    cfg.emit(
                        direction="inbound",
                        library="grpc",
                        full_method=full_method,
                        rpc_type="unary_unary",
                        status_code=status_code,
                        duration_ms=dur,
                        trace_id=trace_id,
                        peer=peer,
                        request_metadata=raw_inv_meta if cfg.wants_metadata else None,
                        response_metadata=proxy.initial_metadata or None,
                        trailing_metadata=proxy.trailing_metadata or None,
                        request_payload=req_pay,
                        request_payload_omitted=req_omit,
                        response_payload=resp_pay,
                        response_payload_omitted=resp_omit,
                        exc_text=exc_text,
                        status_details=proxy.resolved_details(),
                    )
                    cfg.reset_trace(token)

            setattr(_wrapped_uu, _AUDIT_ATTR, True)
            return grpc_mod.unary_unary_rpc_method_handler(
                _wrapped_uu, request_deserializer=req_deser, response_serializer=resp_ser
            )

        if handler.unary_stream is not None:
            orig_us = handler.unary_stream
            if getattr(orig_us, _AUDIT_ATTR, False):
                return handler

            def _wrapped_us(request: Any, context: Any) -> Any:
                proxy, trace_id, token, peer = _prepare(context)
                audit_tok = _IN_GRPC_SERVER_AUDIT.set(True)
                req_pay, req_omit = (
                    serialize_grpc_payload(request, cfg.max_payload_bytes, cfg.redact_sensitive)
                    if cfg.log_payload
                    else (None, None)
                )
                resp_count = 0
                status_code = None
                exc_text = None
                start = time.perf_counter()
                try:
                    for item in orig_us(request, proxy):
                        resp_count += 1
                        yield item
                    proxy.ensure_trace_trailing()
                    status_code = proxy.resolved_code()
                except BaseException as exc:
                    status_code, exc_text = _handle_exc_status(grpc_mod, proxy, exc, cfg)
                    raise
                finally:
                    _IN_GRPC_SERVER_AUDIT.reset(audit_tok)
                    dur = (time.perf_counter() - start) * 1000.0
                    cfg.emit(
                        direction="inbound",
                        library="grpc",
                        full_method=full_method,
                        rpc_type="unary_stream",
                        status_code=status_code,
                        duration_ms=dur,
                        trace_id=trace_id,
                        peer=peer,
                        request_metadata=raw_inv_meta if cfg.wants_metadata else None,
                        response_metadata=proxy.initial_metadata or None,
                        trailing_metadata=proxy.trailing_metadata or None,
                        request_payload=req_pay,
                        request_payload_omitted=req_omit,
                        response_payload_omitted="streaming response" if cfg.log_response_payload else None,
                        response_msg_count=resp_count,
                        exc_text=exc_text,
                        status_details=proxy.resolved_details(),
                    )
                    cfg.reset_trace(token)

            setattr(_wrapped_us, _AUDIT_ATTR, True)
            return grpc_mod.unary_stream_rpc_method_handler(
                _wrapped_us, request_deserializer=req_deser, response_serializer=resp_ser
            )

        if handler.stream_unary is not None:
            orig_su = handler.stream_unary
            if getattr(orig_su, _AUDIT_ATTR, False):
                return handler

            def _wrapped_su(request_iterator: Any, context: Any) -> Any:
                proxy, trace_id, token, peer = _prepare(context)
                audit_tok = _IN_GRPC_SERVER_AUDIT.set(True)
                req_count = 0

                def _counting_iter() -> Any:
                    nonlocal req_count
                    for item in request_iterator:
                        req_count += 1
                        yield item

                resp_pay, resp_omit = (None, None)
                status_code = None
                exc_text = None
                start = time.perf_counter()
                try:
                    resp = orig_su(_counting_iter(), proxy)
                    proxy.ensure_trace_trailing()
                    status_code = proxy.resolved_code()
                    if cfg.log_response_payload:
                        resp_pay, resp_omit = serialize_grpc_payload(
                            resp, cfg.max_response_payload_bytes, cfg.redact_sensitive
                        )
                    return resp
                except BaseException as exc:
                    status_code, exc_text = _handle_exc_status(grpc_mod, proxy, exc, cfg)
                    raise
                finally:
                    _IN_GRPC_SERVER_AUDIT.reset(audit_tok)
                    dur = (time.perf_counter() - start) * 1000.0
                    cfg.emit(
                        direction="inbound",
                        library="grpc",
                        full_method=full_method,
                        rpc_type="stream_unary",
                        status_code=status_code,
                        duration_ms=dur,
                        trace_id=trace_id,
                        peer=peer,
                        request_metadata=raw_inv_meta if cfg.wants_metadata else None,
                        response_metadata=proxy.initial_metadata or None,
                        trailing_metadata=proxy.trailing_metadata or None,
                        request_payload_omitted="streaming request" if cfg.log_payload else None,
                        response_payload=resp_pay,
                        response_payload_omitted=resp_omit,
                        request_msg_count=req_count,
                        exc_text=exc_text,
                        status_details=proxy.resolved_details(),
                    )
                    cfg.reset_trace(token)

            setattr(_wrapped_su, _AUDIT_ATTR, True)
            return grpc_mod.stream_unary_rpc_method_handler(
                _wrapped_su, request_deserializer=req_deser, response_serializer=resp_ser
            )

        if handler.stream_stream is not None:
            orig_ss = handler.stream_stream
            if getattr(orig_ss, _AUDIT_ATTR, False):
                return handler

            def _wrapped_ss(request_iterator: Any, context: Any) -> Any:
                proxy, trace_id, token, peer = _prepare(context)
                audit_tok = _IN_GRPC_SERVER_AUDIT.set(True)
                req_count = 0
                resp_count = 0

                def _counting_iter() -> Any:
                    nonlocal req_count
                    for item in request_iterator:
                        req_count += 1
                        yield item

                status_code = None
                exc_text = None
                start = time.perf_counter()
                try:
                    for item in orig_ss(_counting_iter(), proxy):
                        resp_count += 1
                        yield item
                    proxy.ensure_trace_trailing()
                    status_code = proxy.resolved_code()
                except BaseException as exc:
                    status_code, exc_text = _handle_exc_status(grpc_mod, proxy, exc, cfg)
                    raise
                finally:
                    _IN_GRPC_SERVER_AUDIT.reset(audit_tok)
                    dur = (time.perf_counter() - start) * 1000.0
                    cfg.emit(
                        direction="inbound",
                        library="grpc",
                        full_method=full_method,
                        rpc_type="stream_stream",
                        status_code=status_code,
                        duration_ms=dur,
                        trace_id=trace_id,
                        peer=peer,
                        request_metadata=raw_inv_meta if cfg.wants_metadata else None,
                        response_metadata=proxy.initial_metadata or None,
                        trailing_metadata=proxy.trailing_metadata or None,
                        request_payload_omitted="streaming request" if cfg.log_payload else None,
                        response_payload_omitted="streaming response" if cfg.log_response_payload else None,
                        request_msg_count=req_count,
                        response_msg_count=resp_count,
                        exc_text=exc_text,
                        status_details=proxy.resolved_details(),
                    )
                    cfg.reset_trace(token)

            setattr(_wrapped_ss, _AUDIT_ATTR, True)
            return grpc_mod.stream_stream_rpc_method_handler(
                _wrapped_ss, request_deserializer=req_deser, response_serializer=resp_ser
            )

        return handler


class AsyncGRPCAccessLogInterceptor(_AsyncServerBase):  # type: ignore[misc]
    """Async `grpc.aio.ServerInterceptor` supporting all 4 RPC types and off-GIL redaction."""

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
        self._cfg = GRPCAuditConfig.coerce(config, default_logger_name="grpc.access", **kwargs)

    async def intercept_service(self, continuation: Any, handler_call_details: Any) -> Any:
        grpc_mod, _ = _require_grpc()
        handler = await continuation(handler_call_details)
        if handler is None or _IN_GRPC_SERVER_AUDIT.get():
            return handler

        full_method = str(handler_call_details.method or "")
        cfg = self._cfg
        if cfg.is_excluded(full_method):
            return handler

        raw_inv_meta = normalize_grpc_metadata(handler_call_details.invocation_metadata)

        def _prepare(context: Any) -> tuple[_AsyncContextProxy, str, Any, str]:
            trace_id, trace_ctx = cfg.resolve_incoming_trace(raw_inv_meta)
            tokens = cfg.bind_trace(trace_id, trace_ctx)
            proxy = _AsyncContextProxy(context, cfg, trace_id, trace_ctx)
            peer = ""
            try:
                peer = str(context.peer() or "")
            except Exception:
                pass
            return proxy, trace_id, tokens, peer

        req_deser = handler.request_deserializer
        resp_ser = handler.response_serializer

        if handler.unary_unary is not None:
            orig_uu = handler.unary_unary
            if getattr(orig_uu, _AUDIT_ATTR, False):
                return handler

            async def _wrapped_uu(request: Any, context: Any) -> Any:
                proxy, trace_id, token, peer = _prepare(context)
                audit_tok = _IN_GRPC_SERVER_AUDIT.set(True)
                req_pay, req_omit = (
                    serialize_grpc_payload(request, cfg.max_payload_bytes, cfg.redact_sensitive)
                    if cfg.log_payload
                    else (None, None)
                )
                resp_pay, resp_omit = (None, None)
                status_code = None
                exc_text = None
                start = time.perf_counter()
                try:
                    resp = await orig_uu(request, proxy)
                    proxy.ensure_trace_trailing()
                    status_code = proxy.resolved_code()
                    if cfg.log_response_payload:
                        resp_pay, resp_omit = serialize_grpc_payload(
                            resp, cfg.max_response_payload_bytes, cfg.redact_sensitive
                        )
                    return resp
                except BaseException as exc:
                    status_code, exc_text = _handle_exc_status(grpc_mod, proxy, exc, cfg)
                    raise
                finally:
                    _IN_GRPC_SERVER_AUDIT.reset(audit_tok)
                    dur = (time.perf_counter() - start) * 1000.0
                    cfg.emit(
                        direction="inbound",
                        library="grpc.aio",
                        full_method=full_method,
                        rpc_type="unary_unary",
                        status_code=status_code,
                        duration_ms=dur,
                        trace_id=trace_id,
                        peer=peer,
                        request_metadata=raw_inv_meta if cfg.wants_metadata else None,
                        response_metadata=proxy.initial_metadata or None,
                        trailing_metadata=proxy.trailing_metadata or None,
                        request_payload=req_pay,
                        request_payload_omitted=req_omit,
                        response_payload=resp_pay,
                        response_payload_omitted=resp_omit,
                        exc_text=exc_text,
                        status_details=proxy.resolved_details(),
                    )
                    cfg.reset_trace(token)

            setattr(_wrapped_uu, _AUDIT_ATTR, True)
            return grpc_mod.unary_unary_rpc_method_handler(
                _wrapped_uu, request_deserializer=req_deser, response_serializer=resp_ser
            )

        if handler.unary_stream is not None:
            orig_us = handler.unary_stream
            if getattr(orig_us, _AUDIT_ATTR, False):
                return handler

            async def _wrapped_us(request: Any, context: Any) -> Any:
                proxy, trace_id, token, peer = _prepare(context)
                audit_tok = _IN_GRPC_SERVER_AUDIT.set(True)
                req_pay, req_omit = (
                    serialize_grpc_payload(request, cfg.max_payload_bytes, cfg.redact_sensitive)
                    if cfg.log_payload
                    else (None, None)
                )
                resp_count = 0
                status_code = None
                exc_text = None
                start = time.perf_counter()
                try:
                    async for item in orig_us(request, proxy):
                        resp_count += 1
                        yield item
                    proxy.ensure_trace_trailing()
                    status_code = proxy.resolved_code()
                except BaseException as exc:
                    status_code, exc_text = _handle_exc_status(grpc_mod, proxy, exc, cfg)
                    raise
                finally:
                    _IN_GRPC_SERVER_AUDIT.reset(audit_tok)
                    dur = (time.perf_counter() - start) * 1000.0
                    cfg.emit(
                        direction="inbound",
                        library="grpc.aio",
                        full_method=full_method,
                        rpc_type="unary_stream",
                        status_code=status_code,
                        duration_ms=dur,
                        trace_id=trace_id,
                        peer=peer,
                        request_metadata=raw_inv_meta if cfg.wants_metadata else None,
                        response_metadata=proxy.initial_metadata or None,
                        trailing_metadata=proxy.trailing_metadata or None,
                        request_payload=req_pay,
                        request_payload_omitted=req_omit,
                        response_payload_omitted="streaming response" if cfg.log_response_payload else None,
                        response_msg_count=resp_count,
                        exc_text=exc_text,
                        status_details=proxy.resolved_details(),
                    )
                    cfg.reset_trace(token)

            setattr(_wrapped_us, _AUDIT_ATTR, True)
            return grpc_mod.unary_stream_rpc_method_handler(
                _wrapped_us, request_deserializer=req_deser, response_serializer=resp_ser
            )

        if handler.stream_unary is not None:
            orig_su = handler.stream_unary
            if getattr(orig_su, _AUDIT_ATTR, False):
                return handler

            async def _wrapped_su(request_iterator: Any, context: Any) -> Any:
                proxy, trace_id, token, peer = _prepare(context)
                audit_tok = _IN_GRPC_SERVER_AUDIT.set(True)
                req_count = 0

                async def _counting_iter() -> Any:
                    nonlocal req_count
                    async for item in request_iterator:
                        req_count += 1
                        yield item

                resp_pay, resp_omit = (None, None)
                status_code = None
                exc_text = None
                start = time.perf_counter()
                try:
                    resp = await orig_su(_counting_iter(), proxy)
                    proxy.ensure_trace_trailing()
                    status_code = proxy.resolved_code()
                    if cfg.log_response_payload:
                        resp_pay, resp_omit = serialize_grpc_payload(
                            resp, cfg.max_response_payload_bytes, cfg.redact_sensitive
                        )
                    return resp
                except BaseException as exc:
                    status_code, exc_text = _handle_exc_status(grpc_mod, proxy, exc, cfg)
                    raise
                finally:
                    _IN_GRPC_SERVER_AUDIT.reset(audit_tok)
                    dur = (time.perf_counter() - start) * 1000.0
                    cfg.emit(
                        direction="inbound",
                        library="grpc.aio",
                        full_method=full_method,
                        rpc_type="stream_unary",
                        status_code=status_code,
                        duration_ms=dur,
                        trace_id=trace_id,
                        peer=peer,
                        request_metadata=raw_inv_meta if cfg.wants_metadata else None,
                        response_metadata=proxy.initial_metadata or None,
                        trailing_metadata=proxy.trailing_metadata or None,
                        request_payload_omitted="streaming request" if cfg.log_payload else None,
                        response_payload=resp_pay,
                        response_payload_omitted=resp_omit,
                        request_msg_count=req_count,
                        exc_text=exc_text,
                        status_details=proxy.resolved_details(),
                    )
                    cfg.reset_trace(token)

            setattr(_wrapped_su, _AUDIT_ATTR, True)
            return grpc_mod.stream_unary_rpc_method_handler(
                _wrapped_su, request_deserializer=req_deser, response_serializer=resp_ser
            )

        if handler.stream_stream is not None:
            orig_ss = handler.stream_stream
            if getattr(orig_ss, _AUDIT_ATTR, False):
                return handler

            async def _wrapped_ss(request_iterator: Any, context: Any) -> Any:
                proxy, trace_id, token, peer = _prepare(context)
                audit_tok = _IN_GRPC_SERVER_AUDIT.set(True)
                req_count = 0
                resp_count = 0

                async def _counting_iter() -> Any:
                    nonlocal req_count
                    async for item in request_iterator:
                        req_count += 1
                        yield item

                status_code = None
                exc_text = None
                start = time.perf_counter()
                try:
                    async for item in orig_ss(_counting_iter(), proxy):
                        resp_count += 1
                        yield item
                    proxy.ensure_trace_trailing()
                    status_code = proxy.resolved_code()
                except BaseException as exc:
                    status_code, exc_text = _handle_exc_status(grpc_mod, proxy, exc, cfg)
                    raise
                finally:
                    _IN_GRPC_SERVER_AUDIT.reset(audit_tok)
                    dur = (time.perf_counter() - start) * 1000.0
                    cfg.emit(
                        direction="inbound",
                        library="grpc.aio",
                        full_method=full_method,
                        rpc_type="stream_stream",
                        status_code=status_code,
                        duration_ms=dur,
                        trace_id=trace_id,
                        peer=peer,
                        request_metadata=raw_inv_meta if cfg.wants_metadata else None,
                        response_metadata=proxy.initial_metadata or None,
                        trailing_metadata=proxy.trailing_metadata or None,
                        request_payload_omitted="streaming request" if cfg.log_payload else None,
                        response_payload_omitted="streaming response" if cfg.log_response_payload else None,
                        request_msg_count=req_count,
                        response_msg_count=resp_count,
                        exc_text=exc_text,
                        status_details=proxy.resolved_details(),
                    )
                    cfg.reset_trace(token)

            setattr(_wrapped_ss, _AUDIT_ATTR, True)
            return grpc_mod.stream_stream_rpc_method_handler(
                _wrapped_ss, request_deserializer=req_deser, response_serializer=resp_ser
            )

        return handler


def instrument_grpc_server(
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
    filters: Optional[Sequence[str]] = None,
    client: Optional[fast_logd.LogClient] = None,
    logger_name: str = "grpc.access",
    trace_id_var: Optional[ContextVar[str]] = None,
    trace_id_headers: Sequence[str] = DEFAULT_TRACE_ID_HEADERS,
    propagate_trace_header: Optional[str] = "x-request-id",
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
    config: Optional[GRPCAuditConfig] = None,
) -> GRPCAuditConfig:
    """Globally patch `grpc.server` and `grpc.aio.server` to prepend off-GIL audit interceptors."""
    grpc_mod, grpc_aio_mod = _require_grpc()
    maybe_configure_fast_logd(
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
    cfg = (
        config
        if config is not None
        else GRPCAuditConfig(
            client=client,
            logger_name=logger_name,
            trace_id_var=trace_id_var,
            trace_id_headers=trace_id_headers,
            propagate_trace_header=propagate_trace_header,
            log_metadata=log_metadata,
            log_response_metadata=log_response_metadata,
            log_payload=log_payload,
            log_response_payload=log_response_payload,
            max_payload_bytes=max_payload_bytes,
            max_response_payload_bytes=max_response_payload_bytes,
            redact_sensitive=redact_sensitive,
            redact_keys=redact_keys,
            redact_mask=redact_mask,
            slow_request_ms=slow_request_ms,
            warn_on_client_error=warn_on_client_error,
            exclude_methods=exclude_methods,
            exclude_prefixes=exclude_prefixes,
            clean_traceback=clean_traceback,
            w3c_trace_context=w3c_trace_context,
            generate_w3c_trace=generate_w3c_trace,
            sample_rate=sample_rate,
            always_log_errors=always_log_errors,
            always_log_slow=always_log_slow,
            respect_trace_sampled=respect_trace_sampled,
        )
    )

    with _PATCH_LOCK:
        global _ORIG_GRPC_SERVER, _ORIG_AIO_SERVER, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_GRPC_SERVER is not None:
            return cfg

        _ORIG_GRPC_SERVER = grpc_mod.server
        _ORIG_AIO_SERVER = grpc_aio_mod.server

        def _patched_server(*args: Any, **srv_kwargs: Any) -> Any:
            active = _ACTIVE_CONFIG
            if active is not None:
                existing = list(srv_kwargs.get("interceptors") or ())
                srv_kwargs["interceptors"] = [GRPCAccessLogInterceptor(config=active), *existing]
            return _ORIG_GRPC_SERVER(*args, **srv_kwargs)

        def _patched_aio_server(*args: Any, **srv_kwargs: Any) -> Any:
            active = _ACTIVE_CONFIG
            if active is not None:
                existing = list(srv_kwargs.get("interceptors") or ())
                srv_kwargs["interceptors"] = [
                    AsyncGRPCAccessLogInterceptor(config=active),
                    *existing,
                ]
            return _ORIG_AIO_SERVER(*args, **srv_kwargs)

        grpc_mod.server = _patched_server
        grpc_aio_mod.server = _patched_aio_server
        return cfg


def uninstrument_grpc_server() -> None:
    """Restore original `grpc.server` and `grpc.aio.server`."""
    with _PATCH_LOCK:
        global _ORIG_GRPC_SERVER, _ORIG_AIO_SERVER, _ACTIVE_CONFIG
        if _grpc is not None and _ORIG_GRPC_SERVER is not None:
            _grpc.server = _ORIG_GRPC_SERVER
            _grpc_aio.server = _ORIG_AIO_SERVER
        _ORIG_GRPC_SERVER = None
        _ORIG_AIO_SERVER = None
        _ACTIVE_CONFIG = None
