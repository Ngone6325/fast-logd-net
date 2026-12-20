"""Inbound Tornado web server access & bidirectional audit logging powered by `fast-logd`."""

from __future__ import annotations

import atexit
import threading
import time
import weakref
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence, Union

import fast_logd

from .._common import (
    BODYLESS_METHODS,
    DEFAULT_BODY_CONTENT_TYPES,
    DEFAULT_REDACT_KEYS,
    DEFAULT_TRACE_ID_HEADERS,
    BoundedBodyBuffer,
    capture_bytes_payload,
    headers_to_raw_pairs,
)
from ._inbound import InboundAuditConfig, maybe_configure_fast_logd

try:
    import tornado.web as _tornado_web
except ImportError:  # pragma: no cover - optional runtime dependency
    _tornado_web = None  # type: ignore[assignment]

_STATE_ATTR = "_fast_logd_tornado_state"
_PATCH_LOCK = threading.RLock()
_PATCHED = False
_APP_CONFIGS: "weakref.WeakKeyDictionary[Any, InboundAuditConfig]" = weakref.WeakKeyDictionary()


def _require_tornado_web() -> Any:
    if _tornado_web is None:
        raise ImportError(
            "tornado is required for Tornado audit instrumentation: install with `pip install tornado`"
        )
    return _tornado_web


def _noop_log_function(_handler: Any) -> None:
    return None


def _capture_tornado_request_body(
    request: Any,
    raw_headers: list[tuple[bytes, bytes]],
    method: str,
    cfg: InboundAuditConfig,
) -> tuple[Optional[bytes], Optional[str]]:
    if not cfg.log_request_body or method in BODYLESS_METHODS:
        return (None, None)
    req_ct = ""
    for k, v in raw_headers:
        if k.lower() == b"content-type":
            req_ct = v.decode("latin-1", errors="replace")
            break
    if not cfg.should_tap_content_type(req_ct):
        return (None, None)
    raw_req_body = getattr(request, "body", b"")
    payload, omitted = capture_bytes_payload(
        raw_req_body, cfg.max_body_bytes, cfg.redact_sensitive
    )
    if omitted:
        return (None, f"exceeds max_body_bytes ({cfg.max_body_bytes})")
    return (payload, None)


def _begin_handler_state(handler: Any, cfg: InboundAuditConfig) -> dict[str, Any]:
    existing = getattr(handler, _STATE_ATTR, None)
    if isinstance(existing, dict):
        return existing

    request = handler.request
    path = str(getattr(request, "path", "") or "")
    method = str(getattr(request, "method", "GET") or "GET").upper()
    excluded = cfg.is_excluded(path, method)
    state: dict[str, Any] = {
        "cfg": cfg,
        "excluded": excluded,
        "emitted": False,
        "req_emitted": False,
        "start": time.perf_counter(),
        "path": path,
        "method": method,
        "query": str(getattr(request, "query", "") or ""),
        "raw_headers": None,
        "trace_id": "",
        "client_ip": "unknown",
        "token": None,
        "resp_buf": None,
        "exc_text": None,
    }
    setattr(handler, _STATE_ATTR, state)
    if excluded:
        return state

    raw_headers = headers_to_raw_pairs(getattr(request, "headers", None))
    remote_ip = str(getattr(request, "remote_ip", None) or "unknown")
    trace_id, client_ip, _port, _ct, trace_ctx = cfg.resolve_request_meta_with_trace(
        raw_headers, default_ip=remote_ip, default_port=0
    )
    tokens = cfg.bind_trace(trace_id, trace_ctx)

    state["raw_headers"] = raw_headers
    state["trace_id"] = trace_id
    state["trace_ctx"] = trace_ctx
    state["client_ip"] = client_ip
    state["token"] = tokens
    if cfg.log_response_body:
        state["resp_buf"] = BoundedBodyBuffer(cfg.max_response_body_bytes, cfg.redact_sensitive)

    hdr_name = cfg.response_trace_header
    if hasattr(handler, "set_header"):
        resp_headers = getattr(handler, "_headers", None)
        if hdr_name and (resp_headers is None or hdr_name not in resp_headers):
            try:
                handler.set_header(hdr_name, trace_id)
            except Exception:
                pass
        if (
            cfg.w3c_trace_context
            and trace_ctx is not None
            and (resp_headers is None or "traceparent" not in resp_headers)
        ):
            try:
                handler.set_header("traceparent", trace_ctx.to_traceparent())
            except Exception:
                pass
    if cfg.split_request_response:
        req_body, req_body_omitted = _capture_tornado_request_body(request, raw_headers, method, cfg)
        state["req_emitted"] = True
        cfg.emit_request(
            method=method,
            path=state["path"],
            query_str_raw=state["query"],
            client_ip=client_ip,
            client_port=0,
            trace_id=trace_id,
            raw_headers=raw_headers if cfg.wants_headers else None,
            req_body=req_body,
            req_body_omitted=req_body_omitted,
            trace_ctx=trace_ctx,
        )
    return state


def _tap_handler_write(handler: Any, state: dict[str, Any], prev_len: int) -> None:
    if state.get("excluded"):
        return
    resp_buf: Optional[BoundedBodyBuffer] = state.get("resp_buf")
    if resp_buf is None:
        return
    write_buffer = getattr(handler, "_write_buffer", None)
    if not isinstance(write_buffer, list) or len(write_buffer) <= prev_len:
        return
    for chunk in write_buffer[prev_len:]:
        if isinstance(chunk, (bytes, bytearray, memoryview)):
            resp_buf.append(bytes(chunk))


def _record_handler_exc(state: dict[str, Any], exc_info: Any) -> None:
    if state.get("excluded") or state.get("exc_text") is not None:
        return
    if exc_info and isinstance(exc_info, tuple) and len(exc_info) == 3 and exc_info[1] is not None:
        cfg: InboundAuditConfig = state["cfg"]
        state["exc_text"] = fast_logd.format_exc_info(
            exc_info[1], clean_traceback=cfg.clean_traceback
        )


def _emit_handler_state(handler: Any, cfg: InboundAuditConfig) -> None:
    state = getattr(handler, _STATE_ATTR, None)
    if state is None:
        state = _begin_handler_state(handler, cfg)
        # Estimate elapsed time from Tornado's request start when `prepare()` was skipped (e.g. 405).
        request = handler.request
        if hasattr(request, "request_time"):
            state["duration_ms_override"] = float(request.request_time()) * 1000.0

    if state.get("emitted"):
        return
    state["emitted"] = True

    token = state.get("token")
    try:
        if state.get("excluded"):
            return

        request = handler.request
        method = state["method"]
        raw_headers = state["raw_headers"] or headers_to_raw_pairs(getattr(request, "headers", None))
        status_code = int(handler.get_status())
        duration_ms = state.get("duration_ms_override")
        if duration_ms is None:
            duration_ms = (time.perf_counter() - state["start"]) * 1000.0

        req_body: Optional[bytes] = None
        req_body_omitted: Optional[str] = None
        if not cfg.split_request_response:
            req_body, req_body_omitted = _capture_tornado_request_body(
                request, raw_headers, method, cfg
            )
        elif not state.get("req_emitted"):
            req_body, req_body_omitted = _capture_tornado_request_body(
                request, raw_headers, method, cfg
            )
            state["req_emitted"] = True
            cfg.emit_request(
                method=method,
                path=state["path"],
                query_str_raw=state["query"],
                client_ip=state["client_ip"],
                client_port=0,
                trace_id=state["trace_id"],
                raw_headers=raw_headers if cfg.wants_headers else None,
                req_body=req_body,
                req_body_omitted=req_body_omitted,
                trace_ctx=state.get("trace_ctx"),
            )

        resp_headers_obj = getattr(handler, "_headers", None)
        resp_raw_headers = (
            headers_to_raw_pairs(resp_headers_obj)
            if cfg.wants_response_headers and resp_headers_obj is not None
            else None
        )
        resp_body_buf: Optional[BoundedBodyBuffer] = None
        if cfg.log_response_body and state.get("resp_buf") is not None:
            resp_ct = ""
            if resp_headers_obj is not None and hasattr(resp_headers_obj, "get"):
                resp_ct = str(resp_headers_obj.get("Content-Type", "") or "")
            if cfg.should_tap_content_type(resp_ct):
                resp_body_buf = state["resp_buf"]

        cfg.emit(
            method=method,
            path=state["path"],
            query_str_raw=state["query"],
            client_ip=state["client_ip"],
            client_port=0,
            status_code=status_code,
            duration_ms=duration_ms,
            trace_id=state["trace_id"],
            raw_headers=raw_headers if cfg.wants_headers else None,
            resp_raw_headers=resp_raw_headers,
            req_body=req_body,
            req_body_omitted=req_body_omitted,
            resp_body_buf=resp_body_buf,
            exc_text=state.get("exc_text"),
            trace_ctx=state.get("trace_ctx"),
        )
    finally:
        cfg.reset_trace(token)


def _ensure_handler_hooks() -> None:
    global _PATCHED
    with _PATCH_LOCK:
        if _PATCHED:
            return
        tornado_web = _require_tornado_web()
        rh = tornado_web.RequestHandler
        orig_prepare = rh.prepare
        orig_write = rh.write
        orig_write_error = rh.write_error
        orig_on_finish = rh.on_finish

        def _patched_prepare(self: Any) -> Any:
            cfg = _APP_CONFIGS.get(self.application)
            if cfg is not None:
                _begin_handler_state(self, cfg)
            return orig_prepare(self)

        def _patched_write(self: Any, chunk: Any) -> None:
            if _APP_CONFIGS.get(self.application) is None:
                orig_write(self, chunk)
                return
            state = getattr(self, _STATE_ATTR, None)
            if state is None:
                orig_write(self, chunk)
                return
            wb = getattr(self, "_write_buffer", None)
            prev_len = len(wb) if isinstance(wb, list) else 0
            orig_write(self, chunk)
            _tap_handler_write(self, state, prev_len)

        def _patched_write_error(self: Any, status_code: int, **kwargs: Any) -> None:
            cfg = _APP_CONFIGS.get(self.application)
            if cfg is not None:
                state = _begin_handler_state(self, cfg)
                _record_handler_exc(state, kwargs.get("exc_info"))
            orig_write_error(self, status_code, **kwargs)

        def _patched_on_finish(self: Any) -> None:
            cfg = _APP_CONFIGS.get(self.application)
            if cfg is not None:
                _emit_handler_state(self, cfg)
            orig_on_finish(self)

        rh.prepare = _patched_prepare
        rh.write = _patched_write
        rh.write_error = _patched_write_error
        rh.on_finish = _patched_on_finish
        _PATCHED = True


class TornadoAuditMixin:
    """Optional `tornado.web.RequestHandler` mixin for explicit per-handler auditing.

    Set `audit_config = InboundAuditConfig(...)` on the subclass (or rely on `instrument_tornado`).
    """

    audit_config: Optional[InboundAuditConfig] = None

    def _fast_logd_cfg(self) -> InboundAuditConfig:
        cfg = self.audit_config
        if cfg is None:
            cfg = InboundAuditConfig(logger_name="tornado_web.access")
            self.audit_config = cfg
        return cfg

    def prepare(self) -> Any:
        if _APP_CONFIGS.get(self.application) is None:  # type: ignore[attr-defined]
            _begin_handler_state(self, self._fast_logd_cfg())
        return super().prepare()  # type: ignore[misc]

    def write(self, chunk: Any) -> None:
        state = getattr(self, _STATE_ATTR, None)
        if state is None or _APP_CONFIGS.get(self.application) is not None:  # type: ignore[attr-defined]
            super().write(chunk)  # type: ignore[misc]
            return
        wb = getattr(self, "_write_buffer", None)
        prev_len = len(wb) if isinstance(wb, list) else 0
        super().write(chunk)  # type: ignore[misc]
        _tap_handler_write(self, state, prev_len)

    def write_error(self, status_code: int, **kwargs: Any) -> None:
        if _APP_CONFIGS.get(self.application) is None:  # type: ignore[attr-defined]
            state = _begin_handler_state(self, self._fast_logd_cfg())
            _record_handler_exc(state, kwargs.get("exc_info"))
        super().write_error(status_code, **kwargs)  # type: ignore[misc]

    def on_finish(self) -> None:
        if _APP_CONFIGS.get(self.application) is None:  # type: ignore[attr-defined]
            _emit_handler_state(self, self._fast_logd_cfg())
        super().on_finish()  # type: ignore[misc]


def instrument_tornado(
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
    filters: Optional[Sequence[str]] = ("tornado.access",),
    flush_timeout_ms: int = 2000,
    auto_close_on_shutdown: bool = True,
    client: Optional[fast_logd.LogClient] = None,
    logger_name: str = "tornado_web.access",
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
    """Instrument a `tornado.web.Application` with off-GIL auditing and silenced default access logs."""
    _require_tornado_web()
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
    _APP_CONFIGS[app] = cfg
    app.settings["log_function"] = _noop_log_function
    _ensure_handler_hooks()

    if auto_close_on_shutdown:

        def _close() -> None:
            if client is not None:
                client.close(flush_timeout_ms)
            else:
                fast_logd.close(flush_timeout_ms)

        atexit.register(_close)

    return active_client
