"""Sync & async outbound HTTP audit instrumentation for `tornado.httpclient`."""

from __future__ import annotations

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

    from .._types import OutboundAuditKwargs

from .._common import (
    BODYLESS_METHODS,
    capture_bytes_payload,
    headers_to_raw_pairs,
)
from .config import OutboundAuditConfig

try:
    import tornado.httpclient as _tornado_httpclient
    from tornado.httputil import HTTPHeaders as _HTTPHeaders
except ImportError:  # pragma: no cover - optional runtime dependency
    _tornado_httpclient = None  # type: ignore[assignment]
    _HTTPHeaders = None  # type: ignore[assignment]

_IN_TORNADO_CLIENT_AUDIT: ContextVar[bool] = ContextVar(
    "fast_logd_in_tornado_client_audit", default=False
)
_PATCH_LOCK = threading.RLock()
_ORIG_SYNC_FETCH: Any = None
_ORIG_ASYNC_FETCH: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None


def _require_tornado_client() -> Any:
    if _tornado_httpclient is None:
        raise ImportError(
            "tornado is required for tornado.httpclient audit instrumentation: "
            "install with `pip install tornado`"
        )
    return _tornado_httpclient


def _extract_request_meta(
    request: Any,
    kwargs: dict[str, Any],
    config: OutboundAuditConfig,
) -> tuple[Any, dict[str, Any], str, str, str, list[tuple[bytes, bytes]], Any]:
    """Return `(request_arg, kwargs_to_send, method, url, trace_id, req_raw_headers, body)`."""
    if hasattr(request, "url") and hasattr(request, "method"):
        url = str(request.url or "")
        method = str(request.method or "GET").upper()
        body = getattr(request, "body", None)
        headers_obj = getattr(request, "headers", None)
        req_raw = headers_to_raw_pairs(headers_obj)
        tid = config.resolve_trace_id()
        hdr = config.propagate_trace_header
        hdr_lower_b = (config.propagate_trace_header_lower or hdr.lower()).encode("latin-1") if hdr else b""
        existing = ""
        has_tp = False
        has_ts = False
        for k, v in req_raw:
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
        tid, extra = config.outbound_w3c_headers(
            tid, has_traceparent=has_tp, has_tracestate=has_ts
        )
        to_add.extend(extra)
        if to_add:
            if headers_obj is None:
                headers_obj = _HTTPHeaders() if _HTTPHeaders is not None else {}
                request.headers = headers_obj
            for k, v in to_add:
                headers_obj[k] = v
                req_raw.append((k.encode("latin-1"), v.encode("latin-1")))
        return request, kwargs, method, url, tid, req_raw, body

    url = str(request)
    method = str(kwargs.get("method") or "GET").upper()
    body = kwargs.get("body")
    headers_obj = kwargs.get("headers")
    req_raw = headers_to_raw_pairs(headers_obj)
    tid = config.resolve_trace_id()
    hdr = config.propagate_trace_header
    out_kwargs = kwargs
    hdr_lower_b = (config.propagate_trace_header_lower or hdr.lower()).encode("latin-1") if hdr else b""
    existing = ""
    has_tp = False
    has_ts = False
    for k, v in req_raw:
        kl = k.lower()
        if hdr and not existing and kl == hdr_lower_b:
            existing = v.decode("latin-1", errors="replace")
        elif kl == b"traceparent":
            has_tp = True
        elif kl == b"tracestate":
            has_ts = True
    to_add = []
    if hdr:
        if existing:
            tid = tid or existing
        elif tid:
            to_add.append((hdr, tid))
    tid, extra = config.outbound_w3c_headers(
        tid, has_traceparent=has_tp, has_tracestate=has_ts
    )
    to_add.extend(extra)
    if to_add:
        out_kwargs = dict(kwargs)
        if headers_obj is None:
            new_headers: Any = dict(to_add)
        elif hasattr(headers_obj, "copy"):
            new_headers = headers_obj.copy()
            for k, v in to_add:
                new_headers[k] = v
        else:
            new_headers = dict(headers_obj)
            for k, v in to_add:
                new_headers[k] = v
        out_kwargs["headers"] = new_headers
        for k, v in to_add:
            req_raw.append((k.encode("latin-1"), v.encode("latin-1")))
    return request, out_kwargs, method, url, tid, req_raw, body


def _capture_request_body(
    method: str,
    body: Any,
    req_raw: list[tuple[bytes, bytes]],
    config: OutboundAuditConfig,
) -> tuple[Optional[bytes], Optional[str]]:
    if not config.log_request_body or method in BODYLESS_METHODS or body is None:
        return (None, None)
    ct = ""
    for k, v in reversed(req_raw):
        if k.lower() == b"content-type":
            ct = v.decode("latin-1", errors="replace")
            break
    if ct and not config.matches_body_content_type(ct):
        return (None, None)
    if isinstance(body, (bytes, bytearray, memoryview, str)):
        payload, omitted = capture_bytes_payload(
            body, config.max_body_bytes, config.redact_sensitive
        )
        if omitted:
            return (None, f"exceeds max_body_bytes ({config.max_body_bytes})")
        return (payload, None)
    return (None, "streaming request")


def _capture_response_meta(
    response: Any,
    fallback_url: str,
    config: OutboundAuditConfig,
) -> tuple[str, int, Optional[list[tuple[bytes, bytes]]], Optional[bytes], Optional[str]]:
    final_url = str(getattr(response, "effective_url", "") or fallback_url)
    status_code = int(getattr(response, "code", 0) or 0)
    resp_headers_obj = getattr(response, "headers", None)
    resp_headers = (
        headers_to_raw_pairs(resp_headers_obj)
        if config.wants_response_headers and resp_headers_obj is not None
        else None
    )
    resp_body: Optional[bytes] = None
    resp_body_omitted: Optional[str] = None
    if config.log_response_body:
        ct = ""
        if resp_headers_obj is not None and hasattr(resp_headers_obj, "get"):
            ct = str(resp_headers_obj.get("Content-Type", "") or "")
        if config.matches_body_content_type(ct):
            raw_body = getattr(response, "body", None)
            if isinstance(raw_body, (bytes, bytearray, memoryview)):
                payload, omitted = capture_bytes_payload(
                    raw_body, config.max_response_body_bytes, config.redact_sensitive
                )
                if omitted:
                    resp_body_omitted = (
                        f"exceeds max_response_body_bytes ({config.max_response_body_bytes})"
                    )
                else:
                    resp_body = payload
    return final_url, status_code, resp_headers, resp_body, resp_body_omitted


def _emit_from_outcome(
    *,
    config: OutboundAuditConfig,
    method: str,
    url: str,
    start: float,
    trace_id: str,
    req_headers: Optional[list[tuple[bytes, bytes]]],
    req_body: Optional[bytes],
    req_body_omitted: Optional[str],
    response: Any = None,
    exc: Optional[BaseException] = None,
) -> None:
    duration_ms = (time.perf_counter() - start) * 1000.0
    if response is not None:
        final_url, status_code, resp_headers, resp_body, resp_body_omitted = _capture_response_meta(
            response, url, config
        )
        err_obj = exc
        if err_obj is None and status_code == 599:
            resp_err = getattr(response, "error", None)
            if isinstance(resp_err, BaseException):
                err_obj = resp_err
        config.emit(
            library="tornado.httpclient",
            method=method,
            url=final_url,
            status_code=status_code or None,
            duration_ms=duration_ms,
            trace_id=trace_id,
            request_headers=req_headers,
            response_headers=resp_headers,
            request_body=req_body,
            request_body_omitted=req_body_omitted,
            response_body=resp_body,
            response_body_omitted=resp_body_omitted,
            exc=err_obj,
        )
        return

    status_opt: Optional[int] = None
    http_err_cls = getattr(_tornado_httpclient, "HTTPClientError", None)
    if http_err_cls is not None and isinstance(exc, http_err_cls):
        code = int(getattr(exc, "code", 0) or 0)
        status_opt = code or None
        err_resp = getattr(exc, "response", None)
        if err_resp is not None and code != 599:
            final_url, _sc, resp_headers, resp_body, resp_body_omitted = _capture_response_meta(
                err_resp, url, config
            )
            config.emit(
                library="tornado.httpclient",
                method=method,
                url=final_url,
                status_code=status_opt,
                duration_ms=duration_ms,
                trace_id=trace_id,
                request_headers=req_headers,
                response_headers=resp_headers,
                request_body=req_body,
                request_body_omitted=req_body_omitted,
                response_body=resp_body,
                response_body_omitted=resp_body_omitted,
            )
            return

    config.emit(
        library="tornado.httpclient",
        method=method,
        url=url,
        status_code=status_opt,
        duration_ms=duration_ms,
        trace_id=trace_id,
        request_headers=req_headers,
        request_body=req_body,
        request_body_omitted=req_body_omitted,
        exc=exc,
    )


if TYPE_CHECKING:

    @overload
    def instrument_tornado_client(*, config: OutboundAuditConfig) -> OutboundAuditConfig: ...

    @overload
    def instrument_tornado_client(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_tornado_client(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Globally instrument `tornado.httpclient.HTTPClient.fetch` and `AsyncHTTPClient.fetch`."""
    hc = _require_tornado_client()
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_SYNC_FETCH, _ORIG_ASYNC_FETCH, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_SYNC_FETCH is not None:
            return cfg

        _ORIG_SYNC_FETCH = hc.HTTPClient.fetch
        _ORIG_ASYNC_FETCH = hc.AsyncHTTPClient.fetch

        def _patched_sync_fetch(self: Any, request: Any, **fetch_kwargs: Any) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None or _IN_TORNADO_CLIENT_AUDIT.get():
                return _ORIG_SYNC_FETCH(self, request, **fetch_kwargs)

            req_url = str(getattr(request, "url", request) or "")
            if active_cfg.should_skip(req_url):
                return _ORIG_SYNC_FETCH(self, request, **fetch_kwargs)

            req_arg, out_kwargs, method, url, trace_id, req_raw, body = _extract_request_meta(
                request, fetch_kwargs, active_cfg
            )
            req_headers = req_raw if active_cfg.wants_request_headers else None
            req_body, req_body_omitted = _capture_request_body(method, body, req_raw, active_cfg)

            token = _IN_TORNADO_CLIENT_AUDIT.set(True)
            start = time.perf_counter()
            try:
                response = _ORIG_SYNC_FETCH(self, req_arg, **out_kwargs)
            except BaseException as exc:
                _emit_from_outcome(
                    config=active_cfg,
                    method=method,
                    url=url,
                    start=start,
                    trace_id=trace_id,
                    req_headers=req_headers,
                    req_body=req_body,
                    req_body_omitted=req_body_omitted,
                    exc=exc,
                )
                raise
            finally:
                _IN_TORNADO_CLIENT_AUDIT.reset(token)

            _emit_from_outcome(
                config=active_cfg,
                method=method,
                url=url,
                start=start,
                trace_id=trace_id,
                req_headers=req_headers,
                req_body=req_body,
                req_body_omitted=req_body_omitted,
                response=response,
            )
            return response

        def _patched_async_fetch(
            self: Any, request: Any, raise_error: bool = True, **fetch_kwargs: Any
        ) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None or _IN_TORNADO_CLIENT_AUDIT.get():
                return _ORIG_ASYNC_FETCH(self, request, raise_error=raise_error, **fetch_kwargs)

            req_url = str(getattr(request, "url", request) or "")
            if active_cfg.should_skip(req_url):
                return _ORIG_ASYNC_FETCH(self, request, raise_error=raise_error, **fetch_kwargs)

            req_arg, out_kwargs, method, url, trace_id, req_raw, body = _extract_request_meta(
                request, fetch_kwargs, active_cfg
            )
            req_headers = req_raw if active_cfg.wants_request_headers else None
            req_body, req_body_omitted = _capture_request_body(method, body, req_raw, active_cfg)

            token = _IN_TORNADO_CLIENT_AUDIT.set(True)
            start = time.perf_counter()
            try:
                fut = _ORIG_ASYNC_FETCH(self, req_arg, raise_error=raise_error, **out_kwargs)
            except BaseException as exc:
                _emit_from_outcome(
                    config=active_cfg,
                    method=method,
                    url=url,
                    start=start,
                    trace_id=trace_id,
                    req_headers=req_headers,
                    req_body=req_body,
                    req_body_omitted=req_body_omitted,
                    exc=exc,
                )
                raise
            finally:
                _IN_TORNADO_CLIENT_AUDIT.reset(token)

            def _on_done(done_fut: Any) -> None:
                try:
                    exc = done_fut.exception()
                except BaseException as cancel_exc:
                    exc = cancel_exc
                if exc is not None:
                    _emit_from_outcome(
                        config=active_cfg,
                        method=method,
                        url=url,
                        start=start,
                        trace_id=trace_id,
                        req_headers=req_headers,
                        req_body=req_body,
                        req_body_omitted=req_body_omitted,
                        exc=exc,
                    )
                    return
                _emit_from_outcome(
                    config=active_cfg,
                    method=method,
                    url=url,
                    start=start,
                    trace_id=trace_id,
                    req_headers=req_headers,
                    req_body=req_body,
                    req_body_omitted=req_body_omitted,
                    response=done_fut.result(),
                )

            if hasattr(fut, "add_done_callback"):
                fut.add_done_callback(_on_done)
            return fut

        hc.HTTPClient.fetch = _patched_sync_fetch
        hc.AsyncHTTPClient.fetch = _patched_async_fetch
        return cfg


def uninstrument_tornado_client() -> None:
    """Restore original `tornado.httpclient.HTTPClient.fetch` and `AsyncHTTPClient.fetch`."""
    with _PATCH_LOCK:
        global _ORIG_SYNC_FETCH, _ORIG_ASYNC_FETCH, _ACTIVE_CONFIG
        if _tornado_httpclient is not None and _ORIG_SYNC_FETCH is not None:
            _tornado_httpclient.HTTPClient.fetch = _ORIG_SYNC_FETCH
            _tornado_httpclient.AsyncHTTPClient.fetch = _ORIG_ASYNC_FETCH
        _ORIG_SYNC_FETCH = None
        _ORIG_ASYNC_FETCH = None
        _ACTIVE_CONFIG = None
