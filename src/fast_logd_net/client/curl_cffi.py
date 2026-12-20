"""Sync & async outbound HTTP audit instrumentation for `curl_cffi` backed by `fast-logd`."""

from __future__ import annotations

import json as _json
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
from urllib.parse import urlencode

from .._common import (
    BODYLESS_METHODS,
    capture_bytes_payload,
    headers_to_raw_pairs,
)
from .config import OutboundAuditConfig

try:
    from curl_cffi import requests as _curl_requests
except ImportError:  # pragma: no cover - optional runtime dependency
    _curl_requests = None  # type: ignore[assignment]

_IN_CURL_CFFI_AUDIT: ContextVar[bool] = ContextVar("fast_logd_in_curl_cffi_audit", default=False)
_PATCH_LOCK = threading.RLock()
_ORIG_SYNC_REQUEST: Any = None
_ORIG_ASYNC_REQUEST: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None

_SyncSessionBase = _curl_requests.Session if _curl_requests is not None else object
_AsyncSessionBase = _curl_requests.AsyncSession if _curl_requests is not None else object


def _require_curl_cffi() -> Any:
    if _curl_requests is None:
        raise ImportError(
            "curl_cffi is required for curl_cffi audit instrumentation: "
            "install with `pip install curl_cffi`"
        )
    return _curl_requests


def _append_params(url: str, params: Any) -> str:
    if not params:
        return url
    try:
        query = urlencode(params, doseq=True)
    except Exception:
        return url
    if not query:
        return url
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}{query}"


def _merge_and_inject_headers(
    session: Any,
    headers: Any,
    config: OutboundAuditConfig,
) -> tuple[Any, list[tuple[bytes, bytes]], str]:
    """Return `(headers_arg_to_send, combined_raw_headers, trace_id)` without mutating caller dict."""
    session_headers = getattr(session, "headers", None)
    combined_raw = headers_to_raw_pairs(session_headers)
    call_raw = headers_to_raw_pairs(headers)
    combined_raw.extend(call_raw)

    tid = config.resolve_trace_id()
    hdr = config.propagate_trace_header
    hdr_lower_b = (config.propagate_trace_header_lower or "").encode("latin-1") if hdr else b""
    existing = ""
    has_tp = False
    has_ts = False
    for k, v in combined_raw:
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
    if not to_add:
        return headers, combined_raw, tid

    if headers is None:
        out_headers: Any = dict(to_add)
    elif hasattr(headers, "items"):
        out_headers = dict(headers.items())
        for k, v in to_add:
            out_headers[k] = v
    else:
        out_headers = list(headers)
        out_headers.extend(to_add)
    for k, v in to_add:
        combined_raw.append((k.encode("latin-1"), v.encode("latin-1")))
    return out_headers, combined_raw, tid


def _header_get_ci_raw(raw_headers: list[tuple[bytes, bytes]], name_lower: bytes) -> str:
    for k, v in reversed(raw_headers):
        if k.lower() == name_lower:
            return v.decode("latin-1", errors="replace")
    return ""


def _capture_request_body(
    method: str,
    kwargs: dict[str, Any],
    req_raw_headers: list[tuple[bytes, bytes]],
    config: OutboundAuditConfig,
) -> tuple[Optional[bytes], Optional[str]]:
    if not config.log_request_body or method.upper() in BODYLESS_METHODS:
        return (None, None)

    explicit_ct = _header_get_ci_raw(req_raw_headers, b"content-type")
    if kwargs.get("json") is not None:
        if explicit_ct and not config.matches_body_content_type(explicit_ct):
            return (None, None)
        try:
            raw_json = _json.dumps(kwargs["json"], ensure_ascii=False).encode("utf-8")
        except Exception:
            return (None, None)
        payload, omitted = capture_bytes_payload(
            raw_json, config.max_body_bytes, config.redact_sensitive
        )
        if omitted:
            return (None, f"exceeds max_body_bytes ({config.max_body_bytes})")
        return (payload, None)

    content = kwargs.get("content")
    if content is not None:
        if explicit_ct and not config.matches_body_content_type(explicit_ct):
            return (None, None)
        if isinstance(content, (bytes, bytearray, memoryview, str)):
            payload, omitted = capture_bytes_payload(
                content, config.max_body_bytes, config.redact_sensitive
            )
            if omitted:
                return (None, f"exceeds max_body_bytes ({config.max_body_bytes})")
            return (payload, None)
        return (None, "streaming request")

    data = kwargs.get("data")
    if data is not None:
        if explicit_ct and not config.matches_body_content_type(explicit_ct):
            return (None, None)
        if isinstance(data, (bytes, bytearray, memoryview, str)):
            payload, omitted = capture_bytes_payload(
                data, config.max_body_bytes, config.redact_sensitive
            )
            if omitted:
                return (None, f"exceeds max_body_bytes ({config.max_body_bytes})")
            return (payload, None)
        if isinstance(data, (dict, list, tuple)):
            try:
                encoded = urlencode(data, doseq=True).encode("utf-8")
            except Exception:
                return (None, None)
            payload, omitted = capture_bytes_payload(
                encoded, config.max_body_bytes, config.redact_sensitive
            )
            if omitted:
                return (None, f"exceeds max_body_bytes ({config.max_body_bytes})")
            return (payload, None)
        return (None, "streaming request")

    return (None, None)


def _capture_response_body(
    response: Any,
    *,
    is_streaming: bool,
    config: OutboundAuditConfig,
) -> tuple[Optional[bytes], Optional[str]]:
    if not config.log_response_body:
        return (None, None)
    resp_headers = getattr(response, "headers", None)
    ct = resp_headers.get("content-type", "") if resp_headers is not None and hasattr(resp_headers, "get") else ""
    if not config.matches_body_content_type(ct):
        return (None, None)
    if is_streaming:
        return (None, "streaming response")
    raw_content = getattr(response, "content", None)
    if not isinstance(raw_content, (bytes, bytearray, memoryview)):
        return (None, "streaming response")
    payload, omitted = capture_bytes_payload(
        raw_content, config.max_response_body_bytes, config.redact_sensitive
    )
    if omitted:
        return (None, f"exceeds max_response_body_bytes ({config.max_response_body_bytes})")
    return (payload, None)


def _request_sync_with_audit(
    call_fn: Any,
    session: Any,
    method: str,
    url: str,
    config: OutboundAuditConfig,
    kwargs: dict[str, Any],
) -> Any:
    full_url = _append_params(str(url), kwargs.get("params"))
    if _IN_CURL_CFFI_AUDIT.get() or config.should_skip(full_url):
        return call_fn(method, url, **kwargs)

    call_kwargs = dict(kwargs)
    new_headers, req_raw_headers, trace_id = _merge_and_inject_headers(
        session, call_kwargs.get("headers"), config
    )
    if new_headers is not call_kwargs.get("headers"):
        call_kwargs["headers"] = new_headers

    req_headers = req_raw_headers if config.wants_request_headers else None
    req_body, req_body_omitted = _capture_request_body(method, call_kwargs, req_raw_headers, config)
    is_streaming = bool(call_kwargs.get("stream")) or call_kwargs.get("content_callback") is not None

    token = _IN_CURL_CFFI_AUDIT.set(True)
    start = time.perf_counter()
    try:
        response = call_fn(method, url, **call_kwargs)
    except BaseException as exc:
        duration_ms = (time.perf_counter() - start) * 1000.0
        config.emit(
            library="curl_cffi",
            method=method,
            url=full_url,
            status_code=None,
            duration_ms=duration_ms,
            trace_id=trace_id,
            request_headers=req_headers,
            request_body=req_body,
            request_body_omitted=req_body_omitted,
            exc=exc,
        )
        raise
    finally:
        _IN_CURL_CFFI_AUDIT.reset(token)

    duration_ms = (time.perf_counter() - start) * 1000.0
    resp_headers = headers_to_raw_pairs(response.headers) if config.wants_response_headers else None
    resp_body, resp_body_omitted = _capture_response_body(
        response, is_streaming=is_streaming, config=config
    )
    config.emit(
        library="curl_cffi",
        method=method,
        url=str(getattr(response, "url", "") or full_url),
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


async def _request_async_with_audit(
    call_fn: Any,
    session: Any,
    method: str,
    url: str,
    config: OutboundAuditConfig,
    kwargs: dict[str, Any],
) -> Any:
    full_url = _append_params(str(url), kwargs.get("params"))
    if _IN_CURL_CFFI_AUDIT.get() or config.should_skip(full_url):
        return await call_fn(method, url, **kwargs)

    call_kwargs = dict(kwargs)
    new_headers, req_raw_headers, trace_id = _merge_and_inject_headers(
        session, call_kwargs.get("headers"), config
    )
    if new_headers is not call_kwargs.get("headers"):
        call_kwargs["headers"] = new_headers

    req_headers = req_raw_headers if config.wants_request_headers else None
    req_body, req_body_omitted = _capture_request_body(method, call_kwargs, req_raw_headers, config)
    is_streaming = bool(call_kwargs.get("stream")) or call_kwargs.get("content_callback") is not None

    token = _IN_CURL_CFFI_AUDIT.set(True)
    start = time.perf_counter()
    try:
        response = await call_fn(method, url, **call_kwargs)
    except BaseException as exc:
        duration_ms = (time.perf_counter() - start) * 1000.0
        config.emit(
            library="curl_cffi",
            method=method,
            url=full_url,
            status_code=None,
            duration_ms=duration_ms,
            trace_id=trace_id,
            request_headers=req_headers,
            request_body=req_body,
            request_body_omitted=req_body_omitted,
            exc=exc,
        )
        raise
    finally:
        _IN_CURL_CFFI_AUDIT.reset(token)

    duration_ms = (time.perf_counter() - start) * 1000.0
    resp_headers = headers_to_raw_pairs(response.headers) if config.wants_response_headers else None
    resp_body, resp_body_omitted = _capture_response_body(
        response, is_streaming=is_streaming, config=config
    )
    config.emit(
        library="curl_cffi",
        method=method,
        url=str(getattr(response, "url", "") or full_url),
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


class AuditCurlCffiSession(_SyncSessionBase):  # type: ignore[misc]
    """Drop-in sync `curl_cffi.requests.Session` subclass with off-GIL auditing."""

    def __init__(
        self,
        *args: Any,
        config: Optional[OutboundAuditConfig] = None,
        audit_kwargs: Optional[OutboundAuditKwargs] = None,
        **kwargs: Any,
    ) -> None:
        _require_curl_cffi()
        super().__init__(*args, **kwargs)
        self._audit_config = OutboundAuditConfig.coerce(config, **(audit_kwargs or {}))

    def request(self, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        if args:
            return super().request(method, url, *args, **kwargs)
        base_request = super().request
        return _request_sync_with_audit(
            lambda m, u, **kw: base_request(m, u, **kw),
            self,
            method,
            url,
            self._audit_config,
            kwargs,
        )


class AsyncAuditCurlCffiSession(_AsyncSessionBase):  # type: ignore[misc]
    """Drop-in async `curl_cffi.requests.AsyncSession` subclass with off-GIL auditing."""

    def __init__(
        self,
        *args: Any,
        config: Optional[OutboundAuditConfig] = None,
        audit_kwargs: Optional[OutboundAuditKwargs] = None,
        **kwargs: Any,
    ) -> None:
        _require_curl_cffi()
        super().__init__(*args, **kwargs)
        self._audit_config = OutboundAuditConfig.coerce(config, **(audit_kwargs or {}))

    async def request(self, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        if args:
            return await super().request(method, url, *args, **kwargs)
        base_request = super().request

        async def _call(m: str, u: str, **kw: Any) -> Any:
            return await base_request(m, u, **kw)

        return await _request_async_with_audit(_call, self, method, url, self._audit_config, kwargs)


if TYPE_CHECKING:

    @overload
    def instrument_curl_cffi(*, config: OutboundAuditConfig) -> OutboundAuditConfig: ...

    @overload
    def instrument_curl_cffi(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_curl_cffi(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Globally instrument `curl_cffi.requests.Session.request` and `AsyncSession.request`."""
    curl_requests = _require_curl_cffi()
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_SYNC_REQUEST, _ORIG_ASYNC_REQUEST, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_SYNC_REQUEST is not None:
            return cfg

        _ORIG_SYNC_REQUEST = curl_requests.Session.request
        _ORIG_ASYNC_REQUEST = curl_requests.AsyncSession.request

        def _patched_sync_request(self: Any, method: str, url: str, *args: Any, **req_kwargs: Any) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None or args:
                return _ORIG_SYNC_REQUEST(self, method, url, *args, **req_kwargs)
            return _request_sync_with_audit(
                lambda m, u, **kw: _ORIG_SYNC_REQUEST(self, m, u, **kw),
                self,
                method,
                url,
                active_cfg,
                req_kwargs,
            )

        async def _patched_async_request(
            self: Any, method: str, url: str, *args: Any, **req_kwargs: Any
        ) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None or args:
                return await _ORIG_ASYNC_REQUEST(self, method, url, *args, **req_kwargs)

            async def _call(m: str, u: str, **kw: Any) -> Any:
                return await _ORIG_ASYNC_REQUEST(self, m, u, **kw)

            return await _request_async_with_audit(_call, self, method, url, active_cfg, req_kwargs)

        curl_requests.Session.request = _patched_sync_request
        curl_requests.AsyncSession.request = _patched_async_request
        return cfg


def uninstrument_curl_cffi() -> None:
    """Restore original `curl_cffi.requests.Session.request` and `AsyncSession.request`."""
    with _PATCH_LOCK:
        global _ORIG_SYNC_REQUEST, _ORIG_ASYNC_REQUEST, _ACTIVE_CONFIG
        if _curl_requests is not None and _ORIG_SYNC_REQUEST is not None:
            _curl_requests.Session.request = _ORIG_SYNC_REQUEST
            _curl_requests.AsyncSession.request = _ORIG_ASYNC_REQUEST
        _ORIG_SYNC_REQUEST = None
        _ORIG_ASYNC_REQUEST = None
        _ACTIVE_CONFIG = None
