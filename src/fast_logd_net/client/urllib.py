"""Outbound HTTP audit instrumentation for stdlib `urllib.request` backed by `fast-logd`.

Covers `urllib.request.urlopen(...)` and any custom `urllib.request.build_opener(...).open(...)`.
Non-HTTP schemes (such as `file://` or `data:`) are passed through untouched.
"""

from __future__ import annotations

import threading
import time
import urllib.error
import urllib.request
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
    SUPPRESS_HTTP_CLIENT_AUDIT,
    BoundedBodyBuffer,
    capture_bytes_payload,
    headers_to_raw_pairs,
)
from .config import OutboundAuditConfig

_IN_URLLIB_AUDIT: ContextVar[bool] = ContextVar("fast_logd_in_urllib_audit", default=False)
_PATCH_LOCK = threading.RLock()
_ORIG_OPENER_OPEN: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None


def _is_http_url(url: str) -> bool:
    return url.lower().startswith(("http://", "https://"))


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


def _inject_trace_header_urllib(
    fullurl: Any,
    data: Any,
    config: OutboundAuditConfig,
) -> tuple[Any, str, str, str, list[tuple[bytes, bytes]], Any]:
    """Return `(request_or_url, method, url, trace_id, req_headers_raw, effective_data)`."""
    if isinstance(fullurl, urllib.request.Request):
        req = fullurl
        url = req.full_url
        method = req.get_method().upper()
        effective_data = data if data is not None else req.data
        raw_req_headers = headers_to_raw_pairs(req.header_items())
        tid = config.resolve_trace_id()
        hdr = config.propagate_trace_header
        has_tp = False
        has_ts = False
        hdr_lower_b = (config.propagate_trace_header_lower or hdr.lower()).encode("latin-1") if hdr else b""
        existing = ""
        for k, v in raw_req_headers:
            kl = k.lower()
            if hdr and not existing and kl == hdr_lower_b:
                existing = v.decode("latin-1", errors="replace")
            elif kl == b"traceparent":
                has_tp = True
            elif kl == b"tracestate":
                has_ts = True
        if hdr:
            if existing:
                tid = tid or existing
            elif tid:
                req.add_header(hdr, tid)
                if config.wants_request_headers:
                    raw_req_headers.append((hdr.encode("latin-1"), tid.encode("latin-1")))
        tid, extra = config.outbound_w3c_headers(
            tid, has_traceparent=has_tp, has_tracestate=has_ts
        )
        for k, v in extra:
            req.add_header(k, v)
            if config.wants_request_headers:
                raw_req_headers.append((k.encode("latin-1"), v.encode("latin-1")))
        return (
            req,
            method,
            url,
            tid,
            raw_req_headers,
            effective_data,
        )

    url = str(fullurl)
    method = "POST" if data is not None else "GET"
    tid = config.resolve_trace_id()
    hdr = config.propagate_trace_header
    new_headers: dict[str, str] = {}
    if hdr and tid:
        new_headers[hdr] = tid
    tid, extra = config.outbound_w3c_headers(
        tid, has_traceparent=False, has_tracestate=False
    )
    for k, v in extra:
        new_headers[k] = v
    if new_headers and _is_http_url(url):
        req = urllib.request.Request(url, data=data, headers=new_headers)
        return (req, method, url, tid, headers_to_raw_pairs(req.header_items()), data)
    return (fullurl, method, url, tid, [], data)


def _capture_request_body(
    method: str,
    data: Any,
    req_headers: list[tuple[bytes, bytes]],
    config: OutboundAuditConfig,
) -> tuple[Optional[bytes], Optional[str]]:
    if not config.log_request_body or method in BODYLESS_METHODS or data is None:
        return (None, None)
    ct = ""
    for k, v in req_headers:
        if k.lower() == b"content-type":
            ct = v.decode("latin-1", errors="replace")
            break
    # `urllib.request` defaults to `application/x-www-form-urlencoded` when `data` is given without Content-Type.
    if ct and not config.matches_body_content_type(ct):
        return (None, None)
    if isinstance(data, (bytes, bytearray, memoryview, str)):
        payload, omitted = capture_bytes_payload(
            data, config.max_body_bytes, config.redact_sensitive
        )
        if omitted:
            return (None, f"exceeds max_body_bytes ({config.max_body_bytes})")
        return (payload, None)
    return (None, "streaming request")


def _hook_response_stream(
    response: Any,
    *,
    config: OutboundAuditConfig,
    method: str,
    final_url: str,
    status_code: int,
    start: float,
    trace_id: str,
    req_headers: Optional[list[tuple[bytes, bytes]]],
    resp_headers: Optional[list[tuple[bytes, bytes]]],
    req_body: Optional[bytes],
    req_body_omitted: Optional[str],
) -> None:
    buf = BoundedBodyBuffer(config.max_response_body_bytes, config.redact_sensitive)
    finished = False
    orig_read = response.read
    orig_close = response.close

    def _emit_once() -> None:
        nonlocal finished
        if finished:
            return
        finished = True
        resp_body, omitted = buf.finish()
        resp_omitted = (
            f"exceeds max_response_body_bytes ({config.max_response_body_bytes})"
            if omitted
            else None
        )
        duration_ms = (time.perf_counter() - start) * 1000.0
        config.emit(
            library="urllib.request",
            method=method,
            url=final_url,
            status_code=status_code,
            duration_ms=duration_ms,
            trace_id=trace_id,
            request_headers=req_headers,
            response_headers=resp_headers,
            request_body=req_body,
            request_body_omitted=req_body_omitted,
            response_body=resp_body,
            response_body_omitted=resp_omitted,
        )

    def _wrapped_read(amt: Optional[int] = None) -> bytes:
        chunk = orig_read() if amt is None else orig_read(amt)
        if chunk:
            buf.append(chunk)
        if amt is None or amt < 0 or not chunk:
            _emit_once()
        return chunk

    def _wrapped_close() -> Any:
        try:
            return orig_close()
        finally:
            _emit_once()

    response.read = _wrapped_read
    response.close = _wrapped_close


if TYPE_CHECKING:

    @overload
    def instrument_urllib(*, config: OutboundAuditConfig) -> OutboundAuditConfig: ...

    @overload
    def instrument_urllib(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_urllib(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Globally instrument stdlib `urllib.request.urlopen` and `OpenerDirector.open`."""
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_OPENER_OPEN, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_OPENER_OPEN is not None:
            return cfg

        _ORIG_OPENER_OPEN = urllib.request.OpenerDirector.open

        def _patched_open(self: Any, fullurl: Any, data: Any = None, timeout: Any = None) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None or _IN_URLLIB_AUDIT.get():
                if timeout is None:
                    return _ORIG_OPENER_OPEN(self, fullurl, data)
                return _ORIG_OPENER_OPEN(self, fullurl, data, timeout)

            url_str = fullurl.full_url if isinstance(fullurl, urllib.request.Request) else str(fullurl)
            if not _is_http_url(url_str) or active_cfg.should_skip(url_str):
                if timeout is None:
                    return _ORIG_OPENER_OPEN(self, fullurl, data)
                return _ORIG_OPENER_OPEN(self, fullurl, data, timeout)

            target, method, url, trace_id, req_headers_raw, eff_data = _inject_trace_header_urllib(
                fullurl, data, active_cfg
            )
            req_headers = req_headers_raw if active_cfg.wants_request_headers else None
            req_body, req_body_omitted = _capture_request_body(
                method, eff_data, req_headers_raw, active_cfg
            )

            token = _IN_URLLIB_AUDIT.set(True)
            http_sup_tok = SUPPRESS_HTTP_CLIENT_AUDIT.set(True)
            start = time.perf_counter()
            try:
                if timeout is None:
                    response = _ORIG_OPENER_OPEN(self, target, data)
                else:
                    response = _ORIG_OPENER_OPEN(self, target, data, timeout)
            except urllib.error.HTTPError as exc:
                duration_ms = (time.perf_counter() - start) * 1000.0
                resp_headers = (
                    headers_to_raw_pairs(exc.headers) if active_cfg.wants_response_headers else None
                )
                active_cfg.emit(
                    library="urllib.request",
                    method=method,
                    url=exc.geturl() or url,
                    status_code=int(exc.code),
                    duration_ms=duration_ms,
                    trace_id=trace_id,
                    request_headers=req_headers,
                    response_headers=resp_headers,
                    request_body=req_body,
                    request_body_omitted=req_body_omitted,
                )
                raise
            except BaseException as exc:
                duration_ms = (time.perf_counter() - start) * 1000.0
                active_cfg.emit(
                    library="urllib.request",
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
            finally:
                SUPPRESS_HTTP_CLIENT_AUDIT.reset(http_sup_tok)
                _IN_URLLIB_AUDIT.reset(token)

            status_code = int(getattr(response, "status", 200) or 200)
            final_url = response.geturl() or url
            resp_headers_obj = getattr(response, "headers", None)
            resp_headers = (
                headers_to_raw_pairs(resp_headers_obj)
                if active_cfg.wants_response_headers and resp_headers_obj is not None
                else None
            )
            should_capture_resp = active_cfg.log_response_body and active_cfg.matches_body_content_type(
                _header_get_ci(resp_headers_obj, "content-type")
            )
            if should_capture_resp and hasattr(response, "read") and hasattr(response, "close"):
                _hook_response_stream(
                    response,
                    config=active_cfg,
                    method=method,
                    final_url=final_url,
                    status_code=status_code,
                    start=start,
                    trace_id=trace_id,
                    req_headers=req_headers,
                    resp_headers=resp_headers,
                    req_body=req_body,
                    req_body_omitted=req_body_omitted,
                )
                return response

            duration_ms = (time.perf_counter() - start) * 1000.0
            active_cfg.emit(
                library="urllib.request",
                method=method,
                url=final_url,
                status_code=status_code,
                duration_ms=duration_ms,
                trace_id=trace_id,
                request_headers=req_headers,
                response_headers=resp_headers,
                request_body=req_body,
                request_body_omitted=req_body_omitted,
            )
            return response

        urllib.request.OpenerDirector.open = _patched_open
        return cfg


def uninstrument_urllib() -> None:
    """Restore original `urllib.request.OpenerDirector.open`."""
    with _PATCH_LOCK:
        global _ORIG_OPENER_OPEN, _ACTIVE_CONFIG
        if _ORIG_OPENER_OPEN is not None:
            urllib.request.OpenerDirector.open = _ORIG_OPENER_OPEN
        _ORIG_OPENER_OPEN = None
        _ACTIVE_CONFIG = None
