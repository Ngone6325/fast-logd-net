"""Outbound HTTP audit instrumentation for stdlib `http.client` (`HTTPConnection`/`HTTPSConnection`).

Automatically skips calls when a higher-level client built on `http.client` (`requests`, `urllib3`,
or `urllib.request`) is already auditing the same request via `SUPPRESS_HTTP_CLIENT_AUDIT`.
"""

from __future__ import annotations

import http.client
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
    SUPPRESS_HTTP_CLIENT_AUDIT,
    BoundedBodyBuffer,
    capture_bytes_payload,
    headers_to_raw_pairs,
)
from .config import OutboundAuditConfig

_PENDING_ATTR = "_fast_logd_http_client_pending"
_IN_HTTP_CLIENT_AUDIT: ContextVar[bool] = ContextVar("fast_logd_in_http_client_audit", default=False)
_PATCH_LOCK = threading.RLock()
_ORIG_REQUEST: Any = None
_ORIG_GETRESPONSE: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None


def _build_full_url(conn: Any, url: str) -> str:
    if url.startswith(("http://", "https://")):
        return url
    scheme = "https" if isinstance(conn, http.client.HTTPSConnection) else "http"
    host = str(getattr(conn, "host", "") or "")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = getattr(conn, "port", None)
    default_port = 443 if scheme == "https" else 80
    netloc = f"{host}:{port}" if port and port != default_port else host
    path = url if url.startswith("/") else f"/{url}"
    return f"{scheme}://{netloc}{path}"


def _inject_trace_header(
    headers: Any,
    config: OutboundAuditConfig,
) -> tuple[dict[str, Any], list[tuple[bytes, bytes]], str]:
    copied: dict[str, Any] = dict(headers) if headers else {}
    req_raw = headers_to_raw_pairs(copied)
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
    if hdr:
        if existing:
            tid = tid or existing
        elif tid:
            copied[hdr] = tid
            req_raw.append((hdr.encode("latin-1"), tid.encode("latin-1")))
    tid, extra = config.outbound_w3c_headers(
        tid, has_traceparent=has_tp, has_tracestate=has_ts
    )
    for k, v in extra:
        copied[k] = v
        req_raw.append((k.encode("latin-1"), v.encode("latin-1")))
    return copied, req_raw, tid


def _capture_request_body(
    method: str,
    body: Any,
    req_raw: list[tuple[bytes, bytes]],
    config: OutboundAuditConfig,
) -> tuple[Optional[bytes], Optional[str]]:
    if not config.log_request_body or method.upper() in BODYLESS_METHODS or body is None:
        return (None, None)
    ct = next(
        (v.decode("latin-1", errors="replace") for k, v in reversed(req_raw) if k.lower() == b"content-type"),
        "",
    )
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


def _hook_response_stream(
    response: Any,
    *,
    config: OutboundAuditConfig,
    method: str,
    full_url: str,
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
            library="http.client",
            method=method,
            url=full_url,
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
    def instrument_http_client(*, config: OutboundAuditConfig) -> OutboundAuditConfig: ...

    @overload
    def instrument_http_client(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_http_client(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Globally instrument stdlib `http.client.HTTPConnection` and `HTTPSConnection`."""
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_REQUEST, _ORIG_GETRESPONSE, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_REQUEST is not None:
            return cfg

        _ORIG_REQUEST = http.client.HTTPConnection.request
        _ORIG_GETRESPONSE = http.client.HTTPConnection.getresponse

        def _patched_request(
            self: Any,
            method: str,
            url: str,
            body: Any = None,
            headers: Any = None,
            *,
            encode_chunked: bool = False,
        ) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if (
                active_cfg is None
                or SUPPRESS_HTTP_CLIENT_AUDIT.get()
                or _IN_HTTP_CLIENT_AUDIT.get()
            ):
                setattr(self, _PENDING_ATTR, None)
                return _ORIG_REQUEST(
                    self,
                    method,
                    url,
                    body=body,
                    headers={} if headers is None else headers,
                    encode_chunked=encode_chunked,
                )

            full_url = _build_full_url(self, str(url))
            if active_cfg.should_skip(full_url):
                setattr(self, _PENDING_ATTR, None)
                return _ORIG_REQUEST(
                    self,
                    method,
                    url,
                    body=body,
                    headers={} if headers is None else headers,
                    encode_chunked=encode_chunked,
                )

            send_headers, req_raw, trace_id = _inject_trace_header(headers, active_cfg)
            req_headers = req_raw if active_cfg.wants_request_headers else None
            req_body, req_body_omitted = _capture_request_body(method, body, req_raw, active_cfg)

            start = time.perf_counter()
            token = _IN_HTTP_CLIENT_AUDIT.set(True)
            try:
                result = _ORIG_REQUEST(
                    self,
                    method,
                    url,
                    body=body,
                    headers=send_headers,
                    encode_chunked=encode_chunked,
                )
            except BaseException as exc:
                setattr(self, _PENDING_ATTR, None)
                duration_ms = (time.perf_counter() - start) * 1000.0
                active_cfg.emit(
                    library="http.client",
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
                _IN_HTTP_CLIENT_AUDIT.reset(token)

            setattr(
                self,
                _PENDING_ATTR,
                (active_cfg, str(method), full_url, start, trace_id, req_headers, req_body, req_body_omitted),
            )
            return result

        def _patched_getresponse(self: Any) -> Any:
            pending = getattr(self, _PENDING_ATTR, None)
            if pending is None or SUPPRESS_HTTP_CLIENT_AUDIT.get():
                setattr(self, _PENDING_ATTR, None)
                return _ORIG_GETRESPONSE(self)

            setattr(self, _PENDING_ATTR, None)
            active_cfg, method, full_url, start, trace_id, req_headers, req_body, req_body_omitted = pending
            token = _IN_HTTP_CLIENT_AUDIT.set(True)
            try:
                response = _ORIG_GETRESPONSE(self)
            except BaseException as exc:
                duration_ms = (time.perf_counter() - start) * 1000.0
                active_cfg.emit(
                    library="http.client",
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
                _IN_HTTP_CLIENT_AUDIT.reset(token)

            status_code = int(getattr(response, "status", 0) or 0)
            resp_headers_obj = getattr(response, "headers", None)
            resp_headers = (
                headers_to_raw_pairs(resp_headers_obj.items())
                if active_cfg.wants_response_headers and resp_headers_obj is not None
                else None
            )
            resp_ct = (
                str(resp_headers_obj.get("Content-Type", "") or "")
                if resp_headers_obj is not None and hasattr(resp_headers_obj, "get")
                else ""
            )
            if (
                active_cfg.log_response_body
                and active_cfg.matches_body_content_type(resp_ct)
                and hasattr(response, "read")
                and hasattr(response, "close")
            ):
                _hook_response_stream(
                    response,
                    config=active_cfg,
                    method=method,
                    full_url=full_url,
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
                library="http.client",
                method=method,
                url=full_url,
                status_code=status_code,
                duration_ms=duration_ms,
                trace_id=trace_id,
                request_headers=req_headers,
                response_headers=resp_headers,
                request_body=req_body,
                request_body_omitted=req_body_omitted,
            )
            return response

        http.client.HTTPConnection.request = _patched_request  # type: ignore[method-assign]
        http.client.HTTPConnection.getresponse = _patched_getresponse  # type: ignore[method-assign]
        return cfg


def uninstrument_http_client() -> None:
    """Restore original `http.client.HTTPConnection.request` and `getresponse`."""
    with _PATCH_LOCK:
        global _ORIG_REQUEST, _ORIG_GETRESPONSE, _ACTIVE_CONFIG
        if _ORIG_REQUEST is not None:
            http.client.HTTPConnection.request = _ORIG_REQUEST  # type: ignore[method-assign]
            http.client.HTTPConnection.getresponse = _ORIG_GETRESPONSE  # type: ignore[method-assign]
        _ORIG_REQUEST = None
        _ORIG_GETRESPONSE = None
        _ACTIVE_CONFIG = None
