"""Outbound HTTP audit instrumentation for `requests` backed by `fast-logd`."""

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
    SUPPRESS_HTTP_CLIENT_AUDIT,
    SUPPRESS_URLLIB3_AUDIT,
    capture_bytes_payload,
    headers_to_raw_pairs,
)
from .config import OutboundAuditConfig

try:
    import requests as _requests
    from requests.adapters import HTTPAdapter as _HTTPAdapter
except ImportError:  # pragma: no cover - optional runtime dependency
    _requests = None  # type: ignore[assignment]
    _HTTPAdapter = object  # type: ignore[assignment,misc]

_AUDIT_ATTR = "_fast_logd_audited"
_PATCH_LOCK = threading.RLock()
_ORIG_SESSION_SEND: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None

_SessionBase = _requests.Session if _requests is not None else object


def _require_requests() -> Any:
    if _requests is None:
        raise ImportError(
            "requests is required for requests audit instrumentation: install with `pip install requests`"
        )
    return _requests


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
    payload, omitted = capture_bytes_payload(
        response.content, config.max_response_body_bytes, config.redact_sensitive
    )
    if omitted:
        return (None, f"exceeds max_response_body_bytes ({config.max_response_body_bytes})")
    return (payload, None)


def _send_with_audit(
    send_fn: Any,
    request: Any,
    config: OutboundAuditConfig,
    *args: Any,
    **kwargs: Any,
) -> Any:
    url = str(request.url or "")
    if getattr(request, _AUDIT_ATTR, False) or config.should_skip(url):
        return send_fn(request, *args, **kwargs)

    setattr(request, _AUDIT_ATTR, True)
    method = str(request.method or "GET")
    trace_id = _inject_trace_header(request, config)
    req_headers = headers_to_raw_pairs(request.headers) if config.wants_request_headers else None
    req_body, req_body_omitted = _capture_request_body(request, config)
    is_streaming = bool(kwargs.get("stream", False))

    start = time.perf_counter()
    sup_tok = SUPPRESS_URLLIB3_AUDIT.set(True)
    http_sup_tok = SUPPRESS_HTTP_CLIENT_AUDIT.set(True)
    try:
        response = send_fn(request, *args, **kwargs)
    except BaseException as exc:
        duration_ms = (time.perf_counter() - start) * 1000.0
        config.emit(
            library="requests",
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
        SUPPRESS_URLLIB3_AUDIT.reset(sup_tok)

    duration_ms = (time.perf_counter() - start) * 1000.0
    resp_headers = headers_to_raw_pairs(response.headers) if config.wants_response_headers else None
    resp_body, resp_body_omitted = _capture_response_body(
        response, is_streaming=is_streaming, config=config
    )
    config.emit(
        library="requests",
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


class AuditSession(_SessionBase):  # type: ignore[misc]
    """Drop-in `requests.Session` subclass with off-GIL auditing and trace propagation."""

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
        _require_requests()
        super().__init__()
        self._audit_config = OutboundAuditConfig.coerce(config, **kwargs)

    def send(self, request: Any, **kwargs: Any) -> Any:
        return _send_with_audit(super().send, request, self._audit_config, **kwargs)


class AuditHTTPAdapter(_HTTPAdapter):  # type: ignore[misc]
    """Mountable `requests.adapters.HTTPAdapter` with off-GIL auditing and trace propagation."""

    if TYPE_CHECKING:

        @overload
        def __init__(
            self,
            *,
            config: OutboundAuditConfig,
            pool_connections: int = 10,
            pool_maxsize: int = 10,
            max_retries: Any = 0,
            pool_block: bool = False,
        ) -> None: ...

        @overload
        def __init__(
            self,
            *,
            config: None = None,
            pool_connections: int = 10,
            pool_maxsize: int = 10,
            max_retries: Any = 0,
            pool_block: bool = False,
            **audit_kwargs: Unpack[OutboundAuditKwargs],
        ) -> None: ...

    def __init__(
        self,
        *,
        config: Optional[OutboundAuditConfig] = None,
        pool_connections: int = 10,
        pool_maxsize: int = 10,
        max_retries: Any = 0,
        pool_block: bool = False,
        **audit_kwargs: Any,
    ) -> None:
        _require_requests()
        super().__init__(
            pool_connections=pool_connections,
            pool_maxsize=pool_maxsize,
            max_retries=max_retries,
            pool_block=pool_block,
        )
        self._audit_config = OutboundAuditConfig.coerce(config, **audit_kwargs)

    def send(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        return _send_with_audit(super().send, request, self._audit_config, *args, **kwargs)


if TYPE_CHECKING:

    @overload
    def instrument_requests(*, config: OutboundAuditConfig) -> OutboundAuditConfig: ...

    @overload
    def instrument_requests(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_requests(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Globally instrument `requests.Session.send` (covers `requests.get/post/...` and all sessions)."""
    requests = _require_requests()
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_SESSION_SEND, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_SESSION_SEND is not None:
            return cfg

        _ORIG_SESSION_SEND = requests.Session.send

        def _patched_send(self: Any, request: Any, **send_kwargs: Any) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None:
                return _ORIG_SESSION_SEND(self, request, **send_kwargs)
            return _send_with_audit(
                lambda req, **kw: _ORIG_SESSION_SEND(self, req, **kw),
                request,
                active_cfg,
                **send_kwargs,
            )

        requests.Session.send = _patched_send
        return cfg


def uninstrument_requests() -> None:
    """Restore original `requests.Session.send`."""
    with _PATCH_LOCK:
        global _ORIG_SESSION_SEND, _ACTIVE_CONFIG
        if _requests is not None and _ORIG_SESSION_SEND is not None:
            _requests.Session.send = _ORIG_SESSION_SEND
        _ORIG_SESSION_SEND = None
        _ACTIVE_CONFIG = None
