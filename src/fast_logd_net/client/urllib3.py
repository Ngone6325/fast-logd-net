"""Outbound HTTP audit instrumentation for `urllib3` backed by `fast-logd`.

Covers:
- `urllib3.request(...)` (global convenience API)
- `urllib3.PoolManager` and `urllib3.ProxyManager`
- `urllib3.HTTPConnectionPool` and `urllib3.HTTPSConnectionPool`

Automatically suppresses duplicate entries when a higher-level client built on `urllib3`
(such as `requests`) is already auditing the same call.
"""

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
    SUPPRESS_HTTP_CLIENT_AUDIT,
    SUPPRESS_URLLIB3_AUDIT,
    capture_bytes_payload,
    headers_to_raw_pairs,
)
from .config import OutboundAuditConfig

try:
    import urllib3 as _urllib3
    from urllib3.connectionpool import HTTPConnectionPool as _HTTPConnectionPool
    from urllib3.poolmanager import PoolManager as _PoolManager
except ImportError:  # pragma: no cover - optional runtime dependency
    _urllib3 = None  # type: ignore[assignment]
    _HTTPConnectionPool = object  # type: ignore[assignment,misc]
    _PoolManager = object  # type: ignore[assignment,misc]

_IN_URLLIB3_AUDIT: ContextVar[bool] = ContextVar("fast_logd_in_urllib3_audit", default=False)
_PATCH_LOCK = threading.RLock()
_ORIG_PM_URLOPEN: Any = None
_ORIG_POOL_URLOPEN: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None


def _require_urllib3() -> Any:
    if _urllib3 is None:
        raise ImportError(
            "urllib3 is required for urllib3 audit instrumentation: install with `pip install urllib3`"
        )
    return _urllib3


def _build_full_url(owner: Any, url: str) -> str:
    if url.startswith(("http://", "https://")):
        return url
    scheme = getattr(owner, "scheme", None)
    host = getattr(owner, "host", None)
    if not scheme or not host:
        return url
    host_str = str(host)
    if ":" in host_str and not host_str.startswith("["):
        host_str = f"[{host_str}]"
    port = getattr(owner, "port", None)
    default_port = 443 if scheme == "https" else 80
    netloc = f"{host_str}:{port}" if port and port != default_port else host_str
    path = url if url.startswith("/") else f"/{url}"
    return f"{scheme}://{netloc}{path}"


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


def _effective_headers(owner: Any, headers: Any) -> Any:
    return headers if headers is not None else getattr(owner, "headers", None)


def _inject_trace_header(
    owner: Any,
    headers: Any,
    config: OutboundAuditConfig,
) -> tuple[Any, str]:
    tid = config.resolve_trace_id()
    effective = _effective_headers(owner, headers)
    to_add: list[tuple[str, str]] = []

    hdr = config.propagate_trace_header
    has_tp = False
    has_ts = False
    if effective:
        hdr_lower = (config.propagate_trace_header_lower or hdr.lower()) if hdr else ""
        has_hdr = False
        for k in effective:
            kl = k.decode("latin-1", errors="replace").lower() if isinstance(k, bytes) else str(k).lower()
            if hdr and kl == hdr_lower:
                has_hdr = True
                if not tid:
                    tid = str(effective[k])
            elif kl == "traceparent":
                has_tp = True
            elif kl == "tracestate":
                has_ts = True
        if hdr and tid and not has_hdr:
            to_add.append((hdr, tid))
    elif hdr and tid:
        to_add.append((hdr, tid))

    tid, extra = config.outbound_w3c_headers(
        tid, has_traceparent=has_tp, has_tracestate=has_ts
    )
    to_add.extend(extra)
    if not to_add:
        return headers, tid

    if effective is None:
        return dict(to_add), tid

    copied = effective.copy() if hasattr(effective, "copy") else dict(effective)
    for k, v in to_add:
        copied[k] = v
    return copied, tid


def _capture_request_body(
    method: str,
    body: Any,
    headers: Any,
    config: OutboundAuditConfig,
) -> tuple[Optional[bytes], Optional[str]]:
    if not config.log_request_body or method.upper() in BODYLESS_METHODS or body is None:
        return (None, None)
    ct = _header_get_ci(headers, "content-type")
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
    preload_content: bool,
    config: OutboundAuditConfig,
) -> tuple[Optional[bytes], Optional[str]]:
    if not config.log_response_body:
        return (None, None)
    ct = _header_get_ci(response.headers, "content-type")
    if not config.matches_body_content_type(ct):
        return (None, None)
    raw_body = getattr(response, "_body", None)
    if raw_body is None:
        if not preload_content:
            return (None, "streaming response")
        return (None, None)
    payload, omitted = capture_bytes_payload(
        raw_body, config.max_response_body_bytes, config.redact_sensitive
    )
    if omitted:
        return (None, f"exceeds max_response_body_bytes ({config.max_response_body_bytes})")
    return (payload, None)


def _urlopen_with_audit(
    call_fn: Any,
    owner: Any,
    method: str,
    url: str,
    config: OutboundAuditConfig,
    *,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    is_pool_method: bool,
) -> Any:
    if SUPPRESS_URLLIB3_AUDIT.get() or _IN_URLLIB3_AUDIT.get():
        return call_fn(method, url, *args, **kwargs)

    full_url = _build_full_url(owner, str(url))
    if config.should_skip(full_url):
        return call_fn(method, url, *args, **kwargs)

    # Extract `body`, `headers`, and `preload_content` regardless of positional vs keyword form.
    body = kwargs.get("body")
    headers = kwargs.get("headers")
    preload_content = bool(kwargs.get("preload_content", True))
    mutable_args = list(args)
    if is_pool_method:
        if len(mutable_args) >= 1 and "body" not in kwargs:
            body = mutable_args[0]
        if len(mutable_args) >= 2 and "headers" not in kwargs:
            headers = mutable_args[1]
        if len(mutable_args) >= 11 and "preload_content" not in kwargs:
            preload_content = bool(mutable_args[10])

    new_headers, trace_id = _inject_trace_header(owner, headers, config)
    if new_headers is not headers:
        if is_pool_method and len(mutable_args) >= 2 and "headers" not in kwargs:
            mutable_args[1] = new_headers
        else:
            kwargs = dict(kwargs)
            kwargs["headers"] = new_headers

    effective_req_headers = _effective_headers(owner, new_headers)
    req_headers = (
        headers_to_raw_pairs(effective_req_headers) if config.wants_request_headers else None
    )
    req_body, req_body_omitted = _capture_request_body(method, body, effective_req_headers, config)

    token = _IN_URLLIB3_AUDIT.set(True)
    http_sup_tok = SUPPRESS_HTTP_CLIENT_AUDIT.set(True)
    start = time.perf_counter()
    try:
        response = call_fn(method, url, *mutable_args, **kwargs)
    except BaseException as exc:
        duration_ms = (time.perf_counter() - start) * 1000.0
        config.emit(
            library="urllib3",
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
        SUPPRESS_HTTP_CLIENT_AUDIT.reset(http_sup_tok)
        _IN_URLLIB3_AUDIT.reset(token)

    duration_ms = (time.perf_counter() - start) * 1000.0
    final_url = response.geturl() or full_url
    resp_headers = headers_to_raw_pairs(response.headers) if config.wants_response_headers else None
    resp_body, resp_body_omitted = _capture_response_body(
        response, preload_content=preload_content, config=config
    )
    config.emit(
        library="urllib3",
        method=method,
        url=final_url,
        status_code=int(response.status),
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


class AuditPoolManager(_PoolManager):  # type: ignore[misc]
    """Drop-in `urllib3.PoolManager` subclass with off-GIL auditing and trace propagation."""

    def __init__(
        self,
        num_pools: int = 10,
        headers: Optional[Any] = None,
        *,
        config: Optional[OutboundAuditConfig] = None,
        audit_kwargs: Optional[OutboundAuditKwargs] = None,
        **connection_pool_kw: Any,
    ) -> None:
        _require_urllib3()
        super().__init__(num_pools=num_pools, headers=headers, **connection_pool_kw)
        self._audit_config = OutboundAuditConfig.coerce(config, **(audit_kwargs or {}))

    def urlopen(self, method: str, url: str, redirect: bool = True, **kw: Any) -> Any:
        kw_with_redirect = dict(kw)
        kw_with_redirect["redirect"] = redirect
        base_urlopen = super().urlopen
        return _urlopen_with_audit(
            lambda m, u, *a, **k: base_urlopen(m, u, *a, **k),
            self,
            method,
            url,
            self._audit_config,
            args=(),
            kwargs=kw_with_redirect,
            is_pool_method=False,
        )


if TYPE_CHECKING:

    @overload
    def instrument_urllib3(*, config: OutboundAuditConfig) -> OutboundAuditConfig: ...

    @overload
    def instrument_urllib3(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_urllib3(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Globally instrument `urllib3` (`urllib3.request`, `PoolManager`, `ProxyManager`, and connection pools)."""
    _require_urllib3()
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_PM_URLOPEN, _ORIG_POOL_URLOPEN, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_PM_URLOPEN is not None:
            return cfg

        _ORIG_PM_URLOPEN = _PoolManager.urlopen
        _ORIG_POOL_URLOPEN = _HTTPConnectionPool.urlopen

        def _patched_pm_urlopen(
            self: Any, method: str, url: str, redirect: bool = True, **kw: Any
        ) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None:
                return _ORIG_PM_URLOPEN(self, method, url, redirect=redirect, **kw)
            kw_with_redirect = dict(kw)
            kw_with_redirect["redirect"] = redirect
            return _urlopen_with_audit(
                lambda m, u, *a, **k: _ORIG_PM_URLOPEN(self, m, u, *a, **k),
                self,
                method,
                url,
                active_cfg,
                args=(),
                kwargs=kw_with_redirect,
                is_pool_method=False,
            )

        def _patched_pool_urlopen(
            self: Any, method: str, url: str, *args: Any, **kw: Any
        ) -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None:
                return _ORIG_POOL_URLOPEN(self, method, url, *args, **kw)
            return _urlopen_with_audit(
                lambda m, u, *a, **k: _ORIG_POOL_URLOPEN(self, m, u, *a, **k),
                self,
                method,
                url,
                active_cfg,
                args=args,
                kwargs=kw,
                is_pool_method=True,
            )

        _PoolManager.urlopen = _patched_pm_urlopen
        _HTTPConnectionPool.urlopen = _patched_pool_urlopen
        return cfg


def uninstrument_urllib3() -> None:
    """Restore original `urllib3` `PoolManager.urlopen` and `HTTPConnectionPool.urlopen`."""
    with _PATCH_LOCK:
        global _ORIG_PM_URLOPEN, _ORIG_POOL_URLOPEN, _ACTIVE_CONFIG
        if _urllib3 is not None and _ORIG_PM_URLOPEN is not None:
            _PoolManager.urlopen = _ORIG_PM_URLOPEN
            _HTTPConnectionPool.urlopen = _ORIG_POOL_URLOPEN
        _ORIG_PM_URLOPEN = None
        _ORIG_POOL_URLOPEN = None
        _ACTIVE_CONFIG = None
