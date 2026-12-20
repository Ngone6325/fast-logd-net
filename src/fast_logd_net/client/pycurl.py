"""Outbound HTTP audit wrapper & instrumentation for `pycurl` backed by `fast-logd`.

Because `pycurl.Curl` is a C extension type whose methods cannot be monkey-patched directly,
this module provides `AuditCurl` (a drop-in proxy delegating to a real `pycurl.Curl` handle)
and `instrument_pycurl()` (which replaces the `pycurl.Curl` module attribute with a factory
returning `AuditCurl`). For `pycurl.CurlMulti.add_handle(...)`, use `curl.raw_curl`.
"""

from __future__ import annotations

import io
import threading
import time
from typing import TYPE_CHECKING, Any, Callable, Optional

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
    BoundedBodyBuffer,
    capture_bytes_payload,
)
from .config import OutboundAuditConfig

try:
    import pycurl as _pycurl
except ImportError:  # pragma: no cover - optional runtime dependency
    _pycurl = None  # type: ignore[assignment]

_PATCH_LOCK = threading.RLock()
_ORIG_CURL_CLS: Any = None
_ACTIVE_CONFIG: Optional[OutboundAuditConfig] = None


def _require_pycurl() -> Any:
    if _pycurl is None:
        raise ImportError(
            "pycurl is required for pycurl audit instrumentation: install with `pip install pycurl`"
        )
    return _pycurl


def _parse_header_list(headers: list[str]) -> list[tuple[bytes, bytes]]:
    out: list[tuple[bytes, bytes]] = []
    for item in headers:
        text = item.decode("latin-1", errors="replace") if isinstance(item, bytes) else str(item)
        if ":" not in text:
            continue
        k, v = text.split(":", 1)
        out.append((k.strip().encode("latin-1"), v.strip().encode("latin-1")))
    return out


class AuditCurl:
    """Drop-in `pycurl.Curl` wrapper with off-GIL auditing and `X-Request-ID` trace propagation."""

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
        pycurl = _require_pycurl()
        base_cls = _ORIG_CURL_CLS if _ORIG_CURL_CLS is not None else pycurl.Curl
        self._pycurl = pycurl
        self._curl = base_cls()
        self._audit_config = OutboundAuditConfig.coerce(config, **kwargs)
        self._reset_tracked()

    def _reset_tracked(self) -> None:
        self._url: str = ""
        self._custom_method: Optional[str] = None
        self._implied_method: str = "GET"
        self._user_headers: Optional[list[Any]] = None
        self._post_fields: Any = None
        self._user_write_fn: Optional[Callable[[bytes], Any]] = None
        self._user_write_data: Any = None
        self._user_header_fn: Optional[Callable[[bytes], Any]] = None
        self._user_header_data: Any = None

    @property
    def raw_curl(self) -> Any:
        """Return the underlying real `pycurl.Curl` C handle (e.g. for `CurlMulti.add_handle`)."""
        return self._curl

    def reset(self) -> None:
        self._reset_tracked()
        self._curl.reset()

    def setopt(self, option: int, value: Any) -> Any:
        pc = self._pycurl
        headerdata_opt = getattr(pc, "HEADERDATA", None)
        if option == pc.URL:
            self._url = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)
        elif option == pc.CUSTOMREQUEST:
            self._custom_method = (
                value.decode("latin-1", errors="replace").upper()
                if isinstance(value, bytes)
                else (str(value).upper() if value else None)
            )
        elif option == pc.POST:
            if value:
                self._implied_method = "POST"
        elif option == pc.HTTPGET:
            if value:
                self._implied_method = "GET"
                self._custom_method = None
        elif option == pc.NOBODY:
            if value:
                self._implied_method = "HEAD"
        elif option == pc.UPLOAD:
            if value:
                self._implied_method = "PUT"
        elif option == pc.HTTPHEADER:
            self._user_headers = list(value) if value is not None else None
        elif option in (pc.POSTFIELDS, pc.COPYPOSTFIELDS):
            self._post_fields = value
            if self._implied_method == "GET":
                self._implied_method = "POST"
        elif option == pc.WRITEFUNCTION:
            self._user_write_fn = value
            self._user_write_data = None
            return None
        elif option == pc.WRITEDATA:
            self._user_write_data = value
            self._user_write_fn = None
            return None
        elif option == pc.HEADERFUNCTION:
            self._user_header_fn = value
            self._user_header_data = None
            return None
        elif headerdata_opt is not None and option == headerdata_opt:
            self._user_header_data = value
            self._user_header_fn = None
            return None
        return self._curl.setopt(option, value)

    def _effective_method(self) -> str:
        return self._custom_method or self._implied_method

    def perform(self) -> Any:
        pc = self._pycurl
        cfg = self._audit_config
        url = self._url
        method = self._effective_method()

        # Re-apply user callbacks directly when skipping.
        if cfg.should_skip(url):
            if self._user_write_fn is not None:
                self._curl.setopt(pc.WRITEFUNCTION, self._user_write_fn)
            elif self._user_write_data is not None:
                self._curl.setopt(pc.WRITEDATA, self._user_write_data)
            headerdata_opt = getattr(pc, "HEADERDATA", None)
            if self._user_header_fn is not None:
                self._curl.setopt(pc.HEADERFUNCTION, self._user_header_fn)
            elif headerdata_opt is not None and self._user_header_data is not None:
                self._curl.setopt(headerdata_opt, self._user_header_data)
            return self._curl.perform()

        user_hdrs = list(self._user_headers) if self._user_headers is not None else []
        req_raw_headers = _parse_header_list(user_hdrs)
        tid = cfg.resolve_trace_id()
        hdr = cfg.propagate_trace_header
        effective_hdrs = user_hdrs
        hdr_lower_b = (cfg.propagate_trace_header_lower or hdr.lower()).encode("latin-1") if hdr else b""
        existing = ""
        has_tp = False
        has_ts = False
        for k, v in req_raw_headers:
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
        if to_add:
            effective_hdrs = [*user_hdrs, *(f"{k}: {v}" for k, v in to_add)]
            for k, v in to_add:
                req_raw_headers.append((k.encode("latin-1"), v.encode("latin-1")))
            self._curl.setopt(pc.HTTPHEADER, effective_hdrs)

        req_headers = req_raw_headers if cfg.wants_request_headers else None
        req_body: Optional[bytes] = None
        req_body_omitted: Optional[str] = None
        if cfg.log_request_body and method not in BODYLESS_METHODS and self._post_fields is not None:
            req_ct = next(
                (v.decode("latin-1", errors="replace") for k, v in reversed(req_raw_headers) if k.lower() == b"content-type"),
                "",
            )
            if not req_ct or cfg.matches_body_content_type(req_ct):
                if isinstance(self._post_fields, (bytes, bytearray, memoryview, str)):
                    payload, omitted = capture_bytes_payload(
                        self._post_fields, cfg.max_body_bytes, cfg.redact_sensitive
                    )
                    if omitted:
                        req_body_omitted = f"exceeds max_body_bytes ({cfg.max_body_bytes})"
                    else:
                        req_body = payload

        resp_body_buf = (
            BoundedBodyBuffer(cfg.max_response_body_bytes, cfg.redact_sensitive)
            if cfg.log_response_body
            else None
        )
        resp_headers_collected: list[tuple[bytes, bytes]] = []

        user_wfn = self._user_write_fn
        user_wdata = self._user_write_data
        if resp_body_buf is not None:

            def _write_tap(chunk: bytes) -> Any:
                resp_body_buf.append(chunk)
                if user_wfn is not None:
                    return user_wfn(chunk)
                if user_wdata is not None:
                    res = user_wdata.write(chunk)
                    return res if isinstance(res, int) else len(chunk)
                return len(chunk)

            self._curl.setopt(pc.WRITEFUNCTION, _write_tap)
        elif user_wfn is not None:
            self._curl.setopt(pc.WRITEFUNCTION, user_wfn)
        elif user_wdata is not None:
            self._curl.setopt(pc.WRITEDATA, user_wdata)

        user_hfn = self._user_header_fn
        user_hdata = self._user_header_data
        headerdata_opt = getattr(pc, "HEADERDATA", None)
        if cfg.wants_response_headers:
            def _header_tap(line: bytes) -> Any:
                if line.startswith(b"HTTP/"):
                    resp_headers_collected.clear()
                elif b":" in line:
                    k, v = line.split(b":", 1)
                    resp_headers_collected.append((k.strip(), v.strip()))
                if user_hfn is not None:
                    return user_hfn(line)
                if user_hdata is not None:
                    res = user_hdata.write(line)
                    return res if isinstance(res, int) else len(line)
                return len(line)

            self._curl.setopt(pc.HEADERFUNCTION, _header_tap)
        elif user_hfn is not None:
            self._curl.setopt(pc.HEADERFUNCTION, user_hfn)
        elif headerdata_opt is not None and user_hdata is not None:
            self._curl.setopt(headerdata_opt, user_hdata)

        start = time.perf_counter()
        try:
            result = self._curl.perform()
        except BaseException as exc:
            duration_ms = (time.perf_counter() - start) * 1000.0
            cfg.emit(
                library="pycurl",
                method=method,
                url=url,
                status_code=None,
                duration_ms=duration_ms,
                trace_id=tid,
                request_headers=req_headers,
                request_body=req_body,
                request_body_omitted=req_body_omitted,
                exc=exc,
            )
            raise
        finally:
            if effective_hdrs is not user_hdrs and self._user_headers is not None:
                try:
                    self._curl.setopt(pc.HTTPHEADER, self._user_headers)
                except Exception:
                    pass

        duration_ms = (time.perf_counter() - start) * 1000.0
        try:
            status_code = int(self._curl.getinfo(pc.RESPONSE_CODE) or 0)
        except Exception:
            status_code = 0
        try:
            final_url = str(self._curl.getinfo(pc.EFFECTIVE_URL) or url)
        except Exception:
            final_url = url
        try:
            resp_ct = str(self._curl.getinfo(pc.CONTENT_TYPE) or "")
        except Exception:
            resp_ct = ""

        resp_body: Optional[bytes] = None
        resp_body_omitted: Optional[str] = None
        if resp_body_buf is not None and cfg.matches_body_content_type(resp_ct):
            payload, omitted = resp_body_buf.finish()
            if omitted:
                resp_body_omitted = f"exceeds max_response_body_bytes ({cfg.max_response_body_bytes})"
            else:
                resp_body = payload

        cfg.emit(
            library="pycurl",
            method=method,
            url=final_url,
            status_code=status_code or None,
            duration_ms=duration_ms,
            trace_id=tid,
            request_headers=req_headers,
            response_headers=resp_headers_collected if cfg.wants_response_headers and resp_headers_collected else None,
            request_body=req_body,
            request_body_omitted=req_body_omitted,
            response_body=resp_body,
            response_body_omitted=resp_body_omitted,
        )
        return result

    def perform_rb(self) -> bytes:
        buf = io.BytesIO()
        prev_fn, prev_data = self._user_write_fn, self._user_write_data
        self._user_write_fn = None
        self._user_write_data = buf
        try:
            self.perform()
        finally:
            self._user_write_fn, self._user_write_data = prev_fn, prev_data
        return buf.getvalue()

    def perform_rs(self) -> str:
        return self.perform_rb().decode("utf-8", errors="replace")

    def getinfo(self, option: int) -> Any:
        return self._curl.getinfo(option)

    def close(self) -> Any:
        return self._curl.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._curl, name)


if TYPE_CHECKING:

    @overload
    def create_audit_curl(*, config: OutboundAuditConfig) -> AuditCurl: ...

    @overload
    def create_audit_curl(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> AuditCurl: ...


def create_audit_curl(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> AuditCurl:
    """Create a standalone audited `pycurl.Curl` wrapper instance."""
    return AuditCurl(config=config, **kwargs)


if TYPE_CHECKING:

    @overload
    def instrument_pycurl(*, config: OutboundAuditConfig) -> OutboundAuditConfig: ...

    @overload
    def instrument_pycurl(
        *,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> OutboundAuditConfig: ...


def instrument_pycurl(
    *,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> OutboundAuditConfig:
    """Replace `pycurl.Curl` with a factory returning `AuditCurl` instances."""
    pycurl = _require_pycurl()
    cfg = OutboundAuditConfig.coerce(config, **kwargs)

    with _PATCH_LOCK:
        global _ORIG_CURL_CLS, _ACTIVE_CONFIG
        _ACTIVE_CONFIG = cfg
        if _ORIG_CURL_CLS is not None:
            return cfg

        _ORIG_CURL_CLS = pycurl.Curl

        def _audit_curl_factory() -> Any:
            active_cfg = _ACTIVE_CONFIG
            if active_cfg is None:
                return _ORIG_CURL_CLS()
            return AuditCurl(config=active_cfg)

        pycurl.Curl = _audit_curl_factory  # type: ignore[assignment,misc]
        return cfg


def uninstrument_pycurl() -> None:
    """Restore original `pycurl.Curl` C extension type."""
    with _PATCH_LOCK:
        global _ORIG_CURL_CLS, _ACTIVE_CONFIG
        if _pycurl is not None and _ORIG_CURL_CLS is not None:
            _pycurl.Curl = _ORIG_CURL_CLS
        _ORIG_CURL_CLS = None
        _ACTIVE_CONFIG = None
