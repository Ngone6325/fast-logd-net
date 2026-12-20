"""One-line convenience helpers to instrument all installed outbound HTTP client libraries."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    import sys
    from typing import overload

    if sys.version_info >= (3, 12):
        from typing import Unpack
    else:
        from typing_extensions import Unpack

    from .._types import OutboundAuditKwargs

from .aiohttp import instrument_aiohttp, uninstrument_aiohttp
from .config import OutboundAuditConfig
from .curl_cffi import instrument_curl_cffi, uninstrument_curl_cffi
from .http_client import instrument_http_client, uninstrument_http_client
from .httpx import instrument_httpx, uninstrument_httpx
from .httpx2 import instrument_httpx2, uninstrument_httpx2
from .niquests import instrument_niquests, uninstrument_niquests
from .pycurl import instrument_pycurl, uninstrument_pycurl
from .requests import instrument_requests, uninstrument_requests
from .tornado import instrument_tornado_client, uninstrument_tornado_client
from .urllib import instrument_urllib, uninstrument_urllib
from .urllib3 import instrument_urllib3, uninstrument_urllib3


if TYPE_CHECKING:

    @overload
    def instrument_http_clients(
        *,
        httpx: bool = True,
        httpx2: bool = True,
        requests: bool = True,
        niquests: bool = True,
        aiohttp: bool = True,
        urllib3: bool = True,
        urllib: bool = True,
        http_client: bool = True,
        curl_cffi: bool = True,
        tornado: bool = True,
        pycurl: bool = True,
        config: OutboundAuditConfig,
    ) -> list[str]: ...

    @overload
    def instrument_http_clients(
        *,
        httpx: bool = True,
        httpx2: bool = True,
        requests: bool = True,
        niquests: bool = True,
        aiohttp: bool = True,
        urllib3: bool = True,
        urllib: bool = True,
        http_client: bool = True,
        curl_cffi: bool = True,
        tornado: bool = True,
        pycurl: bool = True,
        config: None = None,
        **kwargs: Unpack[OutboundAuditKwargs],
    ) -> list[str]: ...


def instrument_http_clients(
    *,
    httpx: bool = True,
    httpx2: bool = True,
    requests: bool = True,
    niquests: bool = True,
    aiohttp: bool = True,
    urllib3: bool = True,
    urllib: bool = True,
    http_client: bool = True,
    curl_cffi: bool = True,
    tornado: bool = True,
    pycurl: bool = True,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> list[str]:
    """Instrument all enabled and installed outbound HTTP client libraries in one call.

    Libraries that are not installed in the current environment are skipped cleanly.
    Higher-level libraries (`requests`, `urllib3`, `urllib.request`) automatically suppress
    duplicate entries from lower layers (`urllib3`, `http.client`).
    """
    cfg = OutboundAuditConfig.coerce(config, **kwargs)
    enabled: list[str] = []

    if httpx:
        try:
            instrument_httpx(config=cfg)
            enabled.append("httpx")
        except ImportError:
            pass

    if httpx2:
        try:
            instrument_httpx2(config=cfg)
            enabled.append("httpx2")
        except ImportError:
            pass

    if requests:
        try:
            instrument_requests(config=cfg)
            enabled.append("requests")
        except ImportError:
            pass

    if niquests:
        try:
            instrument_niquests(config=cfg)
            enabled.append("niquests")
        except ImportError:
            pass

    if aiohttp:
        try:
            instrument_aiohttp(config=cfg)
            enabled.append("aiohttp")
        except ImportError:
            pass

    if urllib3:
        try:
            instrument_urllib3(config=cfg)
            enabled.append("urllib3")
        except ImportError:
            pass

    if urllib:
        instrument_urllib(config=cfg)
        enabled.append("urllib.request")

    if http_client:
        instrument_http_client(config=cfg)
        enabled.append("http.client")

    if curl_cffi:
        try:
            instrument_curl_cffi(config=cfg)
            enabled.append("curl_cffi")
        except ImportError:
            pass

    if tornado:
        try:
            instrument_tornado_client(config=cfg)
            enabled.append("tornado.httpclient")
        except ImportError:
            pass

    if pycurl:
        try:
            instrument_pycurl(config=cfg)
            enabled.append("pycurl")
        except ImportError:
            pass

    return enabled


def uninstrument_http_clients() -> None:
    """Restore all globally instrumented outbound HTTP client libraries."""
    uninstrument_httpx()
    uninstrument_httpx2()
    uninstrument_requests()
    uninstrument_niquests()
    uninstrument_aiohttp()
    uninstrument_urllib3()
    uninstrument_urllib()
    uninstrument_http_client()
    uninstrument_curl_cffi()
    uninstrument_tornado_client()
    uninstrument_pycurl()
