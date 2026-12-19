"""One-line convenience helpers to instrument all installed outbound HTTP client libraries."""

from __future__ import annotations

from typing import Any, Optional

from .aiohttp_audit import instrument_aiohttp, uninstrument_aiohttp
from .http_audit import OutboundAuditConfig
from .httpx2_audit import instrument_httpx2, uninstrument_httpx2
from .httpx_audit import instrument_httpx, uninstrument_httpx
from .niquests_audit import instrument_niquests, uninstrument_niquests
from .requests_audit import instrument_requests, uninstrument_requests
from .urllib3_audit import instrument_urllib3, uninstrument_urllib3
from .urllib_audit import instrument_urllib, uninstrument_urllib


def instrument_http_clients(
    *,
    httpx: bool = True,
    httpx2: bool = True,
    requests: bool = True,
    niquests: bool = True,
    aiohttp: bool = True,
    urllib3: bool = True,
    urllib: bool = True,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> list[str]:
    """Instrument all enabled and installed outbound HTTP client libraries in one call.

    Libraries that are not installed in the current environment are skipped cleanly.
    Returns the list of instrumented library names
    (e.g. `["httpx", "httpx2", "requests", "niquests", "aiohttp", "urllib3", "urllib.request"]`).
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
