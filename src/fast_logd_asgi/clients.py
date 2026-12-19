"""One-line convenience helpers to instrument all installed outbound HTTP client libraries."""

from __future__ import annotations

from typing import Any, Optional

from .aiohttp_audit import instrument_aiohttp, uninstrument_aiohttp
from .http_audit import OutboundAuditConfig
from .httpx_audit import instrument_httpx, uninstrument_httpx
from .requests_audit import instrument_requests, uninstrument_requests


def instrument_http_clients(
    *,
    httpx: bool = True,
    requests: bool = True,
    aiohttp: bool = True,
    config: Optional[OutboundAuditConfig] = None,
    **kwargs: Any,
) -> list[str]:
    """Instrument all enabled and installed outbound HTTP client libraries in one call.

    Libraries that are not installed in the current environment are skipped cleanly.
    Returns the list of instrumented library names (e.g. `["httpx", "requests", "aiohttp"]`).
    """
    cfg = OutboundAuditConfig.coerce(config, **kwargs)
    enabled: list[str] = []

    if httpx:
        try:
            instrument_httpx(config=cfg)
            enabled.append("httpx")
        except ImportError:
            pass

    if requests:
        try:
            instrument_requests(config=cfg)
            enabled.append("requests")
        except ImportError:
            pass

    if aiohttp:
        try:
            instrument_aiohttp(config=cfg)
            enabled.append("aiohttp")
        except ImportError:
            pass

    return enabled


def uninstrument_http_clients() -> None:
    """Restore all globally instrumented outbound HTTP client libraries."""
    uninstrument_httpx()
    uninstrument_requests()
    uninstrument_aiohttp()
