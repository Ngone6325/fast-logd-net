"""Outbound HTTP client audit logging (httpx, httpx2, requests, niquests, aiohttp, urllib3, urllib.request)."""

from __future__ import annotations

from .aiohttp import (
    create_aiohttp_trace_config,
    instrument_aiohttp,
    uninstrument_aiohttp,
)
from .config import OutboundAuditConfig
from .httpx import (
    AsyncAuditTransport,
    AuditTransport,
    instrument_httpx,
    uninstrument_httpx,
)
from .httpx2 import (
    AsyncAuditHttpx2Transport,
    AuditHttpx2Transport,
    instrument_httpx2,
    uninstrument_httpx2,
)
from .manager import (
    instrument_http_clients,
    uninstrument_http_clients,
)
from .niquests import (
    AsyncAuditNiquestsSession,
    AuditNiquestsSession,
    instrument_niquests,
    uninstrument_niquests,
)
from .requests import (
    AuditHTTPAdapter,
    AuditSession,
    instrument_requests,
    uninstrument_requests,
)
from .urllib import (
    instrument_urllib,
    uninstrument_urllib,
)
from .urllib3 import (
    AuditPoolManager,
    instrument_urllib3,
    uninstrument_urllib3,
)

__all__ = [
    "OutboundAuditConfig",
    "AuditTransport",
    "AsyncAuditTransport",
    "instrument_httpx",
    "uninstrument_httpx",
    "AuditHttpx2Transport",
    "AsyncAuditHttpx2Transport",
    "instrument_httpx2",
    "uninstrument_httpx2",
    "AuditSession",
    "AuditHTTPAdapter",
    "instrument_requests",
    "uninstrument_requests",
    "AuditNiquestsSession",
    "AsyncAuditNiquestsSession",
    "instrument_niquests",
    "uninstrument_niquests",
    "create_aiohttp_trace_config",
    "instrument_aiohttp",
    "uninstrument_aiohttp",
    "AuditPoolManager",
    "instrument_urllib3",
    "uninstrument_urllib3",
    "instrument_urllib",
    "uninstrument_urllib",
    "instrument_http_clients",
    "uninstrument_http_clients",
]
