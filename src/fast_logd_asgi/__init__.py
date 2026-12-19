"""fast-logd-asgi: Inbound ASGI & outbound HTTP client audit logging powered by fast-logd."""

from __future__ import annotations

from ._common import (
    DEFAULT_BODY_CONTENT_TYPES,
    DEFAULT_OUTBOUND_TRACE_HEADER,
    DEFAULT_REDACT_KEYS,
    DEFAULT_TRACE_ID_HEADERS,
)
from .server import (
    DEFAULT_FASTAPI_EXCLUDE_PATHS,
    DEFAULT_STARLETTE_EXCLUDE_PATHS,
    AccessLogMiddleware,
    instrument_app,
    instrument_fastapi,
    instrument_starlette,
)
from .client import (
    AsyncAuditHttpx2Transport,
    AsyncAuditNiquestsSession,
    AsyncAuditTransport,
    AuditHTTPAdapter,
    AuditHttpx2Transport,
    AuditNiquestsSession,
    AuditPoolManager,
    AuditSession,
    AuditTransport,
    OutboundAuditConfig,
    create_aiohttp_trace_config,
    instrument_aiohttp,
    instrument_http_clients,
    instrument_httpx,
    instrument_httpx2,
    instrument_niquests,
    instrument_requests,
    instrument_urllib,
    instrument_urllib3,
    uninstrument_aiohttp,
    uninstrument_http_clients,
    uninstrument_httpx,
    uninstrument_httpx2,
    uninstrument_niquests,
    uninstrument_requests,
    uninstrument_urllib,
    uninstrument_urllib3,
)

__version__ = "0.4.0"

__all__ = [
    "__version__",
    # Shared defaults
    "DEFAULT_BODY_CONTENT_TYPES",
    "DEFAULT_FASTAPI_EXCLUDE_PATHS",
    "DEFAULT_OUTBOUND_TRACE_HEADER",
    "DEFAULT_REDACT_KEYS",
    "DEFAULT_STARLETTE_EXCLUDE_PATHS",
    "DEFAULT_TRACE_ID_HEADERS",
    # Inbound ASGI / FastAPI / Starlette
    "AccessLogMiddleware",
    "instrument_app",
    "instrument_fastapi",
    "instrument_starlette",
    # Outbound HTTP clients (httpx / httpx2 / requests / niquests / aiohttp / urllib3 / urllib.request)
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
