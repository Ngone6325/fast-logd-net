"""fast-logd-asgi: Inbound ASGI & outbound HTTP client audit logging powered by fast-logd."""

from __future__ import annotations

from ._common import (
    DEFAULT_BODY_CONTENT_TYPES,
    DEFAULT_OUTBOUND_TRACE_HEADER,
    DEFAULT_REDACT_KEYS,
    DEFAULT_TRACE_ID_HEADERS,
)
from .aiohttp_audit import (
    create_aiohttp_trace_config,
    instrument_aiohttp,
    uninstrument_aiohttp,
)
from .clients import (
    instrument_http_clients,
    uninstrument_http_clients,
)
from .fastapi import (
    DEFAULT_FASTAPI_EXCLUDE_PATHS,
    DEFAULT_STARLETTE_EXCLUDE_PATHS,
    instrument_app,
    instrument_fastapi,
    instrument_starlette,
)
from .http_audit import OutboundAuditConfig
from .httpx_audit import (
    AsyncAuditTransport,
    AuditTransport,
    instrument_httpx,
    uninstrument_httpx,
)
from .middleware import AccessLogMiddleware
from .requests_audit import (
    AuditHTTPAdapter,
    AuditSession,
    instrument_requests,
    uninstrument_requests,
)

__version__ = "0.2.0"

__all__ = [
    "__version__",
    # Inbound ASGI / FastAPI / Starlette
    "AccessLogMiddleware",
    "DEFAULT_BODY_CONTENT_TYPES",
    "DEFAULT_FASTAPI_EXCLUDE_PATHS",
    "DEFAULT_OUTBOUND_TRACE_HEADER",
    "DEFAULT_REDACT_KEYS",
    "DEFAULT_STARLETTE_EXCLUDE_PATHS",
    "DEFAULT_TRACE_ID_HEADERS",
    "instrument_app",
    "instrument_fastapi",
    "instrument_starlette",
    # Outbound HTTP clients (httpx / requests / aiohttp)
    "OutboundAuditConfig",
    "AuditTransport",
    "AsyncAuditTransport",
    "instrument_httpx",
    "uninstrument_httpx",
    "AuditSession",
    "AuditHTTPAdapter",
    "instrument_requests",
    "uninstrument_requests",
    "create_aiohttp_trace_config",
    "instrument_aiohttp",
    "uninstrument_aiohttp",
    "instrument_http_clients",
    "uninstrument_http_clients",
]
