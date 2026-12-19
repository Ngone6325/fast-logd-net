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
from .asgi import (
    DEFAULT_FASTAPI_EXCLUDE_PATHS,
    DEFAULT_STARLETTE_EXCLUDE_PATHS,
    instrument_app,
    instrument_fastapi,
    instrument_starlette,
)
from .clients import (
    instrument_http_clients,
    uninstrument_http_clients,
)
from .http_audit import OutboundAuditConfig
from .httpx2_audit import (
    AsyncAuditHttpx2Transport,
    AuditHttpx2Transport,
    instrument_httpx2,
    uninstrument_httpx2,
)
from .httpx_audit import (
    AsyncAuditTransport,
    AuditTransport,
    instrument_httpx,
    uninstrument_httpx,
)
from .middleware import AccessLogMiddleware
from .niquests_audit import (
    AsyncAuditNiquestsSession,
    AuditNiquestsSession,
    instrument_niquests,
    uninstrument_niquests,
)
from .requests_audit import (
    AuditHTTPAdapter,
    AuditSession,
    instrument_requests,
    uninstrument_requests,
)
from .urllib3_audit import (
    AuditPoolManager,
    instrument_urllib3,
    uninstrument_urllib3,
)
from .urllib_audit import (
    instrument_urllib,
    uninstrument_urllib,
)

__version__ = "0.3.0"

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
