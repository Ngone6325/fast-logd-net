"""Outbound HTTP client audit logging (11 libraries)."""

from __future__ import annotations

from .aiohttp import (
    create_aiohttp_trace_config,
    instrument_aiohttp,
    uninstrument_aiohttp,
)
from .config import OutboundAuditConfig
from .curl_cffi import (
    AsyncAuditCurlCffiSession,
    AuditCurlCffiSession,
    instrument_curl_cffi,
    uninstrument_curl_cffi,
)
from .grpc import (
    AsyncGRPCAuditClientInterceptor,
    GRPCAuditClientInterceptor,
    create_aio_grpc_client_interceptors,
    instrument_grpc_client,
    uninstrument_grpc_client,
)
from .http_client import (
    instrument_http_client,
    uninstrument_http_client,
)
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
from .pycurl import (
    AuditCurl,
    create_audit_curl,
    instrument_pycurl,
    uninstrument_pycurl,
)
from .requests import (
    AuditHTTPAdapter,
    AuditSession,
    instrument_requests,
    uninstrument_requests,
)
from .tornado import (
    instrument_tornado_client,
    uninstrument_tornado_client,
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
from .websockets import (
    instrument_websockets,
    uninstrument_websockets,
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
    "instrument_http_client",
    "uninstrument_http_client",
    "AuditCurlCffiSession",
    "AsyncAuditCurlCffiSession",
    "instrument_curl_cffi",
    "uninstrument_curl_cffi",
    "instrument_tornado_client",
    "uninstrument_tornado_client",
    "AuditCurl",
    "create_audit_curl",
    "instrument_pycurl",
    "uninstrument_pycurl",
    "GRPCAuditClientInterceptor",
    "AsyncGRPCAuditClientInterceptor",
    "create_aio_grpc_client_interceptors",
    "instrument_grpc_client",
    "uninstrument_grpc_client",
    "instrument_websockets",
    "uninstrument_websockets",
    "instrument_http_clients",
    "uninstrument_http_clients",
]
