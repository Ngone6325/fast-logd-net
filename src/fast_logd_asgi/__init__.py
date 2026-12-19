"""fast-logd-asgi: Pure ASGI & FastAPI access/audit logging middleware powered by fast-logd."""

from __future__ import annotations

from .fastapi import (
    DEFAULT_FASTAPI_EXCLUDE_PATHS,
    DEFAULT_STARLETTE_EXCLUDE_PATHS,
    instrument_app,
    instrument_fastapi,
    instrument_starlette,
)
from .middleware import (
    DEFAULT_BODY_CONTENT_TYPES,
    DEFAULT_REDACT_KEYS,
    DEFAULT_TRACE_ID_HEADERS,
    AccessLogMiddleware,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AccessLogMiddleware",
    "DEFAULT_BODY_CONTENT_TYPES",
    "DEFAULT_FASTAPI_EXCLUDE_PATHS",
    "DEFAULT_REDACT_KEYS",
    "DEFAULT_STARLETTE_EXCLUDE_PATHS",
    "DEFAULT_TRACE_ID_HEADERS",
    "instrument_app",
    "instrument_fastapi",
    "instrument_starlette",
]
