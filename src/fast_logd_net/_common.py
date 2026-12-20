"""Shared constants, redaction fast-paths, and bounded stream-tap buffers for HTTP auditing."""

from __future__ import annotations

from contextvars import ContextVar
from typing import Iterable, Optional, Sequence, Union

import fast_logd

DEFAULT_REDACT_KEYS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "authorization",
    "cookie",
    "api_key",
    "api-key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "private_key",
    "credential",
)

DEFAULT_BODY_CONTENT_TYPES: tuple[str, ...] = (
    "application/json",
    "application/x-www-form-urlencoded",
    "text/plain",
)

DEFAULT_TRACE_ID_HEADERS: tuple[str, ...] = (
    "x-request-id",
    "x-trace-id",
)

DEFAULT_OUTBOUND_TRACE_HEADER: str = "x-request-id"

BODYLESS_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})

# Set while a higher-level client built on urllib3 (e.g. `requests`) is actively auditing a call
# so `instrument_urllib3()` does not emit duplicate entries for the underlying pool request.
SUPPRESS_URLLIB3_AUDIT: ContextVar[bool] = ContextVar(
    "fast_logd_suppress_urllib3_audit", default=False
)

# Set while a higher-level client built on stdlib `http.client` (`requests`, `urllib3`, `urllib.request`)
# is actively auditing a call so `instrument_http_client()` does not emit duplicate rows.
SUPPRESS_HTTP_CLIENT_AUDIT: ContextVar[bool] = ContextVar(
    "fast_logd_suppress_http_client_audit", default=False
)


def normalize_header_selector(
    setting: Union[bool, Iterable[str]],
) -> tuple[bool, Optional[frozenset[bytes]]]:
    """Normalize a `bool | Iterable[str]` header selector into `(log_all, lower_bytes_whitelist)`."""
    if isinstance(setting, bool):
        return (setting, None)
    whitelist = frozenset(h.strip().lower().encode("latin-1") for h in setting if h and h.strip())
    return (False, whitelist if whitelist else None)


def select_raw_headers(
    raw_headers: Sequence[tuple[bytes, bytes]],
    log_all: bool,
    whitelist: Optional[frozenset[bytes]],
) -> Optional[list[tuple[bytes, bytes]]]:
    """Filter raw `(bytes, bytes)` headers and normalize keys to lowercase for consistent JSONL."""
    if not raw_headers:
        return None
    if log_all:
        return [(k.lower(), v) for k, v in raw_headers]
    if whitelist:
        selected = [(kl, v) for k, v in raw_headers if (kl := k.lower()) in whitelist]
        return selected if selected else None
    return None


def headers_to_raw_pairs(headers: AnyMappingOrPairs) -> list[tuple[bytes, bytes]]:
    """Convert any HTTP header mapping or `(k, v)` iterable into raw `(bytes, bytes)` pairs."""
    if not headers:
        return []
    raw_items = getattr(headers, "raw", None)
    if isinstance(raw_items, (list, tuple)):
        return [(bytes(k), bytes(v)) for k, v in raw_items]
    items_fn = getattr(headers, "items", None)
    iterator = items_fn() if callable(items_fn) else headers
    out: list[tuple[bytes, bytes]] = []
    for k, v in iterator:
        kb = k if isinstance(k, bytes) else str(k).encode("latin-1", errors="replace")
        vb = v if isinstance(v, bytes) else str(v).encode("latin-1", errors="replace")
        out.append((kb, vb))
    return out


_HAS_REDACTOR = hasattr(fast_logd, "Redactor")


def make_redactor(
    redact_keys: Optional[list[str]],
    mask: str,
) -> Any:
    """Build a cached Rust `fast_logd.Redactor` when available, else return `None`."""
    if not _HAS_REDACTOR or not redact_keys:
        return None
    return fast_logd.Redactor(redact_keys, mask)


def content_type_matches(
    content_type_raw: Union[bytes, str],
    allowed_bytes: tuple[bytes, ...],
) -> bool:
    """Return True if `content_type_raw` matches any configured allowed prefix/substring."""
    if not allowed_bytes:
        return True
    if not content_type_raw:
        return False
    if isinstance(content_type_raw, bytes):
        if content_type_raw == b"application/json" and b"application/json" in allowed_bytes:
            return True
        raw_b = content_type_raw if content_type_raw.islower() else content_type_raw.lower()
    else:
        if content_type_raw == "application/json" and b"application/json" in allowed_bytes:
            return True
        raw_b = content_type_raw.encode("latin-1", errors="replace").lower()
    for ct in allowed_bytes:
        if ct in raw_b:
            return True
    return False


def redact_url_fast(
    url: str,
    redact_keys: Optional[list[str]],
    mask: str,
    redactor: Any = None,
) -> str:
    """Redact credentials & sensitive query parameters in `url` via Rust with an O(1) fast path."""
    if not url or not redact_keys:
        return url
    if "?" not in url and "@" not in url:
        return url
    if redactor is not None:
        return redactor.redact_url(url)
    return fast_logd.redact_url(url, redact_keys, mask)


def redact_query_fast(
    query: str,
    redact_keys: Optional[list[str]],
    mask: str,
    redactor: Any = None,
) -> str:
    """Redact sensitive parameters in a bare query string (`k=v&...`) via Rust."""
    if not query or not redact_keys or "=" not in query:
        return query
    if redactor is not None:
        return redactor.redact_url(query)
    return fast_logd.redact_url(query, redact_keys, mask)


def capture_bytes_payload(
    raw: Optional[Union[bytes, bytearray, memoryview, str]],
    max_bytes: int,
    redact_sensitive: bool,
) -> tuple[Optional[bytes], bool]:
    """Capture an already-buffered body safely with zero-leak oversize protection.

    Returns `(payload_bytes_or_none, omitted_due_to_size)`.
    """
    if not raw:
        return (None, False)
    if isinstance(raw, str):
        data = raw.encode("utf-8", errors="replace")
    elif isinstance(raw, bytes):
        data = raw
    else:
        data = bytes(raw)

    if not data:
        return (None, False)

    if max_bytes > 0 and len(data) > max_bytes:
        if redact_sensitive:
            return (None, True)
        # Keep `max_bytes + 1` bytes so Rust `truncate_utf8` detects truncation on a char boundary.
        return (data[: max_bytes + 1], False)
    return (data, False)


class BoundedBodyBuffer:
    """Bounded streaming tap buffer with zero-leak oversize omission when redacting."""

    __slots__ = ("_cap", "_redact", "_chunks", "_buffered", "_seen", "exceeded")

    def __init__(self, max_bytes: int, redact_sensitive: bool) -> None:
        self._cap = max(0, int(max_bytes))
        self._redact = redact_sensitive
        self._chunks: list[bytes] = []
        self._buffered = 0
        self._seen = 0
        self.exceeded = False

    def append(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._seen += len(chunk)
        if self.exceeded:
            return
        if self._cap > 0 and self._seen > self._cap:
            self.exceeded = True
            if self._redact:
                # Drop partial buffer so a mid-JSON cut can never leak an unparsed secret.
                self._chunks.clear()
                self._buffered = 0
            else:
                remaining = (self._cap + 1) - self._buffered
                if remaining > 0:
                    piece = chunk[:remaining]
                    self._chunks.append(piece)
                    self._buffered += len(piece)
            return
        self._chunks.append(chunk)
        self._buffered += len(chunk)

    def finish(self) -> tuple[Optional[bytes], bool]:
        """Return `(payload_bytes_or_none, omitted_due_to_size)`."""
        if self.exceeded and self._redact:
            return (None, True)
        if not self._chunks:
            return (None, False)
        payload = b"".join(self._chunks) if len(self._chunks) > 1 else self._chunks[0]
        return (payload, False)


def extract_content_encoding(raw_value: Union[bytes, str]) -> Optional[str]:
    """Return lowercase encoding name (e.g. `'gzip'`, `'br'`) when non-identity, else `None`."""
    if not raw_value:
        return None
    enc = (
        raw_value.decode("latin-1", errors="replace").strip().lower()
        if isinstance(raw_value, bytes)
        else raw_value.strip().lower()
    )
    if not enc or enc == "identity":
        return None
    return enc


def normalize_payload_charset(
    payload: Optional[bytes],
    content_type_raw: Union[bytes, str],
) -> Optional[bytes]:
    """Convert non-UTF-8 payload bytes to UTF-8 when `Content-Type` declares a `charset`."""
    if not payload or not content_type_raw:
        return payload
    raw_ct = (
        content_type_raw
        if isinstance(content_type_raw, bytes)
        else content_type_raw.encode("latin-1", errors="replace")
    )
    ct_lower = raw_ct.lower()
    idx = ct_lower.find(b"charset=")
    if idx == -1:
        return payload
    charset = ct_lower[idx + 8 :].split(b";", 1)[0].strip().strip(b'"\'').decode("latin-1", errors="replace")
    if not charset or charset in ("utf-8", "utf8"):
        return payload
    try:
        return payload.decode(charset, errors="replace").encode("utf-8")
    except LookupError:
        return payload


AnyMappingOrPairs = object
