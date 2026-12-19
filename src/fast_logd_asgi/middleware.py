"""High-performance pure ASGI 3.0 access & audit logging middleware powered by `fast-logd`.

Design highlights:
- Pure ASGI 3.0 (never subclasses Starlette's `BaseHTTPMiddleware`): zero double body reads and
  full compatibility with `StreamingResponse`, Server-Sent Events (SSE), and WebSockets.
- Off-GIL redaction & formatting: raw ASGI headers and captured body bytes are handed straight to
  `fast_logd.LogClient.emit_event()`, which parses JSON, masks sensitive keys, truncates safely,
  and formats both text & JSONL completely off the Python event loop.
- Zero runtime dependency on FastAPI or Starlette: works with FastAPI, Starlette, Litestar,
  Quart, or any ASGI 3.0 application running on Uvicorn, Granian, or Hypercorn.
"""

from __future__ import annotations

import logging
import time
from contextvars import ContextVar
from typing import Any, Awaitable, Callable, Iterable, MutableMapping, Optional, Sequence, Union

import fast_logd

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

DEFAULT_REDACT_KEYS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "authorization",
    "cookie",
    "api_key",
    "api-key",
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

_BODYLESS_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class AccessLogMiddleware:
    """Pure ASGI 3.0 access & audit logging middleware backed by `fast-logd` off-GIL workers."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        client: Optional[fast_logd.LogClient] = None,
        logger_name: str = "asgi.access",
        trace_id_var: Optional[ContextVar[str]] = None,
        trace_id_headers: Sequence[str] = DEFAULT_TRACE_ID_HEADERS,
        response_trace_header: Optional[str] = "x-request-id",
        log_headers: Union[bool, Iterable[str]] = False,
        log_body: bool = False,
        log_body_content_types: Sequence[str] = DEFAULT_BODY_CONTENT_TYPES,
        max_body_bytes: int = 4096,
        redact_sensitive: bool = True,
        redact_keys: Sequence[str] = DEFAULT_REDACT_KEYS,
        redact_mask: str = "******",
        slow_request_ms: Optional[float] = None,
        warn_on_4xx: bool = True,
        exclude_paths: Iterable[str] = (),
        exclude_prefixes: Iterable[str] = (),
        trust_proxy_headers: bool = False,
        clean_traceback: bool = True,
    ) -> None:
        self.app = app
        self._explicit_client = client
        self.logger_name = logger_name
        self.trace_id_var: ContextVar[str] = (
            trace_id_var if trace_id_var is not None else fast_logd.TRACE_ID
        )
        self._trace_id_headers_bytes: tuple[bytes, ...] = tuple(
            h.strip().lower().encode("latin-1") for h in trace_id_headers if h.strip()
        )
        self._response_trace_header_bytes: Optional[bytes] = (
            response_trace_header.strip().lower().encode("latin-1")
            if response_trace_header
            else None
        )

        if isinstance(log_headers, bool):
            self._log_all_headers = log_headers
            self._header_whitelist: Optional[frozenset[bytes]] = None
        else:
            self._log_all_headers = False
            self._header_whitelist = frozenset(
                h.strip().lower().encode("latin-1") for h in log_headers if h.strip()
            )

        self.log_body = log_body
        self._body_content_types_bytes: tuple[bytes, ...] = tuple(
            ct.strip().lower().encode("latin-1") for ct in log_body_content_types if ct.strip()
        )
        self.max_body_bytes = max(0, int(max_body_bytes))
        self.redact_sensitive = redact_sensitive
        self._redact_keys_list: Optional[list[str]] = (
            [k.lower() for k in redact_keys if k] if redact_sensitive else None
        )
        self.redact_mask = redact_mask
        self.slow_request_ms = slow_request_ms
        self.warn_on_4xx = warn_on_4xx
        self._exclude_paths: frozenset[str] = frozenset(exclude_paths)
        self._exclude_prefixes: tuple[str, ...] = tuple(exclude_prefixes)
        self.trust_proxy_headers = trust_proxy_headers
        self.clean_traceback = clean_traceback

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        if path in self._exclude_paths or (
            self._exclude_prefixes and path.startswith(self._exclude_prefixes)
        ):
            await self.app(scope, receive, send)
            return

        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers") or ())
        incoming_tid: Optional[str] = None
        content_type_raw: bytes = b""
        forwarded_for: bytes = b""
        real_ip: bytes = b""

        for k, v in raw_headers:
            kl = k.lower()
            if incoming_tid is None and kl in self._trace_id_headers_bytes:
                decoded = v.decode("latin-1").strip()
                if decoded:
                    incoming_tid = decoded
            elif kl == b"content-type":
                content_type_raw = v
            elif self.trust_proxy_headers:
                if kl == b"x-forwarded-for" and not forwarded_for:
                    forwarded_for = v
                elif kl == b"x-real-ip" and not real_ip:
                    real_ip = v

        trace_id = incoming_tid or fast_logd.next_trace_id()
        token = self.trace_id_var.set(trace_id)

        method: str = scope.get("method", "GET")
        query_bytes: bytes = scope.get("query_string") or b""
        client_info = scope.get("client")
        client_ip = str(client_info[0]) if client_info else "unknown"
        client_port = int(client_info[1] or 0) if client_info and len(client_info) > 1 else 0
        if self.trust_proxy_headers:
            if forwarded_for:
                first_hop = forwarded_for.split(b",", 1)[0].strip().decode("latin-1")
                if first_hop:
                    client_ip = first_hop
            elif real_ip:
                ip_str = real_ip.strip().decode("latin-1")
                if ip_str:
                    client_ip = ip_str

        # Pass-through body tap (zero double reads; stops buffering once max_body_bytes exceeded).
        body_chunks: Optional[list[bytes]] = None
        body_bytes_seen = 0
        body_exceeded = False
        active_receive: Receive = receive

        if (
            self.log_body
            and method not in _BODYLESS_METHODS
            and self._should_tap_content_type(content_type_raw)
        ):
            body_chunks = []
            cap = self.max_body_bytes

            async def receive_tap() -> Message:
                nonlocal body_bytes_seen, body_exceeded
                message = await receive()
                if message.get("type") == "http.request":
                    chunk: bytes = message.get("body", b"")
                    if chunk:
                        body_bytes_seen += len(chunk)
                        if not body_exceeded:
                            if cap > 0 and body_bytes_seen > cap:
                                body_exceeded = True
                                if not self.redact_sensitive and body_chunks is not None:
                                    # Keep up to `cap + 1` bytes so Rust's `truncate_utf8` detects
                                    # truncation cleanly and appends `...(truncated)` on a char boundary.
                                    remaining = (cap + 1) - sum(len(c) for c in body_chunks)
                                    if remaining > 0:
                                        body_chunks.append(chunk[:remaining])
                                elif body_chunks is not None:
                                    # Drop partial buffer when redaction is enabled so a
                                    # mid-object cut never leaks an unparsed secret.
                                    body_chunks.clear()
                            elif body_chunks is not None:
                                body_chunks.append(chunk)
                return message

            active_receive = receive_tap

        status_code = 500
        resp_hdr_name = self._response_trace_header_bytes
        trace_id_bytes = trace_id.encode("latin-1") if resp_hdr_name is not None else b""

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 200))
                if resp_hdr_name is not None:
                    headers = list(message.get("headers") or ())
                    if not any(hk.lower() == resp_hdr_name for hk, _ in headers):
                        headers.append((resp_hdr_name, trace_id_bytes))
                        message["headers"] = headers
            await send(message)

        start = time.perf_counter()
        exc_text: Optional[str] = None
        try:
            await self.app(scope, active_receive, send_wrapper)
        except BaseException as exc:
            status_code = 500
            exc_text = fast_logd.format_exc_info(exc, clean_traceback=self.clean_traceback)
            raise
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000.0, 3)
            self._emit_access_event(
                method=method,
                path=path,
                query_bytes=query_bytes,
                scope=scope,
                client_ip=client_ip,
                client_port=client_port,
                status_code=status_code,
                duration_ms=duration_ms,
                trace_id=trace_id,
                raw_headers=raw_headers,
                body_chunks=body_chunks,
                body_exceeded=body_exceeded,
                exc_text=exc_text,
            )
            self.trace_id_var.reset(token)

    def _should_tap_content_type(self, content_type_raw: bytes) -> bool:
        if not self._body_content_types_bytes:
            return True
        lower = content_type_raw.lower()
        return any(ct in lower for ct in self._body_content_types_bytes)

    def _select_headers(
        self, raw_headers: list[tuple[bytes, bytes]]
    ) -> Optional[list[tuple[bytes, bytes]]]:
        if self._log_all_headers:
            return raw_headers if raw_headers else None
        if self._header_whitelist:
            selected = [(k, v) for k, v in raw_headers if k.lower() in self._header_whitelist]
            return selected if selected else None
        return None

    def _emit_access_event(
        self,
        *,
        method: str,
        path: str,
        query_bytes: bytes,
        scope: Scope,
        client_ip: str,
        client_port: int,
        status_code: int,
        duration_ms: float,
        trace_id: str,
        raw_headers: list[tuple[bytes, bytes]],
        body_chunks: Optional[list[bytes]],
        body_exceeded: bool,
        exc_text: Optional[str],
    ) -> None:
        is_slow = self.slow_request_ms is not None and duration_ms >= self.slow_request_ms
        if exc_text is not None or status_code >= 500:
            levelno, levelname = 40, "ERROR"
        elif is_slow or (self.warn_on_4xx and status_code >= 400):
            levelno, levelname = 30, "WARNING"
        else:
            levelno, levelname = 20, "INFO"

        route_obj = scope.get("route")
        route_path = getattr(route_obj, "path", None)

        query_str = query_bytes.decode("latin-1") if query_bytes else ""
        full_target = f"{path}?{query_str}" if query_str else path
        slow_suffix = " [SLOW]" if is_slow else ""
        summary = f"{method} {full_target} {status_code} {duration_ms:.2f}ms client={client_ip}{slow_suffix}"

        fields: dict[str, Any] = {
            "method": method,
            "path": path,
            "status": status_code,
            "duration_ms": duration_ms,
            "client_ip": client_ip,
            "client_port": client_port,
        }
        if query_str:
            fields["query"] = query_str
        if isinstance(route_path, str) and route_path:
            fields["route"] = route_path
        if is_slow:
            fields["slow"] = True

        raw_payload: Optional[bytes] = None
        if body_exceeded and self.redact_sensitive:
            fields["body_omitted"] = f"exceeds max_body_bytes ({self.max_body_bytes})"
            summary = f"{summary} body=<omitted: exceeds {self.max_body_bytes}B>"
        elif body_chunks:
            raw_payload = b"".join(body_chunks) if len(body_chunks) > 1 else body_chunks[0]

        client = self._explicit_client or fast_logd.get_client()
        if client is not None:
            client.emit_event(
                levelno,
                levelname,
                self.logger_name,
                summary,
                trace_id=trace_id,
                fields=fields,
                include_fields_in_text=False,
                raw_pairs=self._select_headers(raw_headers),
                raw_pairs_key="headers",
                raw_payload=raw_payload,
                raw_payload_key="body",
                max_payload_bytes=self.max_body_bytes,
                redact_keys=self._redact_keys_list,
                redact_mask=self.redact_mask,
                exc_text=exc_text,
            )
            return

        # Graceful fallback to stdlib logging if `fast_logd.configure()` was not called yet.
        fallback_logger = logging.getLogger(self.logger_name)
        msg = f"{summary}\n{exc_text}" if exc_text else summary
        fallback_logger.log(levelno, "%s", msg)
