"""High-performance pure ASGI 3.0 access & audit logging middleware powered by `fast-logd`.

Design highlights:
- Pure ASGI 3.0 (never subclasses Starlette's `BaseHTTPMiddleware`): zero double body reads and
  full compatibility with `StreamingResponse`, Server-Sent Events (SSE), and WebSockets.
- Off-GIL bidirectional redaction & formatting: raw ASGI request/response headers, query strings,
  and captured request/response body bytes are handed straight to `fast_logd.LogClient.emit_event()`,
  which parses JSON, masks sensitive keys, truncates safely, and formats both text & JSONL
  completely off the Python event loop.
- Zero runtime dependency on FastAPI or Starlette: works with FastAPI, Starlette, Litestar,
  Quart, or any ASGI 3.0 application running on Uvicorn, Granian, or Hypercorn.
"""

from __future__ import annotations

import logging
import time
from contextvars import ContextVar
from typing import Any, Awaitable, Callable, Iterable, MutableMapping, Optional, Sequence, Union

import fast_logd

from .._common import (
    BODYLESS_METHODS,
    DEFAULT_BODY_CONTENT_TYPES,
    DEFAULT_REDACT_KEYS,
    DEFAULT_TRACE_ID_HEADERS,
    BoundedBodyBuffer,
    content_type_matches,
    make_redactor,
    normalize_header_selector,
    redact_query_fast,
    select_raw_headers,
)
from .._trace import (
    TRACE_CONTEXT,
    TraceContext,
    attach_trace_fields,
    build_inbound_trace_context,
    normalize_sample_rate,
    should_emit_audit,
)

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class ASGIAccessLogMiddleware:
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
        log_response_headers: Union[bool, Iterable[str]] = False,
        log_body: bool = False,
        log_response_body: bool = False,
        log_body_content_types: Sequence[str] = DEFAULT_BODY_CONTENT_TYPES,
        max_body_bytes: int = 4096,
        max_response_body_bytes: Optional[int] = None,
        redact_sensitive: bool = True,
        redact_keys: Sequence[str] = DEFAULT_REDACT_KEYS,
        redact_mask: str = "******",
        slow_request_ms: Optional[float] = None,
        warn_on_4xx: bool = True,
        exclude_paths: Iterable[str] = (),
        exclude_prefixes: Iterable[str] = (),
        trust_proxy_headers: bool = False,
        clean_traceback: bool = True,
        w3c_trace_context: bool = True,
        generate_w3c_trace: bool = False,
        sample_rate: float = 1.0,
        always_log_errors: bool = True,
        always_log_slow: bool = True,
        respect_trace_sampled: bool = False,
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

        self._log_all_headers, self._header_whitelist = normalize_header_selector(log_headers)
        self._log_all_resp_headers, self._resp_header_whitelist = normalize_header_selector(
            log_response_headers
        )

        self.log_body = log_body
        self.log_response_body = log_response_body
        self._body_content_types_bytes: tuple[bytes, ...] = tuple(
            ct.strip().lower().encode("latin-1") for ct in log_body_content_types if ct.strip()
        )
        self.max_body_bytes = max(0, int(max_body_bytes))
        self.max_response_body_bytes = (
            max(0, int(max_response_body_bytes))
            if max_response_body_bytes is not None
            else self.max_body_bytes
        )
        self.redact_sensitive = redact_sensitive
        self._redact_keys_list: Optional[list[str]] = (
            [k.lower() for k in redact_keys if k] if redact_sensitive else None
        )
        self.redact_mask = redact_mask
        self._redactor = make_redactor(self._redact_keys_list, self.redact_mask)
        self.slow_request_ms = slow_request_ms
        self.warn_on_4xx = warn_on_4xx
        self._exclude_paths: frozenset[str] = frozenset(exclude_paths)
        self._exclude_prefixes: tuple[str, ...] = tuple(exclude_prefixes)
        self.trust_proxy_headers = trust_proxy_headers
        self.clean_traceback = clean_traceback
        self.w3c_trace_context = w3c_trace_context
        self.generate_w3c_trace = generate_w3c_trace
        self.sample_rate = normalize_sample_rate(sample_rate)
        self.always_log_errors = always_log_errors
        self.always_log_slow = always_log_slow
        self.respect_trace_sampled = respect_trace_sampled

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

        raw_headers = scope.get("headers") or ()
        incoming_tid: Optional[str] = None
        content_type_raw: bytes = b""
        forwarded_for: bytes = b""
        real_ip: bytes = b""
        traceparent_raw: Optional[str] = None
        tracestate_raw: Optional[str] = None

        for k, v in raw_headers:
            kl = k.lower()
            if incoming_tid is None and kl in self._trace_id_headers_bytes:
                decoded = v.decode("latin-1").strip()
                if decoded:
                    incoming_tid = decoded
            elif kl == b"content-type":
                content_type_raw = v
            elif self.w3c_trace_context and kl == b"traceparent" and traceparent_raw is None:
                traceparent_raw = v.decode("latin-1", errors="replace")
            elif self.w3c_trace_context and kl == b"tracestate" and tracestate_raw is None:
                tracestate_raw = v.decode("latin-1", errors="replace")
            elif self.trust_proxy_headers:
                if kl == b"x-forwarded-for" and not forwarded_for:
                    forwarded_for = v
                elif kl == b"x-real-ip" and not real_ip:
                    real_ip = v

        trace_ctx = build_inbound_trace_context(
            w3c_enabled=self.w3c_trace_context,
            generate_w3c=self.generate_w3c_trace,
            traceparent_raw=traceparent_raw,
            tracestate_raw=tracestate_raw,
            sample_rate=self.sample_rate,
        )
        trace_id = (
            incoming_tid
            or (trace_ctx.trace_id if trace_ctx is not None else None)
            or fast_logd.next_trace_id()
        )
        token = self.trace_id_var.set(trace_id)
        ctx_token = TRACE_CONTEXT.set(trace_ctx) if trace_ctx is not None else None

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

        # Pass-through request body tap (zero double reads; bounded by max_body_bytes).
        req_body_buf: Optional[BoundedBodyBuffer] = None
        active_receive: Receive = receive

        if (
            self.log_body
            and method not in BODYLESS_METHODS
            and self._should_tap_content_type(content_type_raw)
        ):
            req_body_buf = BoundedBodyBuffer(self.max_body_bytes, self.redact_sensitive)

            async def receive_tap() -> Message:
                message = await receive()
                if message.get("type") == "http.request":
                    chunk: bytes = message.get("body", b"")
                    if chunk and req_body_buf is not None:
                        req_body_buf.append(chunk)
                return message

            active_receive = receive_tap

        status_code = 500
        resp_hdr_name = self._response_trace_header_bytes
        trace_id_bytes = trace_id.encode("latin-1") if resp_hdr_name is not None else b""
        resp_traceparent_bytes = (
            trace_ctx.to_traceparent().encode("latin-1")
            if (self.w3c_trace_context and trace_ctx is not None)
            else b""
        )
        wants_resp_headers = self._log_all_resp_headers or bool(self._resp_header_whitelist)
        resp_raw_headers: Optional[list[tuple[bytes, bytes]]] = None
        resp_body_buf: Optional[BoundedBodyBuffer] = None

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code, resp_raw_headers, resp_body_buf
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                status_code = int(message.get("status", 200))
                headers = list(message.get("headers") or ())
                modified = False
                if resp_hdr_name is not None:
                    if not any(hk.lower() == resp_hdr_name for hk, _ in headers):
                        headers.append((resp_hdr_name, trace_id_bytes))
                        modified = True
                if resp_traceparent_bytes:
                    if not any(hk.lower() == b"traceparent" for hk, _ in headers):
                        headers.append((b"traceparent", resp_traceparent_bytes))
                        modified = True
                if modified:
                    message["headers"] = headers
                if wants_resp_headers:
                    resp_raw_headers = headers
                if self.log_response_body:
                    resp_ct = b""
                    for hk, hv in headers:
                        if hk.lower() == b"content-type":
                            resp_ct = hv
                            break
                    if self._should_tap_content_type(resp_ct):
                        resp_body_buf = BoundedBodyBuffer(
                            self.max_response_body_bytes, self.redact_sensitive
                        )
            elif msg_type == "http.response.body" and resp_body_buf is not None:
                chunk: bytes = message.get("body", b"")
                if chunk:
                    resp_body_buf.append(chunk)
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
                resp_raw_headers=resp_raw_headers,
                req_body_buf=req_body_buf,
                resp_body_buf=resp_body_buf,
                exc_text=exc_text,
                trace_ctx=trace_ctx,
            )
            if ctx_token is not None:
                TRACE_CONTEXT.reset(ctx_token)
            self.trace_id_var.reset(token)

    def _should_tap_content_type(self, content_type_raw: bytes) -> bool:
        return content_type_matches(content_type_raw, self._body_content_types_bytes)

    def _select_headers(
        self, raw_headers: list[tuple[bytes, bytes]]
    ) -> Optional[list[tuple[bytes, bytes]]]:
        return select_raw_headers(raw_headers, self._log_all_headers, self._header_whitelist)

    def _select_response_headers(
        self, raw_headers: Optional[list[tuple[bytes, bytes]]]
    ) -> Optional[list[tuple[bytes, bytes]]]:
        if not raw_headers:
            return None
        return select_raw_headers(
            raw_headers, self._log_all_resp_headers, self._resp_header_whitelist
        )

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
        resp_raw_headers: Optional[list[tuple[bytes, bytes]]],
        req_body_buf: Optional[BoundedBodyBuffer],
        resp_body_buf: Optional[BoundedBodyBuffer],
        exc_text: Optional[str],
        trace_ctx: Optional[TraceContext] = None,
    ) -> None:
        is_slow = self.slow_request_ms is not None and duration_ms >= self.slow_request_ms
        is_error = exc_text is not None or status_code >= 400
        if not should_emit_audit(
            sample_rate=self.sample_rate,
            always_log_errors=self.always_log_errors,
            always_log_slow=self.always_log_slow,
            respect_trace_sampled=self.respect_trace_sampled,
            trace_id=trace_id,
            trace_ctx=trace_ctx,
            is_error=is_error,
            is_slow=is_slow,
        ):
            return
        if exc_text is not None or status_code >= 500:
            levelno, levelname = 40, "ERROR"
        elif is_slow or (self.warn_on_4xx and status_code >= 400):
            levelno, levelname = 30, "WARNING"
        else:
            levelno, levelname = 20, "INFO"

        route_obj = scope.get("route")
        route_path = getattr(route_obj, "path", None)

        raw_query_str = query_bytes.decode("latin-1") if query_bytes else ""
        query_str = (
            redact_query_fast(raw_query_str, self._redact_keys_list, self.redact_mask, self._redactor)
            if raw_query_str
            else ""
        )
        full_target = f"{path}?{query_str}" if query_str else path
        slow_suffix = " [SLOW]" if is_slow else ""
        summary = f"{method} {full_target} {status_code} {duration_ms:.2f}ms client={client_ip}{slow_suffix}"

        fields: dict[str, Any] = {
            "direction": "inbound",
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
        attach_trace_fields(fields, trace_id, trace_ctx)

        raw_payload: Optional[bytes] = None
        if req_body_buf is not None:
            req_bytes, req_omitted = req_body_buf.finish()
            if req_omitted:
                fields["body_omitted"] = f"exceeds max_body_bytes ({self.max_body_bytes})"
                summary = f"{summary} body=<omitted: exceeds {self.max_body_bytes}B>"
            else:
                raw_payload = req_bytes

        extra_pairs: Optional[dict[str, Any]] = None
        selected_resp_headers = self._select_response_headers(resp_raw_headers)
        if selected_resp_headers:
            extra_pairs = {"response_headers": selected_resp_headers}

        extra_payloads: Optional[dict[str, bytes]] = None
        max_bytes_map: Optional[dict[str, int]] = None
        if resp_body_buf is not None:
            resp_bytes, resp_omitted = resp_body_buf.finish()
            if resp_omitted:
                fields["response_body_omitted"] = (
                    f"exceeds max_response_body_bytes ({self.max_response_body_bytes})"
                )
                summary = f"{summary} response_body=<omitted: exceeds {self.max_response_body_bytes}B>"
            elif resp_bytes:
                extra_payloads = {"response_body": resp_bytes}
                if self.max_response_body_bytes != self.max_body_bytes:
                    max_bytes_map = {
                        "body": self.max_body_bytes,
                        "response_body": self.max_response_body_bytes,
                    }

        client = self._explicit_client or fast_logd.get_client()
        if client is not None:
            if self._redactor is not None:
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
                    extra_pairs=extra_pairs,
                    extra_payloads=extra_payloads,
                    max_payload_bytes_map=max_bytes_map,
                    redactor=self._redactor,
                    exc_text=exc_text,
                )
            else:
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
                    extra_pairs=extra_pairs,
                    extra_payloads=extra_payloads,
                    max_payload_bytes_map=max_bytes_map,
                    redact_keys=self._redact_keys_list,
                    redact_mask=self.redact_mask,
                    exc_text=exc_text,
                )
            return

        # Graceful fallback to stdlib logging if `fast_logd.configure()` was not called yet.
        fallback_logger = logging.getLogger(self.logger_name)
        msg = f"{summary}\n{exc_text}" if exc_text else summary
        fallback_logger.log(levelno, "%s", msg)
