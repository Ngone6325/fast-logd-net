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
    extract_content_encoding,
    make_redactor,
    normalize_header_selector,
    normalize_payload_charset,
    redact_query_fast,
    select_raw_headers,
)
from .._multipart import (
    MAX_MULTIPART_SUMMARY_JSON_BYTES,
    MultipartSummaryTap,
    extract_multipart_boundary,
)
from .._realtime import SSECounter, classify_ws_level, ws_msg_size
from .._semantic import apply_semantic_audit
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
        log_request_headers: Union[bool, Iterable[str]] = False,
        log_response_headers: Union[bool, Iterable[str]] = False,
        log_request_body: bool = False,
        log_response_body: bool = False,
        split_request_response: bool = True,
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
        exclude_methods: Iterable[str] = (),
        trust_proxy_headers: bool = False,
        clean_traceback: bool = True,
        w3c_trace_context: bool = True,
        generate_w3c_trace: bool = False,
        sample_rate: float = 1.0,
        always_log_errors: bool = True,
        always_log_slow: bool = True,
        respect_trace_sampled: bool = False,
        log_sse: bool = True,
        log_websocket: bool = False,
        audit_graphql: bool = False,
        audit_jsonrpc: bool = False,
        semantic_paths: Iterable[str] = (),
        log_multipart_summary: bool = False,
        log_multipart_values: bool = False,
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

        self._log_all_headers, self._header_whitelist = normalize_header_selector(log_request_headers)
        self._log_all_resp_headers, self._resp_header_whitelist = normalize_header_selector(
            log_response_headers
        )
        self._wants_req_headers: bool = self._log_all_headers or bool(self._header_whitelist)
        self._wants_resp_headers: bool = self._log_all_resp_headers or bool(self._resp_header_whitelist)

        self.log_request_body = log_request_body
        self.log_response_body = log_response_body
        self.split_request_response = split_request_response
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
        self._exclude_methods: frozenset[str] = frozenset(
            m.strip().upper() for m in exclude_methods if m and m.strip()
        )
        self.trust_proxy_headers = trust_proxy_headers
        self.clean_traceback = clean_traceback
        self.w3c_trace_context = w3c_trace_context
        self.generate_w3c_trace = generate_w3c_trace
        self.sample_rate = normalize_sample_rate(sample_rate)
        self.always_log_errors = always_log_errors
        self.always_log_slow = always_log_slow
        self.respect_trace_sampled = respect_trace_sampled
        self.log_sse = log_sse
        self.log_websocket = log_websocket
        self.audit_graphql = audit_graphql
        self.audit_jsonrpc = audit_jsonrpc
        self._semantic_paths: frozenset[str] = frozenset(semantic_paths)
        self._any_semantic: bool = bool(audit_graphql or audit_jsonrpc)
        self.log_multipart_summary = log_multipart_summary
        self.log_multipart_values = log_multipart_values
        self._needs_req_tap: bool = bool(
            log_request_body or log_multipart_summary or self._any_semantic
        )
        self._needs_resp_tap: bool = bool(
            log_response_body or log_sse or self._any_semantic
        )
        self._sampling_active: bool = bool(self.sample_rate < 1.0 or self.respect_trace_sampled)
        self._trace_id_var_set = self.trace_id_var.set
        self._trace_id_var_reset = self.trace_id_var.reset
        self._trace_ctx_set = TRACE_CONTEXT.set
        self._trace_ctx_reset = TRACE_CONTEXT.reset
        self._has_trace_id_headers: bool = bool(self._trace_id_headers_bytes)
        self._needs_req_header_scan: bool = bool(
            self._has_trace_id_headers
            or self.w3c_trace_context
            or self.trust_proxy_headers
            or self._needs_req_tap
        )
        self._get_client = fast_logd.get_client
        self._next_trace_id = fast_logd.next_trace_id

    def _wants_semantic(self, path: str) -> bool:
        return (self.audit_graphql or self.audit_jsonrpc) and (
            not self._semantic_paths or path in self._semantic_paths
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        scope_type = scope.get("type")
        if scope_type == "websocket":
            if self.log_websocket:
                await self._handle_websocket(scope, receive, send)
            else:
                await self.app(scope, receive, send)
            return
        if scope_type != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        method: str = scope.get("method", "GET")
        if (
            path in self._exclude_paths
            or (self._exclude_prefixes and path.startswith(self._exclude_prefixes))
            or (self._exclude_methods and method.upper() in self._exclude_methods)
        ):
            await self.app(scope, receive, send)
            return

        raw_headers = scope.get("headers") or ()
        incoming_tid: Optional[str] = None
        content_type_raw: bytes = b""
        req_content_encoding: Optional[str] = None
        forwarded_for: bytes = b""
        real_ip: bytes = b""
        traceparent_raw: Optional[str] = None
        tracestate_raw: Optional[str] = None

        w3c_enabled = self.w3c_trace_context
        trust_proxy = self.trust_proxy_headers
        tid_headers = self._trace_id_headers_bytes
        if self._needs_req_header_scan and raw_headers:
            check_body_hdrs = self._needs_req_tap and method not in BODYLESS_METHODS
            for k, v in raw_headers:
                kl = k if k.islower() else k.lower()
                if incoming_tid is None and tid_headers and kl in tid_headers:
                    decoded = v.decode("latin-1").strip()
                    if decoded:
                        incoming_tid = decoded
                elif check_body_hdrs and kl == b"content-type":
                    content_type_raw = v
                elif check_body_hdrs and kl == b"content-encoding":
                    req_content_encoding = extract_content_encoding(v)
                elif w3c_enabled and kl == b"traceparent" and traceparent_raw is None:
                    traceparent_raw = v.decode("latin-1", errors="replace")
                elif w3c_enabled and kl == b"tracestate" and tracestate_raw is None:
                    tracestate_raw = v.decode("latin-1", errors="replace")
                elif trust_proxy:
                    if kl == b"x-forwarded-for" and not forwarded_for:
                        forwarded_for = v
                    elif kl == b"x-real-ip" and not real_ip:
                        real_ip = v

        if w3c_enabled and (traceparent_raw is not None or self.generate_w3c_trace):
            trace_ctx = build_inbound_trace_context(
                w3c_enabled=True,
                generate_w3c=self.generate_w3c_trace,
                traceparent_raw=traceparent_raw,
                tracestate_raw=tracestate_raw,
                sample_rate=self.sample_rate,
            )
        else:
            trace_ctx = None
        trace_id = (
            incoming_tid
            or (trace_ctx.trace_id if trace_ctx is not None else None)
            or self._next_trace_id()
        )
        token = self._trace_id_var_set(trace_id)
        ctx_token = self._trace_ctx_set(trace_ctx) if trace_ctx is not None else None

        query_bytes: bytes = scope.get("query_string") or b""
        client_info = scope.get("client")
        if client_info:
            c0 = client_info[0]
            client_ip = c0 if type(c0) is str else str(c0)
            if len(client_info) > 1:
                c1 = client_info[1]
                client_port = c1 if type(c1) is int else int(c1 or 0)
            else:
                client_port = 0
        else:
            client_ip = "unknown"
            client_port = 0
        if trust_proxy:
            if forwarded_for:
                first_hop = forwarded_for.split(b",", 1)[0].strip().decode("latin-1")
                if first_hop:
                    client_ip = first_hop
            elif real_ip:
                ip_str = real_ip.strip().decode("latin-1")
                if ip_str:
                    client_ip = ip_str

        # Pass-through request body tap (zero double reads; bounded by max_body_bytes).
        wants_semantic = (
            self._any_semantic and (not self._semantic_paths or path in self._semantic_paths)
        )
        req_body_buf: Optional[BoundedBodyBuffer] = None
        multipart_tap: Optional[MultipartSummaryTap] = None
        active_receive: Receive = receive

        if self._needs_req_tap and method not in BODYLESS_METHODS:
            if self.log_multipart_summary and req_content_encoding is None:
                boundary = extract_multipart_boundary(content_type_raw)
                if boundary is not None:
                    multipart_tap = MultipartSummaryTap(
                        boundary, include_values=self.log_multipart_values
                    )
            if (
                (self.log_request_body or wants_semantic)
                and req_content_encoding is None
                and self._should_tap_content_type(content_type_raw)
            ):
                req_body_buf = BoundedBodyBuffer(self.max_body_bytes, self.redact_sensitive)

        req_emitted = False
        if req_body_buf is None and self.split_request_response:
            req_emitted = True
            self._emit_request_event(
                method=method,
                path=path,
                query_bytes=query_bytes,
                scope=scope,
                client_ip=client_ip,
                client_port=client_port,
                trace_id=trace_id,
                raw_headers=raw_headers,
                req_body_buf=None,
                trace_ctx=trace_ctx,
                wants_semantic=wants_semantic,
                req_content_type=content_type_raw,
                req_content_encoding=req_content_encoding,
            )

        if req_body_buf is not None or multipart_tap is not None:

            async def receive_tap() -> Message:
                nonlocal req_emitted
                message = await receive()
                msg_type = message.get("type")
                if msg_type == "http.request":
                    chunk: bytes = message.get("body", b"")
                    if chunk:
                        if req_body_buf is not None:
                            req_body_buf.append(chunk)
                        if multipart_tap is not None:
                            multipart_tap.append(chunk)
                    if (
                        self.split_request_response
                        and not req_emitted
                        and req_body_buf is not None
                        and not message.get("more_body", False)
                    ):
                        req_emitted = True
                        self._emit_request_event(
                            method=method,
                            path=path,
                            query_bytes=query_bytes,
                            scope=scope,
                            client_ip=client_ip,
                            client_port=client_port,
                            trace_id=trace_id,
                            raw_headers=raw_headers,
                            req_body_buf=req_body_buf,
                            trace_ctx=trace_ctx,
                            wants_semantic=wants_semantic,
                            req_content_type=content_type_raw,
                            req_content_encoding=req_content_encoding,
                        )
                elif (
                    msg_type == "http.disconnect"
                    and self.split_request_response
                    and not req_emitted
                    and req_body_buf is not None
                ):
                    req_emitted = True
                    self._emit_request_event(
                        method=method,
                        path=path,
                        query_bytes=query_bytes,
                        scope=scope,
                        client_ip=client_ip,
                        client_port=client_port,
                        trace_id=trace_id,
                        raw_headers=raw_headers,
                        req_body_buf=req_body_buf,
                        trace_ctx=trace_ctx,
                        wants_semantic=wants_semantic,
                        req_content_type=content_type_raw,
                        req_content_encoding=req_content_encoding,
                    )
                return message

            active_receive = receive_tap

        status_code = 500
        resp_hdr_name = self._response_trace_header_bytes
        resp_traceparent_bytes = (
            trace_ctx.to_traceparent().encode("latin-1")
            if (w3c_enabled and trace_ctx is not None)
            else b""
        )
        wants_resp_headers = self._wants_resp_headers
        needs_resp_tap = self._needs_resp_tap
        simple_send = (
            resp_hdr_name is None
            and not resp_traceparent_bytes
            and not wants_resp_headers
            and not needs_resp_tap
        )
        resp_raw_headers: Optional[list[tuple[bytes, bytes]]] = None
        resp_body_buf: Optional[BoundedBodyBuffer] = None
        resp_ct: bytes = b""
        resp_content_encoding: Optional[str] = None
        sse_counter: Optional[SSECounter] = None
        resp_body_ended = True
        perf_counter = time.perf_counter
        start = perf_counter()

        if simple_send:

            async def send_wrapper(message: Message) -> None:
                nonlocal status_code
                if message.get("type") == "http.response.start":
                    s = message.get("status", 200)
                    status_code = s if type(s) is int else int(s)
                await send(message)

        else:
            trace_id_bytes = trace_id.encode("latin-1") if resp_hdr_name is not None else b""

            async def send_wrapper(message: Message) -> None:
                nonlocal status_code, resp_raw_headers, resp_body_buf, resp_ct, resp_content_encoding
                nonlocal sse_counter, resp_body_ended
                msg_type = message.get("type")
                if msg_type == "http.response.start":
                    s = message.get("status", 200)
                    status_code = s if type(s) is int else int(s)
                    headers = list(message.get("headers") or ())
                    modified = False
                    if resp_hdr_name is not None:
                        has_tid = False
                        for hk, _ in headers:
                            if (hk if hk.islower() else hk.lower()) == resp_hdr_name:
                                has_tid = True
                                break
                        if not has_tid:
                            headers.append((resp_hdr_name, trace_id_bytes))
                            modified = True
                    if resp_traceparent_bytes:
                        has_tp = False
                        for hk, _ in headers:
                            if (hk if hk.islower() else hk.lower()) == b"traceparent":
                                has_tp = True
                                break
                        if not has_tp:
                            headers.append((b"traceparent", resp_traceparent_bytes))
                            modified = True
                    if modified:
                        message["headers"] = headers
                    if wants_resp_headers:
                        resp_raw_headers = headers
                    if needs_resp_tap:
                        for hk, hv in headers:
                            hkl = hk if hk.islower() else hk.lower()
                            if hkl == b"content-type":
                                resp_ct = hv
                            elif hkl == b"content-encoding":
                                resp_content_encoding = extract_content_encoding(hv)
                        if resp_content_encoding is None:
                            if self.log_sse and b"text/event-stream" in resp_ct.lower():
                                sse_counter = SSECounter(start)
                                resp_body_ended = False
                            if (self.log_response_body or wants_semantic) and self._should_tap_content_type(resp_ct):
                                resp_body_buf = BoundedBodyBuffer(
                                    self.max_response_body_bytes, self.redact_sensitive
                                )
                elif msg_type == "http.response.body" and needs_resp_tap:
                    chunk: bytes = message.get("body", b"")
                    if chunk:
                        if sse_counter is not None:
                            sse_counter.feed(chunk)
                        if resp_body_buf is not None:
                            resp_body_buf.append(chunk)
                    if not message.get("more_body", False):
                        resp_body_ended = True
                await send(message)

        exc_text: Optional[str] = None
        try:
            await self.app(scope, active_receive, send_wrapper)
        except BaseException as exc:
            status_code = 500
            exc_text = fast_logd.format_exc_info(exc, clean_traceback=self.clean_traceback)
            raise
        finally:
            duration_ms = round((perf_counter() - start) * 1000.0, 3)
            if self.split_request_response and not req_emitted:
                req_emitted = True
                self._emit_request_event(
                    method=method,
                    path=path,
                    query_bytes=query_bytes,
                    scope=scope,
                    client_ip=client_ip,
                    client_port=client_port,
                    trace_id=trace_id,
                    raw_headers=raw_headers,
                    req_body_buf=req_body_buf,
                    trace_ctx=trace_ctx,
                    wants_semantic=wants_semantic,
                    req_content_type=content_type_raw,
                    req_content_encoding=req_content_encoding,
                )
            self._emit_access_event(
                method,
                path,
                query_bytes,
                scope,
                client_ip,
                client_port,
                status_code,
                duration_ms,
                trace_id,
                raw_headers,
                resp_raw_headers,
                req_body_buf,
                resp_body_buf,
                exc_text,
                trace_ctx,
                sse_counter,
                sse_counter is not None and not resp_body_ended,
                wants_semantic,
                multipart_tap,
                content_type_raw,
                req_content_encoding,
                resp_ct,
                resp_content_encoding,
            )
            if ctx_token is not None:
                self._trace_ctx_reset(ctx_token)
            self._trace_id_var_reset(token)

    async def _handle_websocket(self, scope: Scope, receive: Receive, send: Send) -> None:
        path: str = scope.get("path", "")
        method: str = scope.get("method", "GET")
        if (
            path in self._exclude_paths
            or (self._exclude_prefixes and path.startswith(self._exclude_prefixes))
            or (self._exclude_methods and method.upper() in self._exclude_methods)
        ):
            await self.app(scope, receive, send)
            return

        raw_headers = scope.get("headers") or ()
        incoming_tid: Optional[str] = None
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

        query_bytes: bytes = scope.get("query_string") or b""
        accepted = False
        subprotocol: Optional[str] = None
        rx_count = 0
        tx_count = 0
        rx_bytes = 0
        tx_bytes = 0
        close_code: Optional[int] = None
        close_reason: Optional[str] = None
        explicit_close = False
        resp_hdr_name = self._response_trace_header_bytes
        trace_id_bytes = trace_id.encode("latin-1") if resp_hdr_name is not None else b""
        resp_traceparent_bytes = (
            trace_ctx.to_traceparent().encode("latin-1")
            if (self.w3c_trace_context and trace_ctx is not None)
            else b""
        )

        async def ws_receive() -> Message:
            nonlocal rx_count, rx_bytes, close_code
            message = await receive()
            mtype = message.get("type")
            if mtype == "websocket.receive":
                rx_count += 1
                rx_bytes += ws_msg_size(message.get("text") if message.get("text") is not None else message.get("bytes"))
            elif mtype == "websocket.disconnect":
                if not explicit_close and message.get("code") is not None:
                    close_code = int(message["code"])
            return message

        async def ws_send(message: Message) -> None:
            nonlocal accepted, subprotocol, tx_count, tx_bytes, close_code, close_reason, explicit_close
            mtype = message.get("type")
            if mtype == "websocket.accept":
                accepted = True
                sp = message.get("subprotocol")
                if sp:
                    subprotocol = str(sp)
                if resp_hdr_name is not None or resp_traceparent_bytes:
                    headers = list(message.get("headers") or ())
                    modified = False
                    if resp_hdr_name is not None and not any(hk.lower() == resp_hdr_name for hk, _ in headers):
                        headers.append((resp_hdr_name, trace_id_bytes))
                        modified = True
                    if resp_traceparent_bytes and not any(hk.lower() == b"traceparent" for hk, _ in headers):
                        headers.append((b"traceparent", resp_traceparent_bytes))
                        modified = True
                    if modified:
                        message["headers"] = headers
            elif mtype == "websocket.send":
                tx_count += 1
                tx_bytes += ws_msg_size(message.get("text") if message.get("text") is not None else message.get("bytes"))
            elif mtype == "websocket.close":
                explicit_close = True
                if message.get("code") is not None:
                    close_code = int(message["code"])
                reason = message.get("reason")
                if reason:
                    close_reason = str(reason)
            await send(message)

        start = time.perf_counter()
        exc_text: Optional[str] = None
        try:
            await self.app(scope, ws_receive, ws_send)
        except BaseException as exc:
            exc_text = fast_logd.format_exc_info(exc, clean_traceback=self.clean_traceback)
            raise
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000.0, 3)
            try:
                is_slow = self.slow_request_ms is not None and duration_ms >= self.slow_request_ms
                levelno, levelname = classify_ws_level(close_code, exc_text=exc_text)
                is_error = levelno >= 30
                if levelno == 20 and is_slow:
                    levelno, levelname = (30, "WARNING")
                if should_emit_audit(
                    sample_rate=self.sample_rate,
                    always_log_errors=self.always_log_errors,
                    always_log_slow=self.always_log_slow,
                    respect_trace_sampled=self.respect_trace_sampled,
                    trace_id=trace_id,
                    trace_ctx=trace_ctx,
                    is_error=is_error,
                    is_slow=is_slow,
                ):
                    raw_query_str = query_bytes.decode("latin-1") if query_bytes else ""
                    query_str = (
                        redact_query_fast(raw_query_str, self._redact_keys_list, self.redact_mask, self._redactor)
                        if raw_query_str
                        else ""
                    )
                    full_target = f"{path}?{query_str}" if query_str else path
                    code_label = str(close_code) if close_code is not None else ("ERR" if exc_text else "CLOSED")
                    summary = (
                        f"WS {full_target} {code_label} {duration_ms:.2f}ms "
                        f"client={client_ip} rx={rx_count}({rx_bytes}B) tx={tx_count}({tx_bytes}B)"
                    )
                    fields: dict[str, Any] = {
                        "direction": "inbound",
                        "protocol": "websocket",
                        "path": path,
                        "duration_ms": duration_ms,
                        "client_ip": client_ip,
                        "client_port": client_port,
                        "ws_accepted": accepted,
                        "ws_rx_count": rx_count,
                        "ws_tx_count": tx_count,
                        "ws_rx_bytes": rx_bytes,
                        "ws_tx_bytes": tx_bytes,
                    }
                    if query_str:
                        fields["query"] = query_str
                    route_obj = scope.get("route")
                    route_path = getattr(route_obj, "path", None)
                    if isinstance(route_path, str) and route_path:
                        fields["route"] = route_path
                    if close_code is not None:
                        fields["ws_close_code"] = close_code
                    if close_reason:
                        fields["ws_close_reason"] = close_reason
                    if subprotocol:
                        fields["ws_subprotocol"] = subprotocol
                    if is_slow:
                        fields["slow"] = True
                    attach_trace_fields(fields, trace_id, trace_ctx)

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
                                raw_pairs_key="request_headers",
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
                                raw_pairs_key="request_headers",
                                redact_keys=self._redact_keys_list,
                                redact_mask=self.redact_mask,
                                exc_text=exc_text,
                            )
                    else:
                        fallback_logger = logging.getLogger(self.logger_name)
                        fallback_logger.log(levelno, "%s", f"{summary}\n{exc_text}" if exc_text else summary)
            finally:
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

    def _emit_request_event(
        self,
        *,
        method: str,
        path: str,
        query_bytes: bytes,
        scope: Scope,
        client_ip: str,
        client_port: int,
        trace_id: str,
        raw_headers: list[tuple[bytes, bytes]],
        req_body_buf: Optional[BoundedBodyBuffer],
        trace_ctx: Optional[TraceContext] = None,
        wants_semantic: bool = False,
        req_content_type: bytes = b"",
        req_content_encoding: Optional[str] = None,
    ) -> None:
        if not should_emit_audit(
            sample_rate=self.sample_rate,
            always_log_errors=False,
            always_log_slow=False,
            respect_trace_sampled=self.respect_trace_sampled,
            trace_id=trace_id,
            trace_ctx=trace_ctx,
            is_error=False,
            is_slow=False,
        ):
            return

        req_bytes_peek: Optional[bytes] = None
        req_omitted = False
        if req_body_buf is not None:
            req_bytes_peek, req_omitted = req_body_buf.finish()
            if req_bytes_peek is not None:
                req_bytes_peek = normalize_payload_charset(req_bytes_peek, req_content_type)

        sem_fields: dict[str, Any] = {}
        sem_tags: list[str] = []
        if wants_semantic:
            _sem_level, sem_tags = apply_semantic_audit(
                sem_fields,
                req_body=req_bytes_peek,
                resp_body=None,
                audit_graphql=self.audit_graphql,
                audit_jsonrpc=self.audit_jsonrpc,
                redact_keys=self._redact_keys_list,
                redact_mask=self.redact_mask,
                redactor=self._redactor,
            )

        client = self._explicit_client or self._get_client()
        need_fields = client is not None and getattr(client, "needs_event_fields", True)

        raw_query_str = query_bytes.decode("latin-1") if query_bytes else ""
        query_str = (
            redact_query_fast(raw_query_str, self._redact_keys_list, self.redact_mask, self._redactor)
            if raw_query_str
            else ""
        )
        full_target = f"{path}?{query_str}" if query_str else path
        sem_suffix = (" " + " ".join(sem_tags)) if sem_tags else ""
        summary = f"--> {method} {full_target} client={client_ip}{sem_suffix}"

        fields: Optional[dict[str, Any]] = None
        if need_fields:
            route_obj = scope.get("route")
            route_path = getattr(route_obj, "path", None)
            fields = {
                "direction": "inbound",
                "phase": "request",
                "method": method,
                "path": path,
                "client_ip": client_ip,
                "client_port": client_port,
            }
            if query_str:
                fields["query"] = query_str
            if type(route_path) is str and route_path:
                fields["route"] = route_path
            if sem_fields:
                fields.update(sem_fields)
            if trace_ctx is None:
                if trace_id:
                    fields["trace_id"] = trace_id
            else:
                attach_trace_fields(fields, trace_id, trace_ctx)

        raw_payload: Optional[bytes] = None
        if self.log_request_body:
            if req_content_encoding is not None and method not in BODYLESS_METHODS:
                if fields is not None:
                    fields["request_body_omitted"] = f"content-encoding: {req_content_encoding}"
                summary = f"{summary} request_body=<omitted: {req_content_encoding}>"
            elif req_body_buf is not None:
                if req_omitted:
                    if fields is not None:
                        fields["request_body_omitted"] = f"exceeds max_body_bytes ({self.max_body_bytes})"
                    summary = f"{summary} request_body=<omitted: exceeds {self.max_body_bytes}B>"
                else:
                    raw_payload = req_bytes_peek

        if client is not None:
            req_pairs = self._select_headers(raw_headers) if self._wants_req_headers else None
            if req_pairs is None and raw_payload is None:
                if fields is None:
                    client.emit_event(
                        20,
                        "INFO",
                        self.logger_name,
                        summary,
                        trace_id=trace_id,
                        include_fields_in_text=False,
                    )
                else:
                    client.emit_event(
                        20,
                        "INFO",
                        self.logger_name,
                        summary,
                        trace_id=trace_id,
                        fields=fields,
                        include_fields_in_text=False,
                    )
                return
            if self._redactor is not None:
                client.emit_event(
                    20,
                    "INFO",
                    self.logger_name,
                    summary,
                    trace_id=trace_id,
                    fields=fields,
                    include_fields_in_text=False,
                    raw_pairs=req_pairs,
                    raw_pairs_key="request_headers",
                    raw_payload=raw_payload,
                    raw_payload_key="request_body",
                    max_payload_bytes=self.max_body_bytes,
                    redactor=self._redactor,
                )
            else:
                client.emit_event(
                    20,
                    "INFO",
                    self.logger_name,
                    summary,
                    trace_id=trace_id,
                    fields=fields,
                    include_fields_in_text=False,
                    raw_pairs=req_pairs,
                    raw_pairs_key="request_headers",
                    raw_payload=raw_payload,
                    raw_payload_key="request_body",
                    max_payload_bytes=self.max_body_bytes,
                    redact_keys=self._redact_keys_list,
                    redact_mask=self.redact_mask,
                )
            return

        logging.getLogger(self.logger_name).log(20, "%s", summary)

    def _emit_access_event(
        self,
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
        sse_counter: Optional[SSECounter] = None,
        sse_incomplete: bool = False,
        wants_semantic: bool = False,
        multipart_tap: Optional[MultipartSummaryTap] = None,
        req_content_type: bytes = b"",
        req_content_encoding: Optional[str] = None,
        resp_content_type: bytes = b"",
        resp_content_encoding: Optional[str] = None,
    ) -> None:
        slow_ms = self.slow_request_ms
        is_slow = slow_ms is not None and duration_ms >= slow_ms
        req_bytes_peek: Optional[bytes] = None
        req_omitted = False
        if req_body_buf is not None:
            req_bytes_peek, req_omitted = req_body_buf.finish()
            if req_bytes_peek is not None:
                req_bytes_peek = normalize_payload_charset(req_bytes_peek, req_content_type)

        resp_bytes_peek: Optional[bytes] = None
        resp_omitted = False
        if resp_body_buf is not None:
            resp_bytes_peek, resp_omitted = resp_body_buf.finish()
            if resp_bytes_peek is not None:
                resp_bytes_peek = normalize_payload_charset(resp_bytes_peek, resp_content_type)

        sem_fields: Optional[dict[str, Any]] = None
        sem_level: Optional[str] = None
        sem_tags: Optional[list[str]] = None
        if wants_semantic:
            sem_fields = {}
            sem_level, sem_tags = apply_semantic_audit(
                sem_fields,
                req_body=req_bytes_peek,
                resp_body=resp_bytes_peek,
                audit_graphql=self.audit_graphql,
                audit_jsonrpc=self.audit_jsonrpc,
                redact_keys=self._redact_keys_list,
                redact_mask=self.redact_mask,
                redactor=self._redactor,
            )

        if self._sampling_active:
            is_error = exc_text is not None or status_code >= 400 or sem_level is not None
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
        if exc_text is not None or status_code >= 500 or sem_level == "ERROR":
            levelno, levelname = 40, "ERROR"
        elif is_slow or sem_level == "WARNING" or (self.warn_on_4xx and status_code >= 400):
            levelno, levelname = 30, "WARNING"
        else:
            levelno, levelname = 20, "INFO"

        client = self._explicit_client or self._get_client()
        need_fields = client is not None and getattr(client, "needs_event_fields", True)

        if query_bytes:
            raw_query_str = query_bytes.decode("latin-1")
            redact_keys = self._redact_keys_list
            query_str = (
                redact_query_fast(raw_query_str, redact_keys, self.redact_mask, self._redactor)
                if redact_keys and "=" in raw_query_str
                else raw_query_str
            )
            full_target = f"{path}?{query_str}"
        else:
            query_str = ""
            full_target = path
        is_split = self.split_request_response
        slow_suffix = " [SLOW]" if is_slow else ""
        sem_suffix = (" " + " ".join(sem_tags)) if sem_tags else ""
        prefix = "<-- " if is_split else ""
        summary = f"{prefix}{method} {full_target} {status_code} {duration_ms:.2f}ms client={client_ip}{slow_suffix}{sem_suffix}"

        fields: Optional[dict[str, Any]] = None
        if need_fields:
            route_obj = scope.get("route")
            route_path = getattr(route_obj, "path", None)
            fields = {
                "direction": "inbound",
                "method": method,
                "path": path,
                "status": status_code,
                "duration_ms": duration_ms,
                "client_ip": client_ip,
                "client_port": client_port,
            }
            if is_split:
                fields["phase"] = "response"
            if query_str:
                fields["query"] = query_str
            if type(route_path) is str and route_path:
                fields["route"] = route_path
            if is_slow:
                fields["slow"] = True
            if sse_counter is not None:
                sse_counter.apply_fields(fields, incomplete=sse_incomplete)
            if sem_fields:
                fields.update(sem_fields)
            if trace_ctx is None:
                if trace_id:
                    fields["trace_id"] = trace_id
            else:
                attach_trace_fields(fields, trace_id, trace_ctx)

        raw_payload: Optional[bytes] = None
        if not is_split and self.log_request_body:
            if req_content_encoding is not None and method not in BODYLESS_METHODS:
                if fields is not None:
                    fields["request_body_omitted"] = f"content-encoding: {req_content_encoding}"
                summary = f"{summary} request_body=<omitted: {req_content_encoding}>"
            elif req_body_buf is not None:
                if req_omitted:
                    if fields is not None:
                        fields["request_body_omitted"] = f"exceeds max_body_bytes ({self.max_body_bytes})"
                    summary = f"{summary} request_body=<omitted: exceeds {self.max_body_bytes}B>"
                else:
                    raw_payload = req_bytes_peek

        extra_pairs: Optional[dict[str, Any]] = None
        if resp_raw_headers:
            selected_resp_headers = self._select_response_headers(resp_raw_headers)
            if selected_resp_headers:
                extra_pairs = {"response_headers": selected_resp_headers}

        extra_payloads: Optional[dict[str, bytes]] = None
        max_bytes_map: Optional[dict[str, int]] = None
        if self.log_response_body:
            if resp_content_encoding is not None:
                if fields is not None:
                    fields["response_body_omitted"] = f"content-encoding: {resp_content_encoding}"
                summary = f"{summary} response_body=<omitted: {resp_content_encoding}>"
            elif resp_body_buf is not None:
                if resp_omitted:
                    if fields is not None:
                        fields["response_body_omitted"] = (
                            f"exceeds max_response_body_bytes ({self.max_response_body_bytes})"
                        )
                    summary = f"{summary} response_body=<omitted: exceeds {self.max_response_body_bytes}B>"
                elif resp_bytes_peek:
                    extra_payloads = {"response_body": resp_bytes_peek}
                    if self.max_response_body_bytes != self.max_body_bytes:
                        max_bytes_map = (
                            {"response_body": self.max_response_body_bytes}
                            if is_split
                            else {
                                "request_body": self.max_body_bytes,
                                "response_body": self.max_response_body_bytes,
                            }
                        )

        if multipart_tap is not None:
            mp_bytes, mp_tag = multipart_tap.finish_json_bytes()
            if mp_bytes is not None:
                if extra_payloads is None:
                    extra_payloads = {}
                extra_payloads["multipart"] = mp_bytes
                if max_bytes_map is None:
                    max_bytes_map = {}
                max_bytes_map["multipart"] = max(
                    MAX_MULTIPART_SUMMARY_JSON_BYTES, self.max_body_bytes
                )
                if mp_tag:
                    summary = f"{summary} {mp_tag}"

        if client is not None:
            req_pairs = (
                None
                if (is_split or not self._wants_req_headers)
                else self._select_headers(raw_headers)
            )
            if (
                req_pairs is None
                and raw_payload is None
                and extra_pairs is None
                and extra_payloads is None
                and max_bytes_map is None
                and exc_text is None
            ):
                if fields is None:
                    client.emit_event(
                        levelno,
                        levelname,
                        self.logger_name,
                        summary,
                        trace_id=trace_id,
                        include_fields_in_text=False,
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
                    )
                return
            if self._redactor is not None:
                client.emit_event(
                    levelno,
                    levelname,
                    self.logger_name,
                    summary,
                    trace_id=trace_id,
                    fields=fields,
                    include_fields_in_text=False,
                    raw_pairs=req_pairs,
                    raw_pairs_key="request_headers",
                    raw_payload=raw_payload,
                    raw_payload_key="request_body",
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
                    raw_pairs=req_pairs,
                    raw_pairs_key="request_headers",
                    raw_payload=raw_payload,
                    raw_payload_key="request_body",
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
