"""PEP 3333 WSGI access & bidirectional audit middleware (Flask / Django WSGI / Falcon / Bottle)."""

from __future__ import annotations

import atexit
import time
from contextvars import ContextVar, Token
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional, Sequence, Union

import fast_logd

from .._common import (
    BODYLESS_METHODS,
    DEFAULT_BODY_CONTENT_TYPES,
    DEFAULT_REDACT_KEYS,
    DEFAULT_TRACE_ID_HEADERS,
    BoundedBodyBuffer,
)
from .._multipart import MultipartSummaryTap, extract_multipart_boundary
from ._inbound import InboundAuditConfig, maybe_configure_fast_logd

WSGIEnviron = dict[str, Any]
StartResponse = Callable[..., Any]
WSGIApp = Callable[[WSGIEnviron, StartResponse], Iterable[bytes]]
RouteGetter = Callable[[WSGIEnviron], Optional[str]]


def _extract_environ_headers(environ: WSGIEnviron) -> list[tuple[bytes, bytes]]:
    out: list[tuple[bytes, bytes]] = []
    for k, v in environ.items():
        if v is None:
            continue
        if k.startswith("HTTP_"):
            name = k[5:].replace("_", "-").lower().encode("latin-1")
            out.append((name, str(v).encode("latin-1", errors="replace")))
        elif k == "CONTENT_TYPE" and v:
            out.append((b"content-type", str(v).encode("latin-1", errors="replace")))
        elif k == "CONTENT_LENGTH" and v:
            out.append((b"content-length", str(v).encode("latin-1", errors="replace")))
    return out


class _WSGIBodyTap:
    """Pass-through `wsgi.input` tap feeding a bounded buffer without double reading."""

    __slots__ = ("_stream", "_buf", "_content_length", "_on_complete", "_bytes_read", "_done")

    def __init__(
        self,
        stream: Any,
        buf: BoundedBodyBuffer,
        *,
        content_length: Optional[int] = None,
        on_complete: Optional[Callable[[], None]] = None,
    ) -> None:
        self._stream = stream
        self._buf = buf
        self._content_length = content_length
        self._on_complete = on_complete
        self._bytes_read = 0
        self._done = False

    def _finish_notify(self) -> None:
        if not self._done:
            self._done = True
            if self._on_complete is not None:
                self._on_complete()

    def _record(self, chunk: bytes) -> None:
        if chunk:
            self._buf.append(chunk)
            if self._on_complete is not None:
                self._bytes_read += len(chunk)
                if self._content_length is not None and self._bytes_read >= self._content_length:
                    self._finish_notify()
        elif self._on_complete is not None:
            self._finish_notify()

    def read(self, size: int = -1) -> bytes:
        chunk = self._stream.read() if size is None or size < 0 else self._stream.read(size)
        self._record(chunk)
        return chunk

    def read1(self, size: int = -1) -> bytes:
        fn = getattr(self._stream, "read1", self._stream.read)
        chunk = fn() if size is None or size < 0 else fn(size)
        self._record(chunk)
        return chunk

    def readinto(self, b: Any) -> int:
        n = self._stream.readinto(b)
        if n:
            self._record(bytes(memoryview(b)[:n]))
        else:
            self._record(b"")
        return n

    def readline(self, size: int = -1) -> bytes:
        chunk = self._stream.readline() if size is None or size < 0 else self._stream.readline(size)
        self._record(chunk)
        return chunk

    def readlines(self, hint: int = -1) -> list[bytes]:
        lines = self._stream.readlines() if hint is None or hint < 0 else self._stream.readlines(hint)
        for line in lines:
            if line:
                self._record(line)
        if hint is None or hint < 0:
            self._finish_notify()
        return lines

    def __iter__(self) -> Iterator[bytes]:
        return self

    def __next__(self) -> bytes:
        chunk = self._stream.readline()
        if not chunk:
            self._finish_notify()
            raise StopIteration
        self._record(chunk)
        return chunk

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


class _WSGIResponseWrapper:
    """PEP 3333 response iterable wrapper guaranteeing `close()` propagation and single emission."""

    def __init__(
        self,
        app_iter: Iterable[bytes],
        resp_body_buf_getter: Callable[[], Optional[BoundedBodyBuffer]],
        on_finish: Callable[[Optional[str]], None],
        clean_traceback: bool,
    ) -> None:
        self._app_iter = app_iter
        self._iter = iter(app_iter)
        self._get_buf = resp_body_buf_getter
        self._on_finish = on_finish
        self._clean_traceback = clean_traceback
        self._finished = False

    def _finish_once(self, exc_text: Optional[str] = None) -> None:
        if self._finished:
            return
        self._finished = True
        self._on_finish(exc_text)

    def __iter__(self) -> "_WSGIResponseWrapper":
        return self

    def __next__(self) -> bytes:
        try:
            chunk = next(self._iter)
        except StopIteration:
            self.close()
            raise
        except BaseException as exc:
            exc_text = fast_logd.format_exc_info(exc, clean_traceback=self._clean_traceback)
            self._finish_once(exc_text)
            raise
        if chunk:
            buf = self._get_buf()
            if buf is not None:
                buf.append(chunk)
        return chunk

    def close(self) -> None:
        try:
            inner_close = getattr(self._app_iter, "close", None)
            if callable(inner_close):
                inner_close()
        finally:
            self._finish_once(None)


class WSGIAccessLogMiddleware:
    """Pure PEP 3333 WSGI access & bidirectional audit middleware powered by `fast-logd`.

    Works out of the box with Flask, Django (WSGI), Falcon, Bottle, Gunicorn (sync/gthread),
    Waitress, and uWSGI.
    """

    def __init__(
        self,
        app: WSGIApp,
        *,
        client: Optional[fast_logd.LogClient] = None,
        logger_name: str = "wsgi.access",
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
        audit_graphql: bool = False,
        audit_jsonrpc: bool = False,
        semantic_paths: Iterable[str] = (),
        log_multipart_summary: bool = False,
        log_multipart_values: bool = False,
        route_getter: Optional[RouteGetter] = None,
    ) -> None:
        self.app = app
        self._cfg = InboundAuditConfig(
            client=client,
            logger_name=logger_name,
            trace_id_var=trace_id_var,
            trace_id_headers=trace_id_headers,
            response_trace_header=response_trace_header,
            log_request_headers=log_request_headers,
            log_response_headers=log_response_headers,
            log_request_body=log_request_body,
            log_response_body=log_response_body,
            split_request_response=split_request_response,
            log_body_content_types=log_body_content_types,
            max_body_bytes=max_body_bytes,
            max_response_body_bytes=max_response_body_bytes,
            redact_sensitive=redact_sensitive,
            redact_keys=redact_keys,
            redact_mask=redact_mask,
            slow_request_ms=slow_request_ms,
            warn_on_4xx=warn_on_4xx,
            exclude_paths=exclude_paths,
            exclude_prefixes=exclude_prefixes,
            exclude_methods=exclude_methods,
            trust_proxy_headers=trust_proxy_headers,
            clean_traceback=clean_traceback,
            w3c_trace_context=w3c_trace_context,
            generate_w3c_trace=generate_w3c_trace,
            sample_rate=sample_rate,
            always_log_errors=always_log_errors,
            always_log_slow=always_log_slow,
            respect_trace_sampled=respect_trace_sampled,
            audit_graphql=audit_graphql,
            audit_jsonrpc=audit_jsonrpc,
            semantic_paths=semantic_paths,
            log_multipart_summary=log_multipart_summary,
            log_multipart_values=log_multipart_values,
        )
        self._route_getter = route_getter

    def __call__(self, environ: WSGIEnviron, start_response: StartResponse) -> Iterable[bytes]:
        cfg = self._cfg
        script_name = str(environ.get("SCRIPT_NAME") or "")
        path_info = str(environ.get("PATH_INFO") or "")
        path = f"{script_name}{path_info}" if script_name else path_info
        method = str(environ.get("REQUEST_METHOD") or "GET").upper()
        if cfg.is_excluded(path, method):
            return self.app(environ, start_response)

        raw_headers = _extract_environ_headers(environ)
        remote_addr = str(environ.get("REMOTE_ADDR") or "unknown")
        try:
            remote_port = int(environ.get("REMOTE_PORT") or 0)
        except (TypeError, ValueError):
            remote_port = 0

        trace_id, client_ip, client_port, content_type_raw, trace_ctx = (
            cfg.resolve_request_meta_with_trace(
                raw_headers, default_ip=remote_addr, default_port=remote_port
            )
        )
        tokens = cfg.bind_trace(trace_id, trace_ctx)
        query_raw = str(environ.get("QUERY_STRING") or "")

        req_body_buf: Optional[BoundedBodyBuffer] = None
        multipart_tap: Optional[MultipartSummaryTap] = None
        orig_input = environ.get("wsgi.input")
        req_emitted = False

        def _emit_req_once() -> None:
            nonlocal req_emitted
            if not cfg.split_request_response or req_emitted:
                return
            req_emitted = True
            cfg.emit_request(
                method=method,
                path=path,
                query_str_raw=query_raw,
                client_ip=client_ip,
                client_port=client_port,
                trace_id=trace_id,
                raw_headers=raw_headers if cfg.wants_headers else None,
                req_body_buf=req_body_buf,
                trace_ctx=trace_ctx,
            )

        content_length_int: Optional[int] = None
        cl_raw = environ.get("CONTENT_LENGTH")
        if cl_raw not in (None, ""):
            try:
                parsed_cl = int(cl_raw)
                if parsed_cl >= 0:
                    content_length_int = parsed_cl
            except (TypeError, ValueError):
                content_length_int = None

        if orig_input is not None and method not in BODYLESS_METHODS:
            if cfg.log_multipart_summary:
                boundary = extract_multipart_boundary(content_type_raw)
                if boundary is not None:
                    multipart_tap = MultipartSummaryTap(
                        boundary, include_values=cfg.log_multipart_values
                    )
            if (
                cfg.log_request_body
                and content_length_int != 0
                and cfg.should_tap_content_type(content_type_raw)
            ):
                req_body_buf = BoundedBodyBuffer(cfg.max_body_bytes, cfg.redact_sensitive)
            if multipart_tap is not None or req_body_buf is not None:
                environ = dict(environ)
                active_tap: Any = multipart_tap if (multipart_tap is not None and req_body_buf is None) else req_body_buf
                if multipart_tap is not None and req_body_buf is not None:
                    class _TeeTap:
                        __slots__ = ("_a", "_b")
                        def __init__(self, a: Any, b: Any) -> None:
                            self._a = a
                            self._b = b
                        def append(self, chunk: bytes) -> None:
                            self._a.append(chunk)
                            self._b.append(chunk)
                    active_tap = _TeeTap(req_body_buf, multipart_tap)
                environ["wsgi.input"] = _WSGIBodyTap(
                    orig_input,
                    active_tap,
                    content_length=content_length_int,
                    on_complete=_emit_req_once if (cfg.split_request_response and req_body_buf is not None) else None,
                )

        if req_body_buf is None and cfg.split_request_response:
            _emit_req_once()

        status_code = 500
        resp_raw_headers: Optional[list[tuple[bytes, bytes]]] = None
        resp_body_buf: Optional[BoundedBodyBuffer] = None
        start = time.perf_counter()

        def _wrapped_start_response(
            status: str,
            response_headers: list[tuple[str, str]],
            exc_info: Any = None,
        ) -> Any:
            nonlocal status_code, resp_raw_headers, resp_body_buf
            try:
                status_code = int(status.split(" ", 1)[0])
            except (ValueError, IndexError):
                status_code = 500

            headers_out = list(response_headers)
            hdr_name = cfg.response_trace_header
            hdr_lower = cfg.response_trace_header_lower
            if hdr_name and hdr_lower:
                if not any(hk.lower() == hdr_lower for hk, _ in headers_out):
                    headers_out.append((hdr_name, trace_id))
            if cfg.w3c_trace_context and trace_ctx is not None:
                if not any(hk.lower() == "traceparent" for hk, _ in headers_out):
                    headers_out.append(("traceparent", trace_ctx.to_traceparent()))

            if cfg.wants_response_headers:
                resp_raw_headers = [
                    (
                        hk.encode("latin-1", errors="replace"),
                        hv.encode("latin-1", errors="replace"),
                    )
                    for hk, hv in headers_out
                ]
            if cfg.log_response_body:
                resp_ct = ""
                for hk, hv in headers_out:
                    if hk.lower() == "content-type":
                        resp_ct = hv
                        break
                if cfg.should_tap_content_type(resp_ct):
                    resp_body_buf = BoundedBodyBuffer(
                        cfg.max_response_body_bytes, cfg.redact_sensitive
                    )
                else:
                    resp_body_buf = None

            if exc_info is not None:
                return start_response(status, headers_out, exc_info)
            return start_response(status, headers_out)

        def _emit_once(exc_text: Optional[str]) -> None:
            nonlocal status_code
            try:
                if exc_text is not None:
                    status_code = 500
                duration_ms = (time.perf_counter() - start) * 1000.0
                route_path = (
                    self._route_getter(environ)
                    if self._route_getter is not None
                    else environ.get("fast_logd.route")
                )
                if cfg.split_request_response:
                    _emit_req_once()
                cfg.emit(
                    method=method,
                    path=path,
                    query_str_raw=query_raw,
                    route_path=route_path if isinstance(route_path, str) else None,
                    client_ip=client_ip,
                    client_port=client_port,
                    status_code=status_code,
                    duration_ms=duration_ms,
                    trace_id=trace_id,
                    raw_headers=raw_headers if cfg.wants_headers else None,
                    resp_raw_headers=resp_raw_headers,
                    req_body_buf=req_body_buf,
                    resp_body_buf=resp_body_buf,
                    exc_text=exc_text,
                    trace_ctx=trace_ctx,
                    multipart_tap=multipart_tap,
                )
            finally:
                cfg.reset_trace(tokens)

        try:
            app_iter = self.app(environ, _wrapped_start_response)
        except BaseException as exc:
            exc_text = fast_logd.format_exc_info(exc, clean_traceback=cfg.clean_traceback)
            _emit_once(exc_text)
            raise

        return _WSGIResponseWrapper(
            app_iter,
            lambda: resp_body_buf,
            _emit_once,
            cfg.clean_traceback,
        )


def _register_atexit_close(client: Optional[fast_logd.LogClient], flush_timeout_ms: int) -> None:
    def _close() -> None:
        if client is not None:
            client.close(flush_timeout_ms)
        else:
            fast_logd.close(flush_timeout_ms)

    atexit.register(_close)


def instrument_wsgi(
    app: WSGIApp,
    *,
    configure_logging: Optional[bool] = None,
    addr: Optional[str] = None,
    auto_spawn: bool = False,
    daemon_allowed_dirs: Optional[Sequence[Union[str, Path]]] = None,
    daemon_parent_pid: Optional[int] = None,
    console: Union[bool, str] = True,
    file: Optional[Union[str, Path]] = None,
    error_file: Optional[Union[str, Path]] = None,
    level: Union[str, int] = "INFO",
    colorize: bool = True,
    format: Optional[str] = None,
    serialize: bool = False,
    rotation: Any = None,
    retention: Any = "7 days",
    compression: str = "",
    backup_naming: str = "date",
    filters: Optional[Sequence[str]] = ("werkzeug",),
    flush_timeout_ms: int = 2000,
    auto_close_on_shutdown: bool = True,
    client: Optional[fast_logd.LogClient] = None,
    logger_name: str = "wsgi.access",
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
    exclude_paths: Iterable[str] = ("/health", "/metrics"),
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
    audit_graphql: bool = False,
    audit_jsonrpc: bool = False,
    semantic_paths: Iterable[str] = (),
    log_multipart_summary: bool = False,
    log_multipart_values: bool = False,
    route_getter: Optional[RouteGetter] = None,
) -> WSGIAccessLogMiddleware:
    """Wrap any PEP 3333 WSGI callable with `WSGIAccessLogMiddleware` and optional `fast-logd` setup.

    Returns the wrapped WSGI callable (e.g. `application = instrument_wsgi(application, ...)`).
    """
    maybe_configure_fast_logd(
        client=client,
        configure_logging=configure_logging,
        addr=addr,
        auto_spawn=auto_spawn,
        daemon_allowed_dirs=daemon_allowed_dirs,
        daemon_parent_pid=daemon_parent_pid,
        console=console,
        file=file,
        error_file=error_file,
        level=level,
        colorize=colorize,
        format=format,
        serialize=serialize,
        rotation=rotation,
        retention=retention,
        compression=compression,
        backup_naming=backup_naming,
        filters=filters,
        trace_id_var=trace_id_var,
        clean_traceback=clean_traceback,
    )
    if auto_close_on_shutdown:
        _register_atexit_close(client, flush_timeout_ms)

    return WSGIAccessLogMiddleware(
        app,
        client=client,
        logger_name=logger_name,
        trace_id_var=trace_id_var,
        trace_id_headers=trace_id_headers,
        response_trace_header=response_trace_header,
        log_request_headers=log_request_headers,
        log_response_headers=log_response_headers,
        log_request_body=log_request_body,
        log_response_body=log_response_body,
        split_request_response=split_request_response,
        log_body_content_types=log_body_content_types,
        max_body_bytes=max_body_bytes,
        max_response_body_bytes=max_response_body_bytes,
        redact_sensitive=redact_sensitive,
        redact_keys=redact_keys,
        redact_mask=redact_mask,
        slow_request_ms=slow_request_ms,
        warn_on_4xx=warn_on_4xx,
        exclude_paths=exclude_paths,
        exclude_prefixes=exclude_prefixes,
        exclude_methods=exclude_methods,
        trust_proxy_headers=trust_proxy_headers,
        clean_traceback=clean_traceback,
        w3c_trace_context=w3c_trace_context,
        generate_w3c_trace=generate_w3c_trace,
        sample_rate=sample_rate,
        always_log_errors=always_log_errors,
        always_log_slow=always_log_slow,
        respect_trace_sampled=respect_trace_sampled,
        audit_graphql=audit_graphql,
        audit_jsonrpc=audit_jsonrpc,
        semantic_paths=semantic_paths,
        log_multipart_summary=log_multipart_summary,
        log_multipart_values=log_multipart_values,
        route_getter=route_getter,
    )


def instrument_flask(
    app: Any,
    *,
    configure_logging: Optional[bool] = None,
    addr: Optional[str] = None,
    auto_spawn: bool = False,
    daemon_allowed_dirs: Optional[Sequence[Union[str, Path]]] = None,
    daemon_parent_pid: Optional[int] = None,
    console: Union[bool, str] = True,
    file: Optional[Union[str, Path]] = None,
    error_file: Optional[Union[str, Path]] = None,
    level: Union[str, int] = "INFO",
    colorize: bool = True,
    format: Optional[str] = None,
    serialize: bool = False,
    rotation: Any = None,
    retention: Any = "7 days",
    compression: str = "",
    backup_naming: str = "date",
    filters: Optional[Sequence[str]] = ("werkzeug",),
    flush_timeout_ms: int = 2000,
    auto_close_on_shutdown: bool = True,
    client: Optional[fast_logd.LogClient] = None,
    logger_name: str = "wsgi.access",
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
    exclude_paths: Iterable[str] = ("/health", "/metrics"),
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
    audit_graphql: bool = False,
    audit_jsonrpc: bool = False,
    semantic_paths: Iterable[str] = (),
    log_multipart_summary: bool = False,
    log_multipart_values: bool = False,
) -> fast_logd.LogClient:
    """One-line instrumentation for Flask applications with automatic `url_rule` route capture."""
    active_client = maybe_configure_fast_logd(
        client=client,
        configure_logging=configure_logging,
        addr=addr,
        auto_spawn=auto_spawn,
        daemon_allowed_dirs=daemon_allowed_dirs,
        daemon_parent_pid=daemon_parent_pid,
        console=console,
        file=file,
        error_file=error_file,
        level=level,
        colorize=colorize,
        format=format,
        serialize=serialize,
        rotation=rotation,
        retention=retention,
        compression=compression,
        backup_naming=backup_naming,
        filters=filters,
        trace_id_var=trace_id_var,
        clean_traceback=clean_traceback,
    )

    try:
        from flask import request as flask_request
    except ImportError:
        flask_request = None

    if flask_request is not None and hasattr(app, "before_request"):

        def _capture_flask_route() -> None:
            rule = getattr(flask_request, "url_rule", None)
            if rule is not None and getattr(rule, "rule", None):
                flask_request.environ["fast_logd.route"] = str(rule.rule)

        app.before_request(_capture_flask_route)

    app.wsgi_app = WSGIAccessLogMiddleware(
        app.wsgi_app,
        client=client,
        logger_name=logger_name,
        trace_id_var=trace_id_var,
        trace_id_headers=trace_id_headers,
        response_trace_header=response_trace_header,
        log_request_headers=log_request_headers,
        log_response_headers=log_response_headers,
        log_request_body=log_request_body,
        log_response_body=log_response_body,
        split_request_response=split_request_response,
        log_body_content_types=log_body_content_types,
        max_body_bytes=max_body_bytes,
        max_response_body_bytes=max_response_body_bytes,
        redact_sensitive=redact_sensitive,
        redact_keys=redact_keys,
        redact_mask=redact_mask,
        slow_request_ms=slow_request_ms,
        warn_on_4xx=warn_on_4xx,
        exclude_paths=exclude_paths,
        exclude_prefixes=exclude_prefixes,
        exclude_methods=exclude_methods,
        trust_proxy_headers=trust_proxy_headers,
        clean_traceback=clean_traceback,
        w3c_trace_context=w3c_trace_context,
        generate_w3c_trace=generate_w3c_trace,
        sample_rate=sample_rate,
        always_log_errors=always_log_errors,
        always_log_slow=always_log_slow,
        respect_trace_sampled=respect_trace_sampled,
        audit_graphql=audit_graphql,
        audit_jsonrpc=audit_jsonrpc,
        semantic_paths=semantic_paths,
        log_multipart_summary=log_multipart_summary,
        log_multipart_values=log_multipart_values,
    )

    if auto_close_on_shutdown:
        _register_atexit_close(client, flush_timeout_ms)

    return active_client
