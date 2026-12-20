"""Shared outbound HTTP client audit configuration and off-GIL event emitter."""

from __future__ import annotations

import logging
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, Iterable, Optional, Sequence, Union
from urllib.parse import urlsplit

if TYPE_CHECKING:
    import sys
    from typing import overload

    if sys.version_info >= (3, 12):
        from typing import Unpack
    else:
        from typing_extensions import Unpack

    from .._types import OutboundAuditKwargs

import fast_logd

from .._common import (
    DEFAULT_BODY_CONTENT_TYPES,
    DEFAULT_OUTBOUND_TRACE_HEADER,
    DEFAULT_REDACT_KEYS,
    content_type_matches,
    make_redactor,
    normalize_header_selector,
    redact_url_fast,
    select_raw_headers,
)
from .._semantic import apply_semantic_audit
from .._trace import (
    TRACE_CONTEXT,
    TraceContext,
    attach_trace_fields,
    normalize_sample_rate,
    resolve_outbound_w3c_headers,
    should_emit_audit,
)


class OutboundAuditConfig:
    """Reusable configuration and off-GIL emitter for outbound HTTP client auditing."""

    def __init__(
        self,
        *,
        client: Optional[fast_logd.LogClient] = None,
        logger_name: str = "http.client",
        trace_id_var: Optional[ContextVar[str]] = None,
        propagate_trace_header: Optional[str] = DEFAULT_OUTBOUND_TRACE_HEADER,
        generate_trace_id_if_missing: bool = False,
        log_request_headers: Union[bool, Iterable[str]] = False,
        log_response_headers: Union[bool, Iterable[str]] = False,
        log_request_body: bool = False,
        log_response_body: bool = False,
        log_body_content_types: Sequence[str] = DEFAULT_BODY_CONTENT_TYPES,
        max_body_bytes: int = 4096,
        max_response_body_bytes: Optional[int] = None,
        redact_sensitive: bool = True,
        redact_keys: Sequence[str] = DEFAULT_REDACT_KEYS,
        redact_mask: str = "******",
        slow_request_ms: Optional[float] = None,
        warn_on_4xx: bool = True,
        exclude_hosts: Iterable[str] = (),
        exclude_url_prefixes: Iterable[str] = (),
        clean_traceback: bool = True,
        w3c_trace_context: bool = True,
        generate_w3c_trace: bool = False,
        sample_rate: float = 1.0,
        always_log_errors: bool = True,
        always_log_slow: bool = True,
        respect_trace_sampled: bool = False,
        audit_graphql: bool = False,
        audit_jsonrpc: bool = False,
    ) -> None:
        self._explicit_client = client
        self.logger_name = logger_name
        self.trace_id_var: ContextVar[str] = (
            trace_id_var if trace_id_var is not None else fast_logd.TRACE_ID
        )
        self.propagate_trace_header: Optional[str] = (
            propagate_trace_header.strip() if propagate_trace_header else None
        )
        self.propagate_trace_header_lower: Optional[str] = (
            self.propagate_trace_header.lower() if self.propagate_trace_header else None
        )
        self.generate_trace_id_if_missing = generate_trace_id_if_missing

        self._log_all_req_headers, self._req_header_whitelist = normalize_header_selector(
            log_request_headers
        )
        self._log_all_resp_headers, self._resp_header_whitelist = normalize_header_selector(
            log_response_headers
        )
        self.log_request_body = log_request_body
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
        self._exclude_hosts: frozenset[str] = frozenset(
            h.strip().lower() for h in exclude_hosts if h and h.strip()
        )
        self._exclude_url_prefixes: tuple[str, ...] = tuple(
            p.strip() for p in exclude_url_prefixes if p and p.strip()
        )
        self.clean_traceback = clean_traceback
        self.w3c_trace_context = w3c_trace_context
        self.generate_w3c_trace = generate_w3c_trace
        self.sample_rate = normalize_sample_rate(sample_rate)
        self.always_log_errors = always_log_errors
        self.always_log_slow = always_log_slow
        self.respect_trace_sampled = respect_trace_sampled
        self.audit_graphql = audit_graphql
        self.audit_jsonrpc = audit_jsonrpc

    if TYPE_CHECKING:

        @overload
        @classmethod
        def coerce(cls, config: "OutboundAuditConfig") -> "OutboundAuditConfig": ...

        @overload
        @classmethod
        def coerce(
            cls,
            config: None = None,
            **kwargs: Unpack[OutboundAuditKwargs],
        ) -> "OutboundAuditConfig": ...

    @classmethod
    def coerce(
        cls,
        config: Optional["OutboundAuditConfig"] = None,
        **kwargs: Any,
    ) -> "OutboundAuditConfig":
        if config is not None:
            if kwargs:
                raise TypeError("Pass either `config` or keyword arguments, not both")
            return config
        return cls(**kwargs)

    @property
    def wants_request_headers(self) -> bool:
        return self._log_all_req_headers or bool(self._req_header_whitelist)

    @property
    def wants_response_headers(self) -> bool:
        return self._log_all_resp_headers or bool(self._resp_header_whitelist)

    def should_skip(self, url: str, host: Optional[str] = None) -> bool:
        if self._exclude_url_prefixes and url.startswith(self._exclude_url_prefixes):
            return True
        if self._exclude_hosts:
            resolved_host = host
            if resolved_host is None:
                parsed = urlsplit(url)
                resolved_host = parsed.hostname or ""
                netloc = parsed.netloc.lower()
            else:
                netloc = resolved_host.lower()
            host_lower = resolved_host.lower()
            if host_lower in self._exclude_hosts or netloc in self._exclude_hosts:
                return True
            if ":" in host_lower and host_lower.split(":", 1)[0] in self._exclude_hosts:
                return True
        return False

    def matches_body_content_type(self, content_type_raw: Union[bytes, str]) -> bool:
        return content_type_matches(content_type_raw, self._body_content_types_bytes)

    def select_request_headers(
        self, raw_headers: Sequence[tuple[bytes, bytes]]
    ) -> Optional[list[tuple[bytes, bytes]]]:
        return select_raw_headers(
            raw_headers, self._log_all_req_headers, self._req_header_whitelist
        )

    def select_response_headers(
        self, raw_headers: Sequence[tuple[bytes, bytes]]
    ) -> Optional[list[tuple[bytes, bytes]]]:
        return select_raw_headers(
            raw_headers, self._log_all_resp_headers, self._resp_header_whitelist
        )

    def resolve_trace_id(self) -> str:
        tid = self.trace_id_var.get()
        if not tid and self.generate_trace_id_if_missing:
            tid = fast_logd.next_trace_id()
        return tid

    def outbound_w3c_headers(
        self,
        trace_id: str,
        *,
        has_traceparent: bool = False,
        has_tracestate: bool = False,
    ) -> tuple[str, list[tuple[str, str]]]:
        """Return `(effective_trace_id, w3c_headers_to_inject)` for an outbound call."""
        ctx, extra = resolve_outbound_w3c_headers(
            w3c_enabled=self.w3c_trace_context,
            generate_w3c=self.generate_w3c_trace,
            sample_rate=self.sample_rate,
            has_traceparent=has_traceparent,
            has_tracestate=has_tracestate,
        )
        if not trace_id and ctx is not None:
            trace_id = ctx.trace_id
        return (trace_id, extra)

    def emit(
        self,
        *,
        library: str,
        method: str,
        url: str,
        status_code: Optional[int],
        duration_ms: float,
        trace_id: str,
        host: Optional[str] = None,
        path: Optional[str] = None,
        request_headers: Optional[Sequence[tuple[bytes, bytes]]] = None,
        response_headers: Optional[Sequence[tuple[bytes, bytes]]] = None,
        request_body: Optional[bytes] = None,
        request_body_omitted: Optional[str] = None,
        response_body: Optional[bytes] = None,
        response_body_omitted: Optional[str] = None,
        exc: Optional[BaseException] = None,
    ) -> None:
        is_slow = self.slow_request_ms is not None and duration_ms >= self.slow_request_ms
        sem_fields: dict[str, Any] = {}
        sem_level: Optional[str] = None
        sem_tags: list[str] = []
        if self.audit_graphql or self.audit_jsonrpc:
            sem_level, sem_tags = apply_semantic_audit(
                sem_fields,
                req_body=request_body,
                resp_body=response_body,
                audit_graphql=self.audit_graphql,
                audit_jsonrpc=self.audit_jsonrpc,
                redact_keys=self._redact_keys_list,
                redact_mask=self.redact_mask,
                redactor=self._redactor,
            )
        is_error = exc is not None or (status_code is not None and status_code >= 400) or sem_level is not None
        trace_ctx: Optional[TraceContext] = TRACE_CONTEXT.get() if self.w3c_trace_context else None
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
        if exc is not None or (status_code is not None and status_code >= 500) or sem_level == "ERROR":
            levelno, levelname = 40, "ERROR"
        elif is_slow or sem_level == "WARNING" or (self.warn_on_4xx and status_code is not None and status_code >= 400):
            levelno, levelname = 30, "WARNING"
        else:
            levelno, levelname = 20, "INFO"

        method_upper = method.upper()
        redacted_url = redact_url_fast(url, self._redact_keys_list, self.redact_mask, self._redactor)

        if host is None or path is None:
            parsed = urlsplit(redacted_url)
            if host is None:
                host = parsed.netloc or parsed.hostname or ""
            if path is None:
                path = parsed.path or "/"

        status_label = str(status_code) if status_code is not None else f"ERR({type(exc).__name__})"
        slow_suffix = " [SLOW]" if is_slow else ""
        sem_suffix = (" " + " ".join(sem_tags)) if sem_tags else ""
        summary = f"{library} {method_upper} {redacted_url} {status_label} {duration_ms:.2f}ms{slow_suffix}{sem_suffix}"

        fields: dict[str, Any] = {
            "direction": "outbound",
            "library": library,
            "method": method_upper,
            "url": redacted_url,
            "host": host,
            "path": path,
            "status": status_code if status_code is not None else 0,
            "duration_ms": round(duration_ms, 3),
        }
        if is_slow:
            fields["slow"] = True
        if exc is not None:
            fields["error_type"] = type(exc).__name__
        if sem_fields:
            fields.update(sem_fields)
        attach_trace_fields(fields, trace_id, trace_ctx)

        if request_body_omitted:
            fields["request_body_omitted"] = request_body_omitted
            summary = f"{summary} request_body=<omitted: {request_body_omitted}>"
        if response_body_omitted:
            fields["response_body_omitted"] = response_body_omitted
            summary = f"{summary} response_body=<omitted: {response_body_omitted}>"

        extra_pairs: dict[str, Any] = {}
        if request_headers:
            selected_req = self.select_request_headers(request_headers)
            if selected_req:
                extra_pairs["request_headers"] = selected_req
        if response_headers:
            selected_resp = self.select_response_headers(response_headers)
            if selected_resp:
                extra_pairs["response_headers"] = selected_resp

        extra_payloads: dict[str, bytes] = {}
        max_bytes_map: dict[str, int] = {}
        if request_body:
            extra_payloads["request_body"] = request_body
            max_bytes_map["request_body"] = self.max_body_bytes
        if response_body:
            extra_payloads["response_body"] = response_body
            max_bytes_map["response_body"] = self.max_response_body_bytes

        exc_text = (
            fast_logd.format_exc_info(exc, clean_traceback=self.clean_traceback)
            if exc is not None
            else None
        )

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
                    extra_pairs=extra_pairs if extra_pairs else None,
                    extra_payloads=extra_payloads if extra_payloads else None,
                    max_payload_bytes=self.max_body_bytes,
                    max_payload_bytes_map=max_bytes_map if max_bytes_map else None,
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
                    extra_pairs=extra_pairs if extra_pairs else None,
                    extra_payloads=extra_payloads if extra_payloads else None,
                    max_payload_bytes=self.max_body_bytes,
                    max_payload_bytes_map=max_bytes_map if max_bytes_map else None,
                    redact_keys=self._redact_keys_list,
                    redact_mask=self.redact_mask,
                    exc_text=exc_text,
                )
            return

        fallback_logger = logging.getLogger(self.logger_name)
        msg = f"{summary}\n{exc_text}" if exc_text else summary
        fallback_logger.log(levelno, "%s", msg)
