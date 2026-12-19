"""Shared inbound audit configuration, event emitter, and `fast-logd` auto-setup helper."""

from __future__ import annotations

import logging
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence, Union

import fast_logd

from .._common import (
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


def maybe_configure_fast_logd(
    *,
    client: Optional[fast_logd.LogClient] = None,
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
    filters: Optional[Sequence[str]] = None,
    trace_id_var: Optional[ContextVar[str]] = None,
    clean_traceback: bool = True,
) -> fast_logd.LogClient:
    """Configure `fast-logd` if needed and return the active `LogClient`."""
    active_client = client
    should_configure = (
        configure_logging
        if configure_logging is not None
        else (active_client is None and fast_logd.get_client() is None)
    )

    if should_configure:
        configure_kwargs: dict[str, Any] = {
            "addr": addr,
            "console": console,
            "file": file,
            "error_file": error_file,
            "level": level,
            "colorize": colorize,
            "format": format,
            "serialize": serialize,
            "rotation": rotation,
            "retention": retention,
            "compression": compression,
            "backup_naming": backup_naming,
            "filters": filters,
            "trace_id_var": trace_id_var,
            "clean_traceback": clean_traceback,
        }
        if auto_spawn:
            configure_kwargs["auto_spawn"] = auto_spawn
        if daemon_allowed_dirs is not None:
            configure_kwargs["daemon_allowed_dirs"] = daemon_allowed_dirs
        if daemon_parent_pid is not None:
            configure_kwargs["daemon_parent_pid"] = daemon_parent_pid
        active_client = fast_logd.configure(**configure_kwargs)
    elif active_client is None:
        active_client = fast_logd.get_client()

    if active_client is None:
        raise RuntimeError("No active fast_logd client available")
    return active_client


class InboundAuditConfig:
    """Reusable configuration & off-GIL event emitter for non-ASGI inbound web adapters."""

    def __init__(
        self,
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
    ) -> None:
        self.explicit_client = client
        self.logger_name = logger_name
        self.trace_id_var: ContextVar[str] = (
            trace_id_var if trace_id_var is not None else fast_logd.TRACE_ID
        )
        self.trace_id_headers_bytes: tuple[bytes, ...] = tuple(
            h.strip().lower().encode("latin-1") for h in trace_id_headers if h and h.strip()
        )
        self.response_trace_header: Optional[str] = (
            response_trace_header.strip() if response_trace_header else None
        )
        self.response_trace_header_lower: Optional[str] = (
            self.response_trace_header.lower() if self.response_trace_header else None
        )
        self.response_trace_header_bytes: Optional[bytes] = (
            self.response_trace_header_lower.encode("latin-1")
            if self.response_trace_header_lower
            else None
        )

        self.log_all_headers, self.header_whitelist = normalize_header_selector(log_headers)
        self.log_all_resp_headers, self.resp_header_whitelist = normalize_header_selector(
            log_response_headers
        )
        self.log_body = log_body
        self.log_response_body = log_response_body
        self.body_content_types_bytes: tuple[bytes, ...] = tuple(
            ct.strip().lower().encode("latin-1") for ct in log_body_content_types if ct and ct.strip()
        )
        self.max_body_bytes = max(0, int(max_body_bytes))
        self.max_response_body_bytes = (
            max(0, int(max_response_body_bytes))
            if max_response_body_bytes is not None
            else self.max_body_bytes
        )
        self.redact_sensitive = redact_sensitive
        self.redact_keys_list: Optional[list[str]] = (
            [k.lower() for k in redact_keys if k] if redact_sensitive else None
        )
        self.redact_mask = redact_mask
        self.redactor = make_redactor(self.redact_keys_list, self.redact_mask)
        self.slow_request_ms = slow_request_ms
        self.warn_on_4xx = warn_on_4xx
        self.exclude_paths: frozenset[str] = frozenset(exclude_paths)
        self.exclude_prefixes: tuple[str, ...] = tuple(exclude_prefixes)
        self.trust_proxy_headers = trust_proxy_headers
        self.clean_traceback = clean_traceback

    @property
    def wants_headers(self) -> bool:
        return self.log_all_headers or bool(self.header_whitelist)

    @property
    def wants_response_headers(self) -> bool:
        return self.log_all_resp_headers or bool(self.resp_header_whitelist)

    def is_excluded(self, path: str) -> bool:
        return path in self.exclude_paths or bool(
            self.exclude_prefixes and path.startswith(self.exclude_prefixes)
        )

    def should_tap_content_type(self, content_type_raw: Union[bytes, str]) -> bool:
        return content_type_matches(content_type_raw, self.body_content_types_bytes)

    def resolve_request_meta(
        self,
        raw_headers: Sequence[tuple[bytes, bytes]],
        default_ip: str = "unknown",
        default_port: int = 0,
    ) -> tuple[str, str, int, bytes]:
        """Extract `(trace_id, client_ip, client_port, content_type_raw)` from raw headers."""
        incoming_tid: Optional[str] = None
        content_type_raw = b""
        forwarded_for = b""
        real_ip = b""

        for k, v in raw_headers:
            kl = k.lower()
            if incoming_tid is None and kl in self.trace_id_headers_bytes:
                decoded = v.decode("latin-1", errors="replace").strip()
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
        client_ip = default_ip or "unknown"
        client_port = int(default_port or 0)
        if self.trust_proxy_headers:
            if forwarded_for:
                first_hop = forwarded_for.split(b",", 1)[0].strip().decode("latin-1", errors="replace")
                if first_hop:
                    client_ip = first_hop
            elif real_ip:
                ip_str = real_ip.strip().decode("latin-1", errors="replace")
                if ip_str:
                    client_ip = ip_str
        return trace_id, client_ip, client_port, content_type_raw

    def emit(
        self,
        *,
        method: str,
        path: str,
        query_str_raw: str = "",
        route_path: Optional[str] = None,
        client_ip: str = "unknown",
        client_port: int = 0,
        status_code: int,
        duration_ms: float,
        trace_id: str,
        raw_headers: Optional[Sequence[tuple[bytes, bytes]]] = None,
        resp_raw_headers: Optional[Sequence[tuple[bytes, bytes]]] = None,
        req_body_buf: Optional[BoundedBodyBuffer] = None,
        req_body: Optional[bytes] = None,
        req_body_omitted: Optional[str] = None,
        resp_body_buf: Optional[BoundedBodyBuffer] = None,
        resp_body: Optional[bytes] = None,
        resp_body_omitted: Optional[str] = None,
        exc_text: Optional[str] = None,
    ) -> None:
        duration_ms = round(duration_ms, 3)
        is_slow = self.slow_request_ms is not None and duration_ms >= self.slow_request_ms
        if exc_text is not None or status_code >= 500:
            levelno, levelname = 40, "ERROR"
        elif is_slow or (self.warn_on_4xx and status_code >= 400):
            levelno, levelname = 30, "WARNING"
        else:
            levelno, levelname = 20, "INFO"

        query_str = (
            redact_query_fast(query_str_raw, self.redact_keys_list, self.redact_mask, self.redactor)
            if query_str_raw
            else ""
        )
        full_target = f"{path}?{query_str}" if query_str else path
        slow_suffix = " [SLOW]" if is_slow else ""
        summary = (
            f"{method} {full_target} {status_code} {duration_ms:.2f}ms "
            f"client={client_ip}{slow_suffix}"
        )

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

        raw_payload: Optional[bytes] = req_body
        if req_body_omitted:
            fields["body_omitted"] = req_body_omitted
            summary = f"{summary} body=<omitted: {req_body_omitted}>"
        elif req_body_buf is not None:
            buf_bytes, buf_omitted = req_body_buf.finish()
            if buf_omitted:
                fields["body_omitted"] = f"exceeds max_body_bytes ({self.max_body_bytes})"
                summary = f"{summary} body=<omitted: exceeds {self.max_body_bytes}B>"
            else:
                raw_payload = buf_bytes

        extra_pairs: Optional[dict[str, Any]] = None
        if resp_raw_headers:
            selected_resp_headers = select_raw_headers(
                resp_raw_headers, self.log_all_resp_headers, self.resp_header_whitelist
            )
            if selected_resp_headers:
                extra_pairs = {"response_headers": selected_resp_headers}

        extra_payloads: Optional[dict[str, bytes]] = None
        max_bytes_map: Optional[dict[str, int]] = None
        resolved_resp_bytes = resp_body
        if resp_body_omitted:
            fields["response_body_omitted"] = resp_body_omitted
            summary = f"{summary} response_body=<omitted: {resp_body_omitted}>"
        elif resp_body_buf is not None:
            buf_bytes, buf_omitted = resp_body_buf.finish()
            if buf_omitted:
                fields["response_body_omitted"] = (
                    f"exceeds max_response_body_bytes ({self.max_response_body_bytes})"
                )
                summary = f"{summary} response_body=<omitted: exceeds {self.max_response_body_bytes}B>"
            else:
                resolved_resp_bytes = buf_bytes

        if resolved_resp_bytes:
            extra_payloads = {"response_body": resolved_resp_bytes}
            if self.max_response_body_bytes != self.max_body_bytes:
                max_bytes_map = {
                    "body": self.max_body_bytes,
                    "response_body": self.max_response_body_bytes,
                }

        selected_req_headers = (
            select_raw_headers(raw_headers, self.log_all_headers, self.header_whitelist)
            if raw_headers
            else None
        )

        client = self.explicit_client or fast_logd.get_client()
        if client is not None:
            if self.redactor is not None:
                client.emit_event(
                    levelno,
                    levelname,
                    self.logger_name,
                    summary,
                    trace_id=trace_id,
                    fields=fields,
                    include_fields_in_text=False,
                    raw_pairs=selected_req_headers,
                    raw_pairs_key="headers",
                    raw_payload=raw_payload,
                    raw_payload_key="body",
                    max_payload_bytes=self.max_body_bytes,
                    extra_pairs=extra_pairs,
                    extra_payloads=extra_payloads,
                    max_payload_bytes_map=max_bytes_map,
                    redactor=self.redactor,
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
                    raw_pairs=selected_req_headers,
                    raw_pairs_key="headers",
                    raw_payload=raw_payload,
                    raw_payload_key="body",
                    max_payload_bytes=self.max_body_bytes,
                    extra_pairs=extra_pairs,
                    extra_payloads=extra_payloads,
                    max_payload_bytes_map=max_bytes_map,
                    redact_keys=self.redact_keys_list,
                    redact_mask=self.redact_mask,
                    exc_text=exc_text,
                )
            return

        fallback_logger = logging.getLogger(self.logger_name)
        msg = f"{summary}\n{exc_text}" if exc_text else summary
        fallback_logger.log(levelno, "%s", msg)
