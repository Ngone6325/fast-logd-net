"""Shared TypedDict keyword-argument schemas for IDE autocomplete and static type checkers."""

from __future__ import annotations

from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence, TypedDict, Union

import fast_logd


class OutboundAuditKwargs(TypedDict, total=False):
    """Typed keyword arguments accepted by `OutboundAuditConfig` and all outbound client wrappers."""

    client: Optional[fast_logd.LogClient]
    logger_name: str
    trace_id_var: Optional[ContextVar[str]]
    propagate_trace_header: Optional[str]
    generate_trace_id_if_missing: bool
    log_request_headers: Union[bool, Iterable[str]]
    log_response_headers: Union[bool, Iterable[str]]
    log_request_body: bool
    log_response_body: bool
    log_body_content_types: Sequence[str]
    max_body_bytes: int
    max_response_body_bytes: Optional[int]
    redact_sensitive: bool
    redact_keys: Sequence[str]
    redact_mask: str
    slow_request_ms: Optional[float]
    warn_on_4xx: bool
    exclude_hosts: Iterable[str]
    exclude_url_prefixes: Iterable[str]
    clean_traceback: bool
    w3c_trace_context: bool
    generate_w3c_trace: bool
    sample_rate: float
    always_log_errors: bool
    always_log_slow: bool
    respect_trace_sampled: bool
    audit_graphql: bool
    audit_jsonrpc: bool


class GRPCAuditKwargs(TypedDict, total=False):
    """Typed keyword arguments accepted by `GRPCAuditConfig` and gRPC interceptors."""

    client: Optional[fast_logd.LogClient]
    logger_name: str
    trace_id_var: Optional[ContextVar[str]]
    trace_id_headers: Sequence[str]
    propagate_trace_header: Optional[str]
    generate_trace_id_if_missing: bool
    log_metadata: Union[bool, Iterable[str]]
    log_response_metadata: Union[bool, Iterable[str]]
    log_payload: bool
    log_response_payload: bool
    max_payload_bytes: int
    max_response_payload_bytes: Optional[int]
    redact_sensitive: bool
    redact_keys: Sequence[str]
    redact_mask: str
    slow_request_ms: Optional[float]
    warn_on_client_error: bool
    exclude_methods: Iterable[str]
    exclude_prefixes: Iterable[str]
    clean_traceback: bool
    w3c_trace_context: bool
    generate_w3c_trace: bool
    sample_rate: float
    always_log_errors: bool
    always_log_slow: bool
    respect_trace_sampled: bool


class InboundAppKwargs(TypedDict, total=False):
    """Typed keyword arguments accepted by `instrument_fastapi()` and `instrument_starlette()`."""

    # Optional fast-logd auto-configuration parameters
    configure_logging: Optional[bool]
    addr: Optional[str]
    auto_spawn: bool
    daemon_allowed_dirs: Optional[Sequence[Union[str, Path]]]
    daemon_parent_pid: Optional[int]
    console: Union[bool, str]
    file: Optional[Union[str, Path]]
    error_file: Optional[Union[str, Path]]
    level: Union[str, int]
    colorize: bool
    format: Optional[str]
    serialize: bool
    rotation: Any
    retention: Any
    compression: str
    backup_naming: str
    filters: Optional[Sequence[str]]
    flush_timeout_ms: int
    auto_close_on_shutdown: bool
    # ASGIAccessLogMiddleware parameters
    client: Optional[fast_logd.LogClient]
    logger_name: str
    trace_id_var: Optional[ContextVar[str]]
    trace_id_headers: Sequence[str]
    response_trace_header: Optional[str]
    log_request_headers: Union[bool, Iterable[str]]
    log_response_headers: Union[bool, Iterable[str]]
    log_request_body: bool
    log_response_body: bool
    split_request_response: bool
    log_body_content_types: Sequence[str]
    max_body_bytes: int
    max_response_body_bytes: Optional[int]
    redact_sensitive: bool
    redact_keys: Sequence[str]
    redact_mask: str
    slow_request_ms: Optional[float]
    warn_on_4xx: bool
    exclude_prefixes: Iterable[str]
    exclude_methods: Iterable[str]
    trust_proxy_headers: bool
    clean_traceback: bool
    w3c_trace_context: bool
    generate_w3c_trace: bool
    sample_rate: float
    always_log_errors: bool
    always_log_slow: bool
    respect_trace_sampled: bool
    log_sse: bool
    log_websocket: bool
    audit_graphql: bool
    audit_jsonrpc: bool
    semantic_paths: Iterable[str]
    log_multipart_summary: bool
    log_multipart_values: bool
