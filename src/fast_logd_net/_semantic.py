"""Zero-dependency semantic audit extractors for GraphQL and JSON-RPC 2.0 / MCP."""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from ._common import redact_url_fast

_GQL_OP_RE = re.compile(
    r"\b(query|mutation|subscription)\b(?:\s+([_A-Za-z][_0-9A-Za-z]*))?",
    re.ASCII,
)
_GQL_COMMENT_RE = re.compile(r"#[^\r\n]*")

_MCP_METHOD_PREFIXES: tuple[str, ...] = (
    "tools/",
    "resources/",
    "prompts/",
    "notifications/",
    "sampling/",
    "roots/",
    "completion/",
    "logging/",
)
_MCP_EXACT_METHODS: frozenset[str] = frozenset({"initialize", "ping"})
_JSONRPC_SERVER_ERR_CODES: frozenset[int] = frozenset({-32700, -32600, -32603})


def _strip_graphql_comments(query: str) -> str:
    if "#" in query:
        return _GQL_COMMENT_RE.sub("", query).lstrip()
    return query.lstrip()


def _parse_graphql_op(query: str, explicit_name: Optional[str]) -> tuple[str, Optional[str]]:
    cleaned = _strip_graphql_comments(query)
    if not cleaned:
        return ("query", explicit_name)
    if cleaned.startswith("{"):
        return ("query", explicit_name)
    m = _GQL_OP_RE.match(cleaned)
    if m:
        op_type = m.group(1)
        op_name = explicit_name or m.group(2)
        return (op_type, op_name)
    return ("query", explicit_name)


def _decode_json_bytes(raw: Optional[bytes]) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


def _is_mcp_method(method: str) -> bool:
    return method in _MCP_EXACT_METHODS or method.startswith(_MCP_METHOD_PREFIXES)


def extract_graphql_request(raw_body: Optional[bytes]) -> Optional[dict[str, Any]]:
    """Extract safe semantic metadata from a GraphQL HTTP JSON request body."""
    obj = _decode_json_bytes(raw_body)
    if obj is None:
        return None

    if isinstance(obj, dict):
        query = obj.get("query")
        if not isinstance(query, str):
            return None
        explicit = obj.get("operationName")
        op_name = explicit if isinstance(explicit, str) and explicit else None
        op_type, resolved_name = _parse_graphql_op(query, op_name)
        meta: dict[str, Any] = {
            "graphql_operation_type": op_type,
        }
        if resolved_name:
            meta["graphql_operation_name"] = resolved_name
        return meta

    if isinstance(obj, list) and obj and all(isinstance(it, dict) and isinstance(it.get("query"), str) for it in obj):
        names: list[str] = []
        for it in obj[:10]:
            explicit = it.get("operationName")
            op_name = explicit if isinstance(explicit, str) and explicit else None
            op_type, resolved_name = _parse_graphql_op(it["query"], op_name)
            names.append(f"{op_type}:{resolved_name}" if resolved_name else op_type)
        return {
            "graphql_batch_size": len(obj),
            "graphql_operations": ",".join(names),
        }

    return None


def extract_graphql_response(raw_body: Optional[bytes]) -> Optional[dict[str, Any]]:
    """Extract GraphQL `errors[]` count and extension codes from a JSON response body."""
    obj = _decode_json_bytes(raw_body)
    if obj is None:
        return None

    items = obj if isinstance(obj, list) else [obj]
    total_errors = 0
    codes: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        errs = item.get("errors")
        if isinstance(errs, list) and errs:
            total_errors += len(errs)
            for err in errs:
                if len(codes) >= 10:
                    break
                if isinstance(err, dict):
                    ext = err.get("extensions")
                    if isinstance(ext, dict) and ext.get("code") is not None:
                        codes.append(str(ext["code"]))

    if total_errors == 0:
        return None
    meta: dict[str, Any] = {"graphql_error_count": total_errors}
    if codes:
        meta["graphql_error_codes"] = ",".join(codes)
    return meta


def extract_jsonrpc_request(
    raw_body: Optional[bytes],
    *,
    redact_keys: Optional[list[str]] = None,
    redact_mask: str = "******",
    redactor: Any = None,
) -> Optional[dict[str, Any]]:
    """Extract safe semantic metadata from a JSON-RPC 2.0 / MCP request body."""
    obj = _decode_json_bytes(raw_body)
    if obj is None:
        return None

    if isinstance(obj, dict):
        if obj.get("jsonrpc") != "2.0" or not isinstance(obj.get("method"), str):
            return None
        method: str = obj["method"]
        is_mcp = _is_mcp_method(method)
        meta: dict[str, Any] = {
            "rpc_protocol": "mcp" if is_mcp else "jsonrpc",
            "rpc_method": method,
        }
        if "id" in obj:
            meta["rpc_id"] = obj["id"]
        else:
            meta["rpc_is_notification"] = True

        params = obj.get("params")
        if is_mcp and isinstance(params, dict):
            if method == "tools/call" and isinstance(params.get("name"), str):
                meta["mcp_tool_name"] = params["name"]
            elif method == "resources/read" and isinstance(params.get("uri"), str):
                meta["mcp_resource_uri"] = redact_url_fast(
                    params["uri"], redact_keys, redact_mask, redactor
                )
            elif method == "prompts/get" and isinstance(params.get("name"), str):
                meta["mcp_prompt_name"] = params["name"]
        return meta

    if (
        isinstance(obj, list)
        and obj
        and all(
            isinstance(it, dict) and it.get("jsonrpc") == "2.0" and isinstance(it.get("method"), str)
            for it in obj
        )
    ):
        methods = [str(it["method"]) for it in obj[:10]]
        is_mcp = any(_is_mcp_method(m) for m in methods)
        return {
            "rpc_protocol": "mcp" if is_mcp else "jsonrpc",
            "rpc_batch_size": len(obj),
            "rpc_methods": ",".join(methods),
        }

    return None


def extract_jsonrpc_response(raw_body: Optional[bytes]) -> Optional[dict[str, Any]]:
    """Extract JSON-RPC 2.0 `error` details or MCP `result.isError` from a response body."""
    obj = _decode_json_bytes(raw_body)
    if obj is None:
        return None

    items = obj if isinstance(obj, list) else [obj]
    meta: dict[str, Any] = {}
    has_err = False
    is_server_err = False

    for item in items:
        if not isinstance(item, dict):
            continue
        err = item.get("error")
        if isinstance(err, dict):
            has_err = True
            code = err.get("code")
            if isinstance(code, int):
                meta.setdefault("rpc_error_code", code)
                if code in _JSONRPC_SERVER_ERR_CODES or (-32099 <= code <= -32000):
                    is_server_err = True
            msg = err.get("message")
            if isinstance(msg, str) and msg:
                meta.setdefault("rpc_error_message", msg[:200])
        result = item.get("result")
        if isinstance(result, dict) and result.get("isError") is True:
            has_err = True
            meta["mcp_is_error"] = True

    if not has_err:
        return None
    meta["_severity"] = "ERROR" if is_server_err else "WARNING"
    return meta


def apply_semantic_audit(
    fields: dict[str, Any],
    *,
    req_body: Optional[bytes],
    resp_body: Optional[bytes],
    audit_graphql: bool,
    audit_jsonrpc: bool,
    redact_keys: Optional[list[str]] = None,
    redact_mask: str = "******",
    redactor: Any = None,
) -> tuple[Optional[str], list[str]]:
    """Inspect JSON request/response bodies and attach GraphQL / JSON-RPC / MCP fields.

    Returns `(suggested_min_level, summary_tags)` where `suggested_min_level` is
    `None`, `"WARNING"`, or `"ERROR"`.
    """
    min_level: Optional[str] = None
    tags: list[str] = []

    if audit_graphql:
        gql_req = extract_graphql_request(req_body)
        if gql_req:
            fields.update(gql_req)
            if "graphql_batch_size" in gql_req:
                tag = f"graphql: batch={gql_req['graphql_batch_size']}"
            else:
                op_t = gql_req["graphql_operation_type"]
                op_n = gql_req.get("graphql_operation_name")
                tag = f"graphql: {op_t} {op_n}" if op_n else f"graphql: {op_t}"
            gql_resp = extract_graphql_response(resp_body)
            if gql_resp:
                fields.update(gql_resp)
                tag = f"{tag} errors={gql_resp['graphql_error_count']}"
                if min_level is None:
                    min_level = "WARNING"
            tags.append(f"[{tag}]")

    if audit_jsonrpc:
        rpc_req = extract_jsonrpc_request(
            req_body, redact_keys=redact_keys, redact_mask=redact_mask, redactor=redactor
        )
        if rpc_req:
            fields.update(rpc_req)
            proto = rpc_req["rpc_protocol"]
            if "rpc_batch_size" in rpc_req:
                tag = f"{proto}: batch={rpc_req['rpc_batch_size']}"
            else:
                tag = f"{proto}: {rpc_req['rpc_method']}"
                if "mcp_tool_name" in rpc_req:
                    tag = f"{tag} tool={rpc_req['mcp_tool_name']}"
                elif "mcp_prompt_name" in rpc_req:
                    tag = f"{tag} prompt={rpc_req['mcp_prompt_name']}"
            rpc_resp = extract_jsonrpc_response(resp_body)
            if rpc_resp:
                sev = rpc_resp.pop("_severity", "WARNING")
                fields.update(rpc_resp)
                if "rpc_error_code" in rpc_resp:
                    tag = f"{tag} err={rpc_resp['rpc_error_code']}"
                elif rpc_resp.get("mcp_is_error"):
                    tag = f"{tag} isError=true"
                if sev == "ERROR":
                    min_level = "ERROR"
                elif min_level is None:
                    min_level = "WARNING"
            tags.append(f"[{tag}]")

    return (min_level, tags)
