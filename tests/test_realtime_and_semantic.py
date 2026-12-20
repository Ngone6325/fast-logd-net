from __future__ import annotations

import asyncio
import json
import threading
import time
from typing import TYPE_CHECKING, Any, Iterator

import pytest
from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.testclient import TestClient

import fast_logd
from fast_logd_net import (
    ASGIAccessLogMiddleware,
    TRACE_CONTEXT,
    WSGIAccessLogMiddleware,
    instrument_http_clients,
    instrument_websockets,
    parse_traceparent,
    uninstrument_http_clients,
    uninstrument_websockets,
)
from fast_logd_net._realtime import SSECounter

if TYPE_CHECKING:
    from conftest import DaemonHandle


def _read_jsonl(path: Any) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def test_sse_counter_chunk_boundaries() -> None:
    counter = SSECounter(time.perf_counter())
    stream = b"data: a\n\n: comment\r\n\r\ndata: b\r\revent: ping\ndata: c\r\n\r\n"
    # Feed byte-by-byte to stress every chunk boundary.
    for i in range(len(stream)):
        counter.feed(stream[i : i + 1])
    assert counter.events == 4
    assert counter.bytes_sent == len(stream)
    assert counter.ttfb_ms is not None and counter.ttfb_ms >= 0.0

    fields: dict[str, Any] = {}
    counter.apply_fields(fields, incomplete=True)
    assert fields["sse"] is True
    assert fields["sse_events"] == 4
    assert fields["sse_disconnected"] is True


def test_asgi_sse_and_websocket_lifecycle(daemon: DaemonHandle) -> None:
    json_log = daemon.log_dir / "realtime.jsonl"
    fast_logd.configure(addr=daemon.addr, file=json_log, console=False, serialize=True, level="INFO")

    app = FastAPI()
    app.add_middleware(
        ASGIAccessLogMiddleware,
        log_sse=True,
        log_websocket=True,
        exclude_paths=("/ws-skip",),
    )

    @app.get("/sse")
    async def sse() -> StreamingResponse:
        def gen() -> Iterator[str]:
            for i in range(3):
                yield f"event: tick\ndata: item-{i}\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.websocket("/ws")
    async def ws_ok(websocket: WebSocket) -> None:
        await websocket.accept()
        msg = await websocket.receive_text()
        await websocket.send_text(f"echo:{msg}")
        await websocket.send_text(f"tid:{fast_logd.get_trace_id()}")
        await websocket.close(code=1000, reason="done")

    @app.websocket("/ws-warn")
    async def ws_warn(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.close(code=1008, reason="policy")

    @app.websocket("/ws-err")
    async def ws_err(websocket: WebSocket) -> None:
        await websocket.accept()
        raise RuntimeError("ws boom")

    @app.websocket("/ws-skip")
    async def ws_skip(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.close(code=1000)

    w3c_tid = "cccccccccccccccccccccccccccccccc"
    parent_sid = "3333333333333333"
    in_tp = f"00-{w3c_tid}-{parent_sid}-01"

    with TestClient(app) as tc:
        r_sse = tc.get("/sse")
        assert r_sse.status_code == 200
        assert "item-2" in r_sse.text

        with tc.websocket_connect("/ws", headers={"traceparent": in_tp}) as ws:
            ws.send_text("hello")
            assert ws.receive_text() == "echo:hello"
            assert ws.receive_text() == f"tid:{w3c_tid}"

        with tc.websocket_connect("/ws-warn") as ws:
            ws.receive()

        with pytest.raises(RuntimeError, match="ws boom"):
            with tc.websocket_connect("/ws-err") as ws:
                ws.receive()

        with tc.websocket_connect("/ws-skip") as ws:
            ws.receive()

    fast_logd.close(2000)
    rows = _read_jsonl(json_log)
    sse_row = next(r for r in rows if r.get("path") == "/sse" and r.get("phase") == "response")
    assert sse_row["sse"] is True
    assert sse_row["sse_events"] == 3
    assert sse_row["sse_bytes"] > 0
    assert sse_row["ttfb_ms"] >= 0

    ws_ok_row = next(r for r in rows if r.get("path") == "/ws")
    assert ws_ok_row["protocol"] == "websocket"
    assert ws_ok_row["level"] == "INFO"
    assert ws_ok_row["trace_id"] == w3c_tid
    assert ws_ok_row["parent_span_id"] == parent_sid
    assert ws_ok_row["ws_accepted"] is True
    assert ws_ok_row["ws_rx_count"] == 1
    assert ws_ok_row["ws_tx_count"] == 2
    assert ws_ok_row["ws_rx_bytes"] == 5
    assert ws_ok_row["ws_close_code"] == 1000
    assert ws_ok_row["ws_close_reason"] == "done"

    ws_warn_row = next(r for r in rows if r.get("path") == "/ws-warn")
    assert ws_warn_row["level"] == "WARNING"
    assert ws_warn_row["ws_close_code"] == 1008

    ws_err_row = next(r for r in rows if r.get("path") == "/ws-err")
    assert ws_err_row["level"] == "ERROR"
    assert "ws boom" in ws_err_row.get("exc", "")

    assert not any(r.get("path") == "/ws-skip" for r in rows)


def test_websockets_client_sync_and_async(daemon: DaemonHandle) -> None:
    ws_aio = pytest.importorskip("websockets.asyncio.client")
    ws_srv = pytest.importorskip("websockets.asyncio.server")
    ws_sync = pytest.importorskip("websockets.sync.client")

    json_log = daemon.log_dir / "ws_client.jsonl"
    fast_logd.configure(addr=daemon.addr, file=json_log, console=False, serialize=True, level="INFO")

    received_headers: list[dict[str, str]] = []
    ready = threading.Event()
    port_box: list[int] = []
    stop_loop: list[asyncio.AbstractEventLoop] = []
    stop_evt: list[asyncio.Event] = []

    async def _server_main() -> None:
        loop = asyncio.get_running_loop()
        evt = asyncio.Event()
        stop_loop.append(loop)
        stop_evt.append(evt)

        async def _handler(conn: Any) -> None:
            hdrs = {k.lower(): v for k, v in conn.request.headers.raw_items()}
            received_headers.append(hdrs)
            msg = await conn.recv()
            await conn.send(f"pong:{msg}")

        async with ws_srv.serve(_handler, "127.0.0.1", 0) as server:
            sock = server.sockets[0]
            port_box.append(sock.getsockname()[1])
            ready.set()
            await evt.wait()

    t = threading.Thread(target=lambda: asyncio.run(_server_main()), daemon=True)
    t.start()
    assert ready.wait(timeout=5.0)
    port = port_box[0]

    instrument_websockets(
        logger_name="ws.cli",
        log_request_headers=("x-request-id", "traceparent", "tracestate"),
    )
    try:
        from fast_logd_net._trace import TraceContext

        tid = "dddddddddddddddddddddddddddddddd"
        parent_sid = "4444444444444444"
        tok_tid = fast_logd.TRACE_ID.set(tid)
        tok_ctx = TRACE_CONTEXT.set(TraceContext(tid, parent_sid, None, True, "ws=1"))
        try:
            async def _aio_call() -> str:
                async with ws_aio.connect(f"ws://127.0.0.1:{port}/chat?token=ws-secret") as ws:
                    await ws.send("ping-aio")
                    return str(await ws.recv())

            assert asyncio.run(_aio_call()) == "pong:ping-aio"

            with ws_sync.connect(f"ws://127.0.0.1:{port}/chat?api_key=sync-secret") as ws:
                ws.send("ping-sync")
                assert ws.recv() == "pong:ping-sync"
        finally:
            TRACE_CONTEXT.reset(tok_ctx)
            fast_logd.TRACE_ID.reset(tok_tid)
    finally:
        uninstrument_websockets()
        stop_loop[0].call_soon_threadsafe(stop_evt[0].set)
        t.join(timeout=5.0)
        fast_logd.close(2000)

    raw_text = json_log.read_text(encoding="utf-8")
    assert "ws-secret" not in raw_text
    assert "sync-secret" not in raw_text

    assert len(received_headers) == 2
    for hdrs in received_headers:
        assert hdrs["x-request-id"] == tid
        parsed = parse_traceparent(hdrs["traceparent"])
        assert parsed is not None and parsed[0] == tid and parsed[1] != parent_sid
        assert hdrs["tracestate"] == "ws=1"

    rows = [r for r in _read_jsonl(json_log) if r.get("logger") == "ws.cli"]
    assert len(rows) == 2
    for row in rows:
        assert row["direction"] == "outbound"
        assert row["protocol"] == "websocket"
        assert row["ws_tx_count"] == 1
        assert row["ws_rx_count"] == 1
        assert row["ws_close_code"] == 1000
        assert "******" in row["url"]


def test_graphql_and_jsonrpc_mcp_semantic_audit(daemon: DaemonHandle) -> None:
    httpx = pytest.importorskip("httpx")
    json_log = daemon.log_dir / "semantic.jsonl"
    fast_logd.configure(addr=daemon.addr, file=json_log, console=False, serialize=True, level="INFO")

    app = FastAPI()
    app.add_middleware(
        ASGIAccessLogMiddleware,
        logger_name="sem.in",
        log_request_body=False,
        log_response_body=False,
        audit_graphql=True,
        audit_jsonrpc=True,
        semantic_paths=("/graphql", "/mcp", "/rpc"),
    )

    @app.post("/graphql")
    async def graphql_ep(request: Request) -> JSONResponse:
        body = await request.json()
        if isinstance(body, list):
            return JSONResponse([{"data": {"a": 1}}, {"data": {"b": 2}}])
        q = body.get("query", "")
        if "fail" in q:
            return JSONResponse(
                {"data": None, "errors": [{"message": "boom", "extensions": {"code": "BAD_INPUT"}}]}
            )
        return JSONResponse({"data": {"ok": True}})

    @app.post("/mcp")
    async def mcp_ep(request: Request) -> JSONResponse:
        body = await request.json()
        method = body.get("method")
        if method == "tools/call" and body.get("params", {}).get("name") == "broken_tool":
            return JSONResponse({"jsonrpc": "2.0", "id": body.get("id"), "result": {"isError": True}})
        return JSONResponse({"jsonrpc": "2.0", "id": body.get("id"), "result": {"ok": True}})

    @app.post("/rpc")
    async def rpc_ep(request: Request) -> JSONResponse:
        body = await request.json()
        if body.get("method") == "missing":
            return JSONResponse(
                {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32601, "message": "Method not found"}}
            )
        if body.get("method") == "crash":
            return JSONResponse(
                {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32603, "message": "Internal error"}}
            )
        return JSONResponse({"jsonrpc": "2.0", "id": body.get("id"), "result": "0x1"})

    @app.post("/other")
    async def other_ep() -> dict[str, bool]:
        return {"ok": True}

    with TestClient(app) as tc:
        assert tc.post(
            "/graphql",
            json={
                "query": "mutation CreateOrder($pw: String!) { createOrder(pw: $pw) { id } }",
                "operationName": "CreateOrder",
                "variables": {"pw": "gql-secret-pw"},
            },
        ).status_code == 200
        assert tc.post("/graphql", json={"query": "{ failField }"}).status_code == 200
        assert tc.post(
            "/graphql",
            json=[{"query": "query A { a }"}, {"query": "mutation B { b }"}],
        ).status_code == 200

        assert tc.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "get_weather", "arguments": {"api_key": "mcp-secret"}},
            },
        ).status_code == 200
        assert tc.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "https://api.internal/doc?token=res-secret"},
            },
        ).status_code == 200
        assert tc.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "broken_tool"},
            },
        ).status_code == 200

        assert tc.post("/rpc", json={"jsonrpc": "2.0", "id": 7, "method": "eth_call"}).status_code == 200
        assert tc.post("/rpc", json={"jsonrpc": "2.0", "method": "notify"}).status_code == 200
        assert tc.post("/rpc", json={"jsonrpc": "2.0", "id": 8, "method": "missing"}).status_code == 200
        assert tc.post("/rpc", json={"jsonrpc": "2.0", "id": 9, "method": "crash"}).status_code == 200
        # Non-semantic path should ignore JSON-RPC shape.
        assert tc.post("/other", json={"jsonrpc": "2.0", "id": 10, "method": "ignored"}).status_code == 200

    # Also test WSGI + Outbound HTTP semantic extraction.
    def wsgi_gql(environ: dict[str, Any], start_response: Any) -> list[bytes]:
        raw = environ["wsgi.input"].read()
        assert raw
        resp = json.dumps({"data": None, "errors": [{"message": "e"}]}).encode("utf-8")
        start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(resp)))])
        return [resp]

    wrapped = WSGIAccessLogMiddleware(
        wsgi_gql,
        logger_name="sem.wsgi",
        log_request_body=True,
        log_response_body=True,
        audit_graphql=True,
    )
    from io import BytesIO

    payload = json.dumps({"query": "query W { w }"}).encode("utf-8")
    b"".join(
        wrapped(
            {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": "/graphql",
                "CONTENT_TYPE": "application/json",
                "CONTENT_LENGTH": str(len(payload)),
                "wsgi.input": BytesIO(payload),
            },
            lambda _s, _h, _e=None: None,
        )
    )

    transport = httpx.MockTransport(
        lambda _req: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "nope"}})
    )
    from fast_logd_net import AuditTransport

    with httpx.Client(
        transport=AuditTransport(
            transport,
            logger_name="sem.out",
            log_request_body=True,
            log_response_body=True,
            audit_jsonrpc=True,
        )
    ) as cli:
        cli.post("https://mcp.internal/rpc", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "calc"}})

    fast_logd.close(2000)

    raw_text = json_log.read_text(encoding="utf-8")
    assert "gql-secret-pw" not in raw_text
    assert "mcp-secret" not in raw_text
    assert "res-secret" not in raw_text

    rows = _read_jsonl(json_log)
    in_rows = [r for r in rows if r.get("logger") == "sem.in"]
    gql_create = next(r for r in in_rows if r.get("graphql_operation_name") == "CreateOrder")
    assert gql_create["graphql_operation_type"] == "mutation"
    assert gql_create["level"] == "INFO"
    assert "request_body" not in gql_create

    gql_err = next(r for r in in_rows if r.get("graphql_error_count") == 1)
    assert gql_err["level"] == "WARNING"
    assert gql_err["graphql_error_codes"] == "BAD_INPUT"

    gql_batch = next(r for r in in_rows if r.get("graphql_batch_size") == 2)
    assert gql_batch["graphql_operations"] == "query:A,mutation:B"

    mcp_call = next(r for r in in_rows if r.get("mcp_tool_name") == "get_weather")
    assert mcp_call["rpc_protocol"] == "mcp"
    assert mcp_call["level"] == "INFO"

    mcp_res = next(r for r in in_rows if "mcp_resource_uri" in r)
    assert "token=******" in mcp_res["mcp_resource_uri"]

    mcp_is_err = next(r for r in in_rows if r.get("mcp_is_error") is True)
    assert mcp_is_err["level"] == "WARNING"

    rpc_ok = next(r for r in in_rows if r.get("rpc_method") == "eth_call")
    assert rpc_ok["rpc_protocol"] == "jsonrpc" and rpc_ok["rpc_id"] == 7 and rpc_ok["level"] == "INFO"
    assert any(r.get("rpc_method") == "notify" and r.get("rpc_is_notification") is True for r in in_rows)
    assert any(r.get("rpc_error_code") == -32601 and r.get("level") == "WARNING" for r in in_rows)
    assert any(r.get("rpc_error_code") == -32603 and r.get("level") == "ERROR" for r in in_rows)
    other_row = next(r for r in in_rows if r.get("path") == "/other")
    assert "rpc_method" not in other_row

    wsgi_row = next(r for r in rows if r.get("logger") == "sem.wsgi" and r.get("phase") == "response")
    assert wsgi_row["graphql_operation_name"] == "W" and wsgi_row["level"] == "WARNING"

    out_row = next(r for r in rows if r.get("logger") == "sem.out")
    assert out_row["rpc_protocol"] == "mcp" and out_row["mcp_tool_name"] == "calc" and out_row["level"] == "WARNING"
