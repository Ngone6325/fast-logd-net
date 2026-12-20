from __future__ import annotations

import asyncio
import http.client
import json
import threading
import time
import urllib.request
from concurrent import futures
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

import fast_logd
from fast_logd_net import (
    ASGIAccessLogMiddleware,
    AsyncGRPCAccessLogInterceptor,
    GRPCAccessLogInterceptor,
    GRPCAuditClientInterceptor,
    TRACE_CONTEXT,
    WSGIAccessLogMiddleware,
    create_aio_grpc_client_interceptors,
    format_traceparent,
    instrument_http_clients,
    new_span_id,
    new_w3c_trace_id,
    parse_traceparent,
    should_sample_trace_id,
    uninstrument_http_clients,
)

if TYPE_CHECKING:
    from conftest import DaemonHandle


def _read_jsonl(path: Any) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _start_echo_server() -> tuple[ThreadingHTTPServer, str]:
    class _EchoHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps(
                {
                    "traceparent": self.headers.get("traceparent", ""),
                    "tracestate": self.headers.get("tracestate", ""),
                    "x_request_id": self.headers.get("x-request-id", ""),
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def test_parse_and_format_traceparent() -> None:
    tid = "4bf92f3577b34da6a3ce929d0e0e4736"
    sid = "00f067aa0ba902b7"
    tp = format_traceparent(tid, sid, sampled=True)
    assert tp == f"00-{tid}-{sid}-01"
    assert parse_traceparent(tp) == (tid, sid, 0x01)
    assert parse_traceparent(f"  00-{tid}-{sid}-00  ") == (tid, sid, 0x00)
    # W3C future version with trailing fields is valid.
    assert parse_traceparent(f"01-{tid}-{sid}-03-extra") == (tid, sid, 0x03)

    # Invalid cases per W3C Trace Context Level 1.
    assert parse_traceparent("") is None
    assert parse_traceparent(f"ff-{tid}-{sid}-01") is None
    assert parse_traceparent(f"00-{tid}-{sid}-01-extra") is None
    assert parse_traceparent(f"00-{'0' * 32}-{sid}-01") is None
    assert parse_traceparent(f"00-{tid}-{'0' * 16}-01") is None
    assert parse_traceparent(f"00-{tid.upper()}-{sid}-01") is None
    assert parse_traceparent("00-short-00f067aa0ba902b7-01") is None

    assert len(new_w3c_trace_id()) == 32
    assert len(new_span_id()) == 16


def test_w3c_trace_fastapi_to_all_http_clients(daemon: DaemonHandle) -> None:
    httpx = pytest.importorskip("httpx")
    requests = pytest.importorskip("requests")
    urllib3 = pytest.importorskip("urllib3")
    aiohttp = pytest.importorskip("aiohttp")

    try:
        import httpx2
    except ImportError:
        httpx2 = None
    try:
        import niquests
    except ImportError:
        niquests = None
    try:
        import curl_cffi.requests as curl_cffi_req
    except ImportError:
        curl_cffi_req = None
    try:
        from tornado.httpclient import AsyncHTTPClient as TornadoAsyncHTTPClient
    except ImportError:
        TornadoAsyncHTTPClient = None
    try:
        import pycurl
        from io import BytesIO
    except ImportError:
        pycurl = None
        BytesIO = None  # type: ignore[assignment]

    log_file = daemon.log_dir / "w3c_e2e.jsonl"
    fast_logd.configure(addr=daemon.addr, file=log_file, console=False, serialize=True, level="INFO")

    server, base_url = _start_echo_server()
    instrument_http_clients()
    try:
        app = FastAPI()
        app.add_middleware(ASGIAccessLogMiddleware)

        @app.get("/fanout")
        async def fanout() -> dict[str, Any]:
            ctx = TRACE_CONTEXT.get()
            assert ctx is not None
            observed: dict[str, dict[str, str]] = {}
            observed["httpx"] = httpx.get(f"{base_url}/h").json()
            observed["requests"] = requests.get(f"{base_url}/r").json()
            pool = urllib3.PoolManager()
            observed["urllib3"] = json.loads(pool.request("GET", f"{base_url}/u3").data.decode("utf-8"))
            with urllib.request.urlopen(f"{base_url}/ur") as r:
                observed["urllib"] = json.loads(r.read().decode("utf-8"))
            conn = http.client.HTTPConnection(base_url.replace("http://", ""))
            conn.request("GET", "/hc")
            observed["http.client"] = json.loads(conn.getresponse().read().decode("utf-8"))
            conn.close()
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{base_url}/aio") as resp:
                    observed["aiohttp"] = await resp.json()
            if httpx2 is not None:
                observed["httpx2"] = httpx2.get(f"{base_url}/h2").json()
            if niquests is not None:
                observed["niquests"] = niquests.get(f"{base_url}/nq").json()
            if curl_cffi_req is not None:
                observed["curl_cffi"] = curl_cffi_req.get(f"{base_url}/cf").json()
            if TornadoAsyncHTTPClient is not None:
                tc_cli = TornadoAsyncHTTPClient()
                resp_tn = await tc_cli.fetch(f"{base_url}/tn")
                observed["tornado"] = json.loads(resp_tn.body.decode("utf-8"))
            if pycurl is not None and BytesIO is not None:
                buf = BytesIO()
                c = pycurl.Curl()
                c.setopt(pycurl.URL, f"{base_url}/pc")
                c.setopt(pycurl.WRITEDATA, buf)
                c.perform()
                c.close()
                observed["pycurl"] = json.loads(buf.getvalue().decode("utf-8"))
            return {"server_span_id": ctx.span_id, "observed": observed}

        @app.get("/dual")
        async def dual() -> dict[str, str]:
            return {"trace_id": fast_logd.get_trace_id()}

        w3c_tid = "4bf92f3577b34da6a3ce929d0e0e4736"
        parent_sid = "00f067aa0ba902b7"
        in_tp = f"00-{w3c_tid}-{parent_sid}-01"
        in_ts = "congo=t61rcWkgMzE"

        with TestClient(app) as tc:
            resp = tc.get("/fanout", headers={"traceparent": in_tp, "tracestate": in_ts})
            assert resp.status_code == 200
            data = resp.json()
            server_span = data["server_span_id"]
            assert server_span != parent_sid
            echoed_tp = resp.headers["traceparent"]
            assert parse_traceparent(echoed_tp) == (w3c_tid, server_span, 0x01)

            for lib_name, seen in data["observed"].items():
                parsed = parse_traceparent(seen["traceparent"])
                assert parsed is not None, f"{lib_name} missing/invalid traceparent: {seen}"
                out_tid, out_sid, out_flags = parsed
                assert out_tid == w3c_tid, f"{lib_name} changed trace_id"
                assert out_sid != server_span, f"{lib_name} reused server span_id"
                assert out_flags == 0x01
                assert seen["tracestate"] == in_ts, f"{lib_name} dropped tracestate"
                assert seen["x_request_id"] == w3c_tid, f"{lib_name} x-request-id mismatch"

            dual_resp = tc.get(
                "/dual",
                headers={"X-Request-ID": "legacy-req-1", "traceparent": in_tp, "tracestate": in_ts},
            )
            assert dual_resp.status_code == 200
            assert dual_resp.json()["trace_id"] == "legacy-req-1"
            assert dual_resp.headers["x-request-id"] == "legacy-req-1"
            assert parse_traceparent(dual_resp.headers["traceparent"])[0] == w3c_tid  # type: ignore[index]
    finally:
        uninstrument_http_clients()
        server.shutdown()
        fast_logd.close(2000)

    rows = _read_jsonl(log_file)
    inbound_fanout = next(r for r in rows if r.get("path") == "/fanout" and r.get("direction") == "inbound")
    assert inbound_fanout["trace_id"] == w3c_tid
    assert inbound_fanout["parent_span_id"] == parent_sid
    assert inbound_fanout["span_id"] == server_span
    assert inbound_fanout["trace_flags"] == "01"
    assert inbound_fanout["tracestate"] == in_ts

    inbound_dual = next(r for r in rows if r.get("path") == "/dual" and r.get("direction") == "inbound")
    assert inbound_dual["trace_id"] == "legacy-req-1"
    assert inbound_dual["w3c_trace_id"] == w3c_tid
    assert inbound_dual["parent_span_id"] == parent_sid


def test_w3c_generate_root_wsgi_and_grpc(daemon: DaemonHandle) -> None:
    grpc = pytest.importorskip("grpc")
    grpc_aio = pytest.importorskip("grpc.aio")

    log_file = daemon.log_dir / "w3c_multi.jsonl"
    fast_logd.configure(addr=daemon.addr, file=log_file, console=False, serialize=True, level="INFO")

    w3c_tid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    parent_sid = "1111111111111111"
    in_tp = f"00-{w3c_tid}-{parent_sid}-01"
    in_ts = "vendor=abc"

    # 1. Root trace generation on FastAPI when upstream sends no traceparent.
    app = FastAPI()
    app.add_middleware(ASGIAccessLogMiddleware, generate_w3c_trace=True)

    @app.get("/root")
    async def root() -> dict[str, str]:
        return {"tid": fast_logd.get_trace_id()}

    with TestClient(app) as tc:
        r_root = tc.get("/root")
        assert r_root.status_code == 200
        parsed_root = parse_traceparent(r_root.headers["traceparent"])
        assert parsed_root is not None
        assert r_root.json()["tid"] == parsed_root[0]

    # 2. Raw WSGI middleware W3C traceparent + tracestate propagation.
    def wsgi_app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
        ctx = TRACE_CONTEXT.get()
        body = json.dumps(
            {
                "tid": fast_logd.get_trace_id(),
                "span_id": ctx.span_id if ctx else "",
                "tracestate": ctx.tracestate if ctx else "",
            }
        ).encode("utf-8")
        start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
        return [body]

    wrapped = WSGIAccessLogMiddleware(wsgi_app)
    captured_headers: list[tuple[str, str]] = []

    def _sr(_status: str, headers: list[tuple[str, str]], _exc_info: Any = None) -> None:
        captured_headers.extend(headers)

    out_body = b"".join(
        wrapped(
            {
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/wsgi",
                "QUERY_STRING": "",
                "REMOTE_ADDR": "127.0.0.1",
                "HTTP_TRACEPARENT": in_tp,
                "HTTP_TRACESTATE": in_ts,
            },
            _sr,
        )
    )
    wsgi_json = json.loads(out_body.decode("utf-8"))
    assert wsgi_json["tid"] == w3c_tid
    assert wsgi_json["tracestate"] == in_ts
    assert dict((k.lower(), v) for k, v in captured_headers)["traceparent"] == format_traceparent(
        w3c_tid, wsgi_json["span_id"], True
    )

    # 3. Sync gRPC server <-> client W3C propagation.
    def _ser(x: Any) -> bytes:
        return json.dumps(x).encode("utf-8")

    def _deser(b: bytes) -> Any:
        return json.loads(b.decode("utf-8"))

    sync_srv = grpc.server(
        futures.ThreadPoolExecutor(max_workers=2),
        interceptors=[GRPCAccessLogInterceptor(logger_name="grpc.srv")],
    )

    def _echo_sync(req: dict[str, Any], ctx: Any) -> dict[str, Any]:
        tctx = TRACE_CONTEXT.get()
        return {
            "tid": fast_logd.get_trace_id(),
            "span_id": tctx.span_id if tctx else "",
            "parent_span_id": tctx.parent_span_id if tctx else "",
            "tracestate": tctx.tracestate if tctx else "",
        }

    sync_srv.add_generic_rpc_handlers(
        (
            grpc.method_handlers_generic_handler(
                "demo.W3C",
                {"Echo": grpc.unary_unary_rpc_method_handler(_echo_sync, _deser, _ser)},
            ),
        )
    )
    sync_port = sync_srv.add_insecure_port("127.0.0.1:0")
    sync_srv.start()
    try:
        ch = grpc.intercept_channel(
            grpc.insecure_channel(f"127.0.0.1:{sync_port}"),
            GRPCAuditClientInterceptor(logger_name="grpc.cli"),
        )
        call = ch.unary_unary("/demo.W3C/Echo", _ser, _deser)
        res, _c = call.with_call({"hi": 1}, metadata=(("traceparent", in_tp), ("tracestate", in_ts)))
        assert res["tid"] == w3c_tid
        assert res["parent_span_id"] == parent_sid
        assert res["span_id"] != parent_sid
        assert res["tracestate"] == in_ts
        ch.close()
    finally:
        sync_srv.stop(0)

    # 4. Async grpc.aio server <-> client W3C propagation.
    async def _run_aio() -> dict[str, Any]:
        aio_srv = grpc_aio.server(interceptors=[AsyncGRPCAccessLogInterceptor(logger_name="grpc.aio.srv")])

        async def _echo_aio(req: dict[str, Any], ctx: Any) -> dict[str, Any]:
            tctx = TRACE_CONTEXT.get()
            return {
                "tid": fast_logd.get_trace_id(),
                "parent_span_id": tctx.parent_span_id if tctx else "",
                "tracestate": tctx.tracestate if tctx else "",
            }

        aio_srv.add_generic_rpc_handlers(
            (
                grpc.method_handlers_generic_handler(
                    "demo.W3CAio",
                    {"Echo": grpc.unary_unary_rpc_method_handler(_echo_aio, _deser, _ser)},
                ),
            )
        )
        aio_port = aio_srv.add_insecure_port("127.0.0.1:0")
        await aio_srv.start()
        try:
            async with grpc_aio.insecure_channel(
                f"127.0.0.1:{aio_port}",
                interceptors=[*create_aio_grpc_client_interceptors(logger_name="grpc.aio.cli")],
            ) as ach:
                call = ach.unary_unary("/demo.W3CAio/Echo", _ser, _deser)
                return await call({"hi": 2}, metadata=(("traceparent", in_tp), ("tracestate", in_ts)))
        finally:
            await aio_srv.stop(0)

    aio_res = asyncio.run(_run_aio())
    assert aio_res["tid"] == w3c_tid
    assert aio_res["parent_span_id"] == parent_sid
    assert aio_res["tracestate"] == in_ts

    fast_logd.close(2000)
    rows = _read_jsonl(log_file)
    assert any(r.get("path") == "/root" and len(r.get("span_id", "")) == 16 for r in rows)
    assert any(r.get("path") == "/wsgi" and r.get("trace_id") == w3c_tid and r.get("tracestate") == in_ts for r in rows)
    assert any(r.get("full_method") == "/demo.W3C/Echo" and r.get("logger") == "grpc.srv" and r.get("trace_id") == w3c_tid for r in rows)
    assert any(r.get("full_method") == "/demo.W3CAio/Echo" and r.get("logger") == "grpc.aio.srv" and r.get("trace_id") == w3c_tid for r in rows)


def test_sampling_policy_tail_retention_and_consistency(daemon: DaemonHandle) -> None:
    httpx = pytest.importorskip("httpx")
    with pytest.raises(ValueError):
        ASGIAccessLogMiddleware(FastAPI(), sample_rate=1.5)
    with pytest.raises(ValueError):
        ASGIAccessLogMiddleware(FastAPI(), sample_rate=-0.1)

    log_file = daemon.log_dir / "sampling.jsonl"
    fast_logd.configure(addr=daemon.addr, file=log_file, console=False, serialize=True, level="INFO")

    server, base_url = _start_echo_server()
    try:
        # Case A: sample_rate=0.0, keep errors & slow requests.
        app_keep = FastAPI()
        app_keep.add_middleware(
            ASGIAccessLogMiddleware,
            logger_name="samp.keep",
            sample_rate=0.0,
            always_log_errors=True,
            always_log_slow=True,
            slow_request_ms=30.0,
        )

        @app_keep.get("/ok")
        async def ok_ep() -> dict[str, bool]:
            return {"ok": True}

        @app_keep.get("/err")
        async def err_ep() -> JSONResponse:
            return JSONResponse({"err": True}, status_code=404)

        @app_keep.get("/slow")
        async def slow_ep() -> dict[str, bool]:
            time.sleep(0.05)
            return {"slow": True}

        with TestClient(app_keep) as tc:
            assert tc.get("/ok").status_code == 200
            assert tc.get("/err").status_code == 404
            assert tc.get("/slow").status_code == 200

        # Case B: sample_rate=0.0, disable tail retention for errors & slow requests.
        app_drop_all = FastAPI()
        app_drop_all.add_middleware(
            ASGIAccessLogMiddleware,
            logger_name="samp.drop",
            sample_rate=0.0,
            always_log_errors=False,
            always_log_slow=False,
            slow_request_ms=10.0,
        )

        @app_drop_all.get("/err")
        async def err_drop() -> JSONResponse:
            return JSONResponse({"err": True}, status_code=404)

        @app_drop_all.get("/slow")
        async def slow_drop() -> dict[str, bool]:
            time.sleep(0.03)
            return {"slow": True}

        with TestClient(app_drop_all) as tc:
            assert tc.get("/err").status_code == 404
            assert tc.get("/slow").status_code == 200

        # Case C: respect_trace_sampled=True vs False on incoming flag `00`.
        unsampled_tp = "00-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-2222222222222222-00"
        app_respect = FastAPI()
        app_respect.add_middleware(
            ASGIAccessLogMiddleware,
            logger_name="samp.respect",
            respect_trace_sampled=True,
        )
        app_ignore = FastAPI()
        app_ignore.add_middleware(
            ASGIAccessLogMiddleware,
            logger_name="samp.ignore",
            respect_trace_sampled=False,
        )

        @app_respect.get("/r")
        async def r_ep() -> dict[str, bool]:
            return {"ok": True}

        @app_respect.get("/r500")
        async def r500_ep() -> JSONResponse:
            return JSONResponse({"err": True}, status_code=500)

        @app_ignore.get("/i")
        async def i_ep() -> dict[str, bool]:
            return {"ok": True}

        with TestClient(app_respect) as tc:
            assert tc.get("/r", headers={"traceparent": unsampled_tp}).status_code == 200
            assert tc.get("/r500", headers={"traceparent": unsampled_tp}).status_code == 500
        with TestClient(app_ignore) as tc:
            assert tc.get("/i", headers={"traceparent": unsampled_tp}).status_code == 200

        # Case D: deterministic trace-id consistency across inbound + outbound.
        instrument_http_clients(logger_name="samp.out", sample_rate=0.5)
        app_det = FastAPI()
        app_det.add_middleware(ASGIAccessLogMiddleware, logger_name="samp.in", sample_rate=0.5)

        @app_det.get("/det")
        async def det_ep() -> dict[str, Any]:
            return httpx.get(f"{base_url}/det").json()

        trace_ids = [f"{i:032x}" for i in range(1, 21)]
        expected = {tid: should_sample_trace_id(tid, 0.5) for tid in trace_ids}
        assert any(expected.values()) and not all(expected.values())
        with TestClient(app_det) as tc:
            for tid in trace_ids:
                assert tc.get("/det", headers={"X-Request-ID": tid}).status_code == 200
    finally:
        uninstrument_http_clients()
        server.shutdown()
        fast_logd.close(2000)

    rows = _read_jsonl(log_file)
    keep_paths = {r["path"] for r in rows if r.get("logger") == "samp.keep"}
    assert keep_paths == {"/err", "/slow"}

    assert [r for r in rows if r.get("logger") == "samp.drop"] == []

    respect_paths = {r["path"] for r in rows if r.get("logger") == "samp.respect"}
    assert respect_paths == {"/r500"}
    assert any(r.get("logger") == "samp.ignore" and r.get("path") == "/i" for r in rows)

    in_tids = {r["trace_id"] for r in rows if r.get("logger") == "samp.in"}
    out_tids = {r["trace_id"] for r in rows if r.get("logger") == "samp.out"}
    expected_kept = {tid for tid, keep in expected.items() if keep}
    assert in_tids == expected_kept
    assert out_tids == expected_kept
