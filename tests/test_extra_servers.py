from __future__ import annotations

import asyncio
import io
import json
import socket
import threading
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any

import pytest

import fast_logd
from fast_logd_net import (
    TornadoAuditMixin,
    WSGIAccessLogMiddleware,
    instrument_aiohttp_web,
    instrument_flask,
    instrument_sanic,
    instrument_tornado,
    instrument_wsgi,
)
from fast_logd_net.server._inbound import InboundAuditConfig

if TYPE_CHECKING:
    from conftest import DaemonHandle


def _read_jsonl(path: Any) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_raw_wsgi_middleware_streaming_redaction_and_errors(daemon: DaemonHandle) -> None:
    log_file = daemon.log_dir / "wsgi.jsonl"
    client = fast_logd.configure(
        addr=daemon.addr,
        file=log_file,
        console=False,
        serialize=True,
        level="INFO",
    )

    closed_flag = {"closed": False}

    class _ClosingStream:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = chunks
            self._idx = 0

        def __iter__(self) -> "_ClosingStream":
            return self

        def __next__(self) -> bytes:
            if self._idx >= len(self._chunks):
                raise StopIteration
            val = self._chunks[self._idx]
            self._idx += 1
            return val

        def close(self) -> None:
            closed_flag["closed"] = True

    def raw_app(environ: dict[str, Any], start_response: Any) -> Any:
        path = environ["PATH_INFO"]
        if path == "/health":
            start_response("200 OK", [("Content-Type", "application/json")])
            return [b'{"ok":true}']
        if path == "/orders/42":
            length = int(environ.get("CONTENT_LENGTH") or 0)
            body = environ["wsgi.input"].read(length)
            payload = json.loads(body.decode("utf-8"))
            start_response("200 OK", [("Content-Type", "application/json")])
            resp = json.dumps({"order": payload["order_id"], "access_token": "tok-resp"}).encode("utf-8")
            return _ClosingStream([resp[:12], resp[12:]])
        if path == "/big":
            _ = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
            start_response("200 OK", [("Content-Type", "application/json")])
            return [b'{"ok":true}']
        if path == "/missing":
            start_response("404 Not Found", [("Content-Type", "application/json")])
            return [b'{"error":"nope"}']
        if path == "/boom":
            raise RuntimeError("wsgi boom")
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    wrapped = instrument_wsgi(
        raw_app,
        configure_logging=False,
        client=client,
        auto_close_on_shutdown=False,
        log_request_headers=("authorization", "content-type"),
        log_response_headers=("content-type", "x-request-id"),
        log_request_body=True,
        log_response_body=True,
        max_body_bytes=128,
        redact_sensitive=True,
        exclude_paths=("/health",),
        route_getter=lambda env: "/orders/<id>" if env["PATH_INFO"] == "/orders/42" else None,
    )
    assert isinstance(wrapped, WSGIAccessLogMiddleware)

    def call_wsgi(
        method: str,
        path: str,
        *,
        query: str = "",
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> tuple[str, dict[str, str], bytes]:
        env: dict[str, Any] = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "REMOTE_ADDR": "127.0.0.1",
            "wsgi.input": io.BytesIO(body),
            "CONTENT_LENGTH": str(len(body)),
            "CONTENT_TYPE": "application/json",
        }
        for k, v in (headers or {}).items():
            env["HTTP_" + k.upper().replace("-", "_")] = v
        captured: dict[str, Any] = {}

        def start_response(status: str, resp_headers: list[tuple[str, str]], exc_info: Any = None) -> None:
            captured["status"] = status
            captured["headers"] = {k.lower(): v for k, v in resp_headers}

        resp_iter = wrapped(env, start_response)
        try:
            data = b"".join(resp_iter)
        finally:
            if hasattr(resp_iter, "close"):
                resp_iter.close()
        return captured["status"], captured["headers"], data

    st, hdrs, data = call_wsgi(
        "POST",
        "/orders/42",
        query="api_key=secret-k&page=1",
        body=json.dumps({"order_id": 42, "password": "pw-1"}).encode("utf-8"),
        headers={"Authorization": "Bearer secret", "X-Request-ID": "wsgi-tid-1"},
    )
    assert st == "200 OK"
    assert hdrs["x-request-id"] == "wsgi-tid-1"
    assert json.loads(data)["access_token"] == "tok-resp"
    assert closed_flag["closed"] is True

    call_wsgi("GET", "/health")
    call_wsgi("POST", "/big", body=json.dumps({"secret": "no-leak", "pad": "x" * 200}).encode("utf-8"))
    call_wsgi("GET", "/missing")
    with pytest.raises(RuntimeError, match="wsgi boom"):
        call_wsgi("GET", "/boom")

    fast_logd.close(2000)
    rows = _read_jsonl(log_file)
    paths = [r["path"] for r in rows]
    assert "/health" not in paths
    req_rows = [r for r in rows if r["phase"] == "request"]
    resp_rows = [r for r in rows if r["phase"] == "response"]
    assert len(req_rows) == 4
    assert len(resp_rows) == 4

    order_req = next(r for r in req_rows if r["path"] == "/orders/42")
    order_row = next(r for r in resp_rows if r["path"] == "/orders/42")
    assert order_row["trace_id"] == "wsgi-tid-1"
    assert order_row["route"] == "/orders/<id>"
    assert order_row["query"] == "api_key=******&page=1"
    assert order_req["request_headers"]["authorization"] == "******"
    assert order_req["request_body"]["password"] == "******"
    assert "request_headers" not in order_row
    assert "request_body" not in order_row
    assert order_row["response_body"]["access_token"] == "******"

    big_row = next(r for r in req_rows if r["path"] == "/big")
    assert "request_body_omitted" in big_row
    assert "no-leak" not in json.dumps(big_row)

    miss_row = next(r for r in resp_rows if r["path"] == "/missing")
    assert miss_row["level"] == "WARNING"
    assert miss_row["status"] == 404

    boom_row = next(r for r in resp_rows if r["path"] == "/boom")
    assert boom_row["level"] == "ERROR"
    assert boom_row["status"] == 500
    assert "wsgi boom" in boom_row["exc"]


def test_flask_instrumentation(daemon: DaemonHandle) -> None:
    flask = pytest.importorskip("flask")
    log_file = daemon.log_dir / "flask.jsonl"
    app = flask.Flask(__name__)
    instrument_flask(
        app,
        addr=daemon.addr,
        file=log_file,
        console=False,
        serialize=True,
        auto_close_on_shutdown=False,
        log_request_headers=("authorization",),
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
    )

    @app.get("/health")
    def health() -> Any:
        return {"ok": True}

    @app.post("/users/<user_id>")
    def update_user(user_id: str) -> Any:
        data = flask.request.get_json()
        return {"user_id": user_id, "echo_pwd_len": len(data["password"]), "token": "resp-secret"}

    @app.get("/fail")
    def fail() -> Any:
        raise ValueError("flask failure")

    app.config["TESTING"] = False
    tc = app.test_client()
    r_health = tc.get("/health")
    assert r_health.status_code == 200
    _ = r_health.get_data()
    resp = tc.post(
        "/users/99?token=q-secret",
        headers={"Authorization": "Bearer abc", "X-Request-ID": "flask-t1"},
        json={"name": "alice", "password": "pw"},
    )
    assert resp.status_code == 200
    assert resp.headers["X-Request-ID"] == "flask-t1"
    assert resp.get_json()["user_id"] == "99"
    r_404 = tc.get("/not-exist")
    assert r_404.status_code == 404
    _ = r_404.get_data()
    r_500 = tc.get("/fail")
    assert r_500.status_code == 500
    _ = r_500.get_data()

    fast_logd.close(2000)
    rows = [r for r in _read_jsonl(log_file) if r.get("direction") == "inbound"]
    assert all(r["path"] != "/health" for r in rows)

    u_req = next(r for r in rows if r["path"] == "/users/99" and r["phase"] == "request")
    u_row = next(r for r in rows if r["path"] == "/users/99" and r["phase"] == "response")
    assert u_row["route"] == "/users/<user_id>"
    assert u_row["trace_id"] == "flask-t1"
    assert u_row["query"] == "token=******"
    assert u_req["request_headers"]["authorization"] == "******"
    assert u_req["request_body"]["password"] == "******"
    assert u_row["response_body"]["token"] == "******"

    not_found = next(r for r in rows if r["path"] == "/not-exist" and r["phase"] == "response")
    assert not_found["level"] == "WARNING"
    assert not_found["status"] == 404

    fail_row = next(r for r in rows if r["path"] == "/fail" and r["phase"] == "response")
    assert fail_row["level"] == "ERROR"
    assert fail_row["status"] == 500


def test_aiohttp_web_instrumentation(daemon: DaemonHandle) -> None:
    aiohttp = pytest.importorskip("aiohttp")
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer

    log_file = daemon.log_dir / "aiohttp_web.jsonl"

    async def _run() -> None:
        app = web.Application()
        instrument_aiohttp_web(
            app,
            addr=daemon.addr,
            file=log_file,
            console=False,
            serialize=True,
            auto_close_on_shutdown=False,
            log_request_headers=("authorization",),
            log_response_headers=("x-request-id",),
            log_request_body=True,
            log_response_body=True,
            max_body_bytes=128,
            redact_sensitive=True,
        )

        async def health(_req: web.Request) -> web.Response:
            return web.json_response({"ok": True})

        async def create_item(req: web.Request) -> web.Response:
            body = await req.json()
            return web.json_response(
                {"item": req.match_info["item_id"], "seen": body["name"], "access_token": "tok-aio"}
            )

        async def not_found(_req: web.Request) -> web.Response:
            raise web.HTTPNotFound(text="missing")

        async def stream_out(req: web.Request) -> web.StreamResponse:
            sr = web.StreamResponse(status=200, headers={"Content-Type": "text/plain"})
            await sr.prepare(req)
            await sr.write(b"chunk-1")
            await sr.write_eof()
            return sr

        async def boom(_req: web.Request) -> web.Response:
            raise RuntimeError("aiohttp boom")

        app.router.add_get("/health", health)
        app.router.add_post("/items/{item_id}", create_item)
        app.router.add_get("/missing", not_found)
        app.router.add_get("/stream", stream_out)
        app.router.add_get("/boom", boom)

        async with TestClient(TestServer(app)) as cli:
            assert (await cli.get("/health")).status == 200
            r = await cli.post(
                "/items/7?api_key=k-aio",
                headers={"Authorization": "Bearer secret-a", "X-Request-ID": "aio-web-t1"},
                json={"name": "widget", "password": "secret-p"},
            )
            assert r.status == 200
            assert r.headers["x-request-id"] == "aio-web-t1"
            assert (await r.json())["seen"] == "widget"

            r_big = await cli.post(
                "/items/8",
                json={"name": "big-item", "secret": "omit-me", "pad": "y" * 200},
            )
            assert r_big.status == 200

            r_404 = await cli.get("/missing")
            assert r_404.status == 404
            assert "x-request-id" in r_404.headers

            r_stream = await cli.get("/stream")
            assert r_stream.status == 200
            assert await r_stream.read() == b"chunk-1"

            r_500 = await cli.get("/boom")
            assert r_500.status == 500

    asyncio.run(_run())
    fast_logd.close(2000)

    rows = [r for r in _read_jsonl(log_file) if r.get("direction") == "inbound"]
    assert all(r["path"] != "/health" for r in rows)

    item_req = next(r for r in rows if r["path"] == "/items/7" and r["phase"] == "request")
    item_row = next(r for r in rows if r["path"] == "/items/7" and r["phase"] == "response")
    assert item_row["route"] == "/items/{item_id}"
    assert item_row["trace_id"] == "aio-web-t1"
    assert item_row["query"] == "api_key=******"
    assert item_req["request_headers"]["authorization"] == "******"
    assert item_req["request_body"]["password"] == "******"
    assert item_row["response_body"]["access_token"] == "******"

    big_row = next(r for r in rows if r["path"] == "/items/8" and r["phase"] == "request")
    assert "request_body_omitted" in big_row
    assert "omit-me" not in json.dumps(big_row)

    miss_row = next(r for r in rows if r["path"] == "/missing" and r["phase"] == "response")
    assert miss_row["level"] == "WARNING"
    assert miss_row["status"] == 404

    stream_row = next(r for r in rows if r["path"] == "/stream" and r["phase"] == "response")
    assert stream_row["status"] == 200
    assert "response_body" not in stream_row

    boom_row = next(r for r in rows if r["path"] == "/boom" and r["phase"] == "response")
    assert boom_row["level"] == "ERROR"
    assert boom_row["status"] == 500
    assert "aiohttp boom" in boom_row["exc"]


def test_tornado_server_instrumentation_and_mixin(daemon: DaemonHandle) -> None:
    tornado_web = pytest.importorskip("tornado.web")
    tornado_http = pytest.importorskip("tornado.httpserver")
    tornado_ioloop = pytest.importorskip("tornado.ioloop")

    log_file = daemon.log_dir / "tornado.jsonl"
    ready = threading.Event()
    port_holder = {"port": 0, "loop": None, "server": None, "mixin_server": None, "mixin_port": 0}

    def _run_server() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        io_loop = tornado_ioloop.IOLoop.current()

        class HealthHandler(tornado_web.RequestHandler):
            def get(self) -> None:
                self.write({"ok": True})

        class OrderHandler(tornado_web.RequestHandler):
            def post(self) -> None:
                body = json.loads(self.request.body.decode("utf-8"))
                self.write({"ok": True, "item": body["item"], "token": "resp-torn-secret"})

        class BoomHandler(tornado_web.RequestHandler):
            def get(self) -> None:
                raise RuntimeError("tornado boom")

        class MixinHandler(TornadoAuditMixin, tornado_web.RequestHandler):
            audit_config = InboundAuditConfig(
                logger_name="tornado.mixin",
                log_response_body=True,
                redact_sensitive=True,
            )

            def get(self) -> None:
                self.write({"mixin": True, "password": "mix-secret"})

        app = tornado_web.Application(
            [
                (r"/health", HealthHandler),
                (r"/orders", OrderHandler),
                (r"/boom", BoomHandler),
            ]
        )
        instrument_tornado(
            app,
            addr=daemon.addr,
            file=log_file,
            console=False,
            serialize=True,
            auto_close_on_shutdown=False,
            log_request_headers=("authorization",),
            log_request_body=True,
            log_response_body=True,
            redact_sensitive=True,
        )

        mixin_app = tornado_web.Application([(r"/mixin", MixinHandler)], log_function=lambda _h: None)

        port = _free_port()
        mixin_port = _free_port()
        server = tornado_http.HTTPServer(app)
        server.listen(port, address="127.0.0.1")
        mixin_server = tornado_http.HTTPServer(mixin_app)
        mixin_server.listen(mixin_port, address="127.0.0.1")

        port_holder["port"] = port
        port_holder["mixin_port"] = mixin_port
        port_holder["loop"] = io_loop
        port_holder["server"] = server
        port_holder["mixin_server"] = mixin_server
        ready.set()
        io_loop.start()
        loop.close()

    t = threading.Thread(target=_run_server, daemon=True)
    t.start()
    assert ready.wait(timeout=5.0)
    try:
        base = f"http://127.0.0.1:{port_holder['port']}"
        with urllib.request.urlopen(f"{base}/health") as r:
            assert r.status == 200

        req = urllib.request.Request(
            f"{base}/orders?api_key=torn-k",
            data=json.dumps({"item": "book", "password": "torn-pw"}).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer torn-auth",
                "X-Request-ID": "torn-t1",
            },
            method="POST",
        )
        with urllib.request.urlopen(req) as r:
            assert r.status == 200
            assert r.headers["x-request-id"] == "torn-t1"
            assert json.loads(r.read())["item"] == "book"

        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/boom")
        assert exc_info.value.code == 500

        with urllib.request.urlopen(f"http://127.0.0.1:{port_holder['mixin_port']}/mixin") as r:
            assert r.status == 200
            assert json.loads(r.read())["mixin"] is True
    finally:
        io_loop = port_holder["loop"]
        if io_loop is not None:
            io_loop.add_callback(io_loop.stop)
        t.join(timeout=5.0)

    fast_logd.close(2000)
    rows = [r for r in _read_jsonl(log_file) if r.get("direction") == "inbound"]
    assert all(r["path"] != "/health" for r in rows)

    ord_req = next(r for r in rows if r["path"] == "/orders" and r["phase"] == "request")
    ord_row = next(r for r in rows if r["path"] == "/orders" and r["phase"] == "response")
    assert ord_row["trace_id"] == "torn-t1"
    assert ord_row["query"] == "api_key=******"
    assert ord_req["request_headers"]["authorization"] == "******"
    assert ord_req["request_body"]["password"] == "******"
    assert ord_row["response_body"]["token"] == "******"

    boom_row = next(r for r in rows if r["path"] == "/boom" and r["phase"] == "response")
    assert boom_row["level"] == "ERROR"
    assert boom_row["status"] == 500
    assert "tornado boom" in boom_row["exc"]

    mix_row = next(r for r in rows if r["path"] == "/mixin" and r["phase"] == "response")
    assert mix_row["logger"] == "tornado.mixin"
    assert mix_row["response_body"]["password"] == "******"


def test_sanic_instrumentation(daemon: DaemonHandle) -> None:
    sanic = pytest.importorskip("sanic")
    from sanic import response

    log_file = daemon.log_dir / "sanic.jsonl"
    app = sanic.Sanic("fast_logd_test_sanic")
    app.config.ACCESS_LOG = False
    instrument_sanic(
        app,
        addr=daemon.addr,
        file=log_file,
        console=False,
        serialize=True,
        auto_close_on_shutdown=False,
        log_request_headers=("authorization",),
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
    )

    @app.get("/health")
    async def health(_req: Any) -> Any:
        return response.json({"ok": True})

    @app.post("/users/<user_id>")
    async def create_user(req: Any, user_id: str) -> Any:
        return response.json({"user_id": user_id, "echo": req.json["name"], "token": "sanic-secret"})

    @app.get("/stream")
    async def stream_resp(_req: Any) -> Any:
        async def _gen(res: Any) -> None:
            await res.write(b"hello")

        return response.ResponseStream(_gen, content_type="text/plain")

    port = _free_port()

    async def _run_sanic() -> None:
        import urllib.error
        import urllib.request

        srv = await app.create_server(host="127.0.0.1", port=port, return_asyncio_server=True)
        await srv.startup()
        await srv.after_start()
        try:
            base = f"http://127.0.0.1:{port}"

            def _do_requests() -> None:
                with urllib.request.urlopen(f"{base}/health") as r_h:
                    assert r_h.status == 200

                req = urllib.request.Request(
                    f"{base}/users/55?api_key=sanic-k",
                    data=json.dumps({"name": "bob", "password": "sanic-pw"}).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": "Bearer sanic-a",
                        "X-Request-ID": "sanic-t1",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req) as r_u:
                    assert r_u.status == 200
                    assert r_u.headers["x-request-id"] == "sanic-t1"
                    assert json.loads(r_u.read())["echo"] == "bob"

                with pytest.raises(urllib.error.HTTPError) as exc_info:
                    urllib.request.urlopen(f"{base}/nope")
                assert exc_info.value.code == 404

                with urllib.request.urlopen(f"{base}/stream") as r_s:
                    assert r_s.status == 200
                    assert r_s.read() == b"hello"

            await asyncio.to_thread(_do_requests)
        finally:
            await srv.before_stop()
            await srv.close()
            await srv.after_stop()

    asyncio.run(_run_sanic())

    fast_logd.close(2000)
    rows = [r for r in _read_jsonl(log_file) if r.get("direction") == "inbound"]
    assert all(r["path"] != "/health" for r in rows)

    u_req = next(r for r in rows if r["path"] == "/users/55" and r["phase"] == "request")
    u_row = next(r for r in rows if r["path"] == "/users/55" and r["phase"] == "response")
    assert u_row["trace_id"] == "sanic-t1"
    assert u_row["query"] == "api_key=******"
    assert u_req["request_headers"]["authorization"] == "******"
    assert u_req["request_body"]["password"] == "******"
    assert u_row["response_body"]["token"] == "******"
    assert "user_id" in u_row["route"]

    miss_row = next(r for r in rows if r["path"] == "/nope" and r["phase"] == "response")
    assert miss_row["level"] == "WARNING"
    assert miss_row["status"] == 404

    stream_row = next(r for r in rows if r["path"] == "/stream" and r["phase"] == "response")
    assert stream_row["status"] == 200
    assert "response_body" not in stream_row
