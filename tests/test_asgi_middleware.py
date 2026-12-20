from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Iterator

import pytest
from fastapi import FastAPI, WebSocket
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient
from pydantic import BaseModel

import fast_logd
from fast_logd_net import ASGIAccessLogMiddleware, instrument_fastapi, instrument_starlette

if TYPE_CHECKING:
    from conftest import DaemonHandle


class NestedCreds(BaseModel):
    client_secret: str
    region: str


class LoginPayload(BaseModel):
    username: str
    password: str
    nested: NestedCreds


def _read_access_rows(json_log) -> list[dict]:
    return [
        row
        for line in json_log.read_text(encoding="utf-8").splitlines()
        if (row := json.loads(line)).get("logger") == "asgi.access"
    ]


def test_fastapi_access_log_trace_propagation_and_route_template(daemon: DaemonHandle) -> None:
    text_log = daemon.log_dir / "access.log"
    json_log = daemon.log_dir / "access.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO", filters=["httpx", "httpx2"])
    fast_logd.add_file(json_log, level="INFO", serialize=True, filters=["httpx", "httpx2"])

    app = FastAPI()
    app.add_middleware(ASGIAccessLogMiddleware)
    biz_logger = logging.getLogger("biz.orders")

    @app.get("/orders/{order_id}")
    async def get_order(order_id: int, verbose: int = 0):
        biz_logger.info("loading order=%d verbose=%d", order_id, verbose)
        return {"order_id": order_id, "trace_id": fast_logd.get_trace_id()}

    with TestClient(app) as tc:
        r1 = tc.get("/orders/1001?verbose=1", headers={"X-Request-ID": "req-custom-1"})
        assert r1.status_code == 200
        assert r1.headers["x-request-id"] == "req-custom-1"
        assert r1.json()["trace_id"] == "req-custom-1"

        r2 = tc.get("/orders/2002")
        assert r2.status_code == 200
        auto_tid = r2.headers["x-request-id"]
        assert len(auto_tid) == 32
        assert r2.json()["trace_id"] == auto_tid

    assert fast_logd.flush(3000)

    text = text_log.read_text(encoding="utf-8")
    assert "trace=req-custom-1" in text
    assert "loading order=1001 verbose=1" in text
    assert "GET /orders/1001?verbose=1 200" in text

    rows = [json.loads(line) for line in json_log.read_text(encoding="utf-8").splitlines()]
    access_rows = [r for r in rows if r["logger"] == "asgi.access"]
    req_rows = [r for r in access_rows if r["phase"] == "request"]
    resp_rows = [r for r in access_rows if r["phase"] == "response"]
    assert len(req_rows) == 2
    assert len(resp_rows) == 2
    assert req_rows[0]["trace_id"] == "req-custom-1"
    assert resp_rows[0]["trace_id"] == "req-custom-1"
    assert resp_rows[0]["path"] == "/orders/1001"
    assert resp_rows[0]["route"] == "/orders/{order_id}"
    assert resp_rows[0]["query"] == "verbose=1"
    assert resp_rows[0]["status"] == 200
    assert resp_rows[1]["trace_id"] == auto_tid


def test_zero_double_read_post_json_and_off_gil_redaction(daemon: DaemonHandle) -> None:
    text_log = daemon.log_dir / "audit.log"
    json_log = daemon.log_dir / "audit.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO", filters=["httpx", "httpx2"])
    fast_logd.add_file(json_log, level="INFO", serialize=True, filters=["httpx", "httpx2"])

    app = FastAPI()
    app.add_middleware(
        ASGIAccessLogMiddleware,
        log_request_headers=("user-agent", "authorization", "x-api-key"),
        log_request_body=True,
        redact_sensitive=True,
    )

    @app.post("/login")
    async def login(payload: LoginPayload):
        # Endpoint must receive the original unredacted payload cleanly.
        return {
            "user": payload.username,
            "pwd_len": len(payload.password),
            "sec_len": len(payload.nested.client_secret),
        }

    with TestClient(app) as tc:
        resp = tc.post(
            "/login",
            json={
                "username": "alice",
                "password": "my-super-password",
                "nested": {"client_secret": "sec-999", "region": "us-east"},
            },
            headers={
                "Authorization": "Bearer secret-jwt",
                "X-API-Key": "ak-secret-123",
                "User-Agent": "pytest-client",
                "X-Ignored-Header": "should-not-log",
            },
        )
        assert resp.status_code == 200
        assert resp.json() == {"user": "alice", "pwd_len": 17, "sec_len": 7}

    assert fast_logd.flush(3000)

    text = text_log.read_text(encoding="utf-8")
    assert "my-super-password" not in text
    assert "sec-999" not in text
    assert "secret-jwt" not in text
    assert "ak-secret-123" not in text
    assert "should-not-log" not in text

    rows = _read_access_rows(json_log)
    assert len(rows) == 2
    row = next(r for r in rows if r["phase"] == "request")
    resp_row = next(r for r in rows if r["phase"] == "response")
    assert row["request_headers"]["authorization"] == "******"
    assert row["request_headers"]["x-api-key"] == "******"
    assert row["request_headers"]["user-agent"] == "pytest-client"
    assert "x-ignored-header" not in row["request_headers"]
    assert row["request_body"]["username"] == "alice"
    assert row["request_body"]["password"] == "******"
    assert row["request_body"]["nested"]["client_secret"] == "******"
    assert row["request_body"]["nested"]["region"] == "us-east"
    assert "request_headers" not in resp_row
    assert "request_body" not in resp_row


def test_oversize_body_safe_omission_and_truncation(daemon: DaemonHandle) -> None:
    json_log = daemon.log_dir / "oversize.jsonl"
    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(json_log, level="INFO", serialize=True)

    app_safe = FastAPI()
    app_safe.add_middleware(
        ASGIAccessLogMiddleware,
        log_request_body=True,
        max_body_bytes=48,
        redact_sensitive=True,
    )

    @app_safe.post("/big")
    async def big_safe(data: dict[str, str]):
        return {"len": len(data["blob"])}

    app_raw = FastAPI()
    app_raw.add_middleware(
        ASGIAccessLogMiddleware,
        log_request_body=True,
        max_body_bytes=48,
        redact_sensitive=False,
    )

    @app_raw.post("/big-raw")
    async def big_raw(data: dict[str, str]):
        return {"len": len(data["blob"])}

    big_payload = {"password": "must-never-leak", "blob": "A" * 300}
    with TestClient(app_safe) as tc:
        r1 = tc.post("/big", json=big_payload)
        assert r1.status_code == 200
        assert r1.json() == {"len": 300}

    with TestClient(app_raw) as tc:
        r2 = tc.post("/big-raw", json={"blob": "B" * 300})
        assert r2.status_code == 200
        assert r2.json() == {"len": 300}

    assert fast_logd.flush(3000)
    raw_text = json_log.read_text(encoding="utf-8")
    assert "must-never-leak" not in raw_text

    rows = _read_access_rows(json_log)
    req_rows = [r for r in rows if r["phase"] == "request"]
    assert len(req_rows) == 2
    assert "request_body_omitted" in req_rows[0]
    assert "request_body" not in req_rows[0]
    assert req_rows[1]["request_body"].endswith("...(truncated)")


def test_streaming_response_and_websocket_passthrough(daemon: DaemonHandle) -> None:
    json_log = daemon.log_dir / "stream.jsonl"
    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(json_log, level="INFO", serialize=True)

    app = FastAPI()
    app.add_middleware(ASGIAccessLogMiddleware, log_request_body=True)

    @app.get("/sse")
    async def sse():
        def gen() -> Iterator[str]:
            for i in range(3):
                yield f"data: item-{i}\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.websocket("/ws")
    async def ws_endpoint(websocket: WebSocket):
        await websocket.accept()
        msg = await websocket.receive_text()
        await websocket.send_text(f"echo:{msg}")
        await websocket.close()

    with TestClient(app) as tc:
        resp = tc.get("/sse")
        assert resp.status_code == 200
        assert resp.text == "data: item-0\n\ndata: item-1\n\ndata: item-2\n\n"

        with tc.websocket_connect("/ws") as ws:
            ws.send_text("hello")
            assert ws.receive_text() == "echo:hello"

    assert fast_logd.flush(3000)
    rows = _read_access_rows(json_log)
    assert [r["phase"] for r in rows] == ["request", "response"]
    assert rows[1]["path"] == "/sse"
    assert rows[1]["status"] == 200


def test_exclude_paths_slow_requests_4xx_and_unhandled_500(daemon: DaemonHandle) -> None:
    text_log = daemon.log_dir / "levels.log"
    json_log = daemon.log_dir / "levels.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO", filters=["httpx", "httpx2"])
    fast_logd.add_file(json_log, level="INFO", serialize=True, filters=["httpx", "httpx2"])

    app = FastAPI()
    app.add_middleware(
        ASGIAccessLogMiddleware,
        exclude_paths=("/health",),
        exclude_prefixes=("/static/",),
        slow_request_ms=25.0,
        warn_on_4xx=True,
        clean_traceback=True,
    )

    @app.get("/health")
    async def health():
        return {"ok": True}

    @app.get("/static/app.js")
    async def static_js():
        return {"js": True}

    @app.get("/slow")
    async def slow():
        time.sleep(0.04)
        return {"slow": True}

    def boom_inner() -> float:
        return 1 / 0

    @app.get("/crash")
    async def crash():
        return {"val": boom_inner()}

    with TestClient(app, raise_server_exceptions=False) as tc:
        assert tc.get("/health").status_code == 200
        assert tc.get("/static/app.js").status_code == 200
        assert tc.get("/slow").status_code == 200
        assert tc.get("/not-found").status_code == 404
        assert tc.get("/crash", headers={"X-Request-ID": "tx-crash-500"}).status_code == 500

    assert fast_logd.flush(3000)
    rows = _read_access_rows(json_log)
    by_path = {r["path"]: r for r in rows}

    assert "/health" not in by_path
    assert "/static/app.js" not in by_path

    assert by_path["/slow"]["level"] == "WARNING"
    assert by_path["/slow"]["slow"] is True

    assert by_path["/not-found"]["level"] == "WARNING"
    assert by_path["/not-found"]["status"] == 404

    assert by_path["/crash"]["level"] == "ERROR"
    assert by_path["/crash"]["status"] == 500
    assert by_path["/crash"]["trace_id"] == "tx-crash-500"
    assert "ZeroDivisionError" in by_path["/crash"]["exc"]
    assert "in boom_inner" in by_path["/crash"]["exc"]
    assert "framework frame(s) hidden" in by_path["/crash"]["exc"]


def test_trust_proxy_headers_and_granian_string_port(daemon: DaemonHandle) -> None:
    json_log = daemon.log_dir / "proxy.jsonl"
    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(json_log, level="INFO", serialize=True)

    async def raw_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    mw = ASGIAccessLogMiddleware(raw_app, trust_proxy_headers=True)

    async def run() -> None:
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/ping",
            "query_string": b"",
            "headers": [(b"x-forwarded-for", b"203.0.113.42, 10.0.0.5")],
            "client": ("127.0.0.1", "54321"),  # Granian passes port as str
        }

        async def recv():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(_msg):
            return None

        await mw(scope, recv, send)

    asyncio.run(run())
    assert fast_logd.flush(3000)

    rows = [json.loads(line) for line in json_log.read_text(encoding="utf-8").splitlines()]
    assert [r["phase"] for r in rows] == ["request", "response"]
    assert rows[0]["client_ip"] == "203.0.113.42"
    assert rows[0]["client_port"] == 54321
    assert rows[1]["client_ip"] == "203.0.113.42"
    assert rows[1]["client_port"] == 54321


def test_instrument_fastapi_preserves_lifespan_and_flushes_on_shutdown(
    daemon: DaemonHandle,
) -> None:
    events: list[str] = []
    api_log = daemon.log_dir / "instrumented.log"

    @asynccontextmanager
    async def user_lifespan(_app: FastAPI):
        events.append("startup")
        yield
        events.append("shutdown")

    app = FastAPI(lifespan=user_lifespan)

    @app.get("/ping")
    async def ping():
        return {"pong": True}

    fast_logd.close(1000)
    instrument_fastapi(
        app,
        addr=daemon.addr,
        console=False,
        file=api_log,
        level="INFO",
    )

    with TestClient(app) as tc:
        r = tc.get("/ping")
        assert r.status_code == 200

    assert events == ["startup", "shutdown"]
    # Lifespan exit must have automatically flushed & closed fast-logd!
    assert fast_logd.get_client() is None
    assert "GET /ping 200" in api_log.read_text(encoding="utf-8")


def test_graceful_fallback_without_fast_logd_configured(caplog: pytest.LogCaptureFixture) -> None:
    fast_logd.close(1000)
    app = FastAPI()
    app.add_middleware(ASGIAccessLogMiddleware)

    @app.get("/hello")
    async def hello():
        return {"hi": True}

    with caplog.at_level(logging.INFO, logger="asgi.access"):
        with TestClient(app) as tc:
            assert tc.get("/hello").status_code == 200

    assert any("GET /hello 200" in rec.message for rec in caplog.records)


def test_pure_starlette_middleware_and_route_template(daemon: DaemonHandle) -> None:
    from starlette.applications import Starlette
    from starlette.middleware import Middleware
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient as StarletteTestClient

    json_log = daemon.log_dir / "starlette.jsonl"
    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(json_log, level="INFO", serialize=True)

    async def update_user(request: Request) -> JSONResponse:
        body = await request.json()
        return JSONResponse(
            {
                "user_id": request.path_params["user_id"],
                "trace_id": fast_logd.get_trace_id(),
                "pwd_len": len(body["password"]),
            }
        )

    app = Starlette(
        routes=[Route("/users/{user_id}", update_user, methods=["POST"])],
        middleware=[
            Middleware(
                ASGIAccessLogMiddleware,
                log_request_headers=("authorization", "user-agent"),
                log_request_body=True,
                redact_sensitive=True,
            )
        ],
    )

    with StarletteTestClient(app) as tc:
        resp = tc.post(
            "/users/u-42",
            json={"name": "bob", "password": "starlette-secret"},
            headers={"Authorization": "Bearer s-tok", "X-Request-ID": "st-req-1"},
        )
        assert resp.status_code == 200
        assert resp.headers["x-request-id"] == "st-req-1"
        assert resp.json() == {"user_id": "u-42", "trace_id": "st-req-1", "pwd_len": 16}

    assert fast_logd.flush(3000)
    rows = _read_access_rows(json_log)
    req_row = next(r for r in rows if r["phase"] == "request")
    resp_row = next(r for r in rows if r["phase"] == "response")
    assert resp_row["route"] == "/users/{user_id}"
    assert resp_row["path"] == "/users/u-42"
    assert req_row["trace_id"] == "st-req-1"
    assert resp_row["trace_id"] == "st-req-1"
    assert req_row["request_headers"]["authorization"] == "******"
    assert req_row["request_body"]["name"] == "bob"
    assert req_row["request_body"]["password"] == "******"
    assert "request_headers" not in resp_row
    assert "request_body" not in resp_row


def test_instrument_starlette_preserves_lifespan_and_flushes(daemon: DaemonHandle) -> None:
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient as StarletteTestClient

    events: list[str] = []
    st_log = daemon.log_dir / "starlette_inst.log"

    @asynccontextmanager
    async def st_lifespan(_app: Starlette):
        events.append("start")
        yield
        events.append("stop")

    async def ping(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    app = Starlette(routes=[Route("/ping", ping)], lifespan=st_lifespan)
    fast_logd.close(1000)
    instrument_starlette(app, addr=daemon.addr, console=False, file=st_log, level="INFO")

    with StarletteTestClient(app) as tc:
        assert tc.get("/ping").status_code == 200

    assert events == ["start", "stop"]
    assert fast_logd.get_client() is None
    assert "GET /ping 200" in st_log.read_text(encoding="utf-8")


def test_inbound_query_and_bidirectional_response_redaction(daemon: DaemonHandle) -> None:
    from fastapi.responses import JSONResponse, Response

    text_log = daemon.log_dir / "inbound_bidi.log"
    json_log = daemon.log_dir / "inbound_bidi.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO", filters=["httpx", "httpx2"])
    fast_logd.add_file(json_log, level="INFO", serialize=True, filters=["httpx", "httpx2"])

    app = FastAPI()
    app.add_middleware(
        ASGIAccessLogMiddleware,
        log_request_headers=("authorization", "content-type"),
        log_response_headers=("set-cookie", "x-server"),
        log_request_body=True,
        log_response_body=True,
        max_body_bytes=4096,
        max_response_body_bytes=120,
        redact_sensitive=True,
    )

    @app.post("/auth/token")
    async def issue_token(payload: dict):
        return JSONResponse(
            {"ok": True, "access_token": "jwt-resp-secret", "user": payload["user"]},
            headers={"Set-Cookie": "sid=cookie-secret", "X-Server": "api-1"},
        )

    @app.get("/big-resp")
    async def big_resp():
        return JSONResponse({"secret": "never-leak", "pad": "x" * 200})

    @app.get("/binary")
    async def binary_resp():
        return Response(content=b"\x89PNG\r\n\x1a\n", media_type="image/png")

    with TestClient(app) as tc:
        r1 = tc.post(
            "/auth/token?api_key=sk_in_query&scope=read",
            headers={"Authorization": "Bearer in-header-secret"},
            json={"user": "alice", "password": "in-body-secret"},
        )
        assert r1.status_code == 200
        assert r1.json()["access_token"] == "jwt-resp-secret"

        r2 = tc.get("/big-resp")
        assert r2.status_code == 200

        r3 = tc.get("/binary")
        assert r3.status_code == 200

    assert fast_logd.flush(3000)

    text = text_log.read_text(encoding="utf-8")
    for secret in ("sk_in_query", "in-header-secret", "in-body-secret", "jwt-resp-secret", "cookie-secret", "never-leak"):
        assert secret not in text
    assert "api_key=******&scope=read" in text

    rows = _read_access_rows(json_log)
    req_rows = [r for r in rows if r["phase"] == "request"]
    resp_rows = [r for r in rows if r["phase"] == "response"]
    assert len(req_rows) == 3
    assert len(resp_rows) == 3

    req1 = req_rows[0]
    assert req1["direction"] == "inbound"
    assert req1["query"] == "api_key=******&scope=read"
    assert req1["request_headers"]["authorization"] == "******"
    assert req1["request_body"]["password"] == "******"
    assert "response_headers" not in req1
    assert "response_body" not in req1

    row1 = resp_rows[0]
    assert row1["direction"] == "inbound"
    assert row1["query"] == "api_key=******&scope=read"
    assert "request_headers" not in row1
    assert "request_body" not in row1
    assert row1["response_headers"]["set-cookie"] == "******"
    assert row1["response_headers"]["x-server"] == "api-1"
    assert row1["response_body"]["access_token"] == "******"
    assert row1["response_body"]["user"] == "alice"

    row2 = resp_rows[1]
    assert "response_body" not in row2
    assert "exceeds max_response_body_bytes" in row2["response_body_omitted"]

    row3 = resp_rows[2]
    assert "response_body" not in row3
    assert "response_body_omitted" not in row3


def test_instrument_fastapi_forwards_auto_spawn_options(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict] = []

    class DummyClient:
        def close(self, timeout_ms: int = 2000) -> bool:
            return True

    def fake_configure(**kwargs):
        captured.append(kwargs)
        return DummyClient()

    fast_logd.close(1000)
    monkeypatch.setattr(fast_logd, "configure", fake_configure)

    app1 = FastAPI()
    instrument_fastapi(app1, file="logs/a.log", console=False)
    assert "auto_spawn" not in captured[0]
    assert "daemon_allowed_dirs" not in captured[0]
    assert "daemon_parent_pid" not in captured[0]

    app2 = FastAPI()
    instrument_fastapi(
        app2,
        file="logs/b.log",
        console=False,
        auto_spawn=True,
        daemon_allowed_dirs=["logs"],
        daemon_parent_pid=1234,
    )
    assert captured[1]["auto_spawn"] is True
    assert captured[1]["daemon_allowed_dirs"] == ["logs"]
    assert captured[1]["daemon_parent_pid"] == 1234


def test_gzip_response_omitted_and_non_utf8_charset_decoded(daemon: DaemonHandle) -> None:
    from fastapi.middleware.gzip import GZipMiddleware
    from fastapi.responses import Response

    json_log = daemon.log_dir / "encoding.jsonl"
    fast_logd.configure(addr=daemon.addr, file=json_log, console=False, serialize=True, level="INFO")

    # Case 1: GZipMiddleware registered BEFORE instrument_app (LIFO -> audit sits outside gzip).
    app_outer = FastAPI()

    @app_outer.get("/small")
    async def small_outer() -> dict[str, str]:
        return {"msg": "你好"}

    @app_outer.get("/large")
    async def large_outer() -> dict[str, str]:
        return {"msg": "你好" * 80}

    @app_outer.get("/gbk")
    async def gbk_ep() -> Response:
        return Response(content="你好世界".encode("gbk"), media_type="text/plain; charset=gbk")

    app_outer.add_middleware(GZipMiddleware, minimum_size=100)
    app_outer.add_middleware(ASGIAccessLogMiddleware, logger_name="enc.outer", log_response_body=True)

    # Case 2: ASGIAccessLogMiddleware registered BEFORE GZipMiddleware (audit sits inside gzip).
    app_inner = FastAPI()

    @app_inner.get("/large")
    async def large_inner() -> dict[str, str]:
        return {"msg": "你好" * 80}

    app_inner.add_middleware(ASGIAccessLogMiddleware, logger_name="enc.inner", log_response_body=True)
    app_inner.add_middleware(GZipMiddleware, minimum_size=100)

    with TestClient(app_outer) as tc:
        assert tc.get("/small", headers={"Accept-Encoding": "gzip"}).status_code == 200
        r_lg = tc.get("/large", headers={"Accept-Encoding": "gzip"})
        assert r_lg.status_code == 200
        assert r_lg.headers.get("content-encoding") == "gzip"
        assert tc.get("/gbk", headers={"Accept-Encoding": "identity"}).status_code == 200

    with TestClient(app_inner) as tc:
        r_in = tc.get("/large", headers={"Accept-Encoding": "gzip"})
        assert r_in.status_code == 200
        assert r_in.headers.get("content-encoding") == "gzip"

    fast_logd.close(2000)
    raw_text = json_log.read_text(encoding="utf-8")
    assert "\ufffd" not in raw_text

    rows = [json.loads(line) for line in raw_text.splitlines() if line.strip()]
    r_small = next(r for r in rows if r.get("logger") == "enc.outer" and r.get("path") == "/small" and r.get("phase") == "response")
    assert r_small["response_body"] == {"msg": "你好"}

    r_large_outer = next(r for r in rows if r.get("logger") == "enc.outer" and r.get("path") == "/large" and r.get("phase") == "response")
    assert "response_body" not in r_large_outer
    assert r_large_outer["response_body_omitted"] == "content-encoding: gzip"

    r_gbk = next(r for r in rows if r.get("logger") == "enc.outer" and r.get("path") == "/gbk" and r.get("phase") == "response")
    assert r_gbk["response_body"] == "你好世界"

    r_large_inner = next(r for r in rows if r.get("logger") == "enc.inner" and r.get("path") == "/large" and r.get("phase") == "response")
    assert r_large_inner["response_body"] == {"msg": "你好" * 80}


def test_exclude_methods_case_insensitive_asgi_and_wsgi(daemon: DaemonHandle) -> None:
    import io
    from fastapi.responses import Response
    from fast_logd_net import WSGIAccessLogMiddleware

    json_log = daemon.log_dir / "exclude_methods.jsonl"
    fast_logd.configure(addr=daemon.addr, file=json_log, console=False, serialize=True, level="INFO")

    app = FastAPI()
    app.add_middleware(ASGIAccessLogMiddleware, exclude_methods=("options", " head "))

    @app.api_route("/items", methods=["GET", "OPTIONS", "HEAD"])
    async def items() -> Response:
        return Response(content=b"ok", status_code=200)

    with TestClient(app) as tc:
        assert tc.options("/items").status_code == 200
        assert tc.head("/items").status_code == 200
        assert tc.get("/items").status_code == 200

    def wsgi_app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    wrapped = WSGIAccessLogMiddleware(wsgi_app, exclude_methods=("options",))
    for m in ("OPTIONS", "GET"):
        env = {
            "REQUEST_METHOD": m,
            "PATH_INFO": "/wsgi-items",
            "QUERY_STRING": "",
            "REMOTE_ADDR": "127.0.0.1",
            "wsgi.input": io.BytesIO(b""),
        }
        list(wrapped(env, lambda _s, _h, _e=None: None))

    fast_logd.close(2000)
    rows = [json.loads(line) for line in json_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    asgi_rows = [r for r in rows if r.get("logger") == "asgi.access"]
    wsgi_rows = [r for r in rows if r.get("logger") == "wsgi.access"]
    assert [(r["method"], r["phase"]) for r in asgi_rows] == [("GET", "request"), ("GET", "response")]
    assert [(r["method"], r["phase"]) for r in wsgi_rows] == [("GET", "request"), ("GET", "response")]


def test_split_request_response_realtime_order_fallback_and_combined_mode(
    daemon: DaemonHandle,
) -> None:
    json_log = daemon.log_dir / "split_modes.jsonl"
    fast_logd.configure(addr=daemon.addr, file=json_log, console=False, serialize=True, level="INFO")
    biz_log = logging.getLogger("biz.order_flow")

    app_split = FastAPI()
    app_split.add_middleware(
        ASGIAccessLogMiddleware,
        logger_name="split.access",
        log_request_body=True,
        log_response_body=True,
    )

    @app_split.post("/work")
    async def work(payload: dict):
        biz_log.info("inside handler user=%s", payload["user"])
        return {"ok": True, "password": "resp-secret"}

    @app_split.post("/early")
    async def early():
        # Deliberately return without reading request body.
        return {"early": True}

    app_combined = FastAPI()
    app_combined.add_middleware(
        ASGIAccessLogMiddleware,
        logger_name="combined.access",
        log_request_body=True,
        log_response_body=True,
        split_request_response=False,
    )

    @app_combined.post("/work")
    async def work_combined(payload: dict):
        return {"ok": True, "user": payload["user"]}

    with TestClient(app_split) as tc:
        assert tc.post("/work", json={"user": "alice", "password": "req-secret"}).status_code == 200
        assert tc.post("/early", json={"unused": "val"}).status_code == 200

    with TestClient(app_combined) as tc:
        assert tc.post("/work", json={"user": "bob", "password": "req-secret-2"}).status_code == 200

    fast_logd.close(2000)
    raw = json_log.read_text(encoding="utf-8")
    assert "req-secret" not in raw
    assert "resp-secret" not in raw
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]

    work_seq = [
        (r["logger"], r.get("phase"))
        for r in rows
        if r.get("path") == "/work" or r.get("logger") == "biz.order_flow"
        if r.get("logger") != "combined.access"
    ]
    assert work_seq == [
        ("split.access", "request"),
        ("biz.order_flow", None),
        ("split.access", "response"),
    ]
    req_msg = next(r["msg"] for r in rows if r.get("logger") == "split.access" and r.get("path") == "/work" and r.get("phase") == "request")
    resp_msg = next(r["msg"] for r in rows if r.get("logger") == "split.access" and r.get("path") == "/work" and r.get("phase") == "response")
    assert req_msg.startswith("--> POST /work ")
    assert resp_msg.startswith("<-- POST /work 200 ")

    early_phases = [r["phase"] for r in rows if r.get("logger") == "split.access" and r.get("path") == "/early"]
    assert early_phases == ["request", "response"]

    combined_rows = [r for r in rows if r.get("logger") == "combined.access"]
    assert len(combined_rows) == 1
    assert "phase" not in combined_rows[0]
    assert combined_rows[0]["request_body"]["password"] == "******"
    assert combined_rows[0]["response_body"]["user"] == "bob"
