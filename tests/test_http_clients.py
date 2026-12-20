from __future__ import annotations

import asyncio
import io
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any, Iterator

import aiohttp
import httpx
import httpx2
import niquests
import pytest
import requests
import urllib3
from fastapi import FastAPI
from fastapi.testclient import TestClient

import fast_logd
from fast_logd_net import (
    ASGIAccessLogMiddleware,
    AsyncAuditHttpx2Transport,
    AsyncAuditNiquestsSession,
    AsyncAuditTransport,
    AuditHTTPAdapter,
    AuditHttpx2Transport,
    AuditNiquestsSession,
    AuditPoolManager,
    AuditSession,
    AuditTransport,
    create_aiohttp_trace_config,
    instrument_aiohttp,
    instrument_http_clients,
    instrument_httpx,
    instrument_httpx2,
    instrument_niquests,
    instrument_requests,
    instrument_urllib,
    instrument_urllib3,
    uninstrument_aiohttp,
    uninstrument_http_clients,
    uninstrument_httpx,
    uninstrument_httpx2,
    uninstrument_niquests,
    uninstrument_requests,
    uninstrument_urllib,
    uninstrument_urllib3,
)

if TYPE_CHECKING:
    from conftest import DaemonHandle


class _DownstreamServer:
    """Real local HTTP server for wire-level testing of httpx, requests, and aiohttp."""

    def __init__(self) -> None:
        self.received_headers: list[dict[str, str]] = []
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _record(self) -> None:
                server_ref.received_headers.append(
                    {k.lower(): v for k, v in self.headers.items()}
                )

            def _send_json(self, status: int, body: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                self._record()
                if self.path.startswith("/slow"):
                    time.sleep(0.05)
                    self._send_json(200, {"ok": True, "slow": True})
                elif self.path.startswith("/not-found"):
                    self._send_json(404, {"error": "missing"})
                elif self.path.startswith("/boom"):
                    self._send_json(502, {"error": "bad gateway"})
                elif self.path.startswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", "/after-redirect")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path.startswith("/stream-big"):
                    raw = json.dumps({"secret": "must-not-leak", "pad": "z" * 400}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    for i in range(0, len(raw), 64):
                        self.wfile.write(raw[i : i + 64])
                        self.wfile.flush()
                elif self.path.startswith("/stream-ok"):
                    raw = json.dumps({"token": "stream-secret-tok", "chunks": 3}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    for i in range(0, len(raw), 16):
                        self.wfile.write(raw[i : i + 16])
                        self.wfile.flush()
                else:
                    self._send_json(
                        200,
                        {"ok": True, "echo_trace": self.headers.get("X-Request-ID", "")},
                        extra_headers={"Set-Cookie": "sid=resp-cookie-secret", "X-Downstream": "ds-1"},
                    )

            def do_POST(self) -> None:
                self._record()
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                try:
                    parsed = json.loads(raw.decode("utf-8")) if raw else {}
                except Exception:
                    parsed = {"raw_len": len(raw)}
                self._send_json(
                    200,
                    {
                        "received": parsed,
                        "access_token": "resp-access-secret-999",
                        "echo_trace": self.headers.get("X-Request-ID", ""),
                    },
                    extra_headers={"Set-Cookie": "sid=resp-cookie-secret", "X-Downstream": "ds-1"},
                )

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3)


@pytest.fixture()
def downstream() -> Iterator[_DownstreamServer]:
    srv = _DownstreamServer()
    try:
        yield srv
    finally:
        srv.close()


@pytest.fixture(autouse=True)
def _cleanup_http_patches() -> Iterator[None]:
    try:
        yield
    finally:
        uninstrument_http_clients()


def _read_http_rows(json_log) -> list[dict[str, Any]]:
    return [
        row
        for line in json_log.read_text(encoding="utf-8").splitlines()
        if (row := json.loads(line)).get("logger") == "http.client"
    ]


def test_httpx_sync_and_async_transports_bidirectional_redaction_and_streaming(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    text_log = daemon.log_dir / "httpx_transport.log"
    json_log = daemon.log_dir / "httpx_transport.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO", filters=["httpx"])
    fast_logd.add_file(json_log, level="INFO", serialize=True, filters=["httpx"])

    # 1. Sync AuditTransport: POST JSON + query redaction + streaming response + oversize omission
    with fast_logd.trace_context("httpx-sync-tid"):
        with httpx.Client(
            transport=AuditTransport(
                log_request_headers=("authorization", "content-type", "x-request-id"),
                log_response_headers=("set-cookie", "x-downstream"),
                log_request_body=True,
                log_response_body=True,
                max_body_bytes=4096,
                max_response_body_bytes=160,
                redact_sensitive=True,
            )
        ) as client:
            r1 = client.post(
                f"{downstream.base_url}/pay?api_key=sk_httpx_123&order=42",
                headers={"Authorization": "Bearer httpx-req-secret"},
                json={"user": "alice", "password": "httpx-pwd-secret"},
            )
            assert r1.status_code == 200
            assert r1.json()["echo_trace"] == "httpx-sync-tid"
            assert r1.json()["access_token"] == "resp-access-secret-999"

            # Streaming response under cap -> captured without breaking streaming
            with client.stream("GET", f"{downstream.base_url}/stream-ok") as s_ok:
                chunks = list(s_ok.iter_bytes())
                assert json.loads(b"".join(chunks))["chunks"] == 3

            # Oversize streaming response -> omitted cleanly without secret leak
            with client.stream("GET", f"{downstream.base_url}/stream-big") as s_big:
                data = json.loads(b"".join(s_big.iter_bytes()))
                assert data["secret"] == "must-not-leak"

    # 2. Async AsyncAuditTransport + network error logging
    async def run_async() -> None:
        with fast_logd.trace_context("httpx-async-tid"):
            async with httpx.AsyncClient(
                transport=AsyncAuditTransport(
                    log_request_headers=("authorization",),
                    log_response_headers=("set-cookie",),
                    log_request_body=True,
                    log_response_body=True,
                    redact_sensitive=True,
                )
            ) as aclient:
                r = await aclient.post(
                    f"{downstream.base_url}/async?token=async-url-secret&ok=1",
                    headers={"Authorization": "Bearer async-hdr-secret"},
                    json={"nested": {"client_secret": "async-body-secret"}, "n": 7},
                )
                assert r.status_code == 200
                assert r.json()["echo_trace"] == "httpx-async-tid"

                with pytest.raises(httpx.HTTPError):
                    await aclient.get("http://127.0.0.1:1/unreachable", timeout=0.5)

    asyncio.run(run_async())
    assert fast_logd.flush(3000)

    text = text_log.read_text(encoding="utf-8")
    for secret in (
        "sk_httpx_123",
        "httpx-req-secret",
        "httpx-pwd-secret",
        "resp-access-secret-999",
        "resp-cookie-secret",
        "stream-secret-tok",
        "must-not-leak",
        "async-url-secret",
        "async-hdr-secret",
        "async-body-secret",
    ):
        assert secret not in text, f"secret leaked into text log: {secret}"

    rows = _read_http_rows(json_log)
    assert len(rows) == 5

    # Sync POST row
    assert rows[0]["library"] == "httpx"
    assert rows[0]["direction"] == "outbound"
    assert rows[0]["trace_id"] == "httpx-sync-tid"
    assert "api_key=******&order=42" in rows[0]["url"]
    assert rows[0]["request_headers"]["authorization"] == "******"
    assert rows[0]["request_headers"]["x-request-id"] == "httpx-sync-tid"
    assert rows[0]["response_headers"]["set-cookie"] == "******"
    assert rows[0]["response_headers"]["x-downstream"] == "ds-1"
    assert rows[0]["request_body"]["password"] == "******"
    assert rows[0]["response_body"]["access_token"] == "******"

    # Streaming OK row
    assert rows[1]["response_body"]["token"] == "******"
    assert rows[1]["response_body"]["chunks"] == 3

    # Streaming oversize row
    assert "response_body" not in rows[2]
    assert "exceeds max_response_body_bytes" in rows[2]["response_body_omitted"]

    # Async POST row
    assert rows[3]["trace_id"] == "httpx-async-tid"
    assert "token=******&ok=1" in rows[3]["url"]
    assert rows[3]["request_body"]["nested"]["client_secret"] == "******"
    assert rows[3]["response_body"]["access_token"] == "******"

    # Async network error row
    assert rows[4]["level"] == "ERROR"
    assert rows[4]["status"] == 0
    assert rows[4]["error_type"]


def test_httpx_global_instrument_double_audit_guard_and_uninstrument(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    json_log = daemon.log_dir / "httpx_global.jsonl"
    fast_logd.configure(addr=daemon.addr, console=False, file=json_log, serialize=True)

    instrument_httpx(log_request_body=True, log_response_body=True)
    with fast_logd.trace_context("httpx-glob-1"):
        # Global patched client
        r1 = httpx.post(f"{downstream.base_url}/one", json={"password": "p1"})
        assert r1.status_code == 200
        # Client that ALSO has AuditTransport must NOT log twice!
        with httpx.Client(transport=AuditTransport(log_request_body=True)) as c:
            r2 = c.get(f"{downstream.base_url}/two")
            assert r2.status_code == 200

    uninstrument_httpx()
    # After uninstrument, requests are no longer audited
    r3 = httpx.get(f"{downstream.base_url}/three")
    assert r3.status_code == 200

    assert fast_logd.flush(3000)
    rows = _read_http_rows(json_log)
    assert len(rows) == 2
    assert rows[0]["path"] == "/one"
    assert rows[0]["request_body"]["password"] == "******"
    assert rows[0]["response_body"]["access_token"] == "******"
    assert rows[1]["path"] == "/two"


def test_requests_global_session_adapter_streaming_levels_and_exclusions(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    text_log = daemon.log_dir / "requests_audit.log"
    json_log = daemon.log_dir / "requests_audit.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO", filters=["httpx"])
    fast_logd.add_file(json_log, level="INFO", serialize=True, filters=["httpx"])

    instrument_requests(
        log_request_headers=("authorization", "x-request-id"),
        log_response_headers=("set-cookie", "x-downstream"),
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
        slow_request_ms=30.0,
        exclude_url_prefixes=(f"{downstream.base_url}/ignored",),
    )

    with fast_logd.trace_context("req-lib-tid"):
        # 1. Top-level requests.post -> bidirectional redaction + trace propagation
        r1 = requests.post(
            f"{downstream.base_url}/charge?api_key=sk_req_secret&amt=10",
            headers={"Authorization": "Bearer req-hdr-secret"},
            json={"user": "bob", "password": "req-pwd-secret"},
            timeout=3,
        )
        assert r1.status_code == 200
        assert r1.json()["echo_trace"] == "req-lib-tid"

        # 2. stream=True -> does NOT eagerly load response body
        with requests.get(f"{downstream.base_url}/stream-ok", stream=True, timeout=3) as r2:
            assert r2.status_code == 200
            assert r2.json()["chunks"] == 3

        # 3. File-like upload body -> never consumes stream prematurely
        payload_bytes = b'{"password":"file-secret"}'
        r3 = requests.post(
            f"{downstream.base_url}/upload",
            headers={"Content-Type": "application/json"},
            data=io.BytesIO(payload_bytes),
            timeout=3,
        )
        assert r3.status_code == 200
        assert r3.json()["received"]["password"] == "file-secret"

        # 4. 404 -> WARNING, 502 -> ERROR, slow -> WARNING [SLOW]
        assert requests.get(f"{downstream.base_url}/not-found", timeout=3).status_code == 404
        assert requests.get(f"{downstream.base_url}/boom", timeout=3).status_code == 502
        assert requests.get(f"{downstream.base_url}/slow", timeout=3).status_code == 200

        # 5. Excluded URL -> skipped
        assert requests.get(f"{downstream.base_url}/ignored/health", timeout=3).status_code == 200

        # 6. AuditSession while global instrument is active -> no double log
        with AuditSession(log_request_body=True) as sess:
            assert sess.get(f"{downstream.base_url}/via-session", timeout=3).status_code == 200

        # 7. Connection error -> ERROR log
        with pytest.raises(requests.RequestException):
            requests.get("http://127.0.0.1:1/dead", timeout=0.5)

    uninstrument_requests()

    # 8. Explicit AuditHTTPAdapter after uninstrument
    with fast_logd.trace_context("adapter-tid"):
        s = requests.Session()
        s.mount("http://", AuditHTTPAdapter(log_response_body=True))
        r_adp = s.get(f"{downstream.base_url}/via-adapter", timeout=3)
        assert r_adp.status_code == 200
        assert r_adp.json()["echo_trace"] == "adapter-tid"
        s.close()

    assert fast_logd.flush(3000)

    text = text_log.read_text(encoding="utf-8")
    for secret in ("sk_req_secret", "req-hdr-secret", "req-pwd-secret", "resp-access-secret-999", "resp-cookie-secret"):
        assert secret not in text

    rows = _read_http_rows(json_log)
    assert len(rows) == 9  # 1..4(x3) + 6 + 7 + 8 = 9 (excluded /ignored not logged)

    assert rows[0]["library"] == "requests"
    assert rows[0]["trace_id"] == "req-lib-tid"
    assert "api_key=******&amt=10" in rows[0]["url"]
    assert rows[0]["request_headers"]["authorization"] == "******"
    assert rows[0]["response_headers"]["set-cookie"] == "******"
    assert rows[0]["request_body"]["password"] == "******"
    assert rows[0]["response_body"]["access_token"] == "******"

    assert rows[1]["response_body_omitted"] == "streaming response"
    assert rows[2]["request_body_omitted"] == "streaming request"
    assert rows[3]["level"] == "WARNING" and rows[3]["status"] == 404
    assert rows[4]["level"] == "ERROR" and rows[4]["status"] == 502
    assert rows[5]["level"] == "WARNING" and rows[5]["slow"] is True
    assert rows[6]["path"] == "/via-session"
    assert rows[7]["level"] == "ERROR" and rows[7]["status"] == 0 and rows[7]["error_type"]
    assert rows[8]["path"] == "/via-adapter" and rows[8]["trace_id"] == "adapter-tid"


def test_aiohttp_explicit_and_global_instrumentation(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    text_log = daemon.log_dir / "aiohttp_audit.log"
    json_log = daemon.log_dir / "aiohttp_audit.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO", filters=["httpx"])
    fast_logd.add_file(json_log, level="INFO", serialize=True, filters=["httpx"])

    async def run() -> None:
        # 1. Explicit TraceConfig
        tc = create_aiohttp_trace_config(
            log_request_headers=("authorization", "x-request-id"),
            log_response_headers=("set-cookie", "x-downstream"),
            log_request_body=True,
            log_response_body=True,
            redact_sensitive=True,
        )
        with fast_logd.trace_context("aio-explicit-tid"):
            async with aiohttp.ClientSession(trace_configs=[tc]) as sess:
                async with sess.post(
                    f"{downstream.base_url}/aio?token=aio-url-secret&k=1",
                    headers={"Authorization": "Bearer aio-hdr-secret"},
                    json={"user": "carol", "password": "aio-pwd-secret"},
                ) as resp:
                    assert resp.status == 200
                    body = await resp.json()
                    assert body["echo_trace"] == "aio-explicit-tid"
                    assert body["access_token"] == "resp-access-secret-999"

                # Exiting context without reading body must STILL emit audit event!
                async with sess.get(f"{downstream.base_url}/no-read") as resp2:
                    assert resp2.status == 200

        # 2. Global instrument_aiohttp() + double-audit guard + network error
        instrument_aiohttp(
            log_request_body=True,
            log_response_body=True,
            redact_sensitive=True,
        )
        with fast_logd.trace_context("aio-global-tid"):
            async with aiohttp.ClientSession() as sess:
                async with sess.post(
                    f"{downstream.base_url}/aio-global",
                    json={"secret": "aio-glob-secret"},
                ) as resp:
                    assert resp.status == 200
                    data = await resp.json()
                    assert data["echo_trace"] == "aio-global-tid"

                with pytest.raises((aiohttp.ClientError, asyncio.TimeoutError)):
                    async with sess.get(
                        "http://127.0.0.1:1/dead",
                        timeout=aiohttp.ClientTimeout(total=0.5),
                    ):
                        pass

            # Session with explicit trace_config must NOT double-log under global instrument
            async with aiohttp.ClientSession(trace_configs=[tc]) as sess_dedup:
                async with sess_dedup.get(f"{downstream.base_url}/dedup") as resp:
                    assert resp.status == 200
                    await resp.read()

        uninstrument_aiohttp()
        # After uninstrument, new session is not logged
        async with aiohttp.ClientSession() as sess_plain:
            async with sess_plain.get(f"{downstream.base_url}/after-uninst") as resp:
                assert resp.status == 200
                await resp.read()

    asyncio.run(run())
    assert fast_logd.flush(3000)

    text = text_log.read_text(encoding="utf-8")
    for secret in (
        "aio-url-secret",
        "aio-hdr-secret",
        "aio-pwd-secret",
        "aio-glob-secret",
        "resp-access-secret-999",
        "resp-cookie-secret",
    ):
        assert secret not in text

    rows = _read_http_rows(json_log)
    assert len(rows) == 5

    assert rows[0]["library"] == "aiohttp"
    assert rows[0]["trace_id"] == "aio-explicit-tid"
    assert "token=******&k=1" in rows[0]["url"]
    assert rows[0]["request_headers"]["authorization"] == "******"
    assert rows[0]["response_headers"]["set-cookie"] == "******"
    assert rows[0]["request_body"]["password"] == "******"
    assert rows[0]["response_body"]["access_token"] == "******"

    assert rows[1]["path"] == "/no-read" and rows[1]["status"] == 200
    assert rows[2]["path"] == "/aio-global"
    assert rows[2]["trace_id"] == "aio-global-tid"
    assert rows[2]["request_body"]["secret"] == "******"
    assert rows[2]["response_body"]["access_token"] == "******"

    assert rows[3]["level"] == "ERROR" and rows[3]["status"] == 0 and rows[3]["error_type"]
    assert rows[4]["path"] == "/dedup"


def test_urllib3_global_pool_connection_streaming_redirect_and_dedup(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    text_log = daemon.log_dir / "urllib3_audit.log"
    json_log = daemon.log_dir / "urllib3_audit.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO")
    fast_logd.add_file(json_log, level="INFO", serialize=True)

    instrument_urllib3(
        log_request_headers=("authorization", "x-request-id"),
        log_response_headers=("set-cookie", "x-downstream"),
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
        slow_request_ms=30.0,
        exclude_url_prefixes=(f"{downstream.base_url}/ignored",),
    )

    with fast_logd.trace_context("u3-tid-1"):
        # 1. Top-level urllib3.request() -> bidirectional redaction + query mask + trace header
        r1 = urllib3.request(
            "POST",
            f"{downstream.base_url}/u3-pay?api_key=sk_u3_secret&amt=9",
            headers={"Authorization": "Bearer u3-hdr-secret"},
            json={"user": "dana", "password": "u3-pwd-secret"},
            timeout=3.0,
        )
        assert r1.status == 200
        assert json.loads(r1.data)["echo_trace"] == "u3-tid-1"

        # 2. PoolManager preload_content=False -> does NOT prematurely consume stream
        pm = urllib3.PoolManager()
        r2 = pm.request("GET", f"{downstream.base_url}/stream-ok", preload_content=False, timeout=3.0)
        try:
            assert r2.status == 200
            streamed = r2.read()
            assert json.loads(streamed)["chunks"] == 3
        finally:
            r2.release_conn()

        # 3. PoolManager redirect -> emits ONE audit row, not two
        r3 = pm.request("GET", f"{downstream.base_url}/redirect", timeout=3.0)
        assert r3.status == 200

        # 4. File-like upload body -> never consumes stream prematurely
        upload_payload = b'{"password":"u3-file-secret"}'
        r4 = pm.request(
            "POST",
            f"{downstream.base_url}/upload",
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(upload_payload)),
            },
            body=io.BytesIO(upload_payload),
            timeout=3.0,
        )
        assert r4.status == 200
        assert json.loads(r4.data)["received"]["password"] == "u3-file-secret"

        # 5. Direct HTTPConnectionPool -> relative path reconstructed + 404/502/slow/exclude
        pool = urllib3.HTTPConnectionPool("127.0.0.1", downstream.port, timeout=3.0)
        assert pool.request("GET", "/not-found").status == 404
        assert pool.request("GET", "/boom").status == 502
        assert pool.request("GET", "/slow").status == 200
        assert pool.request("GET", "/ignored/health").status == 200
        pool.close()

        # 6. AuditPoolManager while global instrument is active -> no double log
        apm = AuditPoolManager(audit_kwargs={"log_request_body": True})
        assert apm.request("GET", f"{downstream.base_url}/via-apm", timeout=3.0).status == 200
        apm.clear()

        # 7. Connection error -> ERROR row
        with pytest.raises(urllib3.exceptions.HTTPError):
            urllib3.request("GET", "http://127.0.0.1:1/dead", timeout=0.5, retries=False)

    uninstrument_urllib3()

    # After uninstrument, plain PoolManager is no longer logged
    assert urllib3.PoolManager().request("GET", f"{downstream.base_url}/after-uninst").status == 200

    # Explicit AuditPoolManager after uninstrument still works standalone
    with fast_logd.trace_context("u3-apm-tid"):
        apm2 = AuditPoolManager(audit_kwargs={"log_response_body": True})
        r_apm = apm2.request("GET", f"{downstream.base_url}/via-apm-only", timeout=3.0)
        assert r_apm.status == 200
        assert json.loads(r_apm.data)["echo_trace"] == "u3-apm-tid"
        apm2.clear()

    assert fast_logd.flush(3000)

    text = text_log.read_text(encoding="utf-8")
    for secret in ("sk_u3_secret", "u3-hdr-secret", "u3-pwd-secret", "resp-access-secret-999", "resp-cookie-secret"):
        assert secret not in text

    rows = _read_http_rows(json_log)
    assert len(rows) == 10  # 1..4 + 5(404,502,slow) + 6 + 7 + apm2

    assert rows[0]["library"] == "urllib3"
    assert rows[0]["trace_id"] == "u3-tid-1"
    assert "api_key=******&amt=9" in rows[0]["url"]
    assert rows[0]["request_headers"]["authorization"] == "******"
    assert rows[0]["request_headers"]["x-request-id"] == "u3-tid-1"
    assert rows[0]["response_headers"]["set-cookie"] == "******"
    assert rows[0]["request_body"]["password"] == "******"
    assert rows[0]["response_body"]["access_token"] == "******"

    assert rows[1]["response_body_omitted"] == "streaming response"
    assert rows[2]["path"] == "/after-redirect" or rows[2]["path"] == "/redirect"
    assert rows[3]["request_body_omitted"] == "streaming request"
    assert rows[4]["level"] == "WARNING" and rows[4]["status"] == 404
    assert rows[5]["level"] == "ERROR" and rows[5]["status"] == 502
    assert rows[6]["level"] == "WARNING" and rows[6]["slow"] is True
    assert rows[7]["path"] == "/via-apm"
    assert rows[8]["level"] == "ERROR" and rows[8]["status"] == 0 and rows[8]["error_type"]
    assert rows[9]["path"] == "/via-apm-only" and rows[9]["trace_id"] == "u3-apm-tid"


def test_urllib_request_global_streaming_redirect_http_errors_and_exclusions(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    text_log = daemon.log_dir / "urllib_std_audit.log"
    json_log = daemon.log_dir / "urllib_std_audit.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO")
    fast_logd.add_file(json_log, level="INFO", serialize=True)

    instrument_urllib(
        log_request_headers=("authorization", "x-request-id"),
        log_response_headers=("set-cookie", "x-downstream"),
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
        slow_request_ms=30.0,
        exclude_url_prefixes=(f"{downstream.base_url}/ignored",),
    )

    with fast_logd.trace_context("ur-tid-1"):
        # 1. Request POST JSON -> bidirectional redaction + query mask + trace header
        req = urllib.request.Request(
            f"{downstream.base_url}/ur-pay?api_key=sk_ur_secret&amt=3",
            data=json.dumps({"user": "eva", "password": "ur-pwd-secret"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer ur-hdr-secret"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            assert resp.status == 200
            data = json.loads(resp.read())
            assert data["echo_trace"] == "ur-tid-1"

        # 2. Chunked streaming read loop via urlopen(str)
        with urllib.request.urlopen(f"{downstream.base_url}/stream-ok", timeout=3.0) as r2:
            parts = []
            while True:
                c = r2.read(16)
                if not c:
                    break
                parts.append(c)
            assert json.loads(b"".join(parts))["chunks"] == 3

        # 3. Context exit without reading -> still emits audit row
        with urllib.request.urlopen(f"{downstream.base_url}/no-read", timeout=3.0) as r3:
            assert r3.status == 200

        # 4. Redirect -> emits ONE row
        with urllib.request.urlopen(f"{downstream.base_url}/redirect", timeout=3.0) as r4:
            assert r4.status == 200
            r4.read()

        # 5. HTTPError 404 -> WARNING, 502 -> ERROR, slow -> WARNING [SLOW], excluded -> skipped
        with pytest.raises(urllib.error.HTTPError) as e404:
            urllib.request.urlopen(f"{downstream.base_url}/not-found", timeout=3.0)
        assert e404.value.code == 404
        with pytest.raises(urllib.error.HTTPError) as e502:
            urllib.request.urlopen(f"{downstream.base_url}/boom", timeout=3.0)
        assert e502.value.code == 502
        with urllib.request.urlopen(f"{downstream.base_url}/slow", timeout=3.0) as rslow:
            assert rslow.status == 200
            rslow.read()
        with urllib.request.urlopen(f"{downstream.base_url}/ignored/health", timeout=3.0) as rign:
            assert rign.status == 200
            rign.read()

        # 6. Connection error -> ERROR row
        with pytest.raises(urllib.error.URLError):
            urllib.request.urlopen("http://127.0.0.1:1/dead", timeout=0.5)

    uninstrument_urllib()
    with urllib.request.urlopen(f"{downstream.base_url}/after-uninst", timeout=3.0) as r_after:
        assert r_after.status == 200
        r_after.read()

    assert fast_logd.flush(3000)

    text = text_log.read_text(encoding="utf-8")
    for secret in ("sk_ur_secret", "ur-hdr-secret", "ur-pwd-secret", "stream-secret-tok", "resp-access-secret-999", "resp-cookie-secret"):
        assert secret not in text

    rows = _read_http_rows(json_log)
    assert len(rows) == 8  # 1..4 + 5(404,502,slow) + 6

    assert rows[0]["library"] == "urllib.request"
    assert rows[0]["trace_id"] == "ur-tid-1"
    assert "api_key=******&amt=3" in rows[0]["url"]
    assert rows[0]["request_headers"]["authorization"] == "******"
    assert rows[0]["request_headers"]["x-request-id"] == "ur-tid-1"
    assert rows[0]["response_headers"]["set-cookie"] == "******"
    assert rows[0]["request_body"]["password"] == "******"
    assert rows[0]["response_body"]["access_token"] == "******"

    assert rows[1]["response_body"]["token"] == "******"
    assert rows[1]["response_body"]["chunks"] == 3
    assert rows[2]["path"] == "/no-read" and rows[2]["status"] == 200
    assert rows[3]["path"] in ("/redirect", "/after-redirect")
    assert rows[4]["level"] == "WARNING" and rows[4]["status"] == 404
    assert rows[5]["level"] == "ERROR" and rows[5]["status"] == 502
    assert rows[6]["level"] == "WARNING" and rows[6]["slow"] is True
    assert rows[7]["level"] == "ERROR" and rows[7]["status"] == 0 and rows[7]["error_type"]


def test_niquests_sync_async_sessions_and_streaming(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    text_log = daemon.log_dir / "niquests_audit.log"
    json_log = daemon.log_dir / "niquests_audit.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO")
    fast_logd.add_file(json_log, level="INFO", serialize=True)

    instrument_niquests(
        log_request_headers=("authorization", "x-request-id"),
        log_response_headers=("set-cookie", "x-downstream"),
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
    )

    with fast_logd.trace_context("nq-sync-tid"):
        r1 = niquests.post(
            f"{downstream.base_url}/nq-pay?token=nq-url-secret&ok=1",
            headers={"Authorization": "Bearer nq-hdr-secret"},
            json={"user": "frank", "password": "nq-pwd-secret"},
            timeout=3,
        )
        assert r1.status_code == 200
        assert r1.json()["echo_trace"] == "nq-sync-tid"

        with niquests.get(f"{downstream.base_url}/stream-ok", stream=True, timeout=3) as rs:
            assert rs.status_code == 200
            assert rs.json()["chunks"] == 3

        with AuditNiquestsSession(log_request_body=True) as ns:
            assert ns.get(f"{downstream.base_url}/nq-dedup-sync", timeout=3).status_code == 200

    async def run_async() -> None:
        with fast_logd.trace_context("nq-async-tid"):
            async with niquests.AsyncSession() as s:
                ra = await s.post(
                    f"{downstream.base_url}/nq-async",
                    json={"secret": "nq-async-secret"},
                    timeout=3,
                )
                assert ra.status_code == 200
                assert ra.json()["echo_trace"] == "nq-async-tid"

            async with AsyncAuditNiquestsSession(log_request_body=True) as s2:
                ra2 = await s2.get(f"{downstream.base_url}/nq-dedup-async", timeout=3)
                assert ra2.status_code == 200

    asyncio.run(run_async())
    uninstrument_niquests()

    assert niquests.get(f"{downstream.base_url}/nq-after", timeout=3).status_code == 200
    assert fast_logd.flush(3000)

    text = text_log.read_text(encoding="utf-8")
    for secret in ("nq-url-secret", "nq-hdr-secret", "nq-pwd-secret", "nq-async-secret", "resp-access-secret-999", "resp-cookie-secret"):
        assert secret not in text

    rows = _read_http_rows(json_log)
    assert len(rows) == 5
    assert rows[0]["library"] == "niquests"
    assert rows[0]["trace_id"] == "nq-sync-tid"
    assert "token=******&ok=1" in rows[0]["url"]
    assert rows[0]["request_headers"]["authorization"] == "******"
    assert rows[0]["response_headers"]["set-cookie"] == "******"
    assert rows[0]["request_body"]["password"] == "******"
    assert rows[0]["response_body"]["access_token"] == "******"
    assert rows[1]["response_body_omitted"] == "streaming response"
    assert rows[2]["path"] == "/nq-dedup-sync"
    assert rows[3]["path"] == "/nq-async" and rows[3]["trace_id"] == "nq-async-tid"
    assert rows[3]["request_body"]["secret"] == "******"
    assert rows[4]["path"] == "/nq-dedup-async"


def test_httpx2_sync_async_transports_global_dedup_and_streaming(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    text_log = daemon.log_dir / "httpx2_audit.log"
    json_log = daemon.log_dir / "httpx2_audit.jsonl"

    fast_logd.configure(addr=daemon.addr, console=False)
    fast_logd.add_file(text_log, level="INFO")
    fast_logd.add_file(json_log, level="INFO", serialize=True)

    instrument_httpx2(
        log_request_headers=("authorization", "x-request-id"),
        log_response_headers=("set-cookie", "x-downstream"),
        log_request_body=True,
        log_response_body=True,
        max_response_body_bytes=160,
        redact_sensitive=True,
    )

    with fast_logd.trace_context("hx2-sync-tid"):
        r1 = httpx2.post(
            f"{downstream.base_url}/hx2-pay?api_key=sk_hx2_secret&order=7",
            headers={"Authorization": "Bearer hx2-hdr-secret"},
            json={"user": "grace", "password": "hx2-pwd-secret"},
            timeout=3.0,
        )
        assert r1.status_code == 200
        assert r1.json()["echo_trace"] == "hx2-sync-tid"

        with httpx2.Client(transport=AuditHttpx2Transport(log_request_body=True)) as c:
            with c.stream("GET", f"{downstream.base_url}/stream-ok") as s_ok:
                assert json.loads(b"".join(s_ok.iter_bytes()))["chunks"] == 3
            with c.stream("GET", f"{downstream.base_url}/stream-big") as s_big:
                assert json.loads(b"".join(s_big.iter_bytes()))["secret"] == "must-not-leak"

    async def run_async() -> None:
        with fast_logd.trace_context("hx2-async-tid"):
            async with httpx2.AsyncClient(
                transport=AsyncAuditHttpx2Transport(
                    log_request_body=True, log_response_body=True, redact_sensitive=True
                )
            ) as ac:
                ra = await ac.post(
                    f"{downstream.base_url}/hx2-async",
                    json={"nested": {"client_secret": "hx2-async-secret"}},
                    timeout=3.0,
                )
                assert ra.status_code == 200
                assert ra.json()["echo_trace"] == "hx2-async-tid"

    asyncio.run(run_async())
    uninstrument_httpx2()

    assert httpx2.get(f"{downstream.base_url}/hx2-after", timeout=3.0).status_code == 200
    assert fast_logd.flush(3000)

    text = text_log.read_text(encoding="utf-8")
    for secret in ("sk_hx2_secret", "hx2-hdr-secret", "hx2-pwd-secret", "hx2-async-secret", "must-not-leak", "stream-secret-tok", "resp-access-secret-999", "resp-cookie-secret"):
        assert secret not in text

    rows = _read_http_rows(json_log)
    assert len(rows) == 4
    assert rows[0]["library"] == "httpx2"
    assert rows[0]["trace_id"] == "hx2-sync-tid"
    assert "api_key=******&order=7" in rows[0]["url"]
    assert rows[0]["request_headers"]["authorization"] == "******"
    assert rows[0]["response_headers"]["set-cookie"] == "******"
    assert rows[0]["request_body"]["password"] == "******"
    assert rows[0]["response_body"]["access_token"] == "******"
    assert rows[1]["response_body"]["token"] == "******"
    assert "response_body" not in rows[2]
    assert "exceeds max_response_body_bytes" in rows[2]["response_body_omitted"]
    assert rows[3]["path"] == "/hx2-async" and rows[3]["trace_id"] == "hx2-async-tid"
    assert rows[3]["request_body"]["nested"]["client_secret"] == "******"


def test_end_to_end_inbound_fastapi_to_all_outbound_clients_trace_propagation(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    """Verify one incoming FastAPI request propagates its trace_id across all 7 outbound clients
    without duplicating requests' internal urllib3 call."""
    json_log = daemon.log_dir / "e2e_trace.jsonl"
    fast_logd.configure(addr=daemon.addr, console=False, file=json_log, serialize=True)

    enabled = instrument_http_clients(
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
    )
    assert {
        "httpx",
        "httpx2",
        "requests",
        "niquests",
        "aiohttp",
        "urllib3",
        "urllib.request",
        "http.client",
    }.issubset(set(enabled))

    app = FastAPI()
    app.add_middleware(
        ASGIAccessLogMiddleware,
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
    )

    @app.post("/checkout")
    async def checkout(payload: dict):
        async with httpx.AsyncClient() as hx:
            r_hx = await hx.post(
                f"{downstream.base_url}/from-httpx",
                json={"password": "hx-p", "item": payload["item"]},
            )
        async with httpx2.AsyncClient() as hx2:
            r_hx2 = await hx2.post(
                f"{downstream.base_url}/from-httpx2",
                json={"password": "hx2-p", "item": payload["item"]},
            )
        r_req = requests.post(
            f"{downstream.base_url}/from-requests",
            json={"password": "req-p", "item": payload["item"]},
            timeout=3,
        )
        async with niquests.AsyncSession() as nqs:
            r_nq = await nqs.post(
                f"{downstream.base_url}/from-niquests",
                json={"password": "nq-p", "item": payload["item"]},
                timeout=3,
            )
        async with aiohttp.ClientSession() as sess:
            async with sess.post(
                f"{downstream.base_url}/from-aiohttp",
                json={"password": "aio-p", "item": payload["item"]},
            ) as r_aio:
                aio_data = await r_aio.json()
        r_u3 = urllib3.request(
            "POST",
            f"{downstream.base_url}/from-urllib3",
            json={"password": "u3-p", "item": payload["item"]},
            timeout=3.0,
        )
        ur_req = urllib.request.Request(
            f"{downstream.base_url}/from-urllib",
            data=json.dumps({"password": "ur-p", "item": payload["item"]}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(ur_req, timeout=3.0) as r_ur:
            ur_data = json.loads(r_ur.read())

        return {
            "httpx_trace": r_hx.json()["echo_trace"],
            "httpx2_trace": r_hx2.json()["echo_trace"],
            "requests_trace": r_req.json()["echo_trace"],
            "niquests_trace": r_nq.json()["echo_trace"],
            "aiohttp_trace": aio_data["echo_trace"],
            "urllib3_trace": json.loads(r_u3.data)["echo_trace"],
            "urllib_trace": ur_data["echo_trace"],
            "secret_receipt": "rcpt-secret-1",
        }

    # Note: TestClient itself uses httpx internally (with ASGITransport to `testserver`).
    # Exclude `testserver` so TestClient's own transport isn't counted as an outbound call.
    instrument_http_clients(
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
        exclude_hosts=("testserver",),
    )

    try:
        with TestClient(app) as tc:
            resp = tc.post(
                "/checkout",
                headers={"X-Request-ID": "e2e-trace-777"},
                json={"item": "book", "password": "in-p"},
            )
            assert resp.status_code == 200
            body = resp.json()
            for key in (
                "httpx_trace",
                "httpx2_trace",
                "requests_trace",
                "niquests_trace",
                "aiohttp_trace",
                "urllib3_trace",
                "urllib_trace",
            ):
                assert body[key] == "e2e-trace-777", key
    finally:
        uninstrument_http_clients()

    assert fast_logd.flush(3000)

    rows = [json.loads(line) for line in json_log.read_text(encoding="utf-8").splitlines()]
    inbound = [r for r in rows if r["logger"] == "asgi.access"]
    outbound = [r for r in rows if r["logger"] == "http.client"]

    assert [r["phase"] for r in inbound] == ["request", "response"]
    assert len(outbound) == 7
    assert inbound[0]["trace_id"] == "e2e-trace-777"
    assert inbound[1]["trace_id"] == "e2e-trace-777"
    assert inbound[0]["request_body"]["password"] == "******"
    assert inbound[1]["response_body"]["secret_receipt"] == "******"
    assert {r["library"] for r in outbound} == {
        "httpx",
        "httpx2",
        "requests",
        "niquests",
        "aiohttp",
        "urllib3",
        "urllib.request",
    }
    assert all(r["trace_id"] == "e2e-trace-777" for r in outbound)
    assert all(r["request_body"]["password"] == "******" for r in outbound)
    assert all(r["response_body"]["access_token"] == "******" for r in outbound)
