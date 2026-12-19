from __future__ import annotations

import asyncio
import http.client
import io
import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any, Iterator

import pytest

import fast_logd
from fast_logd_asgi import (
    AsyncAuditCurlCffiSession,
    AuditCurl,
    AuditCurlCffiSession,
    instrument_curl_cffi,
    instrument_http_client,
    instrument_http_clients,
    instrument_pycurl,
    instrument_tornado_client,
    uninstrument_curl_cffi,
    uninstrument_http_client,
    uninstrument_http_clients,
    uninstrument_pycurl,
    uninstrument_tornado_client,
)

if TYPE_CHECKING:
    from conftest import DaemonHandle


def _read_jsonl(path: Any) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


class _DownstreamServer:
    def __init__(self) -> None:
        self.received_headers: list[dict[str, str]] = []
        ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                ref.received_headers.append({k.lower(): v for k, v in self.headers.items()})
                if self.path.startswith("/not-found"):
                    self._send_json(404, {"error": "missing"})
                elif self.path.startswith("/boom"):
                    self._send_json(502, {"error": "bad gateway"})
                elif self.path.startswith("/stream"):
                    raw = json.dumps({"token": "stream-tok", "ok": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self._send_json(200, {"ok": True, "trace": self.headers.get("X-Request-ID", "")})

            def do_POST(self) -> None:
                ref.received_headers.append({k.lower(): v for k, v in self.headers.items()})
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length else b""
                data = json.loads(body.decode("utf-8")) if body else {}
                self._send_json(
                    200,
                    {
                        "echo_user": data.get("user", ""),
                        "trace": self.headers.get("X-Request-ID", ""),
                        "access_token": "resp-secret-tok",
                    },
                )

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.host, self.port = self.server.server_address
        self.base_url = f"http://{self.host}:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)


@pytest.fixture
def downstream() -> Iterator[_DownstreamServer]:
    srv = _DownstreamServer()
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


def test_http_client_direct_and_dedup_with_higher_libs(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    log_file = daemon.log_dir / "http_client.jsonl"
    fast_logd.configure(
        addr=daemon.addr,
        file=log_file,
        console=False,
        serialize=True,
        level="INFO",
    )
    enabled = instrument_http_clients(
        pycurl=False,
        curl_cffi=False,
        tornado=False,
        log_request_headers=("authorization", "x-request-id"),
        log_response_headers=("content-type",),
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
    )
    assert "http.client" in enabled
    try:
        tok = fast_logd.TRACE_ID.set("hc-t1")
        try:
            conn = http.client.HTTPConnection(downstream.host, downstream.port, timeout=5)
            conn.request(
                "POST",
                "/pay?api_key=hc-key",
                body=json.dumps({"user": "neo", "password": "hc-pw"}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": "Bearer hc-auth"},
            )
            resp = conn.getresponse()
            assert resp.status == 200
            data = json.loads(resp.read())
            assert data["trace"] == "hc-t1"
            conn.close()

            # Higher-level clients MUST suppress inner `http.client` rows.
            import requests
            import urllib3

            assert requests.get(f"{downstream.base_url}/via-requests").status_code == 200
            pm = urllib3.PoolManager()
            assert pm.request("GET", f"{downstream.base_url}/via-urllib3").status == 200
            with urllib.request.urlopen(f"{downstream.base_url}/via-urllib") as r:
                assert r.status == 200
                _ = r.read()
        finally:
            fast_logd.TRACE_ID.reset(tok)
    finally:
        uninstrument_http_clients()

    fast_logd.close(2000)
    rows = _read_jsonl(log_file)
    hc_rows = [r for r in rows if r["library"] == "http.client"]
    assert len(hc_rows) == 1
    row = hc_rows[0]
    assert row["trace_id"] == "hc-t1"
    assert "api_key=******" in row["url"]
    assert row["request_headers"]["authorization"] == "******"
    assert row["request_body"]["password"] == "******"
    assert row["response_body"]["access_token"] == "******"

    # Exactly 1 row per higher-level call.
    assert len([r for r in rows if r["library"] == "requests"]) == 1
    assert len([r for r in rows if r["library"] == "urllib3"]) == 1
    assert len([r for r in rows if r["library"] == "urllib.request"]) == 1
    assert len(rows) == 4


def test_http_client_streaming_and_error(daemon: DaemonHandle, downstream: _DownstreamServer) -> None:
    log_file = daemon.log_dir / "http_client_err.jsonl"
    fast_logd.configure(addr=daemon.addr, file=log_file, console=False, serialize=True, level="INFO")
    instrument_http_client(log_response_body=True, redact_sensitive=True)
    try:
        conn = http.client.HTTPConnection(downstream.host, downstream.port, timeout=5)
        conn.request("GET", "/stream")
        resp = conn.getresponse()
        part1 = resp.read(10)
        part2 = resp.read()
        resp.close()
        assert json.loads(part1 + part2)["token"] == "stream-tok"
        conn.close()

        # Unreachable port triggers error row.
        bad = http.client.HTTPConnection("127.0.0.1", 1, timeout=1)
        with pytest.raises(OSError):
            bad.request("GET", "/fail")
    finally:
        uninstrument_http_client()

    fast_logd.close(2000)
    rows = _read_jsonl(log_file)
    assert len(rows) == 2
    ok_row = next(r for r in rows if r["path"] == "/stream")
    assert ok_row["response_body"]["token"] == "******"
    err_row = next(r for r in rows if r["path"] == "/fail")
    assert err_row["level"] == "ERROR"


def test_curl_cffi_sync_async_and_dedup(daemon: DaemonHandle, downstream: _DownstreamServer) -> None:
    curl_requests = pytest.importorskip("curl_cffi.requests")
    log_file = daemon.log_dir / "curl_cffi.jsonl"
    fast_logd.configure(addr=daemon.addr, file=log_file, console=False, serialize=True, level="INFO")
    instrument_curl_cffi(
        log_request_headers=("authorization", "x-request-id"),
        log_response_headers=("content-type",),
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
    )
    try:
        tok = fast_logd.TRACE_ID.set("cc-t1")
        try:
            with AuditCurlCffiSession(
                audit_kwargs={
                    "log_request_headers": ("authorization", "x-request-id"),
                    "log_request_body": True,
                    "log_response_body": True,
                    "redact_sensitive": True,
                }
            ) as sess:
                r1 = sess.post(
                    f"{downstream.base_url}/sync",
                    params={"api_key": "cc-key"},
                    headers={"Authorization": "Bearer cc-auth"},
                    json={"user": "trinity", "password": "cc-pw"},
                )
                assert r1.status_code == 200
                assert r1.json()["trace"] == "cc-t1"

            with curl_requests.Session() as plain:
                r2 = plain.get(f"{downstream.base_url}/not-found", stream=True)
                assert r2.status_code == 404
                r2.close()

            async def _run_async() -> None:
                async with AsyncAuditCurlCffiSession(
                    audit_kwargs={
                        "log_request_body": True,
                        "log_response_body": True,
                        "redact_sensitive": True,
                    }
                ) as asess:
                    r3 = await asess.post(
                        f"{downstream.base_url}/async?token=cc-async-tok",
                        json={"user": "morpheus", "password": "pw3"},
                    )
                    assert r3.status_code == 200
                    assert r3.json()["trace"] == "cc-t1"

            asyncio.run(_run_async())
        finally:
            fast_logd.TRACE_ID.reset(tok)
    finally:
        uninstrument_curl_cffi()

    fast_logd.close(2000)
    rows = _read_jsonl(log_file)
    assert len(rows) == 3

    r_sync = next(r for r in rows if r["path"] == "/sync")
    assert r_sync["library"] == "curl_cffi"
    assert r_sync["trace_id"] == "cc-t1"
    assert "api_key=******" in r_sync["url"]
    assert r_sync["request_headers"]["authorization"] == "******"
    assert r_sync["request_body"]["password"] == "******"
    assert r_sync["response_body"]["access_token"] == "******"

    r_404 = next(r for r in rows if r["path"] == "/not-found")
    assert r_404["level"] == "WARNING"
    assert r_404["response_body_omitted"] == "streaming response"

    r_async = next(r for r in rows if r["path"] == "/async")
    assert "token=******" in r_async["url"]
    assert r_async["request_body"]["password"] == "******"


def test_tornado_httpclient_sync_async_and_dedup(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    tornado_hc = pytest.importorskip("tornado.httpclient")
    log_file = daemon.log_dir / "tornado_client.jsonl"
    fast_logd.configure(addr=daemon.addr, file=log_file, console=False, serialize=True, level="INFO")
    instrument_tornado_client(
        log_request_headers=("authorization", "x-request-id"),
        log_response_headers=("content-type",),
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
    )
    try:
        tok = fast_logd.TRACE_ID.set("thc-t1")
        try:
            sync_cli = tornado_hc.HTTPClient()
            try:
                req = tornado_hc.HTTPRequest(
                    f"{downstream.base_url}/sync-post?api_key=thc-k",
                    method="POST",
                    headers={"Content-Type": "application/json", "Authorization": "Bearer thc-a"},
                    body=json.dumps({"user": "alice", "password": "thc-pw"}),
                )
                resp = sync_cli.fetch(req)
                assert resp.code == 200
                assert json.loads(resp.body)["trace"] == "thc-t1"

                with pytest.raises(tornado_hc.HTTPError) as exc_info:
                    sync_cli.fetch(f"{downstream.base_url}/not-found")
                assert exc_info.value.code == 404

                resp_502 = sync_cli.fetch(f"{downstream.base_url}/boom", raise_error=False)
                assert resp_502.code == 502
            finally:
                sync_cli.close()

            async def _run_async() -> None:
                acli = tornado_hc.AsyncHTTPClient()
                r = await acli.fetch(f"{downstream.base_url}/async-get?token=at-k")
                assert r.code == 200
                assert json.loads(r.body)["trace"] == "thc-t1"

            asyncio.run(_run_async())
        finally:
            fast_logd.TRACE_ID.reset(tok)
    finally:
        uninstrument_tornado_client()

    fast_logd.close(2000)
    rows = _read_jsonl(log_file)
    # Exactly 4 rows: sync HTTPClient must NOT double-log inner AsyncHTTPClient.
    assert len(rows) == 4

    r_post = next(r for r in rows if r["path"] == "/sync-post")
    assert r_post["library"] == "tornado.httpclient"
    assert r_post["trace_id"] == "thc-t1"
    assert "api_key=******" in r_post["url"]
    assert r_post["request_headers"]["authorization"] == "******"
    assert r_post["request_body"]["password"] == "******"
    assert r_post["response_body"]["access_token"] == "******"

    r_404 = next(r for r in rows if r["path"] == "/not-found")
    assert r_404["level"] == "WARNING"
    assert r_404["status"] == 404

    r_502 = next(r for r in rows if r["path"] == "/boom")
    assert r_502["level"] == "ERROR"
    assert r_502["status"] == 502

    r_async = next(r for r in rows if r["path"] == "/async-get")
    assert "token=******" in r_async["url"]


def test_pycurl_audit_curl_and_global_instrument(
    daemon: DaemonHandle, downstream: _DownstreamServer
) -> None:
    pycurl = pytest.importorskip("pycurl")
    orig_curl_cls = pycurl.Curl
    log_file = daemon.log_dir / "pycurl.jsonl"
    fast_logd.configure(addr=daemon.addr, file=log_file, console=False, serialize=True, level="INFO")
    instrument_pycurl(
        log_request_headers=("authorization", "x-request-id"),
        log_response_headers=("content-type",),
        log_request_body=True,
        log_response_body=True,
        redact_sensitive=True,
    )
    try:
        tok = fast_logd.TRACE_ID.set("pc-t1")
        try:
            c = pycurl.Curl()
            assert isinstance(c, AuditCurl)
            out = io.BytesIO()
            hdr_lines: list[bytes] = []
            c.setopt(pycurl.URL, f"{downstream.base_url}/curl-post?api_key=pc-k")
            c.setopt(pycurl.POST, 1)
            c.setopt(
                pycurl.HTTPHEADER,
                ["Content-Type: application/json", "Authorization: Bearer pc-auth"],
            )
            c.setopt(pycurl.POSTFIELDS, json.dumps({"user": "carol", "password": "pc-pw"}))
            c.setopt(pycurl.WRITEDATA, out)
            c.setopt(pycurl.HEADERFUNCTION, lambda line: (hdr_lines.append(line), len(line))[1])
            c.perform()
            assert c.getinfo(pycurl.RESPONSE_CODE) == 200
            assert json.loads(out.getvalue())["trace"] == "pc-t1"
            assert any(b"HTTP/" in line for line in hdr_lines)
            c.close()

            # Test perform_rb + WRITEFUNCTION style
            c2 = AuditCurl(log_response_body=True, redact_sensitive=True)
            c2.setopt(pycurl.URL, f"{downstream.base_url}/curl-rb")
            body = c2.perform_rb()
            assert json.loads(body)["trace"] == "pc-t1"
            c2.close()

            # Test error path
            c3 = pycurl.Curl()
            c3.setopt(pycurl.URL, "http://127.0.0.1:1/curl-fail")
            c3.setopt(pycurl.TIMEOUT, 1)
            with pytest.raises(pycurl.error):
                c3.perform()
            c3.close()
        finally:
            fast_logd.TRACE_ID.reset(tok)
    finally:
        uninstrument_pycurl()
    assert pycurl.Curl is orig_curl_cls

    fast_logd.close(2000)
    rows = _read_jsonl(log_file)
    assert len(rows) == 3

    r_post = next(r for r in rows if r["path"] == "/curl-post")
    assert r_post["library"] == "pycurl"
    assert r_post["trace_id"] == "pc-t1"
    assert "api_key=******" in r_post["url"]
    assert r_post["request_headers"]["authorization"] == "******"
    assert r_post["request_body"]["password"] == "******"
    assert r_post["response_body"]["access_token"] == "******"
    assert "content-type" in r_post["response_headers"]

    r_rb = next(r for r in rows if r["path"] == "/curl-rb")
    assert r_rb["status"] == 200

    r_err = next(r for r in rows if r["path"] == "/curl-fail")
    assert r_err["level"] == "ERROR"
