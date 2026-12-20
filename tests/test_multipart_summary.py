from __future__ import annotations

import json
from io import BytesIO
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

import fast_logd
from fast_logd_net import ASGIAccessLogMiddleware, WSGIAccessLogMiddleware
from fast_logd_net._multipart import MultipartSummaryTap, extract_multipart_boundary

if TYPE_CHECKING:
    from conftest import DaemonHandle


def _read_jsonl(path: Any) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def test_multipart_tap_byte_by_byte_and_edge_cases() -> None:
    assert extract_multipart_boundary(b'multipart/form-data; boundary="----AbC123"') == b"----AbC123"
    assert extract_multipart_boundary("Multipart/Form-Data; charset=utf-8; BOUNDARY=xyz-9") == b"xyz-9"
    assert extract_multipart_boundary("application/json") is None
    assert extract_multipart_boundary("multipart/form-data") is None

    boundary = b"TESTBOUNDARY"
    body = (
        b"--TESTBOUNDARY\r\n"
        b'Content-Disposition: form-data; name="note"\r\n\r\n'
        b"contains --TESTBOUNDARYx inside\r\n"
        b"--TESTBOUNDARY\r\n"
        b'Content-Disposition: form-data; name="extra1"\r\n\r\n'
        b"val123456789\r\n"
        b"--TESTBOUNDARY\r\n"
        b'Content-Disposition: form-data; name="extra2"\r\n\r\n'
        b"dropped\r\n"
        b"--TESTBOUNDARY\n"
        b"Content-Disposition: form-data; name=\"doc\"; filename=\"fallback.txt\"; filename*=UTF-8''%E6%B5%8B%E8%AF%95.pdf\n"
        b"Content-Type: application/pdf\n\n"
        b"PDF-DATA-12345\n"
        b"--TESTBOUNDARY\r\n"
        b'Content-Disposition: form-data; name="empty"; filename="empty.bin"\r\n'
        b"Content-Type: application/octet-stream\r\n\r\n"
        b"\r\n"
        b"--TESTBOUNDARY--\r\n"
    )

    tap = MultipartSummaryTap(boundary, include_values=True, max_fields=2, max_files=1, max_value_bytes=8)
    for i in range(len(body)):
        tap.append(body[i : i + 1])
    summary = tap.finish()
    assert summary is not None
    assert summary["field_count"] == 3
    assert summary["fields_truncated"] is True
    assert summary["fields"]["note"] == "contains...(truncated)"
    assert summary["fields"]["extra1"] == "val12345...(truncated)"
    assert "extra2" not in summary["fields"]
    assert summary["file_count"] == 2
    assert summary["files_truncated"] is True
    assert summary["total_file_bytes"] == len(b"PDF-DATA-12345")
    assert summary["files"] == [
        {
            "field": "doc",
            "filename": "测试.pdf",
            "size": len(b"PDF-DATA-12345"),
            "content_type": "application/pdf",
        }
    ]


def test_fastapi_multipart_summary_modes(daemon: DaemonHandle) -> None:
    json_log = daemon.log_dir / "multipart.jsonl"
    fast_logd.configure(addr=daemon.addr, file=json_log, console=False, serialize=True, level="INFO")

    def _build_app(**mw_kwargs: Any) -> FastAPI:
        app = FastAPI()
        app.add_middleware(ASGIAccessLogMiddleware, **mw_kwargs)

        @app.post("/upload")
        async def upload(request: Request) -> dict[str, Any]:
            # Consume raw streaming body just like FastAPI/Starlette multipart parsers do
            # (no dependency on `python-multipart`, so this runs in minimal CI environments too).
            total = 0
            async for chunk in request.stream():
                total += len(chunk)
            return {
                "content_type_ok": "multipart/form-data" in request.headers.get("content-type", ""),
                "received_bytes": total,
            }

        return app

    app_off = _build_app(logger_name="mp.off")
    app_names = _build_app(logger_name="mp.names", log_multipart_summary=True, log_multipart_values=False)
    app_vals = _build_app(logger_name="mp.vals", log_multipart_summary=True, log_multipart_values=True)

    file_bytes = b"\x89PNG\r\n\x1a\nFILE_BINARY_SECRET_BYTES" + b"X" * 2048
    files_payload = [
        ("avatar", ("avatar.png", BytesIO(file_bytes), "image/png")),
        ("empty", ("zero.txt", BytesIO(b""), "text/plain")),
    ]

    for target in (app_off, app_names, app_vals):
        with TestClient(target) as tc:
            resp = tc.post(
                "/upload",
                data={"username": "alice", "password": "super-secret-form-password"},
                files=[
                    ("avatar", ("avatar.png", BytesIO(file_bytes), "image/png")),
                    ("empty", ("zero.txt", BytesIO(b""), "text/plain")),
                ],
            )
            assert resp.status_code == 200
            body_info = resp.json()
            assert body_info["content_type_ok"] is True
            assert body_info["received_bytes"] > len(file_bytes)
    assert files_payload  # silence unused check

    fast_logd.close(2000)
    raw = json_log.read_text(encoding="utf-8")
    assert "super-secret-form-password" not in raw
    assert "FILE_BINARY_SECRET_BYTES" not in raw

    rows = _read_jsonl(json_log)
    row_off = next(r for r in rows if r.get("logger") == "mp.off" and r.get("phase") == "response")
    assert "multipart" not in row_off

    row_names = next(r for r in rows if r.get("logger") == "mp.names" and r.get("phase") == "response")
    mp_names = row_names["multipart"]
    assert mp_names["field_count"] == 2
    assert mp_names["fields"] == ["username", "password"]
    assert mp_names["file_count"] == 2
    assert mp_names["total_file_bytes"] == len(file_bytes)
    assert mp_names["files"][0] == {
        "field": "avatar",
        "filename": "avatar.png",
        "size": len(file_bytes),
        "content_type": "image/png",
    }
    assert mp_names["files"][1] == {
        "field": "empty",
        "filename": "zero.txt",
        "size": 0,
        "content_type": "text/plain",
    }

    row_vals = next(r for r in rows if r.get("logger") == "mp.vals" and r.get("phase") == "response")
    mp_vals = row_vals["multipart"]
    assert mp_vals["fields"] == {"username": "alice", "password": "******"}
    assert mp_vals["file_count"] == 2
    assert mp_vals["total_file_bytes"] == len(file_bytes)


def test_wsgi_multipart_summary_chunked_read(daemon: DaemonHandle) -> None:
    json_log = daemon.log_dir / "mp_wsgi.jsonl"
    fast_logd.configure(addr=daemon.addr, file=json_log, console=False, serialize=True, level="INFO")

    body = (
        b"--WBND\r\n"
        b'Content-Disposition: form-data; name="token"\r\n\r\n'
        b"wsgi-secret-tok\r\n"
        b"--WBND\r\n"
        b'Content-Disposition: form-data; name="f"; filename="a.bin"\r\n'
        b"Content-Type: application/octet-stream\r\n\r\n"
        b"0123456789ABCDEF\r\n"
        b"--WBND--\r\n"
    )

    def app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
        stream = environ["wsgi.input"]
        chunks = []
        while True:
            part = stream.read(13)
            if not part:
                break
            chunks.append(part)
        assert b"".join(chunks) == body
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"ok":true}']

    wrapped = WSGIAccessLogMiddleware(
        app,
        logger_name="mp.wsgi",
        log_multipart_summary=True,
        log_multipart_values=True,
    )
    b"".join(
        wrapped(
            {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": "/upload",
                "CONTENT_TYPE": "multipart/form-data; boundary=WBND",
                "CONTENT_LENGTH": str(len(body)),
                "wsgi.input": BytesIO(body),
            },
            lambda _s, _h, _e=None: None,
        )
    )
    fast_logd.close(2000)

    raw = json_log.read_text(encoding="utf-8")
    assert "wsgi-secret-tok" not in raw
    row = next(r for r in _read_jsonl(json_log) if r.get("logger") == "mp.wsgi" and r.get("phase") == "response")
    assert row["multipart"]["fields"] == {"token": "******"}
    assert row["multipart"]["files"] == [
        {
            "field": "f",
            "filename": "a.bin",
            "size": 16,
            "content_type": "application/octet-stream",
        }
    ]
