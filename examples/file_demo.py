"""File-logging FastAPI + outbound HTTP audit demo (rotation, compression, JSONL via fast-logd).

Single-terminal quickstart (fast-logd >= 0.7.0, pick either option):

   # Option 1 — CLI wrapper (great for dev & single-container Docker, no entrypoint.sh):
   fast-logd run --allowed-dir logs -- uvicorn examples.file_demo:app --port 8080 --workers 4 --no-access-log

   # Option 2 — Pass `auto_spawn=True` to `instrument_fastapi(...)` below, then run directly:
   uvicorn examples.file_demo:app --port 8080 --workers 4 --no-access-log

Or run a standalone daemon manually (multi-container Compose / K8s sidecar / shared host):

   # Mode A (Linux / macOS / Docker, fast-logd >= 0.5.0 — Unix Domain Socket, no TCP port):
   fast-logd --socket /tmp/fast-logd.sock --output logs/default.log --allowed-dir logs
   # Client env: FAST_LOGD_ADDR=unix:///tmp/fast-logd.sock

   # Mode B (Cross-platform / Windows, fast-logd >= 0.5.0 — dynamic port, no port conflict):
   fast-logd --bind 127.0.0.1:0 --addr-file logs/fast-logd.addr --output logs/default.log --allowed-dir logs
   # Client env: FAST_LOGD_ADDR=file:logs/fast-logd.addr

   # Mode C (Fixed loopback TCP):
   fast-logd --bind 127.0.0.1:19527 --output logs/default.log --allowed-dir logs
"""

from __future__ import annotations

import logging

import fast_logd
import httpx
from fastapi import FastAPI

from fast_logd_asgi import instrument_fastapi, instrument_http_clients

logger = logging.getLogger("demo.file")
app = FastAPI(title="fast-logd-asgi file-logging demo")

# 1. Inbound FastAPI: console + main log file + dedicated ERROR log file.
#    Reads `FAST_LOGD_ADDR` automatically (supports `unix://`, `file:`, and TCP on fast-logd >= 0.5.0).
instrument_fastapi(
    app,
    auto_spawn=True,                     # Auto-start embedded daemon on fast-logd >= 0.7.0
    # addr="file:logs/fast-logd.addr",   # Or "unix:///tmp/fast-logd.sock" (fast-logd >= 0.5.0)
    console=True,
    file="logs/api.log",
    error_file="logs/api_error.log",
    level="INFO",
    rotation="100 MB, 00:00",  # Rotate by size and daily at midnight
    retention="7 days",
    compression="gz",          # Async gzip compression on background thread
    log_headers=("user-agent", "content-type", "authorization"),
    log_response_headers=("content-type", "set-cookie"),
    log_body=True,
    log_response_body=True,
    max_body_bytes=4096,
    redact_sensitive=True,
    slow_request_ms=300.0,
)

# Optional: add a structured JSONL sink for log shippers (ELK / Loki / Vector).
fast_logd.add_file(
    "logs/api.jsonl",
    level="INFO",
    rotation="100 MB, 00:00",
    retention="7 days",
    compression="gz",
    serialize=True,
    filters=("uvicorn.access",),
)

# Optional: route outbound HTTP audit logs to a dedicated file.
# fast_logd.add_file("logs/outbound.log", level="INFO", rotation="100 MB", retention="7 days")

# 2. Outbound HTTP: global patch with automatic X-Request-ID propagation.
instrument_http_clients(
    log_request_headers=("authorization", "content-type", "x-request-id"),
    log_response_headers=("content-type", "set-cookie"),
    log_request_body=True,
    log_response_body=True,
    redact_sensitive=True,
    slow_request_ms=300.0,
    exclude_hosts=("127.0.0.1:8848",),
)


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/demo")
async def demo(payload: dict):
    logger.info("calling upstream service keys=%s", list(payload.keys()))
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.get(
            "https://httpbin.org/get?api_key=sk_test_123",
            headers={"Authorization": "Bearer secret-tok"},
        )
    return {
        "ok": True,
        "trace_id": fast_logd.get_trace_id(),
        "upstream_status": resp.status_code,
    }
