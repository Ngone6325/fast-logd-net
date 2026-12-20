"""Console-only FastAPI + outbound HTTP audit demo (no log files, no fast-logd daemon required).

Run:
    uvicorn examples.console_demo:app --reload --no-access-log
"""

from __future__ import annotations

import logging

import fast_logd
import httpx
from fastapi import FastAPI

from fast_logd_net import instrument_fastapi, instrument_http_clients

logger = logging.getLogger("demo.console")
app = FastAPI(title="fast-logd-net console-only demo")

# 1. Inbound FastAPI: stdout only, zero log files and zero TCP connection to fast-logd.
instrument_fastapi(
    app,
    console="stdout",
    file=None,
    error_file=None,
    level="INFO",
    colorize=True,            # For Docker/K8s JSONL collection: colorize=False, serialize=True
    serialize=False,
    log_request_headers=("user-agent", "content-type", "authorization"),
    log_response_headers=("content-type",),
    log_request_body=True,
    log_response_body=True,
    redact_sensitive=True,
    slow_request_ms=300.0,
)

# 2. Outbound HTTP: global patch covering httpx (sync/async), requests, and aiohttp across all modules.
instrument_http_clients(
    log_request_headers=("authorization", "content-type", "x-request-id"),
    log_response_headers=("content-type",),
    log_request_body=True,
    log_response_body=True,
    redact_sensitive=True,
    slow_request_ms=300.0,
)


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/demo")
async def demo(payload: dict):
    # Business log, inbound access log, and outbound httpx log all share the same trace_id.
    logger.info("handling demo request keys=%s", list(payload.keys()))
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
