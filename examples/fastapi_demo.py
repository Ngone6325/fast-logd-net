"""Full FastAPI example using `fast-logd-net`.

1. Start fast-logd daemon:
    fast-logd --bind 127.0.0.1:19527 --output logs/default.log --allowed-dir logs

2. Run FastAPI (disable slow Uvicorn access log):
    uvicorn examples.fastapi_demo:app --workers 4 --no-access-log
"""

from __future__ import annotations

import logging
from typing import Iterator

from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

import fast_logd
from fast_logd_net import instrument_fastapi

logger = logging.getLogger("demo.api")

app = FastAPI(title="fast-logd-net demo")

instrument_fastapi(
    app,
    file="logs/api.log",
    error_file="logs/api_error.log",
    console=True,
    level="INFO",
    rotation="100 MB, 00:00",
    retention="7 days",
    compression="gz",
    log_request_headers=("user-agent", "content-type", "authorization"),
    log_request_body=True,
    max_body_bytes=4096,
    redact_sensitive=True,
    slow_request_ms=300.0,
)
# Also add a structured JSONL sink for log shippers (ELK / Loki / Vector).
fast_logd.add_file("logs/api.jsonl", level="INFO", serialize=True)


class LoginRequest(BaseModel):
    username: str
    password: str


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/login")
async def login(payload: LoginRequest):
    logger.info("authenticating user=%s", payload.username)
    return {"ok": True, "trace_id": fast_logd.get_trace_id()}


@app.get("/stream")
async def stream():
    def gen() -> Iterator[str]:
        for i in range(3):
            yield f"data: chunk-{i}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")
