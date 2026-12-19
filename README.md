# fast-logd-asgi

**English** | [简体中文](README_CN.md)

High-performance **pure ASGI 3.0** access & audit logging middleware for **FastAPI, Starlette, Litestar**, and any ASGI application — powered by **[fast-logd](https://github.com/Ngone6325/fast-logd)**'s Rust off-GIL background thread.

---

## Why `fast-logd-asgi`?

Replacing Uvicorn's synchronous access log or writing custom `BaseHTTPMiddleware` logging in FastAPI usually causes two hidden production regressions:

1. **`BaseHTTPMiddleware` double-buffers request bodies** and breaks `StreamingResponse` / Server-Sent Events (SSE).
2. **Parsing & masking sensitive JSON fields** (`password`, `token`, `secret`, `authorization`, `cookie`) on the Python asyncio event loop blocks concurrent requests and inflates P99 latency.

`fast-logd-asgi` keeps the ASGI hot path feather-light:

- **Pure ASGI 3.0 pass-through `receive_tap`**: Zero double reads; natively supports `StreamingResponse`, SSE, and WebSockets.
- **100% Off-GIL redaction & formatting**: Raw ASGI `(header_name, header_value)` byte tuples and captured JSON/form body bytes are handed directly to `fast_logd.LogClient.emit_event()`. JSON parsing, recursive case-insensitive secret masking, safe UTF-8 truncation, and text/JSONL rendering all run on `fast-logd`'s Rust background thread.
- **Zero-leak oversize protection**: When `redact_sensitive=True` and a payload exceeds `max_body_bytes`, buffering stops immediately and the partial payload is omitted rather than logging unparseable mid-JSON fragments that could leak a secret.
- **Automatic Trace ID lifecycle**: Extracts incoming `X-Request-ID` / `X-Trace-ID` (or generates a 32-char hex ID via Rust `next_trace_id()`), binds `fast_logd.TRACE_ID` for all downstream `logging` calls, and injects `x-request-id` on responses.
- **Production ergonomics**: Route template extraction (`/orders/{order_id}`), slow-request escalation (`slow_request_ms`), probe path exclusion (`/health`, `/metrics`), status-based log levels (`2xx/3xx -> INFO`, `4xx -> WARNING`, `5xx -> ERROR` with collapsed clean tracebacks), and `X-Forwarded-For` proxy support.
- **Zero framework lock-in**: Pure Python (`py3-none-any.whl`) with zero runtime dependency on FastAPI or Starlette. Compatible with Python `3.10–3.15` including free-threaded `3.14t` / `3.15t`.

---

## Installation

```bash
pip install fast-logd-asgi
# or with uv
uv pip install fast-logd-asgi
```

Requires `fast-logd >= 0.3.0` (installed automatically or from [fast-logd Releases](https://github.com/Ngone6325/fast-logd/releases)).

---

## Quickstart

### 1. Start the `fast-logd` daemon

```bash
fast-logd --bind 127.0.0.1:19527 --output logs/default.log --allowed-dir logs
```

### 2. One-Line FastAPI Instrumentation

```python
import logging
from fastapi import FastAPI
from fast_logd_asgi import instrument_fastapi

logger = logging.getLogger("api.orders")
app = FastAPI()

instrument_fastapi(
    app,
    file="logs/api.log",
    error_file="logs/api_error.log",
    rotation="100 MB, 00:00",
    retention="7 days",
    compression="gz",
    log_headers=("user-agent", "content-type", "authorization"),
    log_body=True,
    max_body_bytes=4096,
    redact_sensitive=True,
    slow_request_ms=500.0,
)


@app.get("/orders/{order_id}")
async def get_order(order_id: int):
    # Automatically inherits the request's trace_id!
    logger.info("fetching order_id=%d", order_id)
    return {"order_id": order_id}
```

Run with multiple workers and disable Uvicorn's slower built-in access log:

```bash
uvicorn app:app --workers 4 --no-access-log
```

### 3. Starlette Integration (`instrument_starlette` or `Middleware`)

```python
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from fast_logd_asgi import instrument_starlette

async def get_user(request):
    return JSONResponse({"id": request.path_params["user_id"]})

app = Starlette(routes=[Route("/users/{user_id}", get_user)])
instrument_starlette(
    app,
    file="logs/api.log",
    rotation="100 MB, 00:00",
    compression="gz",
    log_body=True,
    redact_sensitive=True,
)
```

### 4. Explicit Pure ASGI Middleware (Litestar / Starlette / Custom Lifespan)

```python
import fast_logd
from fast_logd_asgi import AccessLogMiddleware, DEFAULT_REDACT_KEYS

fast_logd.configure(file="logs/api.log", rotation="100 MB, 00:00", compression="gz")
fast_logd.add_file("logs/api.jsonl", level="INFO", serialize=True)

app.add_middleware(
    AccessLogMiddleware,
    logger_name="asgi.access",
    log_headers=True,
    log_body=True,
    max_body_bytes=4096,
    redact_sensitive=True,
    redact_keys=(*DEFAULT_REDACT_KEYS, "id_card", "phone"),
    slow_request_ms=300.0,
    exclude_paths=("/health", "/metrics"),
    exclude_prefixes=("/static/",),
    trust_proxy_headers=True,
)
```

---

## Output Examples

**Human-readable text sink (`logs/api.log`)**:
```text
2026-12-19 14:35:01.102 | INFO     | trace=req-101 | pid=8412 | api.orders:28 - fetching order_id=42
2026-12-19 14:35:01.104 | INFO     | trace=req-101 | pid=8412 | asgi.access - POST /login 200 1.42ms client=127.0.0.1 headers={"authorization":"******","user-agent":"httpx"} body={"password":"******","username":"alice"}
```

**Structured JSONL sink (`logs/api.jsonl`, ideal for ELK / Loki / Vector)**:
```json
{"ts":"2026-12-19T14:35:01.104+08:00","level":"INFO","pid":8412,"trace_id":"req-101","logger":"asgi.access","msg":"POST /login 200 1.42ms client=127.0.0.1","method":"POST","path":"/login","route":"/login","status":200,"duration_ms":1.42,"client_ip":"127.0.0.1","client_port":54321,"headers":{"authorization":"******","user-agent":"httpx"},"body":{"password":"******","username":"alice"}}
```

---

## Configuration Reference (`AccessLogMiddleware`)

| Parameter | Default | Description |
|---|---|---|
| `logger_name` | `"asgi.access"` | Logger name for routing/filtering in `fast-logd` |
| `trace_id_headers` | `("x-request-id", "x-trace-id")` | Incoming request headers checked for trace ID |
| `response_trace_header` | `"x-request-id"` | Response header injected with active trace ID (`None` disables) |
| `log_headers` | `False` | `False`, `True` (all headers), or whitelist iterable e.g. `("user-agent", "authorization")` |
| `log_body` | `False` | Tap request body via pass-through `receive_tap` (non-GET JSON/form/text) |
| `max_body_bytes` | `4096` | Max bytes buffered/logged per request body |
| `redact_sensitive` | `True` | Off-GIL recursive masking of sensitive keys in headers & JSON/form body |
| `redact_keys` | `DEFAULT_REDACT_KEYS` | Case-insensitive sensitive key substrings |
| `redact_mask` | `"******"` | Replacement string for redacted values |
| `slow_request_ms` | `None` | Escalate requests slower than threshold (ms) to `WARNING` with `slow=true` |
| `warn_on_4xx` | `True` | Log `4xx` responses at `WARNING` (`False` logs at `INFO`) |
| `exclude_paths` | `()` | Exact paths excluded from access logging (e.g. `"/health"`) |
| `exclude_prefixes` | `()` | Path prefixes excluded from access logging (e.g. `"/static/"`) |
| `trust_proxy_headers` | `False` | Extract client IP from `X-Forwarded-For` / `X-Real-IP` |
| `clean_traceback` | `True` | Collapse ASGI framework frames on unhandled `500` exceptions |

---

## License

MIT — see [LICENSE](LICENSE).
