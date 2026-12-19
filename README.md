# fast-logd-asgi

**English** | [简体中文](README_CN.md)

High-performance **inbound ASGI & outbound HTTP audit logging** for Python — powered by **[fast-logd](https://github.com/Ngone6325/fast-logd)**'s Rust off-GIL background thread:

- **Inbound (ASGI 3.0)**: Zero-double-read access & bidirectional audit middleware for **FastAPI, Starlette, Litestar**, and any ASGI 3.0 app.
- **Outbound (HTTP Clients)**: Both one-line global instrumentation and explicit per-client adapters for **`httpx` (sync & async), `httpx2` (sync & async), `requests`, `niquests` (sync & async), `aiohttp`, `urllib3`, and stdlib `urllib.request`**.
- **End-to-End Trace Propagation**: Extracts/generates `X-Request-ID` on inbound requests → binds `fast_logd.TRACE_ID` for business `logging` → automatically injects `X-Request-ID` into outgoing `httpx` / `httpx2` / `requests` / `niquests` / `aiohttp` / `urllib3` / `urllib.request` calls.

---

## Highlights

- **100% Off-GIL Bidirectional Redaction**: Request headers, response headers, URL credentials & query parameters (`?api_key=...&token=...`), and nested JSON / form request & response bodies are all recursively masked, safely UTF-8 truncated, and rendered (text + JSONL) on `fast-logd`'s Rust background thread.
- **Zero-Leak Oversize Protection**: When `redact_sensitive=True` and a payload exceeds `max_body_bytes` / `max_response_body_bytes`, buffering stops immediately and the partial payload is omitted instead of logging truncated mid-JSON fragments that could leak secrets.
- **Zero Double Reads & Streaming Safe**:
  - Inbound uses pure ASGI 3.0 pass-through `receive_tap` / `send_wrapper` (never `BaseHTTPMiddleware`), natively supporting `StreamingResponse`, SSE, and WebSockets.
  - Outbound handles `httpx`/`httpx2` `client.stream()`, `requests`/`niquests` `stream=True`, `aiohttp` streaming responses, `urllib3` `preload_content=False`, and `urllib.request` `read()`/`close()` streams without eagerly buffering large downloads into memory.
- **Zero Framework Lock-In**: Pure Python (`py3-none-any.whl`) depending only on `fast-logd >= 0.8.1`. Optional integration with FastAPI, Starlette, httpx, httpx2, requests, niquests, aiohttp, urllib3 (plus stdlib `urllib.request`) on Python `3.10–3.15` including free-threaded `3.14t` / `3.15t`.
- **Production Polish**: Route templates (`/orders/{order_id}`), slow-request escalation (`slow_request_ms`), status/error log levels (`2xx/3xx -> INFO`, `4xx -> WARNING`, `5xx` & network errors -> `ERROR` with clean collapsed tracebacks), automatic suppression of `httpx`/`httpx2`'s built-in unredacted INFO loggers, double-audit guards, and lowercase JSONL header keys.

---

## Supported Matrix

### Web Frameworks (Inbound)

| Status | Frameworks | Notes |
|---|---|---|
| **Built-in helper** | **FastAPI**, **Starlette** | `instrument_fastapi()` / `instrument_starlette()` (lifespan-preserving flush) |
| **Compatible (ASGI 3.0)** | **Litestar**, **Quart**, **Django (ASGI)**, **BlackSheep**, **Sanic (ASGI mode)** | Wrap app directly with `AccessLogMiddleware` |
| **Not yet built-in** | Flask, Django (WSGI), Bottle, Falcon, `aiohttp.web`, Tornado, Robyn | WSGI / non-ASGI stacks require a separate adapter |

### Web / ASGI Servers

- **Out of the box**: **Uvicorn**, **Granian**, **Hypercorn**, **Gunicorn + `UvicornWorker`** (`fast-logd` auto-recovers after Linux `fork()`), **Daphne**.

### HTTP Clients (Outbound — 7 Libraries)

| Library | Sync / Async | Global API | Explicit Wrapper | Key Notes |
|---|---|---|---|---|
| **`httpx`** | Sync & Async | `instrument_httpx()` | `AuditTransport` / `AsyncAuditTransport` | Pass-through `client.stream()`; suppresses raw `"httpx"` INFO logger |
| **`httpx2`** | Sync & Async | `instrument_httpx2()` | `AuditHttpx2Transport` / `AsyncAuditHttpx2Transport` | Pass-through `client.stream()`; suppresses raw `"httpx2"` INFO logger |
| **`requests`** | Sync | `instrument_requests()` | `AuditSession` / `AuditHTTPAdapter` | Safe `stream=True` & file uploads; deduplicates inner `urllib3` calls |
| **`niquests`** | Sync & Async | `instrument_niquests()` | `AuditNiquestsSession` / `AsyncAuditNiquestsSession` | HTTP/2 & HTTP/3 (`urllib3-future`); safe `stream=True` / `AsyncResponse` |
| **`aiohttp`** | Async | `instrument_aiohttp()` | `create_aiohttp_trace_config()` | Uses `TraceConfig`; global mode applies to newly created `ClientSession` |
| **`urllib3`** | Sync | `instrument_urllib3()` | `AuditPoolManager` | Covers `urllib3.request`, `PoolManager`, `ProxyManager`, and connection pools; single-row redirects |
| **`urllib.request`** | Sync (stdlib) | `instrument_urllib()` | — | Covers `urlopen()` & `build_opener()`; skips non-HTTP schemes; captures `HTTPError` status |

> Package layout: `src/fast_logd_asgi/server/` (inbound ASGI) and `src/fast_logd_asgi/client/` (outbound HTTP clients). All public APIs are re-exported at top-level `fast_logd_asgi`.

---

## Installation

```bash
pip install fast-logd-asgi
# or with uv
uv pip install fast-logd-asgi
```

Requires `fast-logd >= 0.8.1` (prebuilt wheels available on [fast-logd Releases](https://github.com/Ngone6325/fast-logd/releases)).

---

## Quickstart

### 1. Start the `fast-logd` daemon (optional with `auto_spawn=True`, `fast-logd run`, or `stdout`-only)

> If you only log to `stdout`/`stderr` (`file=None, error_file=None`), **skip starting `fast-logd`** — no TCP or Unix socket connection is made. See [`examples/console_demo.py`](examples/console_demo.py).

**Single-terminal mode (`fast-logd >= 0.7.0`, recommended for dev & single-container Docker):**

- **Option 1 — `auto_spawn=True` in Python**: pass `auto_spawn=True` to `instrument_fastapi()` / `instrument_starlette()` / `instrument_app()`, then run `uvicorn` directly — multi-worker processes share one daemon via a file lock and auto-exit when the supervisor exits.
- **Option 2 — `fast-logd run` CLI wrapper (zero code changes, no `entrypoint.sh` needed in Docker)**:
  ```bash
  fast-logd run --allowed-dir logs -- uvicorn app:app --workers 4 --no-access-log
  ```

**Standalone daemon modes (for multi-container Compose / K8s sidecar / shared host):**

**Option A — Unix Domain Socket (Linux / macOS / Docker `--network=host`, requires `fast-logd >= 0.5.0`):**

```bash
fast-logd --socket /tmp/fast-logd.sock --output logs/default.log --allowed-dir logs
# Set env: FAST_LOGD_ADDR=unix:///tmp/fast-logd.sock
# Or pass: instrument_fastapi(app, addr="unix:///tmp/fast-logd.sock", ...)
```

**Option B — Dynamic random port + `--addr-file` (Windows / cross-platform, avoids port conflicts, requires `fast-logd >= 0.5.0`):**

```bash
# Terminal 1
fast-logd --bind 127.0.0.1:0 --addr-file logs/fast-logd.addr --output logs/default.log --allowed-dir logs

# Terminal 2 (Linux/macOS)
export FAST_LOGD_ADDR="file:logs/fast-logd.addr"
# Terminal 2 (PowerShell)
$env:FAST_LOGD_ADDR = "file:logs/fast-logd.addr"
```

**Option C — Fixed loopback TCP (local dev or Docker bridge network):**

```bash
fast-logd --bind 127.0.0.1:19527 --output logs/default.log --allowed-dir logs
```

### 2. Full Inbound FastAPI + Outbound HTTP Client Tracing

```python
import logging
import httpx
from fastapi import FastAPI
from fast_logd_asgi import instrument_fastapi, instrument_http_clients

logger = logging.getLogger("api.checkout")
app = FastAPI()

# 1) Inbound FastAPI audit (request + response off-GIL redaction + shutdown flush)
instrument_fastapi(
    app,
    file="logs/api.log",
    error_file="logs/api_error.log",
    rotation="100 MB, 00:00",
    retention="7 days",
    compression="gz",
    log_headers=("user-agent", "content-type", "authorization"),
    log_response_headers=("content-type", "set-cookie"),
    log_body=True,
    log_response_body=True,
    max_body_bytes=4096,
    redact_sensitive=True,
    slow_request_ms=500.0,
)

# 2) One-line outbound auditing for all installed clients (httpx / requests / aiohttp)
instrument_http_clients(
    log_request_headers=("authorization", "content-type", "x-request-id"),
    log_response_headers=("content-type", "set-cookie"),
    log_request_body=True,
    log_response_body=True,
    redact_sensitive=True,
    slow_request_ms=500.0,
    exclude_hosts=("127.0.0.1:8848",),
)


@app.post("/checkout")
async def checkout(payload: dict):
    # Inbound access log, business logger, and outbound HTTP call all share the same trace_id!
    logger.info("starting checkout")
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            "https://pay.internal/v1/charge?api_key=sk_live_123",
            headers={"Authorization": "Bearer secret-tok"},
            json={"order_id": 1001, "password": "pwd"},
        )
    return {"payment": resp.json()}
```

Run with multiple workers and disable Uvicorn's slower built-in access log:

```bash
uvicorn app:app --workers 4 --no-access-log
```

### 3. Runnable Examples

- **[`examples/console_demo.py`](examples/console_demo.py)** — stdout only, zero log files, **no `fast-logd` daemon needed**:
  ```bash
  uvicorn examples.console_demo:app --port 8080 --reload --no-access-log
  ```
- **[`examples/file_demo.py`](examples/file_demo.py)** — rotated/compressed log files + JSONL + outbound `httpx` tracing (uses `auto_spawn=True`, single terminal on `fast-logd >= 0.7.0`):
  ```powershell
  uvicorn examples.file_demo:app --port 8080 --workers 4 --no-access-log
  # Or wrap with CLI supervisor (no auto_spawn needed):
  # fast-logd run --allowed-dir logs -- uvicorn examples.file_demo:app --port 8080 --workers 4 --no-access-log
  ```
- **[`examples/fastapi_demo.py`](examples/fastapi_demo.py)** — minimal FastAPI inbound access/audit demo (includes `StreamingResponse` SSE).

> **Note when running via `uv`**: If `fast-logd` is installed from a local wheel or GitHub Release instead of PyPI, use `uv run --no-sync ...` (or call `uvicorn` / `fastapi dev` directly inside the activated `.venv`) to skip registry resolution.

---

## Outbound HTTP Client Instrumentation (Global vs Explicit)

Every supported client provides both **zero-code global patching** and **explicit per-instance wrappers** (with built-in double-audit guards):

> **Important scope notes**:
> - Call `instrument_http_clients()` at **module top-level** or inside **`lifespan`** (not under `if __name__ == "__main__":`) so every worker process applies the patch.
> - `httpx`, `httpx2`, `requests`, `niquests`, `urllib3`, and `urllib.request` patch class-level `send()` / `urlopen()` / `open()`, so clients created **before or after** `instrument_http_clients()` are automatically audited across all modules in the same process.
> - `requests` calls made while both `requests` and `urllib3` are instrumented are automatically deduplicated (only the `requests` event is emitted).
> - `aiohttp` patches `ClientSession.__init__()`, so **only new `ClientSession` instances created after** `instrument_aiohttp()` / `instrument_http_clients()` are audited.

### `httpx` (Sync `Client` & Async `AsyncClient`)

```python
import httpx
from fast_logd_asgi import (
    AuditTransport,
    AsyncAuditTransport,
    instrument_httpx,
    uninstrument_httpx,
)

# Option A: Global instrumentation (automatically suppresses httpx's raw INFO URL logger)
instrument_httpx(log_request_body=True, log_response_body=True, redact_sensitive=True)

# Option B: Explicit per-client transport wrapper
sync_client = httpx.Client(transport=AuditTransport(log_request_body=True, log_response_body=True))
async_client = httpx.AsyncClient(
    transport=AsyncAuditTransport(log_request_body=True, log_response_body=True)
)
```

### `requests` (`requests.get/post` & `Session`)

```python
import requests
from fast_logd_asgi import (
    AuditSession,
    AuditHTTPAdapter,
    instrument_requests,
    uninstrument_requests,
)

# Option A: Global instrumentation (covers requests.get/post, Sessions, and third-party SDKs)
instrument_requests(log_request_body=True, log_response_body=True, redact_sensitive=True)

# Option B: Explicit AuditSession or mountable AuditHTTPAdapter
with AuditSession(log_request_body=True, log_response_body=True) as sess:
    sess.post("https://api.example.com/orders", json={"secret": "xxx"})

sess2 = requests.Session()
sess2.mount("https://", AuditHTTPAdapter(log_response_body=True))
```

### `aiohttp` (`ClientSession`)

```python
import aiohttp
from fast_logd_asgi import (
    create_aiohttp_trace_config,
    instrument_aiohttp,
    uninstrument_aiohttp,
)

# Option A: Global instrumentation (auto-injected into every new ClientSession)
instrument_aiohttp(log_request_body=True, log_response_body=True, redact_sensitive=True)

# Option B: Explicit TraceConfig
tc = create_aiohttp_trace_config(log_request_body=True, log_response_body=True)
async with aiohttp.ClientSession(trace_configs=[tc]) as session:
    async with session.post("https://api.example.com/pay", json={"token": "abc"}) as resp:
        data = await resp.json()
```

### `urllib3` (`urllib3.request`, `PoolManager`, `ProxyManager`, `HTTPConnectionPool`)

```python
import urllib3
from fast_logd_asgi import (
    AuditPoolManager,
    instrument_urllib3,
    uninstrument_urllib3,
)

# Option A: Global instrumentation (covers urllib3.request, PoolManager, ProxyManager, and pools)
instrument_urllib3(log_request_body=True, log_response_body=True, redact_sensitive=True)

# Option B: Explicit AuditPoolManager
pm = AuditPoolManager(audit_kwargs={"log_request_body": True, "log_response_body": True})
resp = pm.request("POST", "https://api.example.com/pay", json={"token": "abc"})
```

### `httpx2`, `niquests`, and stdlib `urllib.request`

```python
import httpx2, niquests, urllib.request
from fast_logd_asgi import (
    AuditHttpx2Transport, AsyncAuditHttpx2Transport, instrument_httpx2,
    AuditNiquestsSession, AsyncAuditNiquestsSession, instrument_niquests,
    instrument_urllib,
)

# Global instrumentation (or use `instrument_http_clients()` to enable all installed clients at once)
instrument_httpx2(log_request_body=True, log_response_body=True)    # Suppresses raw "httpx2" INFO logger
instrument_niquests(log_request_body=True, log_response_body=True)  # Sync Session & async AsyncSession
instrument_urllib(log_request_body=True, log_response_body=True)    # stdlib urlopen & build_opener()
```

---

## Starlette / Pure ASGI Integration

```python
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from fast_logd_asgi import AccessLogMiddleware, instrument_starlette

async def get_user(request):
    return JSONResponse({"id": request.path_params["user_id"]})

app = Starlette(routes=[Route("/users/{user_id}", get_user)])
instrument_starlette(
    app,
    file="logs/api.log",
    rotation="100 MB, 00:00",
    compression="gz",
    log_body=True,
    log_response_body=True,
    redact_sensitive=True,
)
```

---

## Output Examples

**Human-readable text sink (inbound + business + outbound correlated by `trace_id`)**:
```text
2026-12-19 15:20:01.102 | INFO     | trace=req-101 | pid=8412 | api.checkout:34 - starting checkout
2026-12-19 15:20:01.115 | INFO     | trace=req-101 | pid=8412 | http.client - httpx POST https://pay.internal/v1/charge?api_key=****** 200 12.40ms request_headers={"authorization":"******","x-request-id":"req-101"} request_body={"order_id":1001,"password":"******"} response_body={"access_token":"******","ok":true}
2026-12-19 15:20:01.116 | INFO     | trace=req-101 | pid=8412 | asgi.access - POST /checkout 200 14.12ms client=127.0.0.1 body={"item":"book","password":"******"} response_body={"payment":{"ok":true}}
```

**Structured JSONL sink (`serialize=True`, normalized lowercase header keys for ELK / Loki / Vector)**:
```json
{"ts":"2026-12-19T15:20:01.115+08:00","level":"INFO","pid":8412,"trace_id":"req-101","logger":"http.client","msg":"httpx POST https://pay.internal/v1/charge?api_key=****** 200 12.40ms","direction":"outbound","library":"httpx","method":"POST","url":"https://pay.internal/v1/charge?api_key=******","host":"pay.internal","path":"/v1/charge","status":200,"duration_ms":12.4,"request_headers":{"authorization":"******","x-request-id":"req-101"},"request_body":{"order_id":1001,"password":"******"},"response_body":{"access_token":"******","ok":true}}
```

---

## Configuration Reference

### Inbound (`AccessLogMiddleware` / `instrument_fastapi` / `instrument_starlette`)

| Parameter | Default | Description |
|---|---|---|
| `auto_spawn` / `daemon_allowed_dirs` / `daemon_parent_pid` | `False` / `None` / `None` | Auto-start an embedded shared daemon and forward allowlist/watchdog options (`fast-logd >= 0.7.0`) |
| `logger_name` | `"asgi.access"` | Logger name for routing/filtering in `fast-logd` |
| `trace_id_headers` | `("x-request-id", "x-trace-id")` | Incoming request headers checked for trace ID |
| `response_trace_header` | `"x-request-id"` | Response header injected with active trace ID (`None` disables) |
| `log_headers` / `log_response_headers` | `False` | `False`, `True`, or header whitelist iterable |
| `log_body` / `log_response_body` | `False` | Tap request / response bodies via pass-through ASGI hooks |
| `max_body_bytes` / `max_response_body_bytes` | `4096` | Max bytes buffered/logged per body (safely omitted when redacting) |
| `redact_sensitive` / `redact_keys` / `redact_mask` | `True` / `DEFAULT_REDACT_KEYS` / `"******"` | Off-GIL recursive masking for query strings, headers, and JSON/form bodies |
| `slow_request_ms` / `warn_on_4xx` | `None` / `True` | Escalate slow requests / `4xx` responses to `WARNING` |
| `exclude_paths` / `exclude_prefixes` | `()` | Exact or prefix paths excluded from access logging |
| `trust_proxy_headers` / `clean_traceback` | `False` / `True` | Extract client IP from `X-Forwarded-For`; collapse ASGI frames on `500` |

### Outbound (`OutboundAuditConfig` / `instrument_http_clients` / `instrument_httpx` / `instrument_httpx2` / `instrument_requests` / `instrument_niquests` / `instrument_aiohttp` / `instrument_urllib3` / `instrument_urllib`)

| Parameter | Default | Description |
|---|---|---|
| `logger_name` | `"http.client"` | Outbound logger name (can be routed to a dedicated file sink) |
| `propagate_trace_header` | `"x-request-id"` | Outgoing header injected with active `trace_id` (`None` disables) |
| `generate_trace_id_if_missing` | `False` | Auto-generate a `trace_id` when called outside an inbound request context |
| `log_request_headers` / `log_response_headers` | `False` | `False`, `True`, or header whitelist (normalized to lowercase in JSONL) |
| `log_request_body` / `log_response_body` | `False` | Off-GIL bidirectional body auditing (safely skips upload/download streams) |
| `max_body_bytes` / `max_response_body_bytes` | `4096` | Byte cap for request / response body capture |
| `redact_sensitive` / `redact_keys` / `redact_mask` | `True` / `DEFAULT_REDACT_KEYS` / `"******"` | Off-GIL redaction for URL userinfo/query, headers, and JSON/form payloads |
| `slow_request_ms` / `warn_on_4xx` | `None` / `True` | Slow downstream escalation and `4xx` level control |
| `exclude_hosts` / `exclude_url_prefixes` | `()` | Skip specific hosts (e.g. discovery/heartbeat endpoints) or URL prefixes |
| `suppress_httpx_logger` (`instrument_httpx` only) | `True` | Raises stdlib `"httpx"` logger to `WARNING` to prevent duplicate unredacted URL logs |

---

## Docker Deployment Tips

- **Stdout JSONL mode (simplest, no daemon needed)**: set `console="stdout", file=None, error_file=None, serialize=True, colorize=False` and let Docker / Fluent Bit / Loki collect container stdout.
- **File logging with rotation/compression**: for single-container Docker, use `fast-logd run --allowed-dir /var/log/app -- uvicorn app:app --host 0.0.0.0 --port 8000 --workers 4 --no-access-log` (`fast-logd >= 0.7.0`, no `entrypoint.sh` needed). For a sidecar container, share the same log directory and absolute path (e.g. `/var/log/app`), using `unix:///tmp/fast-logd.sock` on Linux/host-network or `--bind 0.0.0.0:19527` across Compose containers.
- **Graceful shutdown**: `fast-logd >= 0.4.0` handles both `SIGINT` and Unix `SIGTERM` cleanly.
- **Timezone & base image**: use `python:3.x-slim` (glibc for `manylinux` wheels) and set `TZ=Asia/Shanghai` with `tzdata` installed so timestamps and `"00:00"` daily rotation align with local time.

---

## License

MIT — see [LICENSE](LICENSE).
