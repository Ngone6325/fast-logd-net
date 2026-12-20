# fast-logd-net

**English** | [简体中文](README_CN.md)

High-performance **inbound ASGI & outbound HTTP audit logging** for Python — powered by **[fast-logd](https://github.com/Ngone6325/fast-logd)**'s Rust off-GIL background thread:

- **Inbound (Web Frameworks)**: Zero-double-read access & bidirectional audit middleware for **FastAPI, Starlette, Litestar**, any ASGI 3.0 app, **PEP 3333 WSGI (Flask, Django WSGI, Falcon, Bottle)**, **`aiohttp.web`**, **Tornado**, and native **Sanic**.
- **Outbound (11 HTTP Clients)**: Both one-line global instrumentation and explicit per-client adapters for **`httpx` (sync & async), `httpx2` (sync & async), `requests`, `niquests` (sync & async), `aiohttp`, `urllib3`, stdlib `urllib.request`, stdlib `http.client`, `curl_cffi` (sync & async), `tornado.httpclient` (sync & async), and `pycurl`**.
- **End-to-End Trace Propagation**: Extracts/generates `X-Request-ID` on inbound requests → binds `fast_logd.TRACE_ID` for business `logging` → automatically injects `X-Request-ID` into outgoing calls across all 11 supported HTTP clients.

---

## Highlights

- **100% Off-GIL Bidirectional Redaction**: Request headers, response headers, URL credentials & query parameters (`?api_key=...&token=...`), and nested JSON / form request & response bodies are all recursively masked, safely UTF-8 truncated, and rendered (text + JSONL) on `fast-logd`'s Rust background thread.
- **Zero-Leak Oversize Protection**: When `redact_sensitive=True` and a payload exceeds `max_body_bytes` / `max_response_body_bytes`, buffering stops immediately and the partial payload is omitted instead of logging truncated mid-JSON fragments that could leak secrets.
- **Zero Double Reads & Streaming Safe**:
  - Inbound uses pure ASGI 3.0 pass-through `receive_tap` / `send_wrapper` (never `BaseHTTPMiddleware`), natively supporting `StreamingResponse`, SSE, and WebSockets.
  - Outbound handles `httpx`/`httpx2` `client.stream()`, `requests`/`niquests` `stream=True`, `aiohttp` streaming responses, `urllib3` `preload_content=False`, and `urllib.request` `read()`/`close()` streams without eagerly buffering large downloads into memory.
- **Zero Framework Lock-In**: Pure Python (`py3-none-any.whl`) depending only on `fast-logd >= 0.8.1` (recommended `>= 0.9.1` for cached `Redactor` hot-path acceleration and `dictConfig` safety). Optional integration with FastAPI, Starlette, httpx, httpx2, requests, niquests, aiohttp, urllib3 (plus stdlib `urllib.request`) on Python `3.10–3.15` including free-threaded `3.14t` / `3.15t`.
- **Production Polish**: Route templates (`/orders/{order_id}`), slow-request escalation (`slow_request_ms`), status/error log levels (`2xx/3xx -> INFO`, `4xx -> WARNING`, `5xx` & network errors -> `ERROR` with clean collapsed tracebacks), automatic suppression of `httpx`/`httpx2`'s built-in unredacted INFO loggers, double-audit guards, and lowercase JSONL header keys.

---

## Supported Matrix

### Web Frameworks (Inbound)

| Status | Frameworks | API | Notes |
|---|---|---|---|
| **Built-in (ASGI)** | **FastAPI**, **Starlette** | `instrument_fastapi()` / `instrument_starlette()` | Pure ASGI 3.0; lifespan-preserving flush |
| **Compatible (ASGI 3.0)** | **Litestar**, **Quart**, **Django (ASGI)**, **BlackSheep**, **Sanic (ASGI mode)** | `ASGIAccessLogMiddleware` / `instrument_app()` | Wrap app directly with `ASGIAccessLogMiddleware` |
| **Built-in (WSGI)** | **Flask**, **Django (WSGI)**, **Falcon**, **Bottle**, any PEP 3333 app | `instrument_flask()` / `instrument_wsgi()` / `WSGIAccessLogMiddleware` | Pass-through `wsgi.input` tap (`read`/`readinto`) + `close()`-safe response wrapper |
| **Built-in (`aiohttp.web`)** | **`aiohttp.web`** | `instrument_aiohttp_web()` / `create_aiohttp_web_middleware()` | Route canonical templates; skips `StreamResponse`/`FileResponse`/`WebSocketResponse` bodies |
| **Built-in (Tornado)** | **Tornado** | `instrument_tornado()` / `TornadoAuditMixin` | Silences default `log_function`; captures `write()`/`finish()` chunks & `write_error` tracebacks |
| **Built-in (Sanic)** | **Sanic** (native mode) | `instrument_sanic()` | Native request/response middleware + `after_server_stop` flush; skips `ResponseStream` |
| **Built-in (gRPC)** | **gRPC** (`grpc` & `grpc.aio`) | `instrument_grpc_server()` / `GRPCAccessLogInterceptor` / `AsyncGRPCAccessLogInterceptor` | All 4 RPC types; metadata redaction (`-bin` safe); optional `protobuf` JSON payload redaction; trace propagation |

> Note: Non-ASGI helpers default to `logger_name`s (`wsgi.access`, `aiohttp_web.access`, `tornado_web.access`, `sanic_web.access`) distinct from the frameworks' raw stdlib access loggers (`werkzeug`, `aiohttp.access`, `tornado.access`, `sanic.access`) so `fast_logd.configure(filters=...)` suppresses duplicate raw logs without dropping structured audit events.

### Web / ASGI / WSGI Servers

- **Out of the box**: **Uvicorn**, **Granian**, **Hypercorn**, **Gunicorn** (`UvicornWorker`, sync, gthread; `fast-logd` auto-recovers after Linux `fork()`), **Daphne**, **Waitress**, **uWSGI**, **`aiohttp.web`**, **Tornado `HTTPServer`**, **Sanic Server**.

### HTTP Clients (Outbound — 11 Libraries)

| Library | Sync / Async | Global API | Explicit Wrapper | Key Notes |
|---|---|---|---|---|
| **`httpx`** | Sync & Async | `instrument_httpx()` | `AuditTransport` / `AsyncAuditTransport` | Pass-through `client.stream()`; suppresses raw `"httpx"` INFO logger |
| **`httpx2`** | Sync & Async | `instrument_httpx2()` | `AuditHttpx2Transport` / `AsyncAuditHttpx2Transport` | Pass-through `client.stream()`; suppresses raw `"httpx2"` INFO logger |
| **`requests`** | Sync | `instrument_requests()` | `AuditSession` / `AuditHTTPAdapter` | Safe `stream=True` & uploads; deduplicates inner `urllib3` & `http.client` |
| **`niquests`** | Sync & Async | `instrument_niquests()` | `AuditNiquestsSession` / `AsyncAuditNiquestsSession` | HTTP/2 & HTTP/3 (`urllib3-future`); safe `stream=True` / `AsyncResponse` |
| **`aiohttp`** | Async | `instrument_aiohttp()` | `create_aiohttp_trace_config()` | Uses `TraceConfig`; global mode applies to newly created `ClientSession` |
| **`urllib3`** | Sync | `instrument_urllib3()` | `AuditPoolManager` | Covers `urllib3.request`, `PoolManager`, `ProxyManager`, pools; deduplicates inner `http.client` |
| **`urllib.request`** | Sync (stdlib) | `instrument_urllib()` | — | Covers `urlopen()` & `build_opener()`; deduplicates inner `http.client` |
| **`http.client`** | Sync (stdlib) | `instrument_http_client()` | — | Covers `HTTPConnection` & `HTTPSConnection`; auto-suppressed under `requests`/`urllib3`/`urllib.request` |
| **`curl_cffi`** | Sync & Async | `instrument_curl_cffi()` | `AuditCurlCffiSession` / `AsyncAuditCurlCffiSession` | Safe `stream=True` / `content_callback`; ContextVar double-audit guard |
| **`tornado.httpclient`** | Sync & Async | `instrument_tornado_client()` | — | Covers `HTTPClient` & `AsyncHTTPClient`; deduplicates sync→async call; handles `HTTPClientError` & `raise_error=False` |
| **`pycurl`** | Sync | `instrument_pycurl()` | `AuditCurl` / `create_audit_curl()` | Proxies C type `pycurl.Curl`; tracks `WRITEDATA`/`WRITEFUNCTION`/`HEADERFUNCTION`; use `.raw_curl` for `CurlMulti` |
| **`grpcio` (gRPC)** | Sync & Async (`grpc.aio`) | `instrument_grpc_client()` | `GRPCAuditClientInterceptor` / `create_aio_grpc_client_interceptors()` | All 4 RPC types; `-bin` metadata placeholder; `grpc.StatusCode` log levels; streaming message counts |
| **`websockets`** | Sync & Async | `instrument_websockets()` | — | Handshake `x-request-id` / W3C `traceparent` injection; URL query redaction; `tx`/`rx` counts & bytes; close code levels |

> Package layout: `src/fast_logd_net/server/` (inbound adapters) and `src/fast_logd_net/client/` (outbound HTTP clients). All public APIs are re-exported at top-level `fast_logd_net`.

---

## Installation

```bash
pip install fast-logd-net
# or with uv
uv pip install fast-logd-net
```

Requires `fast-logd >= 0.8.1` (recommended **`>= 0.9.1`** for cached `Redactor` & `dictConfig` fix; prebuilt wheels available on [fast-logd Releases](https://github.com/Ngone6325/fast-logd/releases)).

---

## Quickstart

### 1. Start the `fast-logd` daemon (optional with `auto_spawn=True`, `fast-logd run`, or `stdout`-only)

> If you only log to `stdout`/`stderr` (`file=None, error_file=None`), **skip starting `fast-logd`** — no TCP or Unix socket connection is made. See [`examples/console_demo.py`](examples/console_demo.py).

**Single-terminal mode (recommended for dev & single-container Docker):**

- **Option 1 — `auto_spawn=True` in Python**: pass `auto_spawn=True` to `instrument_fastapi()` / `instrument_starlette()` / `instrument_app()`, then run `uvicorn` directly — multi-worker processes share one daemon via a file lock and auto-exit when the supervisor exits.
- **Option 2 — `fast-logd run` CLI wrapper (zero code changes, no `entrypoint.sh` needed in Docker)**:
  ```bash
  fast-logd run --allowed-dir logs -- uvicorn app:app --workers 4 --no-access-log
  ```

**Standalone daemon modes (for multi-container Compose / K8s sidecar / shared host):**

**Option A — Unix Domain Socket (Linux / macOS / Docker `--network=host`):**

```bash
fast-logd --socket /tmp/fast-logd.sock --output logs/default.log --allowed-dir logs
# Set env: FAST_LOGD_ADDR=unix:///tmp/fast-logd.sock
# Or pass: instrument_fastapi(app, addr="unix:///tmp/fast-logd.sock", ...)
```

**Option B — Dynamic random port + `--addr-file` (Windows / cross-platform, avoids port conflicts):**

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
from fast_logd_net import instrument_fastapi, instrument_http_clients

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
    log_request_headers=("user-agent", "content-type", "authorization"),
    log_response_headers=("content-type", "set-cookie"),
    log_request_body=True,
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
- **[`examples/file_demo.py`](examples/file_demo.py)** — rotated/compressed log files + JSONL + outbound `httpx` tracing (uses `auto_spawn=True`, single terminal):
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
from fast_logd_net import (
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
from fast_logd_net import (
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
from fast_logd_net import (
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
from fast_logd_net import (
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

### `httpx2`, `niquests`, `curl_cffi`, `tornado.httpclient`, `pycurl`, `urllib.request`, and `http.client`

```python
from fast_logd_net import (
    AuditHttpx2Transport, AsyncAuditHttpx2Transport, instrument_httpx2,
    AuditNiquestsSession, AsyncAuditNiquestsSession, instrument_niquests,
    AuditCurlCffiSession, AsyncAuditCurlCffiSession, instrument_curl_cffi,
    instrument_tornado_client,
    AuditCurl, create_audit_curl, instrument_pycurl,
    instrument_urllib, instrument_http_client,
)

# Global instrumentation (or call `instrument_http_clients()` to enable all installed clients at once)
instrument_httpx2(log_request_body=True, log_response_body=True)          # Suppresses raw "httpx2" INFO logger
instrument_niquests(log_request_body=True, log_response_body=True)        # Sync Session & async AsyncSession
instrument_curl_cffi(log_request_body=True, log_response_body=True)       # Sync Session & async AsyncSession
instrument_tornado_client(log_request_body=True, log_response_body=True)  # Sync HTTPClient & async AsyncHTTPClient
instrument_pycurl(log_request_body=True, log_response_body=True)          # Replaces pycurl.Curl with AuditCurl
instrument_urllib(log_request_body=True, log_response_body=True)          # stdlib urlopen & build_opener()
instrument_http_client(log_request_body=True, log_response_body=True)     # stdlib HTTP(S)Connection (deduped)
```

---

## Other Server Frameworks (WSGI / Flask / `aiohttp.web` / Tornado / Sanic)

```python
from fast_logd_net import (
    instrument_wsgi,
    instrument_flask,
    instrument_aiohttp_web,
    instrument_tornado,
    instrument_sanic,
)

# Flask / raw PEP 3333 WSGI (Django WSGI, Falcon, Bottle)
instrument_flask(flask_app, file="logs/flask.log", log_request_body=True, log_response_body=True)
application = instrument_wsgi(raw_wsgi_app, file="logs/wsgi.log", log_request_body=True)

# aiohttp.web / Tornado / native Sanic
instrument_aiohttp_web(aio_app, file="logs/aio.log", log_request_body=True, log_response_body=True)
instrument_tornado(tornado_app, file="logs/tornado.log", log_request_body=True, log_response_body=True)
instrument_sanic(sanic_app, file="logs/sanic.log", log_request_body=True, log_response_body=True)
```

---

## gRPC Integration (Sync `grpc` & Async `grpc.aio`)

```python
import grpc
import grpc.aio
from fast_logd_net import (
    GRPCAccessLogInterceptor,
    AsyncGRPCAccessLogInterceptor,
    GRPCAuditClientInterceptor,
    create_aio_grpc_client_interceptors,
    instrument_grpc_server,
    instrument_grpc_client,
)

# Option A: Global patching (covers grpc.server / grpc.aio.server & insecure/secure channels)
instrument_grpc_server(
    file="logs/grpc.log",
    log_metadata=True,
    log_response_metadata=True,
    log_payload=True,
    log_response_payload=True,
    redact_sensitive=True,
)
instrument_grpc_client(
    log_metadata=True,
    log_payload=True,
    log_response_payload=True,
    redact_sensitive=True,
)

# Option B: Explicit interceptors
# Note: `grpc.aio.Channel` classifies interceptors with `if/elif`, so spread all 4 from
# `create_aio_grpc_client_interceptors()` to cover unary_unary/unary_stream/stream_unary/stream_stream.
aio_channel = grpc.aio.insecure_channel(
    "127.0.0.1:50051",
    interceptors=create_aio_grpc_client_interceptors(log_metadata=True, log_payload=True),
)
```

- Binary metadata keys ending with `-bin` are logged safely as `<binary NB>`.
- Streaming RPCs record `request_stream_count` / `response_stream_count` in O(1) memory instead of buffering unbounded streams.
- Protobuf messages are serialized via optional `google.protobuf.json_format.MessageToJson` (with oversize `ByteSize()` pre-check before serialization) and recursively redacted off the GIL.

---

## Starlette / Pure ASGI Integration

```python
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from fast_logd_net import ASGIAccessLogMiddleware, instrument_starlette

async def get_user(request):
    return JSONResponse({"id": request.path_params["user_id"]})

app = Starlette(routes=[Route("/users/{user_id}", get_user)])
instrument_starlette(
    app,
    file="logs/api.log",
    rotation="100 MB, 00:00",
    compression="gz",
    log_request_body=True,
    log_response_body=True,
    redact_sensitive=True,
)
```

---

## Output Examples

**Human-readable text sink (inbound + business + outbound correlated by `trace_id`)**:
```text
2026-12-19 15:20:01.100 | INFO     | trace=req-101 | pid=8412 | asgi.access - --> POST /checkout client=127.0.0.1 request_body={"item":"book","password":"******"}
2026-12-19 15:20:01.102 | INFO     | trace=req-101 | pid=8412 | api.checkout:34 - starting checkout
2026-12-19 15:20:01.115 | INFO     | trace=req-101 | pid=8412 | http.client - httpx POST https://pay.internal/v1/charge?api_key=****** 200 12.40ms request_headers={"authorization":"******","x-request-id":"req-101"} request_body={"order_id":1001,"password":"******"} response_body={"access_token":"******","ok":true}
2026-12-19 15:20:01.116 | INFO     | trace=req-101 | pid=8412 | asgi.access - <-- POST /checkout 200 14.12ms client=127.0.0.1 response_body={"payment":{"ok":true}}
```

**Structured JSONL sink (`serialize=True`, normalized lowercase header keys for ELK / Loki / Vector)**:
```json
{"ts":"2026-12-19T15:20:01.115+08:00","level":"INFO","pid":8412,"trace_id":"req-101","logger":"http.client","msg":"httpx POST https://pay.internal/v1/charge?api_key=****** 200 12.40ms","direction":"outbound","library":"httpx","method":"POST","url":"https://pay.internal/v1/charge?api_key=******","host":"pay.internal","path":"/v1/charge","status":200,"duration_ms":12.4,"request_headers":{"authorization":"******","x-request-id":"req-101"},"request_body":{"order_id":1001,"password":"******"},"response_body":{"access_token":"******","ok":true}}
```

---

## Configuration Reference

### Inbound (`ASGIAccessLogMiddleware` / `instrument_fastapi` / `instrument_starlette`)

| Parameter | Default | Description |
|---|---|---|
| `auto_spawn` / `daemon_allowed_dirs` / `daemon_parent_pid` | `False` / `None` / `None` | Auto-start an embedded shared daemon and forward allowlist/watchdog options |
| `logger_name` | `"asgi.access"` | Logger name for routing/filtering in `fast-logd` |
| `trace_id_headers` | `("x-request-id", "x-trace-id")` | Incoming request headers checked for trace ID |
| `response_trace_header` | `"x-request-id"` | Response header injected with active trace ID (`None` disables) |
| `log_request_headers` / `log_response_headers` | `False` | `False`, `True`, or header whitelist iterable |
| `log_request_body` / `log_response_body` | `False` | Tap request / response bodies via pass-through ASGI hooks |
| `split_request_response` | `True` | Two-phase real-time logging: emit `-->` (`phase="request"`) once request body is received and `<--` (`phase="response"`) at response end; set `False` for a single combined event |
| `max_body_bytes` / `max_response_body_bytes` | `4096` | Max bytes buffered/logged per body (safely omitted when redacting) |
| `redact_sensitive` / `redact_keys` / `redact_mask` | `True` / `DEFAULT_REDACT_KEYS` / `"******"` | Off-GIL recursive masking for query strings, headers, and JSON/form bodies |
| `slow_request_ms` / `warn_on_4xx` | `None` / `True` | Escalate slow requests / `4xx` responses to `WARNING` |
| `exclude_paths` / `exclude_prefixes` / `exclude_methods` | `()` | Exact paths, path prefixes, or HTTP methods (case-insensitive, e.g. `("OPTIONS",)`) excluded from access logging |
| `trust_proxy_headers` / `clean_traceback` | `False` / `True` | Extract client IP from `X-Forwarded-For`; collapse ASGI frames on `500` |
| `w3c_trace_context` / `generate_w3c_trace` | `True` / `False` | Parse/propagate W3C `traceparent`/`tracestate` (child spans outbound, echo inbound); optionally mint a root trace when missing |
| `sample_rate` / `always_log_errors` / `always_log_slow` | `1.0` / `True` / `True` | Deterministic BLAKE2b trace-ID sampling in `[0.0, 1.0]` while keeping errors and slow requests (in `split_request_response=True`, head-samples `-->` and tail-keeps `<--` on error/slow) |
| `respect_trace_sampled` | `False` | Honor upstream W3C `traceparent` unsampled flag (`00`) for normal requests |
| `log_sse` / `log_websocket` | `True` / `False` | Zero-buffer SSE event/byte/TTFB counting (ASGI); opt-in WebSocket lifecycle auditing (`ws_rx_count`, `ws_tx_count`, `ws_close_code`) |
| `audit_graphql` / `audit_jsonrpc` / `semantic_paths` | `False` / `False` / `()` | Zero-dep GraphQL (`operationName`, `errors[]`) and JSON-RPC 2.0 / MCP (`rpc_method`, `mcp_tool_name`, `resources/read` redaction, `isError`) semantic auditing |
| `log_multipart_summary` / `log_multipart_values` | `False` / `False` | Opt-in zero-buffer streaming `multipart/form-data` summary (never buffers file bytes; logs field names + file `field`/`filename`/`content_type`/`size`, optionally redacted field values capped at 256B) |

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
| `w3c_trace_context` / `generate_w3c_trace` | `True` / `False` | Propagate child-span `traceparent`/`tracestate` when active; optionally mint a root W3C trace |
| `sample_rate` / `always_log_errors` / `always_log_slow` / `respect_trace_sampled` | `1.0` / `True` / `True` / `False` | Deterministic trace-ID sampling (consistent across inbound, outbound, and gRPC hops) |
| `audit_graphql` / `audit_jsonrpc` | `False` / `False` | Extract GraphQL / JSON-RPC 2.0 / MCP metadata when `log_request_body` / `log_response_body` are enabled |

> **Tip (W3C Trace Context + Sampling)**: All inbound adapters (ASGI, WSGI, `aiohttp.web`, Tornado, Sanic, gRPC) and all outbound adapters (11 HTTP clients + gRPC) share these exact 6 options. When `traceparent` arrives with no `X-Request-ID`, `trace_id` is set to the 32-hex W3C trace ID and JSONL logs include `span_id`, `parent_span_id`, `trace_flags`, and optional `tracestate`. When both `X-Request-ID` and `traceparent` arrive, `trace_id` keeps `X-Request-ID` and W3C ID is recorded under `w3c_trace_id`.

---

## Docker Deployment Tips

- **Stdout JSONL mode (simplest, no daemon needed)**: set `console="stdout", file=None, error_file=None, serialize=True, colorize=False` and let Docker / Fluent Bit / Loki collect container stdout.
- **File logging with rotation/compression**: for single-container Docker, use `fast-logd run --allowed-dir /var/log/app -- uvicorn app:app --host 0.0.0.0 --port 8000 --workers 4 --no-access-log` (no `entrypoint.sh` needed). For a sidecar container, share the same log directory and absolute path (e.g. `/var/log/app`), using `unix:///tmp/fast-logd.sock` on Linux/host-network or `--bind 0.0.0.0:19527` across Compose containers.
- **Graceful shutdown**: `fast-logd` handles both `SIGINT` and Unix `SIGTERM` cleanly.
- **Timezone & base image**: use `python:3.x-slim` (glibc for `manylinux` wheels) and set `TZ=Asia/Shanghai` with `tzdata` installed so timestamps and `"00:00"` daily rotation align with local time.

---

## License

MIT — see [LICENSE](LICENSE).
