# fast-logd-net

[English](README.md) | **简体中文**

基于 **[fast-logd](https://github.com/Ngone6325/fast-logd)** Rust 脱 GIL 后台线程的高性能 **全链路 HTTP 审计日志库**：
- **入站（Web 框架）**：零双次读访问与双向审计中间件（内置支持 **FastAPI、Starlette、PEP 3333 WSGI（Flask / Django WSGI / Falcon / Bottle）、`aiohttp.web`、Tornado、Sanic 原生模式**，以及 **Litestar** 等任意 ASGI 3.0 应用）
- **出站（11 个 HTTP 客户端）**：零侵入与显式双模式审计（原生适配 **`httpx` 同步/异步、`httpx2` 同步/异步、`requests`、`niquests` 同步/异步、`aiohttp`、`urllib3`、标准库 `urllib.request`、标准库 `http.client`、`curl_cffi` 同步/异步、`tornado.httpclient` 同步/异步、`pycurl`**）
- **全链路自动透传**：入站自动提取/生成 `X-Request-ID` → 绑定业务 `logging` → 出站自动注入下游请求头 `X-Request-ID`，串联完整调用链。

---

## 核心特性

- **100% 脱 GIL 双向脱敏**：请求头、响应头、URL Query 参数（如 `?api_key=...&token=...`）以及嵌套 JSON / 表单请求体与响应体，全部在 `fast-logd` Rust 后台线程完成递归脱敏、安全 UTF-8 截断与文本/JSONL 格式化，不阻塞 Python 事件循环。
- **超大报文零泄露保护**：开启 `redact_sensitive=True` 且报文超过 `max_body_bytes` / `max_response_body_bytes` 时立即停止缓冲并标记省略，绝不把截断后的残缺 JSON 原始写入日志导致敏感字段泄露。
- **零双次读 Body 与流式安全**：
  - 入站采用纯 ASGI 3.0 透传 `receive_tap` / `send_wrapper`（绝不继承 `BaseHTTPMiddleware`），完整兼容 `StreamingResponse`、SSE 与 WebSocket。
  - 出站自动识别流式上传与 `stream=True` / `client.stream()` / `preload_content=False` / `urllib.request` `read()`/`close()` 流式下载，绝不把大文件提前读入内存。
- **零框架强依赖**：打包为纯 Python `py3-none-any.whl`，仅依赖 `fast-logd >= 0.8.1`（推荐 **`>= 0.9.1`**，启用 `Redactor` 缓存加速并修复 `dictConfig` 误关停问题），按需适配已安装的 FastAPI / Starlette / httpx / httpx2 / requests / niquests / aiohttp / urllib3（及标准库 `urllib.request`）；全面兼容 Python `3.10–3.15` 及无 GIL 版 `3.14t` / `3.15t`。
- **生产级细节齐备**：路由模板识别（`/orders/{order_id}`）、慢请求自动升 `WARNING`（`slow_request_ms`）、`4xx -> WARNING` / `5xx 与网络异常 -> ERROR`（自动附带折叠堆栈）、`httpx`/`httpx2` 原生明文 INFO 日志自动抑制（避免重复与 URL 敏感词泄露）、`exclude_paths` / `exclude_hosts` / `exclude_url_prefixes` 过滤、防重复审计保护。

---

## 支持矩阵

### Web 框架（入站）

| 状态 | 框架 | API | 说明 |
|---|---|---|---|
| **内置封装（ASGI）** | **FastAPI**、**Starlette** | `instrument_fastapi()` / `instrument_starlette()` | 纯 ASGI 3.0；保留原 `lifespan` 并自动刷盘 |
| **开箱兼容（ASGI 3.0）** | **Litestar**、**Quart**、**Django（ASGI）**、**BlackSheep**、**Sanic（ASGI 模式）** | `ASGIAccessLogMiddleware` / `instrument_app()` | 外层直接包裹 `ASGIAccessLogMiddleware` |
| **内置封装（WSGI）** | **Flask**、**Django（WSGI）**、**Falcon**、**Bottle**、任意 PEP 3333 应用 | `instrument_flask()` / `instrument_wsgi()` / `WSGIAccessLogMiddleware` | 透传 `wsgi.input` tap（含 `read`/`readinto`）与兼容 `close()` 的响应包装 |
| **内置封装（`aiohttp.web`）** | **`aiohttp.web`** | `instrument_aiohttp_web()` / `create_aiohttp_web_middleware()` | 支持规范路由模板；自动跳过 `StreamResponse` / `FileResponse` / `WebSocketResponse` 响应体 |
| **内置封装（Tornado）** | **Tornado** | `instrument_tornado()` / `TornadoAuditMixin` | 自动静音默认 `log_function`；捕获 `write()`/`finish()` 分块与 `write_error` 堆栈 |
| **内置封装（Sanic）** | **Sanic**（原生模式） | `instrument_sanic()` | 原生 request/response 中间件 + `after_server_stop` 刷盘；跳过 `ResponseStream` |
| **内置封装（gRPC）** | **gRPC**（`grpc` & `grpc.aio`） | `instrument_grpc_server()` / `GRPCAccessLogInterceptor` / `AsyncGRPCAccessLogInterceptor` | 全 4 种 RPC 类型；metadata 脱敏（`-bin` 安全占位）；可选 `protobuf` 载荷脱敏；链路透传 |

> 说明：非 ASGI 适配器的默认 `logger_name`（`wsgi.access`、`aiohttp_web.access`、`tornado_web.access`、`sanic_web.access`）刻意与框架自带的 stdlib 访问日志（`werkzeug`、`aiohttp.access`、`tornado.access`、`sanic.access`）区分开，确保 `fast_logd.configure(filters=...)` 仅抑制原生重复日志而不会误滤结构化审计事件。

### Web / ASGI / WSGI 服务器

- **开箱支持**：**Uvicorn**、**Granian**、**Hypercorn**、**Gunicorn**（`UvicornWorker` / sync / gthread；`fast-logd` 自动兼容 Linux `fork()` 重连）、**Daphne**、**Waitress**、**uWSGI**、**`aiohttp.web`**、**Tornado `HTTPServer`**、**Sanic Server**。

### HTTP 客户端（出站，共 11 个）

| 库 | 同步 / 异步 | 全局启用 API | 显式实例 API | 关键特性 |
|---|---|---|---|---|
| **`httpx`** | 同步 & 异步 | `instrument_httpx()` | `AuditTransport` / `AsyncAuditTransport` | 透传兼容 `client.stream()`；自动抑制原生 `"httpx"` INFO 日志 |
| **`httpx2`** | 同步 & 异步 | `instrument_httpx2()` | `AuditHttpx2Transport` / `AsyncAuditHttpx2Transport` | 透传兼容 `client.stream()`；自动抑制原生 `"httpx2"` INFO 日志 |
| **`requests`** | 同步 | `instrument_requests()` | `AuditSession` / `AuditHTTPAdapter` | 保护 `stream=True` 与上传；自动去重底层 `urllib3` 与 `http.client` |
| **`niquests`** | 同步 & 异步 | `instrument_niquests()` | `AuditNiquestsSession` / `AsyncAuditNiquestsSession` | 支持 HTTP/2 & HTTP/3（`urllib3-future`）；保护 `stream=True` / `AsyncResponse` |
| **`aiohttp`** | 异步 | `instrument_aiohttp()` | `create_aiohttp_trace_config()` | 基于 `TraceConfig`；全局模式对之后新建的 `ClientSession` 生效 |
| **`urllib3`** | 同步 | `instrument_urllib3()` | `AuditPoolManager` | 覆盖 `urllib3.request`、`PoolManager`、`ProxyManager`、连接池；自动去重底层 `http.client` |
| **`urllib.request`** | 同步（标准库） | `instrument_urllib()` | — | 覆盖 `urlopen()` 与 `build_opener()`；自动去重底层 `http.client` |
| **`http.client`** | 同步（标准库） | `instrument_http_client()` | — | 覆盖 `HTTPConnection` / `HTTPSConnection`；在 `requests`/`urllib3`/`urllib.request` 内自动抑制去重 |
| **`curl_cffi`** | 同步 & 异步 | `instrument_curl_cffi()` | `AuditCurlCffiSession` / `AsyncAuditCurlCffiSession` | 保护 `stream=True` 与 `content_callback`；内置 ContextVar 防重复审计 |
| **`tornado.httpclient`** | 同步 & 异步 | `instrument_tornado_client()` | — | 覆盖 `HTTPClient` 与 `AsyncHTTPClient`；同步调用内部异步去重；支持 `HTTPClientError` 与 `raise_error=False` |
| **`pycurl`** | 同步 | `instrument_pycurl()` | `AuditCurl` / `create_audit_curl()` | 代理 C 扩展类型 `pycurl.Curl`；兼容 `WRITEDATA`/`WRITEFUNCTION`/`HEADERFUNCTION`；`CurlMulti` 请使用 `.raw_curl` |
| **`grpcio`（gRPC）** | 同步 & 异步（`grpc.aio`） | `instrument_grpc_client()` | `GRPCAuditClientInterceptor` / `create_aio_grpc_client_interceptors()` | 全 4 种 RPC 类型；`-bin` 元数据安全占位；`grpc.StatusCode` 日志分级；流式仅计数 |
| **`websockets`** | 同步 & 异步 | `instrument_websockets()` | — | 握手注入 `x-request-id` / W3C `traceparent`；URL 参数脱敏；`tx`/`rx` 消息数与字节数；关闭码分级 |

> 源码目录结构：`src/fast_logd_net/server/`（入站服务端适配器）与 `src/fast_logd_net/client/`（出站 HTTP 客户端），全部公开 API 均在顶层 `fast_logd_net` 统一导出。

---

## 安装

```bash
pip install fast-logd-net
# 或使用 uv
uv pip install fast-logd-net
```

依赖 `fast-logd >= 0.8.1`（推荐 **`>= 0.9.1`**，含 `Redactor` 缓存加速与 `dictConfig` 修复；可从 [fast-logd Releases](https://github.com/Ngone6325/fast-logd/releases) 下载对应平台 wheel）。

---

## 快速开始

### 1. 启动 `fast-logd` 守护进程（使用 `auto_spawn=True`、`fast-logd run` 或纯 `stdout` 时可跳过手动启动）

> 若仅输出到 `stdout`/`stderr`（`file=None, error_file=None`），**无需启动 `fast-logd`**，客户端不会建立任何网络连接。参考 [`examples/console_demo.py`](examples/console_demo.py)。

**单终端模式（本地开发与单容器 Docker 推荐）：**

- **方式 1 — Python `auto_spawn=True`**：在 `instrument_fastapi()` / `instrument_starlette()` / `instrument_app()` 中传 `auto_spawn=True`，直接启动 `uvicorn` 即可；多 Worker 通过文件锁共用同一个守护进程，主进程退出时自动清理。
- **方式 2 — `fast-logd run` CLI 托管（零代码改动、单容器 Docker 免写 `entrypoint.sh`）**：
  ```bash
  fast-logd run --allowed-dir logs -- uvicorn app:app --workers 4 --no-access-log
  ```

**独立守护进程模式（适合多容器 Compose / K8s Sidecar / 宿主机共享）：**

**方式 A — Unix Domain Socket（推荐用于 Linux / macOS 与 Docker `--network=host`）：**

```bash
fast-logd --socket /tmp/fast-logd.sock --output logs/default.log --allowed-dir logs
# 设置环境变量：FAST_LOGD_ADDR=unix:///tmp/fast-logd.sock
# 或代码中传参：instrument_fastapi(app, addr="unix:///tmp/fast-logd.sock", ...)
```

**方式 B — 动态随机端口 + `--addr-file`（Windows / 跨平台推荐，避免端口冲突）：**

```bash
# 终端 1
fast-logd --bind 127.0.0.1:0 --addr-file logs/fast-logd.addr --output logs/default.log --allowed-dir logs

# 终端 2（Linux / macOS）
export FAST_LOGD_ADDR="file:logs/fast-logd.addr"
# 终端 2（PowerShell）
$env:FAST_LOGD_ADDR = "file:logs/fast-logd.addr"
```

**方式 C — 固定回环 TCP（本地开发或 Docker bridge 独立网络）：**

```bash
fast-logd --bind 127.0.0.1:19527 --output logs/default.log --allowed-dir logs
```

### 2. 入站 FastAPI + 出站全 HTTP 客户端一键全链路审计

```python
import logging
import httpx
from fastapi import FastAPI
from fast_logd_net import instrument_fastapi, instrument_http_clients

logger = logging.getLogger("api.checkout")
app = FastAPI()

# 1) 入站 FastAPI 审计（支持请求+响应双向脱敏，自动在关闭时刷盘）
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

# 2) 出站一键启用当前环境已安装的 httpx / requests / aiohttp 审计并自动透传 X-Request-ID
instrument_http_clients(
    log_request_headers=("authorization", "content-type", "x-request-id"),
    log_response_headers=("content-type", "set-cookie"),
    log_request_body=True,
    log_response_body=True,
    redact_sensitive=True,
    slow_request_ms=500.0,
    exclude_hosts=("127.0.0.1:8848",),  # 例如忽略注册中心心跳
)


@app.post("/checkout")
async def checkout(payload: dict):
    # 入站、业务 logging、出站调用全部自动携带同一条 trace_id！
    logger.info("starting checkout")
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            "https://pay.internal/v1/charge?api_key=sk_live_123",
            headers={"Authorization": "Bearer secret-tok"},
            json={"order_id": 1001, "password": "pwd"},
        )
    return {"payment": resp.json()}
```

多 Worker 启动（建议关闭 Uvicorn 自带同步 access log）：

```bash
uvicorn app:app --workers 4 --no-access-log
```

### 3. 可直接运行的示例（`examples/`）

- **[`examples/console_demo.py`](examples/console_demo.py)** — 纯控制台输出，不写日志文件，**无需启动 `fast-logd`**：
  ```powershell
  uvicorn examples.console_demo:app --port 8080 --reload --no-access-log
  ```
- **[`examples/file_demo.py`](examples/file_demo.py)** — 文件轮转压缩 + JSONL + 出站 `httpx` 审计（已开启 `auto_spawn=True`，单终端直接启动）：
  ```powershell
  uvicorn examples.file_demo:app --port 8080 --workers 4 --no-access-log
  # 或使用 fast-logd run 托管（无需 auto_spawn）：
  # fast-logd run --allowed-dir logs -- uvicorn examples.file_demo:app --port 8080 --workers 4 --no-access-log
  ```
  （本地热重载调试可将 `--workers 4` 替换为 `--reload`。）
- **[`examples/fastapi_demo.py`](examples/fastapi_demo.py)** — 基础 FastAPI 入站审计与 SSE 流式响应示例。

> **关于 `uv run` 的提示**：若 `fast-logd` 是通过本地或 GitHub Release wheel 安装（未上传至 PyPI），请激活 `.venv` 后直接运行 `uvicorn` / `fastapi dev`，或使用 `uv run --no-sync ...` 跳过向 PyPI 重新解析依赖。

---

## 出站 HTTP 客户端精细接入（全局零侵入 vs 显式实例）

除了 `instrument_http_clients()` 一键全量启用外，每个库均支持**单独全局启用**与**显式按实例挂载**（且内置防重复审计保护）：

> **全局启用注意事项**：
> - 请将 `instrument_http_clients()` 放在**模块顶层**或 **`lifespan`** 中（不要放在 `if __name__ == "__main__":` 内），确保每个 Worker 进程均已生效。
> - `httpx`、`httpx2`、`requests`、`niquests`、`urllib3`、`urllib.request` patch 类级 `send()` / `urlopen()` / `open()`，同进程其他文件**先创建或后创建**的实例都会自动记录审计日志。
> - 同时启用 `requests` 与 `urllib3` 时内置去重，`requests` 底层调用的 `urllib3` 不会重复打印。
> - `aiohttp` patch `ClientSession.__init__()`，**仅对调用之后新建的 `ClientSession` 生效**。

### `httpx`（同步 `Client` + 异步 `AsyncClient`）

```python
import httpx
from fast_logd_net import (
    AuditTransport,
    AsyncAuditTransport,
    instrument_httpx,
    uninstrument_httpx,
)

# 方式 A：全局零侵入（默认自动抑制 httpx 原生 INFO 日志防止明文 URL 泄露）
instrument_httpx(log_request_body=True, log_response_body=True, redact_sensitive=True)

# 方式 B：显式挂载到指定客户端，不影响其他实例
sync_client = httpx.Client(transport=AuditTransport(log_request_body=True, log_response_body=True))
async_client = httpx.AsyncClient(
    transport=AsyncAuditTransport(log_request_body=True, log_response_body=True)
)
```

### `requests`（`requests.get/post` 及 `Session`）

```python
import requests
from fast_logd_net import (
    AuditSession,
    AuditHTTPAdapter,
    instrument_requests,
    uninstrument_requests,
)

# 方式 A：全局零侵入（覆盖 requests.get/post 与所有 Session / 第三方 SDK）
instrument_requests(log_request_body=True, log_response_body=True, redact_sensitive=True)

# 方式 B：显式使用 AuditSession 或挂载 AuditHTTPAdapter
with AuditSession(log_request_body=True, log_response_body=True) as sess:
    sess.post("https://api.example.com/orders", json={"secret": "xxx"})

sess2 = requests.Session()
sess2.mount("https://", AuditHTTPAdapter(log_response_body=True))
```

### `aiohttp`（异步 `ClientSession`）

```python
import aiohttp
from fast_logd_net import (
    create_aiohttp_trace_config,
    instrument_aiohttp,
    uninstrument_aiohttp,
)

# 方式 A：全局零侵入（自动注入到每个新建的 ClientSession）
instrument_aiohttp(log_request_body=True, log_response_body=True, redact_sensitive=True)

# 方式 B：显式传入 TraceConfig
tc = create_aiohttp_trace_config(log_request_body=True, log_response_body=True)
async with aiohttp.ClientSession(trace_configs=[tc]) as session:
    async with session.post("https://api.example.com/pay", json={"token": "abc"}) as resp:
        data = await resp.json()
```

### `urllib3`（`urllib3.request`、`PoolManager`、`ProxyManager`、`HTTPConnectionPool`）

```python
import urllib3
from fast_logd_net import (
    AuditPoolManager,
    instrument_urllib3,
    uninstrument_urllib3,
)

# 方式 A：全局零侵入（覆盖 urllib3.request、PoolManager、ProxyManager 与连接池）
instrument_urllib3(log_request_body=True, log_response_body=True, redact_sensitive=True)

# 方式 B：显式使用 AuditPoolManager
pm = AuditPoolManager(audit_kwargs={"log_request_body": True, "log_response_body": True})
resp = pm.request("POST", "https://api.example.com/pay", json={"token": "abc"})
```

### `httpx2`、`niquests`、`curl_cffi`、`tornado.httpclient`、`pycurl`、`urllib.request` 与 `http.client`

```python
from fast_logd_net import (
    AuditHttpx2Transport, AsyncAuditHttpx2Transport, instrument_httpx2,
    AuditNiquestsSession, AsyncAuditNiquestsSession, instrument_niquests,
    AuditCurlCffiSession, AsyncAuditCurlCffiSession, instrument_curl_cffi,
    instrument_tornado_client,
    AuditCurl, create_audit_curl, instrument_pycurl,
    instrument_urllib, instrument_http_client,
)

# 全局启用（也可直接用 `instrument_http_clients()` 一键启用全部已安装客户端）
instrument_httpx2(log_request_body=True, log_response_body=True)          # 自动抑制原生 "httpx2" INFO 日志
instrument_niquests(log_request_body=True, log_response_body=True)        # 覆盖同步 Session 与异步 AsyncSession
instrument_curl_cffi(log_request_body=True, log_response_body=True)       # 覆盖同步 Session 与异步 AsyncSession
instrument_tornado_client(log_request_body=True, log_response_body=True)  # 覆盖 HTTPClient 与 AsyncHTTPClient
instrument_pycurl(log_request_body=True, log_response_body=True)          # 将 pycurl.Curl 替换为 AuditCurl
instrument_urllib(log_request_body=True, log_response_body=True)          # 覆盖 urlopen() 与 build_opener()
instrument_http_client(log_request_body=True, log_response_body=True)     # 覆盖 HTTP(S)Connection（自动去重）
```

---

## 其他 Web 框架接入（WSGI / Flask / `aiohttp.web` / Tornado / Sanic）

```python
from fast_logd_net import (
    instrument_wsgi,
    instrument_flask,
    instrument_aiohttp_web,
    instrument_tornado,
    instrument_sanic,
)

# Flask 或任意 PEP 3333 WSGI 应用（Django WSGI / Falcon / Bottle）
instrument_flask(flask_app, file="logs/flask.log", log_request_body=True, log_response_body=True)
application = instrument_wsgi(raw_wsgi_app, file="logs/wsgi.log", log_request_body=True)

# aiohttp.web / Tornado / Sanic 原生模式
instrument_aiohttp_web(aio_app, file="logs/aio.log", log_request_body=True, log_response_body=True)
instrument_tornado(tornado_app, file="logs/tornado.log", log_request_body=True, log_response_body=True)
instrument_sanic(sanic_app, file="logs/sanic.log", log_request_body=True, log_response_body=True)
```

---

## gRPC 接入（同步 `grpc` 与异步 `grpc.aio`）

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

# 方式 A：全局零侵入（自动包装 grpc.server / grpc.aio.server 与 insecure/secure_channel）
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

# 方式 B：显式拦截器
# 注意：`grpc.aio.Channel` 内部使用 `if/elif` 分类拦截器，请使用
# `create_aio_grpc_client_interceptors()` 返回的 4 个单职责拦截器覆盖全部 4 种 RPC 类型。
aio_channel = grpc.aio.insecure_channel(
    "127.0.0.1:50051",
    interceptors=create_aio_grpc_client_interceptors(log_metadata=True, log_payload=True),
)
```

- 以 `-bin` 结尾的二进制 metadata 会自动记录为 `<binary NB>`，避免乱码污染日志。
- 流式 RPC 以 O(1) 内存记录 `request_stream_count` / `response_stream_count`，不缓存无限消息流。
- Protobuf 消息通过可选 `google.protobuf.json_format.MessageToJson` 转换（序列化前先用 `ByteSize()` 做超限检查），并在 Rust 后台线程脱 GIL 递归脱敏。

---

## Starlette / 纯 ASGI 接入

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

## 日志输出效果

**可读文本日志（入站 + 业务 + 出站共享同一 `trace_id`，敏感头/Query/请求体/响应体全自动脱敏）**：
```text
2026-12-19 15:20:01.100 | INFO     | trace=req-101 | pid=8412 | asgi.access - --> POST /checkout client=127.0.0.1 request_body={"item":"book","password":"******"}
2026-12-19 15:20:01.102 | INFO     | trace=req-101 | pid=8412 | api.checkout:34 - starting checkout
2026-12-19 15:20:01.115 | INFO     | trace=req-101 | pid=8412 | http.client - httpx POST https://pay.internal/v1/charge?api_key=****** 200 12.40ms request_headers={"authorization":"******","x-request-id":"req-101"} request_body={"order_id":1001,"password":"******"} response_body={"access_token":"******","ok":true}
2026-12-19 15:20:01.116 | INFO     | trace=req-101 | pid=8412 | asgi.access - <-- POST /checkout 200 14.12ms client=127.0.0.1 response_body={"payment":{"ok":true}}
```

**结构化 JSONL 日志（`serialize=True`，所有 Header 键名统一小写，适合 ELK / Loki / Vector）**：
```json
{"ts":"2026-12-19T15:20:01.115+08:00","level":"INFO","pid":8412,"trace_id":"req-101","logger":"http.client","msg":"httpx POST https://pay.internal/v1/charge?api_key=****** 200 12.40ms","direction":"outbound","library":"httpx","method":"POST","url":"https://pay.internal/v1/charge?api_key=******","host":"pay.internal","path":"/v1/charge","status":200,"duration_ms":12.4,"request_headers":{"authorization":"******","x-request-id":"req-101"},"request_body":{"order_id":1001,"password":"******"},"response_body":{"access_token":"******","ok":true}}
```

---

## 核心参数说明

### 入站中间件（`ASGIAccessLogMiddleware` / `instrument_fastapi` / `instrument_starlette`）

| 参数 | 默认值 | 说明 |
|---|---|---|
| `auto_spawn` / `daemon_allowed_dirs` / `daemon_parent_pid` | `False` / `None` / `None` | 自动拉起共享守护进程并透传白名单/父进程监控参数 |
| `logger_name` | `"asgi.access"` | 入站访问日志 logger 名称 |
| `trace_id_headers` | `("x-request-id", "x-trace-id")` | 提取入站链路 ID 的请求头列表 |
| `response_trace_header` | `"x-request-id"` | 回写响应头的链路 ID 字段名（`None` 关闭） |
| `log_request_headers` / `log_response_headers` | `False` | `False`、`True`（全部）或白名单如 `("authorization", "content-type")` |
| `log_request_body` / `log_response_body` | `False` | 是否通过透传 tap 采集请求体 / 响应体（仅匹配 `log_body_content_types`） |
| `split_request_response` | `True` | 两阶段实时拆分打印：请求体收齐即发 `-->`（`phase="request"`），响应结束发 `<--`（`phase="response"`）；设为 `False` 合并为单条宽事件 |
| `max_body_bytes` / `max_response_body_bytes` | `4096` | 请求体 / 响应体字节上限（开启脱敏时超限自动安全省略） |
| `redact_sensitive` / `redact_keys` / `redact_mask` | `True` / `DEFAULT_REDACT_KEYS` / `"******"` | Rust 后台脱 GIL 递归脱敏（含 Query、Headers、JSON/表单） |
| `slow_request_ms` / `warn_on_4xx` | `None` / `True` | 慢请求升 `WARNING`（标记 `slow=true`）；`4xx` 记 `WARNING` |
| `exclude_paths` / `exclude_prefixes` / `exclude_methods` | `()` | 精确路径、路径前缀或 HTTP 方法（大小写不敏感，如 `("OPTIONS",)`）过滤 |
| `trust_proxy_headers` / `clean_traceback` | `False` / `True` | 信任 `X-Forwarded-For`/`X-Real-IP`；500 折叠框架堆栈 |
| `w3c_trace_context` / `generate_w3c_trace` | `True` / `False` | 解析与透传 W3C `traceparent`/`tracestate`（出站自动生成子 `span_id`，入站自动回写）；可选在缺失时生成根链路 |
| `sample_rate` / `always_log_errors` / `always_log_slow` | `1.0` / `True` / `True` | 基于 BLAKE2b 的确定性 `trace_id` 采样 `[0.0, 1.0]`，默认全量保留异常与慢请求（`split_request_response=True` 时 `-->` 按头部采样，`<--` 保留异常/慢请求尾部采样） |
| `respect_trace_sampled` | `False` | 是否对正常请求尊重上游 `traceparent` 未采样标记（`00`） |
| `log_sse` / `log_websocket` | `True` / `False` | 零缓冲 SSE 事件/字节/TTFB 计数（ASGI）；按需开启 WebSocket 生命周期审计（收发计数、字节数、关闭码） |
| `audit_graphql` / `audit_jsonrpc` / `semantic_paths` | `False` / `False` / `()` | 零依赖 GraphQL（`operationName`、`errors[]`）与 JSON-RPC 2.0 / MCP（`rpc_method`、`mcp_tool_name`、`resources/read` 脱敏、`isError`）语义审计 |
| `log_multipart_summary` / `log_multipart_values` | `False` / `False` | 按需开启零缓冲流式 `multipart/form-data` 摘要（不缓冲文件内容；默认仅记字段名与文件 `field`/`filename`/`content_type`/`size`，可选开启脱敏字段值，单字段上限 256B） |

### 出站审计（`OutboundAuditConfig` / `instrument_http_clients` / `instrument_httpx` / `instrument_httpx2` / `instrument_requests` / `instrument_niquests` / `instrument_aiohttp` / `instrument_urllib3` / `instrument_urllib`）

| 参数 | 默认值 | 说明 |
|---|---|---|
| `logger_name` | `"http.client"` | 出站审计日志 logger 名称（可用于 `fast-logd` 分流到独立文件） |
| `propagate_trace_header` | `"x-request-id"` | 自动将当前上下文 `trace_id` 注入出站请求头（`None` 关闭） |
| `generate_trace_id_if_missing` | `False` | 独立脚本/定时任务无入站上下文时是否自动生成 `trace_id` |
| `log_request_headers` / `log_response_headers` | `False` | `False`、`True` 或白名单（输出 JSON 键名统一规范为小写） |
| `log_request_body` / `log_response_body` | `False` | 是否脱 GIL 采集并脱敏请求体 / 响应体（自动跳过流式上传/大文件） |
| `max_body_bytes` / `max_response_body_bytes` | `4096` | 请求体 / 响应体采集字节上限 |
| `redact_sensitive` / `redact_keys` / `redact_mask` | `True` / `DEFAULT_REDACT_KEYS` / `"******"` | URL 凭证与 Query 参数、Headers、请求/响应体统一脱 GIL 脱敏 |
| `slow_request_ms` / `warn_on_4xx` | `None` / `True` | 下游慢接口告警与 `4xx` 级别控制 |
| `exclude_hosts` / `exclude_url_prefixes` | `()` | 忽略指定主机（如注册中心、健康探针）或 URL 前缀 |
| `suppress_httpx_logger`（仅 `instrument_httpx`） | `True` | 自动将 `httpx` 原生 logger 提升至 `WARNING`，避免重复记录与明文 URL 泄露 |
| `w3c_trace_context` / `generate_w3c_trace` | `True` / `False` | 透传子 span `traceparent`/`tracestate`；可选在无上游上下文时生成根 W3C 链路 |
| `sample_rate` / `always_log_errors` / `always_log_slow` / `respect_trace_sampled` | `1.0` / `True` / `True` / `False` | 跨入站/出站/gRPC 一致的确定性 `trace_id` 采样策略 |
| `audit_graphql` / `audit_jsonrpc` | `False` / `False` | 在开启请求/响应体采集时自动提取 GraphQL / JSON-RPC 2.0 / MCP 语义字段 |

> **说明（W3C Trace Context + 采样策略）**：上述 6 个参数在全部入站（ASGI、WSGI、`aiohttp.web`、Tornado、Sanic、gRPC）与出站（11 个 HTTP 客户端 + gRPC）适配器中行为完全一致。当请求携带 `traceparent` 且无 `X-Request-ID` 时，日志 `trace_id` 直接取 32 位 W3C Trace ID，JSONL 附带 `span_id`、`parent_span_id`、`trace_flags` 及可选 `tracestate`；若同时存在 `X-Request-ID`，`trace_id` 保持 `X-Request-ID`，W3C Trace ID 记录在 `w3c_trace_id` 字段中。

---

## Docker 部署要点

- **纯 `stdout` JSONL 模式（最简，无需启 `fast-logd`）**：设置 `console="stdout", file=None, error_file=None, serialize=True, colorize=False`，直接由 Docker / Fluent Bit / Loki 采集标准输出。
- **落盘文件 + 轮转压缩**：单容器 Docker 直接用 `fast-logd run --allowed-dir /var/log/app -- uvicorn app:app --host 0.0.0.0 --port 8000 --workers 4 --no-access-log`（免写 `entrypoint.sh`）；使用独立 Sidecar 时挂载同一日志目录并保持绝对路径一致（如 `/var/log/app`），Linux/同网络推荐 `unix:///tmp/fast-logd.sock`，跨容器 Compose 使用 `--bind 0.0.0.0:19527`（勿映射到宿主机端口）。
- **优雅停机**：`fast-logd` 已原生同时监听 `SIGINT` 与 Unix `SIGTERM`。
- **镜像与时区**：推荐 `python:3.x-slim`（兼容 `manylinux` wheel），并安装 `tzdata` 设置 `TZ=Asia/Shanghai`，避免日志时间与 `"00:00"` 轮转偏移 8 小时。

---

## 开源协议

MIT License，详见 [LICENSE](LICENSE)。
