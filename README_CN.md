# fast-logd-asgi

[English](README.md) | **简体中文**

基于 **[fast-logd](https://github.com/Ngone6325/fast-logd)** Rust 脱 GIL 后台线程的高性能 **纯 ASGI 3.0** 访问与审计日志中间件，开箱适配 **FastAPI、Starlette、Litestar** 及任意 ASGI 3.0 应用。

---

## 为什么做 `fast-logd-asgi`？

在 FastAPI 生产环境中关闭较慢的 Uvicorn access log 后，自行编写审计中间件常踩两个性能与稳定性大坑：

1. **继承 `BaseHTTPMiddleware` 会双次缓冲 Body**，大幅拉高延迟且破坏 `StreamingResponse` / SSE 流式响应。
2. **在 Python asyncio 事件循环里解析并递归脱敏 JSON Body**（`password`、`token`、`secret`、`authorization`、`cookie`），高并发下会阻塞事件循环、拖垮 P99。

`fast-logd-asgi` 将热路径做到极致轻量：

- **纯 ASGI 3.0 透传 `receive_tap`**：零双次读 Body，原生兼容 `StreamingResponse`、SSE 与 WebSocket。
- **100% 脱 GIL 脱敏与格式化**：原始 ASGI 请求头 `(bytes, bytes)` 与 Body `bytes` 直接移交给 `fast_logd.LogClient.emit_event()`，JSON 解析、大小写不敏感敏感词递归脱敏、安全 UTF-8 截断与文本/JSONL 格式化全部在 Rust 后台线程完成。
- **超大报文零泄露保护**：当开启 `redact_sensitive=True` 且 Body 超过 `max_body_bytes` 时立即停止缓冲并安全省略，绝不把截断后的残缺 JSON 原始写入日志导致敏感字段泄露。
- **全自动链路追踪**：自动提取请求头中的 `X-Request-ID` / `X-Trace-ID`（无则通过 Rust `next_trace_id()` 生成 32 位十六进制 ID），绑定 `fast_logd.TRACE_ID` 透传给下游业务 `logging`，并自动注入响应头 `x-request-id`。
- **生产级特性齐备**：路由模板识别（`/orders/{order_id}`，方便 ELK/Loki 聚合）、慢请求自动升 `WARNING`（`slow_request_ms`）、探针路径过滤（`/health`、`/metrics`）、状态码自动分级（`2xx/3xx -> INFO`、`4xx -> WARNING`、`5xx -> ERROR` 自动附带折叠堆栈）与代理头 `X-Forwarded-For` 解析。
- **纯 Python、零框架强依赖**：打包为 `py3-none-any.whl`，不强依赖 FastAPI/Starlette；全面兼容 Python `3.10–3.15` 及无 GIL 版 `3.14t` / `3.15t`。

---

## 安装

```bash
pip install fast-logd-asgi
# 或使用 uv
uv pip install fast-logd-asgi
```

依赖 `fast-logd >= 0.3.0`（可从 [fast-logd Releases](https://github.com/Ngone6325/fast-logd/releases) 下载对应平台 wheel）。

---

## 快速开始

### 1. 启动 `fast-logd` 守护进程

```bash
fast-logd --bind 127.0.0.1:19527 --output logs/default.log --allowed-dir logs
```

### 2. FastAPI 一行接入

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
    # 业务日志自动携带同一条 trace_id！
    logger.info("fetching order_id=%d", order_id)
    return {"order_id": order_id}
```

多 Worker 启动（建议关闭 Uvicorn 自带同步 access log）：

```bash
uvicorn app:app --workers 4 --no-access-log
```

### 3. 纯 Starlette 接入（`instrument_starlette` 或 `Middleware`）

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

### 4. 显式挂载纯 ASGI 中间件（Litestar / Starlette / 自定义 Lifespan）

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

## 日志输出效果

**可读文本日志（`logs/api.log`）**：
```text
2026-12-19 14:35:01.102 | INFO     | trace=req-101 | pid=8412 | api.orders:28 - fetching order_id=42
2026-12-19 14:35:01.104 | INFO     | trace=req-101 | pid=8412 | asgi.access - POST /login 200 1.42ms client=127.0.0.1 headers={"authorization":"******","user-agent":"httpx"} body={"password":"******","username":"alice"}
```

**结构化 JSONL 日志（`logs/api.jsonl`，适合 ELK / Loki / Vector）**：
```json
{"ts":"2026-12-19T14:35:01.104+08:00","level":"INFO","pid":8412,"trace_id":"req-101","logger":"asgi.access","msg":"POST /login 200 1.42ms client=127.0.0.1","method":"POST","path":"/login","route":"/login","status":200,"duration_ms":1.42,"client_ip":"127.0.0.1","client_port":54321,"headers":{"authorization":"******","user-agent":"httpx"},"body":{"password":"******","username":"alice"}}
```

---

## 参数说明（`AccessLogMiddleware`）

| 参数 | 默认值 | 说明 |
|---|---|---|
| `logger_name` | `"asgi.access"` | 访问日志 logger 名称，可用于 `fast-logd` Sink 过滤分流 |
| `trace_id_headers` | `("x-request-id", "x-trace-id")` | 从请求头提取链路 ID 的字段列表（大小写不敏感） |
| `response_trace_header` | `"x-request-id"` | 自动回写响应头的字段名（传 `None` 关闭） |
| `log_headers` | `False` | `False` 不记录、`True` 记录全部请求头、或传白名单如 `("user-agent", "authorization")` |
| `log_body` | `False` | 是否通过零双次读 `receive_tap` 采集非 GET 请求体 |
| `max_body_bytes` | `4096` | 单次请求 Body 采集字节上限 |
| `redact_sensitive` | `True` | 是否在 Rust 后台脱 GIL 递归脱敏敏感头与 JSON/表单字段 |
| `redact_keys` | `DEFAULT_REDACT_KEYS` | 敏感词键名子串集合（大小写不敏感） |
| `redact_mask` | `"******"` | 脱敏替换字符 |
| `slow_request_ms` | `None` | 慢请求阈值（毫秒），超过自动升级 `WARNING` 并标记 `slow=true` |
| `warn_on_4xx` | `True` | `4xx` 响应记录为 `WARNING`（设 `False` 则为 `INFO`） |
| `exclude_paths` | `()` | 精确忽略的路径集合（如 `"/health"`） |
| `exclude_prefixes` | `()` | 前缀忽略的路径集合（如 `"/static/"`） |
| `trust_proxy_headers` | `False` | 是否信任 `X-Forwarded-For` / `X-Real-IP` 提取真实客户端 IP |
| `clean_traceback` | `True` | 未捕获 500 异常时是否折叠 ASGI 框架内部栈帧 |

---

## 开源协议

MIT License，详见 [LICENSE](LICENSE)。
