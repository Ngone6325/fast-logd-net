from __future__ import annotations

import asyncio
import json
from concurrent import futures
from typing import TYPE_CHECKING, Any

import pytest

import fast_logd
from fast_logd_net import (
    AsyncGRPCAccessLogInterceptor,
    GRPCAccessLogInterceptor,
    GRPCAuditClientInterceptor,
    create_aio_grpc_client_interceptors,
    instrument_grpc_client,
    instrument_grpc_server,
    uninstrument_grpc_client,
    uninstrument_grpc_server,
)

if TYPE_CHECKING:
    from conftest import DaemonHandle


def _read_jsonl(path: Any) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _json_ser(obj: Any) -> bytes:
    return json.dumps(obj).encode("utf-8")


def _json_deser(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"))


def test_grpc_sync_all_rpc_types_redaction_trace_and_errors(daemon: DaemonHandle) -> None:
    grpc = pytest.importorskip("grpc")
    log_file = daemon.log_dir / "grpc_sync.jsonl"
    fast_logd.configure(addr=daemon.addr, file=log_file, console=False, serialize=True, level="INFO")

    instrument_grpc_server(
        configure_logging=False,
        log_metadata=True,
        log_response_metadata=True,
        log_payload=True,
        log_response_payload=True,
        redact_sensitive=True,
        exclude_methods=("/grpc.health.v1.Health/Check",),
    )
    instrument_grpc_client(
        log_metadata=True,
        log_response_metadata=True,
        log_payload=True,
        log_response_payload=True,
        redact_sensitive=True,
        exclude_methods=("/grpc.health.v1.Health/Check",),
    )

    try:
        def unary_unary(req: dict[str, Any], ctx: Any) -> dict[str, Any]:
            ctx.send_initial_metadata((("x-server-token", "srv-secret"), ("custom-bin", b"\x00\x01\x02")))
            ctx.set_trailing_metadata((("x-trail", "ok"),))
            return {"ok": True, "echo_trace": fast_logd.TRACE_ID.get(), "access_token": "resp-tok-1"}

        def unary_stream(req: dict[str, Any], ctx: Any) -> Any:
            for i in range(3):
                yield {"idx": i, "secret": "stream-s"}

        def stream_unary(req_iter: Any, ctx: Any) -> dict[str, Any]:
            items = list(req_iter)
            return {"count": len(items), "password": "resp-pw-su"}

        def stream_stream(req_iter: Any, ctx: Any) -> Any:
            for item in req_iter:
                yield {"echo": item["n"]}

        def not_found(_req: dict[str, Any], ctx: Any) -> dict[str, Any]:
            ctx.abort(grpc.StatusCode.NOT_FOUND, "order missing")
            return {}

        def boom(_req: dict[str, Any], _ctx: Any) -> dict[str, Any]:
            raise RuntimeError("grpc boom")

        def health_check(_req: dict[str, Any], _ctx: Any) -> dict[str, Any]:
            return {"status": "SERVING"}

        # Explicitly attach interceptors too — ContextVar guards MUST prevent double-logging!
        server = grpc.server(
            futures.ThreadPoolExecutor(max_workers=4),
            interceptors=[
                GRPCAccessLogInterceptor(
                    log_metadata=True,
                    log_response_metadata=True,
                    log_payload=True,
                    log_response_payload=True,
                    redact_sensitive=True,
                )
            ],
        )
        server.add_generic_rpc_handlers(
            (
                grpc.method_handlers_generic_handler(
                    "demo.OrderService",
                    {
                        "Create": grpc.unary_unary_rpc_method_handler(unary_unary, _json_deser, _json_ser),
                        "Watch": grpc.unary_stream_rpc_method_handler(unary_stream, _json_deser, _json_ser),
                        "Upload": grpc.stream_unary_rpc_method_handler(stream_unary, _json_deser, _json_ser),
                        "Chat": grpc.stream_stream_rpc_method_handler(stream_stream, _json_deser, _json_ser),
                        "Missing": grpc.unary_unary_rpc_method_handler(not_found, _json_deser, _json_ser),
                        "Boom": grpc.unary_unary_rpc_method_handler(boom, _json_deser, _json_ser),
                    },
                ),
                grpc.method_handlers_generic_handler(
                    "grpc.health.v1.Health",
                    {
                        "Check": grpc.unary_unary_rpc_method_handler(health_check, _json_deser, _json_ser),
                    },
                ),
            )
        )
        port = server.add_insecure_port("127.0.0.1:0")
        server.start()
        try:
            base_ch = grpc.insecure_channel(f"127.0.0.1:{port}")
            channel = grpc.intercept_channel(
                base_ch,
                GRPCAuditClientInterceptor(
                    log_metadata=True,
                    log_response_metadata=True,
                    log_payload=True,
                    log_response_payload=True,
                    redact_sensitive=True,
                ),
            )
            tok = fast_logd.TRACE_ID.set("grpc-sync-t1")
            try:
                uu = channel.unary_unary("/demo.OrderService/Create", _json_ser, _json_deser)
                resp, call = uu.with_call(
                    {"order_id": 7, "password": "pw-sync"},
                    metadata=(("authorization", "Bearer sec-1"), ("trace-bin", b"\xde\xad\xbe\xef")),
                )
                assert resp["echo_trace"] == "grpc-sync-t1"
                assert any(k == "x-request-id" and v == "grpc-sync-t1" for k, v in call.initial_metadata())

                us = channel.unary_stream("/demo.OrderService/Watch", _json_ser, _json_deser)
                assert len(list(us({"filter": "open", "api_key": "k-us"}))) == 3

                su = channel.stream_unary("/demo.OrderService/Upload", _json_ser, _json_deser)
                assert su(iter([{"n": 1}, {"n": 2}]))["count"] == 2

                ss = channel.stream_stream("/demo.OrderService/Chat", _json_ser, _json_deser)
                assert len(list(ss(iter([{"n": 1}, {"n": 2}, {"n": 3}])))) == 3

                with pytest.raises(grpc.RpcError) as exc_nf:
                    channel.unary_unary("/demo.OrderService/Missing", _json_ser, _json_deser)({})
                assert exc_nf.value.code() == grpc.StatusCode.NOT_FOUND

                with pytest.raises(grpc.RpcError) as exc_bm:
                    channel.unary_unary("/demo.OrderService/Boom", _json_ser, _json_deser)({})
                assert exc_bm.value.code() == grpc.StatusCode.UNKNOWN

                hc = channel.unary_unary("/grpc.health.v1.Health/Check", _json_ser, _json_deser)
                assert hc({})["status"] == "SERVING"
            finally:
                fast_logd.TRACE_ID.reset(tok)
                channel.close()
        finally:
            server.stop(2)
    finally:
        uninstrument_grpc_client()
        uninstrument_grpc_server()

    fast_logd.close(2000)
    rows = _read_jsonl(log_file)
    assert all(r.get("full_method") != "/grpc.health.v1.Health/Check" for r in rows)

    inbound = [r for r in rows if r.get("direction") == "inbound"]
    outbound = [r for r in rows if r.get("direction") == "outbound"]
    assert len(inbound) == 6
    assert len(outbound) == 6

    in_create = next(r for r in inbound if r["full_method"] == "/demo.OrderService/Create")
    assert in_create["protocol"] == "grpc"
    assert in_create["rpc_type"] == "unary_unary"
    assert in_create["service"] == "demo.OrderService"
    assert in_create["grpc_method"] == "Create"
    assert in_create["trace_id"] == "grpc-sync-t1"
    assert in_create["metadata"]["authorization"] == "******"
    assert in_create["metadata"]["trace-bin"] == "<binary 4B>"
    assert in_create["response_metadata"]["x-server-token"] == "******"
    assert in_create["response_metadata"]["custom-bin"] == "<binary 3B>"
    assert in_create["request_body"]["password"] == "******"
    assert in_create["response_body"]["access_token"] == "******"

    out_create = next(r for r in outbound if r["full_method"] == "/demo.OrderService/Create")
    assert out_create["trace_id"] == "grpc-sync-t1"
    assert out_create["request_body"]["password"] == "******"
    assert out_create["response_body"]["access_token"] == "******"

    in_watch = next(r for r in inbound if r["full_method"] == "/demo.OrderService/Watch")
    assert in_watch["rpc_type"] == "unary_stream"
    assert in_watch["response_stream_count"] == 3
    assert in_watch["request_body"]["api_key"] == "******"
    assert in_watch["response_body_omitted"] == "streaming response"

    in_upload = next(r for r in inbound if r["full_method"] == "/demo.OrderService/Upload")
    assert in_upload["rpc_type"] == "stream_unary"
    assert in_upload["request_stream_count"] == 2
    assert in_upload["response_body"]["password"] == "******"

    in_chat = next(r for r in inbound if r["full_method"] == "/demo.OrderService/Chat")
    assert in_chat["rpc_type"] == "stream_stream"
    assert in_chat["request_stream_count"] == 3
    assert in_chat["response_stream_count"] == 3

    in_nf = next(r for r in inbound if r["full_method"] == "/demo.OrderService/Missing")
    assert in_nf["level"] == "WARNING"
    assert in_nf["status_code"] == "NOT_FOUND"

    in_bm = next(r for r in inbound if r["full_method"] == "/demo.OrderService/Boom")
    assert in_bm["level"] == "ERROR"
    assert in_bm["status_code"] == "INTERNAL"
    assert "grpc boom" in in_bm["exc"]


def test_grpc_protobuf_redaction_and_oversize_omission(daemon: DaemonHandle) -> None:
    grpc = pytest.importorskip("grpc")
    struct_pb2 = pytest.importorskip("google.protobuf.struct_pb2")

    log_file = daemon.log_dir / "grpc_pb.jsonl"
    fast_logd.configure(addr=daemon.addr, file=log_file, console=False, serialize=True, level="INFO")

    def echo_pb(req: Any, _ctx: Any) -> Any:
        out = struct_pb2.Struct()
        out["ok"] = True
        out["access_token"] = "pb-resp-secret"
        out["seen_user"] = req["username"]
        return out

    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=2),
        interceptors=[
            GRPCAccessLogInterceptor(
                log_payload=True,
                log_response_payload=True,
                max_payload_bytes=120,
                redact_sensitive=True,
            )
        ],
    )
    server.add_generic_rpc_handlers(
        (
            grpc.method_handlers_generic_handler(
                "demo.AuthService",
                {
                    "Login": grpc.unary_unary_rpc_method_handler(
                        echo_pb,
                        struct_pb2.Struct.FromString,
                        lambda m: m.SerializeToString(),
                    )
                },
            ),
        )
    )
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    try:
        ch = grpc.insecure_channel(f"127.0.0.1:{port}")
        call = ch.unary_unary(
            "/demo.AuthService/Login",
            lambda m: m.SerializeToString(),
            struct_pb2.Struct.FromString,
        )
        small_req = struct_pb2.Struct()
        small_req["username"] = "alice"
        small_req["password"] = "pb-secret-pw"
        res = call(small_req)
        assert res["ok"] is True

        big_req = struct_pb2.Struct()
        big_req["username"] = "bob"
        big_req["password"] = "never-leak-big"
        big_req["pad"] = "x" * 200
        assert call(big_req)["ok"] is True
        ch.close()
    finally:
        server.stop(2)

    fast_logd.close(2000)
    rows = _read_jsonl(log_file)
    assert len(rows) == 2
    small_row = next(r for r in rows if "request_body" in r)
    assert small_row["request_body"]["password"] == "******"
    assert small_row["response_body"]["access_token"] == "******"

    big_row = next(r for r in rows if "request_body_omitted" in r)
    assert "never-leak-big" not in json.dumps(big_row)


def test_grpc_aio_all_rpc_types_and_trace_propagation(daemon: DaemonHandle) -> None:
    grpc = pytest.importorskip("grpc")
    grpc_aio = pytest.importorskip("grpc.aio")

    log_file = daemon.log_dir / "grpc_aio.jsonl"
    fast_logd.configure(addr=daemon.addr, file=log_file, console=False, serialize=True, level="INFO")

    async def _run() -> None:
        async def unary_unary(req: dict[str, Any], ctx: Any) -> dict[str, Any]:
            await ctx.send_initial_metadata((("x-aio-sec", "secret"),))
            return {"echo_trace": fast_logd.TRACE_ID.get(), "token": "aio-resp-tok"}

        async def unary_stream(req: dict[str, Any], ctx: Any) -> Any:
            for i in range(2):
                yield {"i": i}

        async def stream_unary(req_iter: Any, ctx: Any) -> dict[str, Any]:
            cnt = 0
            async for _ in req_iter:
                cnt += 1
            return {"count": cnt}

        async def stream_stream(req_iter: Any, ctx: Any) -> Any:
            async for item in req_iter:
                yield {"echo": item["n"]}

        async def bad_arg(_req: dict[str, Any], ctx: Any) -> dict[str, Any]:
            await ctx.abort(grpc.StatusCode.INVALID_ARGUMENT, "bad input")
            return {}

        server = grpc_aio.server(
            interceptors=[
                AsyncGRPCAccessLogInterceptor(
                    log_metadata=True,
                    log_response_metadata=True,
                    log_payload=True,
                    log_response_payload=True,
                    redact_sensitive=True,
                )
            ]
        )
        server.add_generic_rpc_handlers(
            (
                grpc.method_handlers_generic_handler(
                    "demo.AioService",
                    {
                        "Echo": grpc.unary_unary_rpc_method_handler(unary_unary, _json_deser, _json_ser),
                        "StreamOut": grpc.unary_stream_rpc_method_handler(unary_stream, _json_deser, _json_ser),
                        "StreamIn": grpc.stream_unary_rpc_method_handler(stream_unary, _json_deser, _json_ser),
                        "Bidi": grpc.stream_stream_rpc_method_handler(stream_stream, _json_deser, _json_ser),
                        "Bad": grpc.unary_unary_rpc_method_handler(bad_arg, _json_deser, _json_ser),
                    },
                ),
            )
        )
        port = server.add_insecure_port("127.0.0.1:0")
        await server.start()
        try:
            async with grpc_aio.insecure_channel(
                f"127.0.0.1:{port}",
                interceptors=create_aio_grpc_client_interceptors(
                    log_metadata=True,
                    log_response_metadata=True,
                    log_payload=True,
                    log_response_payload=True,
                    redact_sensitive=True,
                ),
            ) as ch:
                tok = fast_logd.TRACE_ID.set("grpc-aio-t1")
                try:
                    resp = await ch.unary_unary("/demo.AioService/Echo", _json_ser, _json_deser)(
                        {"password": "aio-pw"},
                        metadata=(("authorization", "Bearer aio-auth"),),
                    )
                    assert resp["echo_trace"] == "grpc-aio-t1"

                    items = [
                        it
                        async for it in ch.unary_stream("/demo.AioService/StreamOut", _json_ser, _json_deser)(
                            {"k": "v"}
                        )
                    ]
                    assert len(items) == 2

                    async def _gen():
                        yield {"n": 1}
                        yield {"n": 2}

                    res_in = await ch.stream_unary("/demo.AioService/StreamIn", _json_ser, _json_deser)(_gen())
                    assert res_in["count"] == 2

                    bidi_items = [
                        it
                        async for it in ch.stream_stream("/demo.AioService/Bidi", _json_ser, _json_deser)(_gen())
                    ]
                    assert len(bidi_items) == 2

                    with pytest.raises(grpc_aio.AioRpcError) as exc_bad:
                        await ch.unary_unary("/demo.AioService/Bad", _json_ser, _json_deser)({})
                    assert exc_bad.value.code() == grpc.StatusCode.INVALID_ARGUMENT
                finally:
                    fast_logd.TRACE_ID.reset(tok)
        finally:
            await server.stop(2)

    asyncio.run(_run())
    fast_logd.close(2000)
    rows = _read_jsonl(log_file)
    inbound = [r for r in rows if r.get("direction") == "inbound"]
    outbound = [r for r in rows if r.get("direction") == "outbound"]
    assert len(inbound) == 5
    assert len(outbound) == 5

    in_echo = next(r for r in inbound if r["full_method"] == "/demo.AioService/Echo")
    assert in_echo["library"] == "grpc.aio"
    assert in_echo["trace_id"] == "grpc-aio-t1"
    assert in_echo["metadata"]["authorization"] == "******"
    assert in_echo["request_body"]["password"] == "******"
    assert in_echo["response_body"]["token"] == "******"

    out_echo = next(r for r in outbound if r["full_method"] == "/demo.AioService/Echo")
    assert out_echo["library"] == "grpc.aio"
    assert out_echo["trace_id"] == "grpc-aio-t1"
    assert out_echo["request_body"]["password"] == "******"
    assert out_echo["response_body"]["token"] == "******"

    in_bad = next(r for r in inbound if r["full_method"] == "/demo.AioService/Bad")
    assert in_bad["level"] == "WARNING"
    assert in_bad["status_code"] == "INVALID_ARGUMENT"

    out_bidi = next(r for r in outbound if r["full_method"] == "/demo.AioService/Bidi")
    assert out_bidi["request_stream_count"] == 2
    assert out_bidi["response_stream_count"] == 2
