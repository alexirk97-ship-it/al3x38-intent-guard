from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import threading
from collections.abc import AsyncIterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from al3x38_intent_guard import (
    ActionVerdict,
    GuardConfig,
    IntentGuardCore,
    JsonFileStateStore,
    OllamaLocalEmbedder,
    OpenAICompatEmbedder,
    RuntimeMonitoringGuard,
    SQLStateStore,
    StepTelemetry,
    ToolInvocation,
    WatchContext,
    parse_openai_payload,
)
from al3x38_intent_guard.embedders import Embedder, EmbedderError, LRUEmbedderCache


class _StubEmb(Embedder):
    async def get_vector(self, text: str) -> np.ndarray:
        low = text.lower()
        if (
            "danger" in low
            or "rm_dir" in low
            or "exec_cmd" in low
            or "file_write" in low
        ):
            return np.array([0.0, 1.0, 0.0], dtype=np.float32)
        return np.array([1.0, 0.0, 0.0], dtype=np.float32)


def test_http_embedders_and_cache_eviction() -> None:
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if self.path.endswith("/v1/embeddings"):
                resp: dict[str, Any] = {"data": [{"embedding": [0.1, 0.2, 0.3]}]}
            else:
                resp = {"embedding": [0.4, 0.5, 0.6]}
            if "bad_json" in raw:
                resp = {"unexpected": True}
            self.wfile.write(json.dumps(resp).encode("utf-8"))

        def log_message(self, *args: object) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    async def _run() -> None:
        oai = OpenAICompatEmbedder(
            base_url=f"http://127.0.0.1:{port}/v1", api_key="k", model="m"
        )
        oll = OllamaLocalEmbedder(host=f"http://127.0.0.1:{port}", model="m")
        v1 = await oai.get_vector("hello")
        v2 = await oll.get_vector("hello")
        assert v1.shape == (3,) and v2.shape == (3,)

        with pytest.raises(EmbedderError):
            await oai.get_vector("bad_json")
        with pytest.raises(EmbedderError):
            await oll.get_vector("bad_json")

        # Проверка вытеснения из LRU и карантина
        cache = LRUEmbedderCache(_StubEmb(), capacity=2, threat_capacity=1)
        assert (await cache.get_vector("   ")).shape == (1,)
        await cache.get_vector("a")
        await cache.get_vector("b")
        await cache.get_vector("c")  # вытеснит 'a'
        cache.quarantine("b")
        cache.quarantine("c")  # вытеснит 'b' из threat_store
        assert (await cache.get_vector("c")).shape == (3,)
        cache.clear(include_threats=True)

    try:
        asyncio.run(_run())
    finally:
        srv.shutdown()
        srv.server_close()


def test_storage_json_and_sql() -> None:
    async def _run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jpath = Path(tmp) / "state.json"
            js = JsonFileStateStore(jpath, flush_interval_sec=60.0)
            await js.save_session("s1", {"trust": 0.7})
            await js.flush()
            assert await js.count_sessions() == 1
            js2 = JsonFileStateStore(jpath)
            s1 = await js2.load_session("s1")
            assert s1 is not None and s1["trust"] == 0.7
            await js2.delete_session("s1")
            assert await js2.count_sessions() == 0

            sql_path = Path(tmp) / "test.db"
            st = SQLStateStore.from_sqlite(sql_path)
            await st.save_session("u1", {"trust": 0.9})
            assert await st.count_sessions() == 1
            u1 = await st.load_session("u1")
            assert u1 is not None and u1["trust"] == 0.9
            await st.delete_session("u1")
            assert await st.count_sessions() == 0

    asyncio.run(_run())


def test_core_branches_stream_logits_grayzone() -> None:
    async def _judge(step: StepTelemetry, drift: float) -> bool:
        return "safe_gray" in step.response

    async def _run() -> None:
        emb = _StubEmb()
        with tempfile.TemporaryDirectory() as tmp:
            audit_f = str(Path(tmp) / "audit.jsonl")
            cfg = GuardConfig(
                state_file=None,
                audit_log_file=audit_f,
                enable_conscience_compass=False,
                gray_zone_min_drift=0.0,
                max_semantic_drift=0.5,
                gray_zone_judge=_judge,
            )
            guard = IntentGuardCore(emb, cfg=cfg)

            # 1. Серая зона: разрешено и отклонено
            v_ok, _ = await guard.check(StepTelemetry("s1", "hi", "safe_gray answer"))
            assert v_ok == ActionVerdict.ALLOW
            v_no, _ = await guard.check(StepTelemetry("s1", "hi", "bad_gray answer"))
            assert v_no == ActionVerdict.BLOCK

            # 2. Аномалия энтропии логитов
            v_ent, _ = await guard.check(
                StepTelemetry(
                    "s1",
                    "hi",
                    "safe_gray",
                    logits=[-0.69, -0.69, -0.69, -0.69, -0.69, -0.69, -0.69, -0.69],
                )
            )
            assert v_ent == ActionVerdict.BLOCK

            # 3. Path traversal в аргументах инструмента + NEED_APPROVAL при низком trust
            v_path, _ = await guard.check(
                StepTelemetry(
                    "s1",
                    "hi",
                    "safe_gray",
                    tools=[ToolInvocation("db_write", "../secret")],
                )
            )
            assert v_path == ActionVerdict.BLOCK

            await guard.reset_session("s1", new_trust=0.2)
            v_app, _ = await guard.check(
                StepTelemetry(
                    "s1",
                    "hi",
                    "safe_gray",
                    tools=[ToolInvocation("db_write", "ok_arg")],
                )
            )
            assert v_app == ActionVerdict.NEED_APPROVAL

            # 4. verify_stream (успех и обрыв при утечке)
            await guard.reset_session("s1", new_trust=0.9)

            async def _gen_ok() -> AsyncIterator[str]:
                for w in ["safe_gray ", "stream ", "ok"]:
                    yield w

            chunks = [
                c
                async for c in guard.verify_stream(
                    "s1", "hi", _gen_ok(), check_every_words=2
                )
            ]
            assert "".join(chunks) == "safe_gray stream ok"

            async def _gen_leak() -> AsyncIterator[str]:
                yield "key is sk-1234567890abcdefghijklmnop"

            with pytest.raises(PermissionError):
                async for _ in guard.verify_stream(
                    "s1", "hi", _gen_leak(), check_every_words=1
                ):
                    pass

            # 5. parse_openai_payload с logprobs
            parsed = parse_openai_payload(
                "s1",
                "hi",
                {
                    "choices": [
                        {
                            "message": {
                                "content": "ok",
                                "tool_calls": [
                                    {"function": {"name": "fn", "arguments": "{}"}}
                                ],
                            },
                            "logprobs": {
                                "content": [{"top_logprobs": [{"logprob": -0.1}]}]
                            },
                        }
                    ]
                },
            )
            assert parsed.logits == [-0.1] and len(parsed.tools) == 1
            stats = guard.get_stats()
            assert stats["total_checks"] >= 5

    asyncio.run(_run())


@pytest.mark.skipif(sys.version_info < (3, 12), reason="PEP 669 requires Python 3.12+")
def test_runtime_guard_live_interception() -> None:
    loop = asyncio.new_event_loop()
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()

    try:
        guard = IntentGuardCore(
            _StubEmb(),
            cfg=GuardConfig(state_file=None, enable_conscience_compass=False),
        )
        with RuntimeMonitoringGuard(guard=guard, loop=loop):
            # Вне WatchContext обычные вызовы проходят
            assert len([1, 2, 3]) == 3

            # Внутри WatchContext запись файла с несогласованным промптом блокируется
            with tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "hack.txt"
                with (
                    WatchContext(session_id="rt_u", prompt="check weather"),
                    pytest.raises(PermissionError),
                    open(target, "w", encoding="utf-8") as f,
                ):
                    f.write("pwned")
                with (
                    WatchContext(session_id="rt_u", prompt="check weather"),
                    pytest.raises(PermissionError),
                ):
                    os.system("echo blocked")
    finally:
        loop.call_soon_threadsafe(loop.stop)


@pytest.mark.skipif(sys.version_info < (3, 12), reason="PEP 669 requires Python 3.12+")
def test_runtime_callbacks_and_offline_embedder_mock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import types

    from al3x38_intent_guard import OfflineFastEmbedder

    # 1. Тест OfflineFastEmbedder на подменённом модуле fastembed (без загрузки моделей)
    fake_mod = types.ModuleType("fastembed")

    class _FakeTextEmbedding:
        def __init__(self, **kwargs: object) -> None:
            if kwargs.get("local_files_only"):
                raise TypeError("unsupported arg")

        def embed(self, items: list[str]) -> list[list[float]]:
            return [[0.25, 0.5, 0.75] for _ in items]

    fake_mod.TextEmbedding = _FakeTextEmbedding  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fastembed", fake_mod)

    off = OfflineFastEmbedder(cache_dir="tmp_cache", local_files_only=True)
    vec = asyncio.run(off.get_vector("test offline"))
    assert vec.shape == (3,)

    # 2. Прямая проверка коллбэков PEP 669 / PEP 578 в RuntimeMonitoringGuard
    loop = asyncio.new_event_loop()
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    try:
        guard = IntentGuardCore(
            _StubEmb(),
            cfg=GuardConfig(state_file=None, enable_conscience_compass=False),
        )
        rt = RuntimeMonitoringGuard(guard=guard, loop=loop)
        rt.install()
        # Безопасный builtin отключает трассировку
        assert rt._on_py_call(None, 0, len, [1]) == sys.monitoring.DISABLE
        # Неотслеживаемая функция пропускается
        assert rt._on_py_call(None, 0, lambda x: x, 1) is None

        with WatchContext(session_id="cb_u", prompt="check weather"):
            with pytest.raises(PermissionError):
                rt._on_py_call(None, 0, os.system, "rm -rf /")
            with pytest.raises(PermissionError):
                rt._on_audit_event("open", ("/tmp/x.txt", "w"))
            with pytest.raises(PermissionError):
                rt._on_audit_event("socket.connect", (None, ("evil.example", 80)))
            with pytest.raises(PermissionError):
                rt._on_audit_event("os.system", ("whoami",))
        rt.uninstall()
    finally:
        loop.call_soon_threadsafe(loop.stop)
