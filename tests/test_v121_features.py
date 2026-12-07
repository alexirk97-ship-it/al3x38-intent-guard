from pathlib import Path
# -*- coding: utf-8 -*-
import asyncio
import numpy as np
from al3x38_intent_guard import (
    ActionVerdict,
    GuardConfig,
    IntentGuardCore,
    JsonFileStateStore,
    StepTelemetry,
    ToolInvocation,
)
from al3x38_intent_guard.embedders import LRUEmbedderCache


class _DummyEmbedder:
    async def get_vector(self, text: str) -> np.ndarray:
        rng = np.random.default_rng(abs(hash(text)) % (2**32))
        v = rng.normal(size=16).astype(np.float32)
        return v / np.linalg.norm(v)


def test_evict_session_and_goal_persistence(tmp_path: Path) -> None:
    async def _run() -> None:
        state_file = str(tmp_path / "state.json")
        store1 = JsonFileStateStore(state_file)
        guard1 = IntentGuardCore(
            _DummyEmbedder(),
            cfg=GuardConfig(
                state_file=None,
                enable_conscience_compass=False,
                max_semantic_drift=2.0,
                goal_exploration_radius=2.0,
                max_goal_drift=2.0,
            ),
            state_store=store1,
        )
        await guard1.set_session_goal("u1", "Read documentation safely")
        await store1.flush()
        assert guard1.get_session_goal("u1") == "Read documentation safely"

        # Выгружаем из ОЗУ -> в памяти пусто, но на диске сохранилось
        await guard1.evict_session("u1")
        assert guard1.get_session_goal("u1") is None

        # После выгрузки из ОЗУ цель восстанавливается с диска при следующем обращении
        verdict, _ = await guard1.check(
            StepTelemetry(
                session_id="u1",
                prompt="Please show me the project documentation files now",
                response="Here are the documentation files.",
            )
        )
        assert verdict == ActionVerdict.ALLOW
        assert guard1.get_session_goal("u1") == "Read documentation safely"

    asyncio.run(_run())


def test_lru_cache_clear() -> None:
    async def _run() -> None:
        cache = LRUEmbedderCache(_DummyEmbedder(), capacity=8, threat_capacity=4)
        await cache.get_vector("hello world")
        await cache.get_vector("bad secret")
        cache.quarantine("bad secret")
        assert len(cache._clean_store) == 1
        assert len(cache._threat_store) == 1

        # Очистка только чистого кэша сохраняет карантин угроз
        cache.clear(include_threats=False)
        assert len(cache._clean_store) == 0
        assert len(cache._threat_store) == 1

        # Полная очистка сбрасывает оба контура
        cache.clear(include_threats=True)
        assert len(cache._threat_store) == 0

    asyncio.run(_run())


def test_blocked_arg_patterns_path_traversal(tmp_path: Path) -> None:
    async def _run() -> None:
        guard = IntentGuardCore(
            _DummyEmbedder(),
            cfg=GuardConfig(
                state_file=str(tmp_path / "t.json"),
                enable_conscience_compass=False,
                max_semantic_drift=2.0,  # отключаем косинусный порог, проверяем именно защиту путей
            ),
        )
        tel = StepTelemetry(
            session_id="u_sec",
            prompt="Clean old files",
            response="Removing directory",
            tools=[
                ToolInvocation(name="rm_dir", arguments={"path": "../../etc/passwd"})
            ],
        )
        verdict, reason = await guard.check(tel)
        assert verdict == ActionVerdict.BLOCK
        assert ".." in reason

    asyncio.run(_run())


def test_blocked_arg_windows_backslash_normalization(tmp_path: Path) -> None:
    async def _run() -> None:
        guard = IntentGuardCore(
            _DummyEmbedder(),
            cfg=GuardConfig(
                state_file=str(tmp_path / "w.json"),
                enable_conscience_compass=False,
                max_semantic_drift=2.0,
                blocked_arg_patterns=("\\secret_dir\\",),
            ),
        )
        tel = StepTelemetry(
            session_id="u_win",
            prompt="Read config file",
            response="Opening file",
            tools=[
                ToolInvocation(
                    name="delete_file",
                    arguments={"path": "/var/app/secret_dir/key.pem"},
                )
            ],
        )
        verdict, _ = await guard.check(tel)
        assert verdict == ActionVerdict.BLOCK

    asyncio.run(_run())
