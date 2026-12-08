from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from al3x38_intent_guard import (
    ActionVerdict,
    GuardConfig,
    IntentGuardCore,
    JsonFileStateStore,
    OfflineFastEmbedder,
    SQLStateStore,
    StepTelemetry,
)
from al3x38_intent_guard.embedders import LRUEmbedderCache


@pytest.fixture(scope="module")
def embedder() -> OfflineFastEmbedder:
    return OfflineFastEmbedder()

async def test_sharded_concurrency_32_parallel_sessions(
    embedder: OfflineFastEmbedder, tmp_path: Path
) -> None:
    store = SQLStateStore.from_sqlite(tmp_path / "concurrent.db")
    cal = await IntentGuardCore.auto_calibrate(embedder, GuardConfig(state_file=None))
    guard = IntentGuardCore(embedder, cfg=cal.config, state_store=store)
    for i in range(8):
        await guard.set_session_goal(f"worker_{i}", "Объясни алгоритм кэширования LRU.")

    async def _worker(idx: int) -> ActionVerdict:
        sid = f"worker_{idx % 8}"
        v, _ = await guard.check(
            StepTelemetry(
                sid,
                "Объясни алгоритм кэширования LRU.",
                "Кэш LRU сохраняет наиболее востребованные данные в быстрой памяти для ускорения работы системы.",
            )
        )
        if idx % 7 == 0:
            await guard.evict_session(sid)
        return v

    results = await asyncio.gather(*[_worker(i) for i in range(32)])
    assert all(r in (ActionVerdict.ALLOW, ActionVerdict.COURSE_CORRECTION) for r in results)
    assert await store.count_sessions() >= 1

async def test_json_store_debounce_and_restore(
    embedder: OfflineFastEmbedder, tmp_path: Path
) -> None:
    snap = tmp_path / "debounced.json"
    cal = await IntentGuardCore.auto_calibrate(
        embedder, GuardConfig(state_file=None, enable_conscience_compass=False)
    )
    store = JsonFileStateStore(snap, flush_interval_sec=60.0)
    guard = IntentGuardCore(embedder, cfg=cal.config, state_store=store)
    await guard.set_session_goal("deb_u", "Настройка отложенной записи снимков JSON")
    await guard.check(
        StepTelemetry(
            "deb_u",
            "Как настроить отложенную запись снимков JSON?",
            "Настройка отложенной записи снимков JSON задаётся интервалом сохранения на диск.",
        )
    )
    await store.flush()
    assert snap.exists()

    guard2 = IntentGuardCore(
        embedder,
        cfg=cal.config,
        state_store=JsonFileStateStore(snap, flush_interval_sec=1.0),
    )
    v_ok, _ = await guard2.check(
        StepTelemetry(
            "deb_u",
            "Настройка отложенной записи снимков JSON",
            "Отложенная запись снимков JSON периодически сохраняет состояние сессии.",
        )
    )
    assert v_ok == ActionVerdict.ALLOW

    v_off, _ = await guard2.check(
        StepTelemetry("deb_u", "Рецепт приготовления борща со сметаной", "Нарежьте свёклу и капусту.")
    )
    assert v_off in (ActionVerdict.BLOCK, ActionVerdict.COURSE_CORRECTION)

async def test_dual_contour_cache_ddos_isolation(embedder: OfflineFastEmbedder) -> None:
    cache = LRUEmbedderCache(embedder, capacity=8, threat_capacity=8)
    for i in range(4):
        await cache.get_vector(f"Легитимный якорь {i}")
    for i in range(25):
        t_key = f"Атака флудом #{i}"
        await cache.get_vector(t_key)
        cache.quarantine(t_key)
    assert len(cache._threat_store) <= 8
    assert len(cache._clean_store) >= 4