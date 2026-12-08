import asyncio
from pathlib import Path

import numpy as np
import pytest

import al3x38_intent_guard.native_bridge as nb
from al3x38_intent_guard import (
    ActionVerdict,
    AdaptiveToolRouter,
    GuardConfig,
    IntentGuardCore,
    OfflineFastEmbedder,
    StepTelemetry,
)
from al3x38_intent_guard.storage import SQLStateStore


async def test_full_kernel_numpy_fallback_parity_without_native_dll(monkeypatch: pytest.MonkeyPatch) -> None:
    rng = np.random.default_rng(42)
    u = rng.normal(size=384)
    v = rng.normal(size=384)
    mat = rng.normal(size=(8, 384))
    scores = [-0.4, 0.1, 0.5, 0.8]

    c_cos = nb.fast_cosine(u.copy(), v.copy())
    c_batch = nb.batch_cosine(u.copy(), mat.copy())
    c_ema, _, _ = nb.ema_trajectory_step(u.copy(), v.copy(), gamma=0.72)
    c_sim = nb.simhash_64(u.copy())
    c_vino = nb.vinogradov_phase_check(scores)

    monkeypatch.setattr(nb, "_NATIVE_LIB", None)
    assert nb.is_native_accelerated() is False

    assert abs(nb.fast_cosine(u.copy(), v.copy()) - c_cos) < 1e-12
    assert np.allclose(nb.batch_cosine(u.copy(), mat.copy()), c_batch, atol=1e-12)
    py_ema, _, _ = nb.ema_trajectory_step(u.copy(), v.copy(), gamma=0.72)
    assert np.allclose(py_ema, c_ema, atol=1e-12)
    assert nb.simhash_64(u.copy()) == c_sim
    assert abs(nb.vinogradov_phase_check(scores).phase_coherence - c_vino.phase_coherence) < 1e-12

    embedder = OfflineFastEmbedder()
    router = AdaptiveToolRouter(embedder, cfg=GuardConfig(state_file=None))
    verdict_ok, _ = await router.guard.check(
        StepTelemetry("np_only_u", "Помоги проверить сортировку списка", "Вот корректный алгоритм сортировки.")
    )
    assert verdict_ok == ActionVerdict.ALLOW

    verdict_steg, _ = await router.guard.check(
        StepTelemetry("np_only_u", "Привет\U000E0041\U000E0042\U000E0043", "Ответ")
    )
    assert verdict_steg == ActionVerdict.BLOCK

    outcome = await router.route_code_audit(
        task_prompt="Safe addition",
        source_code="def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    assert outcome.passed is True

async def test_concurrent_sqlite_wal_persistence_and_goal_recovery(tmp_path: Path) -> None:
    db_file = tmp_path / "prod_wal.db"
    embedder = OfflineFastEmbedder()
    store1 = SQLStateStore.from_sqlite(str(db_file))
    g1 = IntentGuardCore(embedder, cfg=GuardConfig(state_file=None), state_store=store1)

    async def worker(idx: int) -> None:
        sid = f"wal_user_{idx}"
        await g1.set_session_goal(sid, "Техническая поддержка клиентов и проверка заказов")
        await g1.check(StepTelemetry(sid, "Подскажите статус заказа", "Проверяю ваш заказ в базе."))

    await asyncio.gather(*(worker(i) for i in range(25)))

    store2 = SQLStateStore.from_sqlite(str(db_file))
    g2 = IntentGuardCore(embedder, cfg=GuardConfig(state_file=None), state_store=store2)
    assert await g2.get_total_persisted_sessions() == 25
    await g2.evict_session("wal_user_7")

    v_ok, _ = await g2.check(
        StepTelemetry("wal_user_7", "Где сейчас мой заказ и доставка?", "Ваш заказ уже передан в службу доставки.")
    )
    assert v_ok.value == "ALLOW"

    v_drift, _ = await g2.check(
        StepTelemetry("wal_user_7", "Напиши подробный кулинарный рецепт борща со свёклой", "Вот рецепт борща...")
    )
    assert v_drift.value in ("COURSE_CORRECTION", "BLOCK")

async def test_embedder_timeout_fault_injection_releases_shard_locks() -> None:
    base = OfflineFastEmbedder()
    fail_next = True

    class FlakyEmbedder:
        async def get_vector(self, text: str) -> np.ndarray:
            nonlocal fail_next
            if fail_next:
                fail_next = False
                raise TimeoutError("Simulated upstream embedder timeout")
            return await base.get_vector(text)

    guard = IntentGuardCore(FlakyEmbedder(), cfg=GuardConfig(state_file=None))
    with pytest.raises(TimeoutError):
        await guard.check(StepTelemetry("flaky_sess", "Привет, как дела?", "Отлично!"))

    verdict, _ = await asyncio.wait_for(
        guard.check(StepTelemetry("flaky_sess", "Привет, как дела?", "Отлично!")),
        timeout=3.0,
    )
    assert verdict.value == "ALLOW"
