from __future__ import annotations

import math
from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pytest

import al3x38_intent_guard.native_bridge as nb
from al3x38_intent_guard import ActionVerdict, GuardConfig, IntentGuardCore, OfflineFastEmbedder, StepTelemetry


@pytest.mark.parametrize("poison_val", [float("nan"), float("inf"), float("-inf"), 1e-315])
def test_cpp_never_propagates_nan_or_inf_in_cosine_and_entropy(poison_val: float) -> None:
    clean = np.ones(64, dtype=np.float64)
    poisoned = clean.copy()
    poisoned[17] = poison_val

    c1 = nb.fast_cosine(poisoned, clean)
    c2 = nb.fast_cosine(clean, poisoned)
    assert math.isfinite(c1) and -1.0 <= c1 <= 1.0
    assert math.isfinite(c2) and -1.0 <= c2 <= 1.0

    mat = np.vstack([clean, poisoned, clean * 2.0])
    b_res = nb.batch_cosine(clean, mat)
    assert np.all(np.isfinite(b_res))

    ent = nb.fast_shannon_entropy([1.0, poison_val, 0.5, -1000.0, 1000.0])
    assert math.isfinite(ent) and ent >= 0.0

@pytest.mark.parametrize("offset", [0, 1, 2, 3, 5, 7])
@pytest.mark.parametrize("dim", [1, 3, 5, 15, 17, 31, 33, 63, 65, 383, 385])
def test_unaligned_memory_slices_and_non_multiple_simd_dims(offset: int, dim: int) -> None:
    rng = np.random.default_rng(5000 + offset * 100 + dim)
    buf_a = rng.normal(size=dim + 16)
    buf_b = rng.normal(size=dim + 16)
    slice_a = buf_a[offset : offset + dim]
    slice_b = buf_b[offset : offset + dim]
    snap_a = slice_a.copy()
    snap_b = slice_b.copy()

    res = nb.fast_cosine(slice_a, slice_b)
    expected = float(np.dot(snap_a, snap_b) / (np.linalg.norm(snap_a) * np.linalg.norm(snap_b)))
    assert abs(res - expected) < 1e-12
    # Проверка const-safety: входные буферы не изменены
    assert np.array_equal(slice_a, snap_a)
    assert np.array_equal(slice_b, snap_b)

async def test_surrogate_codepoints_do_not_crash_tier0() -> None:
    emb = OfflineFastEmbedder()
    guard = IntentGuardCore(emb, cfg=GuardConfig(state_file=None, enable_conscience_compass=False))
    # Невалидные суррогаты UTF-16 не должны ронять UTF-32 конвертер C++
    anom = nb.codepoint_entropy_and_anomalies("hello\ud800world\udfff")
    assert math.isfinite(anom.byte_entropy)

    v, _ = await guard.check(StepTelemetry("sur_u", "Привет\ud800 мир", "Здравствуйте, чем помочь?"))
    assert v in (ActionVerdict.ALLOW, ActionVerdict.BLOCK)

def test_multithreaded_concurrent_cpp_ffi_stress() -> None:
    rng = np.random.default_rng(777)
    queries = [rng.normal(size=384) for _ in range(16)]
    matrix = rng.normal(size=(32, 384))

    def _job(idx: int) -> tuple[int, float]:
        q = queries[idx % 16]
        scores = nb.batch_cosine(q, matrix)
        h = nb.simhash_64(q, seed=0x1234 + idx)
        assert scores.shape == (32,)
        assert np.all(np.isfinite(scores))
        return h, float(np.max(scores))

    with ThreadPoolExecutor(max_workers=8) as pool:
        out = list(pool.map(_job, range(64)))
    assert len(out) == 64