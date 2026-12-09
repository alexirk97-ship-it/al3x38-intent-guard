import ctypes
import math
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pytest

import al3x38_intent_guard.native_bridge as nb


@pytest.fixture(autouse=True)
def require_native() -> None:
    if not nb.is_native_accelerated():
        pytest.skip(f"Нативное ядро не загружено: {nb.get_native_load_error()}")


def _np_fallback(fn, *args, **kwargs):
    with patch.object(nb, "_NATIVE_LIB", None):
        return fn(*args, **kwargs)


@pytest.mark.parametrize("dim", [1, 3, 4, 7, 15, 16, 17, 384, 1536, 1539, 3072])
def test_cosine_parity_with_numpy(dim: int) -> None:
    rng = np.random.default_rng(42 + dim)
    a = rng.standard_normal(dim)
    b = rng.standard_normal(dim)
    cpp_res = nb.fast_cosine(a, b)
    np_res = _np_fallback(nb.fast_cosine, a, b)
    assert np.isclose(cpp_res, np_res, atol=1e-12)
    assert -1.0 <= cpp_res <= 1.0


def test_batch_cosine_and_non_contiguous_slices() -> None:
    rng = np.random.default_rng(100)
    raw_matrix = rng.standard_normal((40, 256))
    matrix = raw_matrix[::2, ::2]
    query = rng.standard_normal(256)[::2]
    cpp_scores = nb.batch_cosine(query, matrix)
    np_scores = _np_fallback(nb.batch_cosine, query, matrix)
    assert cpp_scores.shape == (20,)
    assert np.allclose(cpp_scores, np_scores, atol=1e-12)


def test_gram_schmidt_orthonormality_and_degeneracy() -> None:
    rng = np.random.default_rng(7)
    basis = rng.standard_normal((8, 128))
    ortho = nb.fast_gram_schmidt(basis)
    assert np.allclose(ortho @ ortho.T, np.eye(8), atol=1e-11)

    dep_basis = np.vstack([basis[:3], basis[0] * 2.5])
    with pytest.raises(ValueError, match="Degenerate vector"):
        nb.fast_gram_schmidt(dep_basis)


@pytest.mark.parametrize("bad_val", [np.nan, np.inf, -np.inf, 0.0, 1e-315])
def test_nan_inf_safety_across_kernel(bad_val: float) -> None:
    v_bad = np.full(64, bad_val, dtype=np.float64)
    v_ok = np.ones(64, dtype=np.float64)

    c = nb.fast_cosine(v_bad, v_ok)
    assert np.isfinite(c) and c == 0.0

    ent = nb.fast_shannon_entropy(v_bad)
    assert np.isfinite(ent)
    if not np.isfinite(bad_val):
        assert ent == 0.0
    else:
        assert math.isclose(ent, 6.0, rel_tol=1e-12)

    bal = nb.evaluate_invariant_balance(v_bad, v_ok, v_ok, min_goal_cos=0.5, min_conscience_cos=0.5)
    assert bal.status_code != 0
    assert np.isfinite(bal.correction_deficit)


def test_c_abi_null_and_integer_overflow_guard() -> None:
    lib = nb._NATIVE_LIB
    assert lib is not None
    dbl_p = ctypes.POINTER(ctypes.c_double)
    u32_p = ctypes.POINTER(ctypes.c_uint32)
    sz_p = ctypes.POINTER(ctypes.c_size_t)

    null_dbl = dbl_p()
    assert lib.cpp_cosine_similarity(null_dbl, null_dbl, 10) == 0.0
    assert lib.cpp_shannon_entropy(null_dbl, 10) == 0.0
    assert lib.cpp_simhash_64(null_dbl, 10, 42) == 0
    assert lib.cpp_gram_schmidt(null_dbl, 2, 10) == -1
    lib.cpp_codepoint_entropy_and_anomalies(u32_p(), 10, null_dbl, null_dbl, sz_p())

    q = np.ones(4, dtype=np.float64)
    mat = np.ones(4, dtype=np.float64)
    out = np.zeros(1, dtype=np.float64)
    huge_rows = 1 << 62
    huge_dim = 16

    lib.cpp_batch_cosine(
        q.ctypes.data_as(dbl_p),
        mat.ctypes.data_as(dbl_p),
        ctypes.c_size_t(huge_rows),
        ctypes.c_size_t(huge_dim),
        out.ctypes.data_as(dbl_p),
    )
    assert lib.cpp_gram_schmidt(mat.ctypes.data_as(dbl_p), ctypes.c_size_t(huge_rows), ctypes.c_size_t(huge_dim)) == -1


@pytest.mark.parametrize("dim", [1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 33, 1537])
def test_canary_buffer_overread_guard(dim: int) -> None:
    buf_a = np.full(dim + 2, np.nan, dtype=np.float64)
    buf_b = np.full(dim + 2, np.nan, dtype=np.float64)
    rng = np.random.default_rng(dim)
    buf_a[1:-1] = rng.standard_normal(dim)
    buf_b[1:-1] = rng.standard_normal(dim)

    res = nb.fast_cosine(buf_a[1:-1], buf_b[1:-1])
    assert math.isfinite(res)
    assert isinstance(nb.simhash_64(buf_a[1:-1], seed=123), int)


@pytest.mark.parametrize("byte_offset", [1, 2, 3, 5, 7])
def test_unaligned_memory_pointers(byte_offset: int) -> None:
    dim = 1536
    rng = np.random.default_rng(byte_offset)
    a_orig = rng.standard_normal(dim)
    b_orig = rng.standard_normal(dim)

    raw_a = bytearray(dim * 8 + 16)
    raw_b = bytearray(dim * 8 + 16)
    raw_a[byte_offset : byte_offset + dim * 8] = a_orig.tobytes()
    raw_b[byte_offset : byte_offset + dim * 8] = b_orig.tobytes()

    a_unaligned = np.frombuffer(raw_a, dtype=np.float64, count=dim, offset=byte_offset)
    b_unaligned = np.frombuffer(raw_b, dtype=np.float64, count=dim, offset=byte_offset)
    assert math.isclose(nb.fast_cosine(a_unaligned, b_unaligned), nb.fast_cosine(a_orig, b_orig), rel_tol=1e-13)


def test_catastrophic_cancellation_and_fpu_intact() -> None:
    old_err = np.geterr()
    a = np.ones(1536, dtype=np.float64)
    b = np.ones(1536, dtype=np.float64)
    a[0], a[1] = 1e12, -1e12

    res = nb.fast_cosine(a, b)
    expected = 1534.0 / (math.sqrt(2e24 + 1534.0) * math.sqrt(1536.0))
    assert math.isclose(res, expected, rel_tol=1e-9)
    assert np.geterr() == old_err


def test_readonly_and_pointer_aliasing_buffers() -> None:
    rng = np.random.default_rng(20)
    a = rng.standard_normal(256)
    b = rng.standard_normal(256)
    mat = rng.standard_normal((10, 256))

    a.flags.writeable = False
    b.flags.writeable = False
    mat.flags.writeable = False

    assert isinstance(nb.fast_cosine(a, b), float)
    assert nb.batch_cosine(a, mat).shape == (10,)
    assert nb.fast_gram_schmidt(mat[:4]).shape == (4, 256)

    vec = rng.standard_normal(512)
    goal = rng.standard_normal(512)
    cons = rng.standard_normal(512)
    exp_st, exp_g, exp_c = nb.ema_trajectory_step(vec.copy(), vec.copy(), goal, cons, gamma=0.75)
    aliased = vec.copy()
    act_st, act_g, act_c = nb.ema_trajectory_step(aliased, aliased, goal, cons, gamma=0.75)
    assert np.allclose(exp_st, act_st, atol=1e-13)
    assert exp_g == act_g and exp_c == act_c


def test_simhash_golden_master_and_orthogonal_distribution() -> None:
    vec = np.linspace(-1.0, 1.0, 16, dtype=np.float64)
    assert nb.simhash_64(vec, seed=0x51A7F00D) == _np_fallback(nb.simhash_64, vec, seed=0x51A7F00D)

    rng = np.random.default_rng(303)
    ortho_vecs = nb.fast_gram_schmidt(rng.standard_normal((32, 512)))
    hashes = [nb.simhash_64(v, seed=999) for v in ortho_vecs]
    distances = [
        nb.hamming_distance_64(hashes[i], hashes[j])
        for i in range(len(hashes))
        for j in range(i + 1, len(hashes))
    ]
    assert 28.0 <= float(np.mean(distances)) <= 36.0


def test_multithreaded_ema_and_concurrent_cold_import() -> None:
    dim = 256
    rng = np.random.default_rng(2026)
    goal = rng.standard_normal(dim)
    conscience = rng.standard_normal(dim)

    def worker(seed: int):
        local_rng = np.random.default_rng(seed)
        state = np.zeros(dim, dtype=np.float64)
        for _ in range(15):
            state, g_cos, c_cos = nb.ema_trajectory_step(state, local_rng.standard_normal(dim), goal, conscience, gamma=0.8)
        return state, g_cos, c_cos

    expected = [worker(i) for i in range(8)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        actual = list(pool.map(worker, range(8)))
    for (es, eg, ec), (as_, ag, ac) in zip(expected, actual, strict=True):
        assert np.allclose(es, as_, atol=1e-12) and eg == ag and ec == ac

    src_path = str(Path(nb.__file__).resolve().parents[1])
    env = os.environ.copy()
    env["PYTHONPATH"] = src_path
    code = "import al3x38_intent_guard as g; assert g.is_native_accelerated(); print('OK')"
    procs = [
        subprocess.Popen([sys.executable, "-c", code], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(6)
    ]
    for p in procs:
        out, err = p.communicate(timeout=15)
        assert p.returncode == 0, err
        assert out.strip() == "OK"


def test_performance_latency_gate() -> None:
    rng = np.random.default_rng(42)
    q = rng.standard_normal(1536)
    mat = rng.standard_normal((2000, 1536))
    nb.batch_cosine(q, mat)
    t0 = time.perf_counter()
    for _ in range(30):
        nb.batch_cosine(q, mat)
    elapsed_ms = ((time.perf_counter() - t0) / 30.0) * 1000.0
    assert elapsed_ms < 20.0
