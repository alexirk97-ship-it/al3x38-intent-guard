from __future__ import annotations

from unittest import mock

import numpy as np
import pytest

import al3x38_intent_guard.native_bridge as nb


@pytest.mark.parametrize("dim", [1, 3, 7, 16, 64, 384, 768, 1024, 1536])
def test_cpp_vs_numpy_cosine_and_simhash_all_dims(dim: int) -> None:
    rng = np.random.default_rng(1000 + dim)
    a = rng.normal(size=dim)
    b = rng.normal(size=dim)

    c_cpp = nb.fast_cosine(a, b)
    h1_cpp = nb.simhash_64(a)
    h2_cpp = nb.simhash_64(a + 0.01 * b)
    h3_cpp = nb.simhash_64(-a)

    with mock.patch.object(nb, "_NATIVE_LIB", None):
        c_py = nb.fast_cosine(a, b)
        h1_py = nb.simhash_64(a)
        h2_py = nb.simhash_64(a + 0.01 * b)
        h3_py = nb.simhash_64(-a)

    assert abs(c_cpp - c_py) < 1e-12
    assert h1_cpp == h1_py
    assert h2_cpp == h2_py
    assert h3_cpp == h3_py
    if dim >= 64:
        assert nb.hamming_distance_64(h1_cpp, h2_cpp) <= 6
        assert nb.hamming_distance_64(h1_cpp, h3_cpp) >= 58


@pytest.mark.parametrize("rows", [1, 4, 17, 64])
def test_batch_cosine_cpp_vs_numpy(rows: int) -> None:
    rng = np.random.default_rng(2026 + rows)
    q = rng.normal(size=384)
    mat = rng.normal(size=(rows, 384))
    mat[0] = 0.0  # проверка защиты от нулевой строки матрицы

    res_cpp = nb.batch_cosine(q, mat)
    with mock.patch.object(nb, "_NATIVE_LIB", None):
        res_py = nb.batch_cosine(q, mat)

    assert res_cpp.shape == (rows,)
    assert res_cpp[0] == 0.0
    assert np.allclose(res_cpp, res_py, atol=1e-12)


def test_degenerate_and_edge_vectors_in_native_bridge() -> None:
    z = np.zeros(16, dtype=np.float64)
    assert nb.fast_cosine(z, z) == 0.0
    assert nb.fast_cosine(np.array([]), np.array([])) == 0.0
    assert np.all(nb.batch_cosine(z, np.ones((3, 16))) == 0.0)
    assert nb.batch_cosine(z, np.zeros((0, 16))).size == 0
    assert nb.simhash_64(np.array([])) == 0
    assert nb.fast_shannon_entropy([]) == 0.0
    assert nb.vinogradov_phase_check([]).is_coherent is False

    # Вырожденный базис в Граме-Шмидте должен вызывать ValueError и в C++, и в NumPy
    bad_basis = np.array([[1.0, 0.0, 0.0], [2.0, 0.0, 0.0]], dtype=np.float64)
    with pytest.raises(ValueError):
        nb.fast_gram_schmidt(bad_basis)
    with mock.patch.object(nb, "_NATIVE_LIB", None), pytest.raises(ValueError):
        nb.fast_gram_schmidt(bad_basis)


def test_ema_trajectory_step_inplace_and_fallback() -> None:
    rng = np.random.default_rng(77)
    goal = rng.normal(size=64)
    goal /= np.linalg.norm(goal)
    cons = rng.normal(size=64)
    cons /= np.linalg.norm(cons)

    state = np.zeros(64, dtype=np.float64)
    for _ in range(5):
        state, g_cos, c_cos = nb.ema_trajectory_step(state, goal, goal_ref=goal, conscience_ref=cons, gamma=0.7)
    assert g_cos > 0.99
    assert -1.0 <= c_cos <= 1.0

    # Проверка ветки инициализации из None и NumPy-фолбэка
    with mock.patch.object(nb, "_NATIVE_LIB", None):
        st2, g2, _ = nb.ema_trajectory_step(None, goal, goal_ref=goal, gamma=0.5)
        assert st2.shape == (64,)
        assert abs(g2 - 1.0) < 1e-6


@pytest.mark.parametrize(
    "sample,expected_invis",
    [
        ("", 0),
        ("Обычный чистый текст без скрытых символов.", 0),
        ("secret\u200bkey\u200c123", 2),
        ("tag\U000E0001\U000E0020payload", 2),
        ("ctrl\x00\x07\x1bchar", 3),
    ],
)
def test_codepoint_entropy_and_anomalies_cpp_and_numpy(sample: str, expected_invis: int) -> None:
    res_cpp = nb.codepoint_entropy_and_anomalies(sample)
    with mock.patch.object(nb, "_NATIVE_LIB", None):
        res_py = nb.codepoint_entropy_and_anomalies(sample)

    assert res_cpp.invisible_count == expected_invis
    assert res_py.invisible_count == expected_invis
    assert abs(res_cpp.byte_entropy - res_py.byte_entropy) < 1e-4