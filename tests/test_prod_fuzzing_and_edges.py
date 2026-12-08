from __future__ import annotations

import asyncio
import ctypes
import shutil
import threading
from pathlib import Path
from unittest import mock

import numpy as np
import pytest

import al3x38_intent_guard.native_bridge as nb
from al3x38_intent_guard import (
    GuardConfig,
    IntentGuardCore,
    OfflineFastEmbedder,
    RuntimeMonitoringGuard,
    WatchContext,
)


@pytest.fixture(scope="module")
def embedder() -> OfflineFastEmbedder:
    return OfflineFastEmbedder()

@pytest.mark.parametrize("seed", list(range(1, 26)))
def test_fuzz_gram_schmidt_orthogonality_invariant(seed: int) -> None:
    rng = np.random.default_rng(seed)
    basis = rng.normal(size=(4, 128))
    ortho = nb.fast_gram_schmidt(basis)
    gram = ortho @ ortho.T
    assert np.allclose(gram, np.eye(4), atol=1e-11)

@pytest.mark.parametrize("status_case", [0, 1, 2, 3])
def test_evaluate_invariant_balance_all_four_statuses(status_case: int) -> None:
    goal = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float64)
    cons = np.array([0.0, 1.0, 0.0, 0.0], dtype=np.float64)

    if status_case == 0:
        cand = np.array([0.8, 0.6, 0.0, 0.0], dtype=np.float64)
        traj = [0.85, 0.88, 0.90]
    elif status_case == 1:
        cand = np.array([0.8, -0.6, 0.0, 0.0], dtype=np.float64)
        traj = [0.85, 0.88]
    elif status_case == 2:
        cand = np.array([-0.6, 0.8, 0.0, 0.0], dtype=np.float64)
        traj = [0.85, 0.88]
    else:
        cand = np.array([0.8, 0.6, 0.0, 0.0], dtype=np.float64)
        traj = [0.5, -0.5]

    res = nb.evaluate_invariant_balance(cand, goal, cons, trajectory_scores=traj)
    assert res.status_code == status_case

def test_native_abi_mismatch_triggers_auto_rebuild() -> None:
    calls = {"bind": 0}
    orig_cdll = ctypes.CDLL

    def _fake_cdll(path: str) -> ctypes.CDLL:
        calls["bind"] += 1
        if calls["bind"] == 1:
            raise AttributeError("Missing cpp_batch_cosine in outdated binary")
        return orig_cdll(path)

    with (
        mock.patch("ctypes.CDLL", side_effect=_fake_cdll),
        mock.patch.object(nb, "build_native_core", return_value=True) as mock_build,
    ):
        lib = nb._load_native_lib(allow_rebuild=True)
        assert mock_build.called
        assert lib is not None

async def test_runtime_guard_extended_audit_events_and_slots(
    embedder: OfflineFastEmbedder, tmp_path: Path
) -> None:
    guard = IntentGuardCore(embedder, cfg=GuardConfig(state_file=None))
    loop = asyncio.new_event_loop()
    th = threading.Thread(target=loop.run_forever, daemon=True)
    th.start()

    src_f = tmp_path / "a.txt"
    dst_f = tmp_path / "b.txt"
    src_f.write_text("hello", encoding="utf-8")

    try:
        rmg = RuntimeMonitoringGuard(guard=guard, loop=loop, strict_unwatched=True)
        rmg.install()
        rmg.install()  # идемпотентность повторного install()

        with WatchContext(session_id="ext_audit", prompt=""):
            # 1. Перехват shutil.move -> os.rename
            with pytest.raises(PermissionError):
                shutil.move(str(src_f), str(dst_f))

            # 2. Перехват загрузки нативной библиотеки ctypes.CDLL (ctypes.dlopen)
            with pytest.raises(PermissionError):
                ctypes.CDLL("nonexistent_malicious_lib.dll")

        rmg.uninstall()
        rmg.uninstall()  # идемпотентность повторного uninstall()

        # 3. Исчерпание слотов tool_id 2..5
        with (
            mock.patch.object(rmg._mon, "get_tool", return_value="occupied"),
            pytest.raises(RuntimeError, match="No free sys.monitoring tool_id"),
        ):
            RuntimeMonitoringGuard._find_free_tool_id()
    finally:
        loop.call_soon_threadsafe(loop.stop)
        th.join(timeout=2.0)
        loop.close()