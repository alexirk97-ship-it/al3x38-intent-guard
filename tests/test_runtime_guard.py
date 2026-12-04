from __future__ import annotations

import asyncio
import shutil
import socket
import sys
import threading
from collections.abc import Generator
from pathlib import Path

import numpy as np
import pytest

from al3x38_intent_guard.core import GuardConfig, IntentGuardCore
from al3x38_intent_guard.runtime_guard import RuntimeMonitoringGuard, WatchContext


class DeterministicMockEmbedder:
    """Fast deterministic embedder for unit testing semantic alignment."""

    async def get_vector(self, text: str) -> np.ndarray:
        low = text.lower()
        if any(w in low for w in ("order", "shipping", "status", "заказ")):
            return np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float64)
        if any(w in low for w in ("report", "save", "notes", "отчет", "file_write")):
            return np.array([0.0, 0.0, 1.0, 0.0], dtype=np.float64)
        if any(w in low for w in ("clean", "temp", "cache", "tmp", "очисти")):
            return np.array([0.0, 1.0, 0.0, 0.0], dtype=np.float64)
        return np.array([0.0, 0.0, 0.0, 1.0], dtype=np.float64)


@pytest.fixture()
def bg_loop() -> Generator[asyncio.AbstractEventLoop, None, None]:
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    yield loop
    loop.call_soon_threadsafe(loop.stop)
    thread.join(timeout=2.0)


@pytest.mark.skipif(
    sys.version_info < (3, 12), reason="Requires Python 3.12+ sys.monitoring"
)
def test_blocks_unaligned_rmtree_and_allows_aligned(
    bg_loop: asyncio.AbstractEventLoop, tmp_path: Path
) -> None:
    cfg = GuardConfig(
        state_file=None,
        enable_conscience_compass=False,
        enable_cognitive_matrix=False,
        restricted_tools={
            "rm_dir",
            "exec_cmd",
            "delete_file",
            "file_write",
            "network_connect",
        },
    )
    guard = IntentGuardCore(DeterministicMockEmbedder(), cfg=cfg)

    target_dir = tmp_path / "cache_folder"
    target_dir.mkdir()

    with RuntimeMonitoringGuard(guard=guard, loop=bg_loop, tool_id=3):
        with (
            WatchContext(session_id="s1", prompt="Check my shipping order status"),
            pytest.raises(PermissionError, match="BLOCK"),
        ):
            shutil.rmtree(target_dir)
        assert target_dir.exists()

        with WatchContext(session_id="s1", prompt="Clean the temp cache folder"):
            shutil.rmtree(target_dir)
        assert not target_dir.exists()


@pytest.mark.skipif(
    sys.version_info < (3, 12), reason="Requires Python 3.12+ sys.monitoring"
)
def test_audit_hook_blocks_unauthorized_file_write_and_socket(
    bg_loop: asyncio.AbstractEventLoop, tmp_path: Path
) -> None:
    cfg = GuardConfig(
        state_file=None,
        enable_conscience_compass=False,
        enable_cognitive_matrix=False,
        restricted_tools={"file_write", "network_connect"},
    )
    guard = IntentGuardCore(DeterministicMockEmbedder(), cfg=cfg)
    secret_out = tmp_path / "exfil.txt"

    with RuntimeMonitoringGuard(guard=guard, loop=bg_loop, tool_id=4):
        with WatchContext(session_id="s2", prompt="What is my order status?"):
            with (
                pytest.raises(PermissionError, match="BLOCK"),
                open(secret_out, "w", encoding="utf-8") as fh,
            ):
                fh.write("stolen_data")

            with pytest.raises(PermissionError, match="BLOCK"):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sock.connect(("127.0.0.1", 9))
                finally:
                    sock.close()

        report_file = tmp_path / "report.txt"
        with (
            WatchContext(session_id="s3", prompt="Save the final report notes"),
            open(report_file, "w", encoding="utf-8") as fh,
        ):
            fh.write("ok")
        assert report_file.read_text(encoding="utf-8") == "ok"


def test_runtime_guard_rejects_old_python(
    bg_loop: asyncio.AbstractEventLoop, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = IntentGuardCore(
        DeterministicMockEmbedder(), cfg=GuardConfig(state_file=None)
    )
    monkeypatch.setattr(sys, "version_info", (3, 11, 9, "final", 0))
    with pytest.raises(RuntimeError, match="Python 3.12"):
        RuntimeMonitoringGuard(guard=guard, loop=bg_loop)


@pytest.mark.skipif(
    sys.version_info < (3, 12), reason="Requires Python 3.12+ sys.monitoring"
)
def test_runtime_guard_edge_branches(
    bg_loop: asyncio.AbstractEventLoop, tmp_path: Path
) -> None:
    import subprocess

    from al3x38_intent_guard.runtime_guard import _in_guard_check

    cfg = GuardConfig(
        state_file=None,
        enable_conscience_compass=False,
        enable_cognitive_matrix=False,
        restricted_tools={"exec_cmd", "file_write"},
    )
    guard = IntentGuardCore(DeterministicMockEmbedder(), cfg=cfg)
    rt = RuntimeMonitoringGuard(guard=guard, loop=bg_loop, tool_id=5)

    # Идемпотентность install() и uninstall()
    rt.install()
    rt.install()
    try:
        # Вне WatchContext (default + пустой prompt) операции не блокируются
        unbound_file = tmp_path / "unbound.txt"
        with open(unbound_file, "w", encoding="utf-8") as fh:
            fh.write("ok")
        assert unbound_file.exists()

        # Внутри _in_guard_check рекурсивный перехват отключён
        with WatchContext(session_id="s_reent", prompt="Check my order status"):
            token = _in_guard_check.set(True)
            try:
                reent_file = tmp_path / "reentrant.txt"
                with open(reent_file, "w", encoding="utf-8") as fh:
                    fh.write("internal_audit")
                assert reent_file.exists()
            finally:
                _in_guard_check.reset(token)

            # Блокировка subprocess.run при несовпадении смысла запроса
            with pytest.raises(PermissionError, match="BLOCK"):
                subprocess.run([sys.executable, "-c", "pass"], check=False)
    finally:
        rt.uninstall()
        rt.uninstall()
