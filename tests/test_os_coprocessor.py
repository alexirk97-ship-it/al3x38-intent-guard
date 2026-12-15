"""Cross-platform tests for OSCoprocessor (Windows/Linux telemetry, GPU/API auto-bootstrap, drivers, net, rollback)."""
from __future__ import annotations

import hashlib
import socket
from pathlib import Path

import numpy as np
import pytest

from al3x38_intent_guard import (
    GuardConfig,
    IntentGuardCore,
    OSCoprocessor,
    OSTelemetrySnapshot,
)


class _DummyEmbedder:
    async def get_vector(self, text: str) -> np.ndarray:
        v = np.ones(384, dtype=np.float64)
        return v / np.linalg.norm(v)


async def test_coprocessor_from_auto_and_calibration(tmp_path: Path) -> None:
    dsn = f"sqlite:///{(tmp_path / 'coproc.db').as_posix()}"
    cp = await OSCoprocessor.from_auto(
        mode="observe",
        dsn=dsn,
        api_base_url="http://127.0.0",
        fallback_embedder=_DummyEmbedder(),
        calibration_corpus=["normal check status", "read system metrics"],
        cfg=GuardConfig(),
    )
    health = await cp.self_diagnose_and_heal()
    assert health["is_healthy"] is True
    assert health["alu_native_ok"] is True


def test_coprocessor_telemetry_and_resource_arbitration() -> None:
    guard = IntentGuardCore(_DummyEmbedder(), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="observe", cpu_throttle_threshold=0.80, ram_throttle_threshold=0.85)

    live = cp.collect_telemetry()
    assert 0.0 <= live.cpu_load_ratio <= 1.0
    assert 0.0 <= live.ram_used_ratio <= 1.0

    dec_ok = cp.arbitrate_resources(telemetry=OSTelemetrySnapshot("linux", 0.25, 0.40, 16384.0, 9830.0, 0.0))
    assert dec_ok.verdict == "ALLOW" and dec_ok.executed is False

    dec_hi = cp.arbitrate_resources(telemetry=OSTelemetrySnapshot("windows", 0.95, 0.92, 16384.0, 1310.0, 0.0), candidate_pid=1234)
    assert dec_hi.verdict == "THROTTLE" and dec_hi.tx_id is not None


def test_coprocessor_driver_integrity_network_and_rollback(tmp_path: Path) -> None:
    guard = IntentGuardCore(_DummyEmbedder(), cfg=GuardConfig(state_file=None))
    drv = tmp_path / "net_filter.sys"
    drv.write_bytes(b"VALID_SIGNED_DRIVER_BINARY_V1")
    good_hash = hashlib.sha256(drv.read_bytes()).hexdigest()

    cp = OSCoprocessor(
        guard,
        mode="enforce",
        blocked_hosts=("malicious.c2.local",),
        blocked_ports=(31337,),
        trusted_driver_hashes={"net_filter.sys": good_hash},
    )

    assert cp.verify_driver_file(drv).trusted is True
    drv.write_bytes(b"TAMPERED_ROOTKIT_PAYLOAD")
    assert cp.verify_driver_file(drv).trusted is False
    assert cp.verify_driver_file(tmp_path / "missing.ko").trusted is False

    assert cp.inspect_network_endpoint("api.trusted.local", 443).verdict == "ALLOW"
    blk = cp.inspect_network_endpoint("malicious.c2.local", 443)
    assert blk.verdict == "BLOCK" and blk.executed is True

    cp.install_network_audit_hook()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(PermissionError, match="restricted by Co-Processor"):
            sock.connect(("127.0.0.1", 31337))
    finally:
        sock.close()

    reverted = cp.rollback_last_transaction()
    assert reverted is not None and reverted.rolled_back is True
    assert cp.inspect_network_endpoint("127.0.0.1", 31337).verdict == "ALLOW"
    assert "Al3x38IntentCoprocessor" in cp.render_service_manifest() or "al3x38_intent_guard" in cp.render_service_manifest()
async def test_coprocessor_self_budget_thermal_and_process_containment() -> None:
    import subprocess

    guard = IntentGuardCore(_DummyEmbedder(), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="observe")

    # 1. Self RSS & thermal safe mode protection
    rss = cp.get_self_rss_mb()
    assert rss >= 0.0
    acts_hot = cp.enforce_self_budget(simulated_temp_c=88.0)
    assert cp._thermal_safe_mode is True
    assert any("thermal_safe_mode_engaged" in a for a in acts_hot)

    acts_cool = cp.enforce_self_budget(simulated_temp_c=60.0)
    assert cp._thermal_safe_mode is False
    assert any("thermal_safe_mode_released" in a for a in acts_cool)

    # 2. Protected critical OS processes must never be throttled
    assert cp.is_protected_process(1, "systemd") is True
    assert cp.is_protected_process(4, "System") is True
    assert cp.is_protected_process(999, "csrss.exe") is True
    dec_sys = cp.contain_process(999, "csrss.exe", reason="test")
    assert dec_sys.verdict == "ALLOW" and dec_sys.executed is False

    # Non-critical runaway process -> THROTTLE with rollbackable tx
    dec_app = cp.contain_process(43210, "leaky_worker.exe", reason="rss=2048MB")
    assert dec_app.verdict == "THROTTLE" and dec_app.tx_id is not None

    # 3. PEP 578 process execution perimeter
    cp.install_process_audit_hook(blocked_executables=("rogue_miner.exe",))
    with pytest.raises(PermissionError, match="blocked by OS Co-Processor"):
        subprocess.Popen(["rogue_miner.exe", "--mine"])

    health = await cp.self_diagnose_and_heal()
    assert health["is_healthy"] is True
    assert "self_rss_mb" in health
async def test_coprocessor_policy_hot_reload_prompt_and_moderator_penalties(tmp_path: Path) -> None:
    from al3x38_intent_guard import PolicyWatcher

    pol_file = tmp_path / "policy.toml"
    watcher = PolicyWatcher(pol_file, create_default=True)
    assert pol_file.is_file()
    assert watcher.current.mode == "observe"

    guard = IntentGuardCore(_DummyEmbedder(), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="observe")
    await cp.apply_policy(watcher.current)
    assert cp.active_system_prompt != ""

    # Hot-reload updated prompt & blacklist from policy.toml
    pol_file.write_text(
        '[general]\nmode = "observe"\n\n[intent]\nsystem_prompt = "Strictly audit local tasks only"\n\n'
        '[whitelist]\nprocesses = ["trusted_editor.exe"]\n\n[blacklist]\nprocesses = ["bad_miner.exe"]\n',
        encoding="utf-8",
    )
    # Bump mtime explicitly to guarantee filesystem nanosecond delta
    st = pol_file.stat()
    import os
    os.utime(pol_file, ns=(st.st_atime_ns + 5_000_000, st.st_mtime_ns + 5_000_000))
    assert watcher.reload_if_changed() is True
    await cp.apply_policy(watcher.current)
    assert cp.active_system_prompt == "Strictly audit local tasks only"

    # Moderator penalty ladder: ALLOW -> THROTTLE -> RECOMMEND_KILL -> whitelist restore
    e1 = cp.penalize_process(55501, "noisy_app.exe", penalty=0.35, reason="high_cpu")
    assert e1.status == "THROTTLE" and e1.trust == 0.50
    e2 = cp.penalize_process(55501, "noisy_app.exe", penalty=0.40, reason="repeated_spike")
    assert e2.status == "RECOMMEND_KILL" and e2.trust < 0.15

    cp.add_to_whitelist("noisy_app.exe", pid=55501)
    assert cp.process_ledger[55501].status == "ALLOW"

    # Whitelisted process is immune to penalties
    e_wl = cp.penalize_process(55502, "trusted_editor.exe", penalty=0.90)
    assert e_wl.status == "ALLOW"

    # Native OS process scan runs cleanly without errors
    scanned = cp.scan_all_processes()
    assert isinstance(scanned, list)

async def test_kernel_process_event_listener_all_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    import socket

    from al3x38_intent_guard import KernelProcessEventListener

    # 1. wait_next_event до start() -> fallback sleep
    lst0 = KernelProcessEventListener()
    assert await lst0.wait_next_event(0.01) is False
    lst0.notify()
    lst0.stop()

    # 2. TimeoutExpired в wait_next_event после start() (с изолированным парой сокетов без шума ядра)
    import socket as _sock
    s_a, s_b = _sock.socketpair()
    loop = asyncio.get_running_loop()
    lst1 = KernelProcessEventListener()
    lst1._sock = s_a
    lst1._active = True
    loop.add_reader(s_a.fileno(), lst1._on_readable)
    assert await lst1.wait_next_event(0.02) is False
    lst1.stop(loop)

    # 3. Ошибка socket.bind (нет CAP_NET_ADMIN) и ошибки в _on_nl_ready / stop
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr(socket, "AF_NETLINK", 16, raising=False)

    def _fail_sock(*a: object, **kw: object) -> object:
        raise PermissionError("Operation not permitted")

    monkeypatch.setattr(socket, "socket", _fail_sock)
    lst_err = KernelProcessEventListener()
    assert lst_err.start(loop) is False and lst_err.netlink_active is False

    class _BrokenRecvSock:
        def bind(self, addr: object) -> None:
            pass

        def send(self, data: bytes) -> int:
            return len(data)

        def setblocking(self, flag: bool) -> None:
            pass

        def fileno(self) -> int:
            return 888

        def recv(self, n: int) -> bytes:
            raise OSError("netlink recv error")

        def close(self) -> None:
            raise OSError("close error")

    monkeypatch.setattr(socket, "socket", lambda *a, **kw: _BrokenRecvSock())
    readers: dict[int, object] = {}
    monkeypatch.setattr(loop, "add_reader", lambda fd, cb: readers.__setitem__(fd, cb))
    monkeypatch.setattr(loop, "remove_reader", lambda fd: (_ for _ in ()).throw(OSError("rm error")))

    lst_brk = KernelProcessEventListener()
    assert lst_brk.start(loop) is True
    cb = readers[888]
    assert callable(cb)
    cb()
    lst_brk.stop(loop)
    assert lst_brk.netlink_active is False
