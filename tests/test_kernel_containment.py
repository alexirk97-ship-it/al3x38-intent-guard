"""Tests for kernel-level containment (Windows Job Objects, Linux cgroups v2) & scheduler priority."""
from __future__ import annotations

import os
import platform
import subprocess
import sys
from pathlib import Path

import pytest

from al3x38_intent_guard import GuardConfig, IntentGuardCore, OSCoprocessor
from al3x38_intent_guard.embedders import DeterministicHashEmbedder


def test_01_live_os_kernel_containment_and_rollback() -> None:
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="enforce")

    # 1. Self scheduler priority elevation (HIGH_PRIORITY_CLASS on Windows / nice+oom on Linux)
    prio_res = cp.elevate_self_scheduler_priority()
    assert prio_res["platform"] in ("windows", "linux", "darwin")
    if platform.system().lower() == "windows":
        assert prio_res["elevated"] is True

    # 2. Protected system processes must NEVER be placed into Job Objects / cgroups
    assert cp.kernel_contain_process(4)["ok"] is False
    assert cp.kernel_contain_process(os.getpid())["ok"] is False

    # 3. Live child process containment + rollback
    victim = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        res = cp.kernel_contain_process(victim.pid, memory_limit_mb=128.0)
        assert res["ok"] is True
        if platform.system().lower() == "windows":
            assert res["backend"] == "win32_job"
            assert victim.pid in cp._active_kernel_jobs
            rb = cp.rollback_last_transaction()
            assert rb is not None and rb.rolled_back is True
            assert victim.pid not in cp._active_kernel_jobs
    finally:
        cp.request_shutdown()
        if victim.poll() is None:
            victim.kill()
            victim.wait(timeout=5.0)

def test_02_simulated_linux_cgroups_v2_and_oom_protection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import al3x38_intent_guard.os_coprocessor as ocp_mod

    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="enforce")

    fake_proc_oom = tmp_path / "oom_score_adj"
    fake_proc_oom.write_text("0\n", encoding="utf-8")
    fake_cg_root = tmp_path / "cgroup"
    fake_cg_root.mkdir()

    orig_path = ocp_mod.Path

    def _mock_path(p):
        sp = str(p)
        if sp == "/proc/self/oom_score_adj":
            return fake_proc_oom
        if sp == "/sys/fs/cgroup":
            return fake_cg_root
        if sp.startswith("/sys/fs/cgroup/"):
            return fake_cg_root / sp[len("/sys/fs/cgroup/"):]
        return orig_path(p)

    monkeypatch.setattr(ocp_mod, "Path", _mock_path)
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(os, "PRIO_PROCESS", 0, raising=False)
    monkeypatch.setattr(os, "setpriority", lambda *a: None, raising=False)

    p_res = cp.elevate_self_scheduler_priority()
    assert p_res["oom_protected"] is True and p_res["elevated"] is True
    assert fake_proc_oom.read_text(encoding="utf-8").strip() == "-1000"

    c_res = cp.kernel_contain_process(55123, memory_limit_mb=256.0)
    assert c_res["ok"] is True and c_res["backend"] == "linux_cgroup_v2"
    cg_dir = fake_cg_root / "al3x38_guard_pid_55123"
    assert (cg_dir / "memory.max").read_text(encoding="utf-8").strip() == str(256 * 1048576)
    assert (cg_dir / "cgroup.procs").read_text(encoding="utf-8").strip() == "55123"
def test_03_kernel_containment_edge_cases_and_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes
    import types
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="enforce")

    # 1. Unsupported OS branch
    monkeypatch.setattr(platform, "system", lambda: "FreeBSD")
    assert cp.kernel_contain_process(12345)["backend"] == "unsupported"
    assert cp.release_kernel_containment(12345) is False

    # 2. Linux fallback to nice when /sys/fs/cgroup is unavailable
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(os, "PRIO_PROCESS", 0, raising=False)
    monkeypatch.setattr(os, "setpriority", lambda *a: None, raising=False)
    res_lin = cp.kernel_contain_process(54321)
    assert res_lin["backend"] == "posix_nice_fallback"

    # 3. Windows Job Object error branches (create_job_failed / open_process_failed)
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    class _FailJobK32:
        CreateJobObjectW = types.SimpleNamespace(argtypes=None, restype=None)
        OpenProcess = types.SimpleNamespace(argtypes=None, restype=None)
        SetInformationJobObject = types.SimpleNamespace(argtypes=None, restype=None)
        AssignProcessToJobObject = types.SimpleNamespace(argtypes=None, restype=None)
        CloseHandle = types.SimpleNamespace(argtypes=None)
        def __init__(self, fail_job=True):
            self.CreateJobObjectW = lambda *a: 0 if fail_job else 99
            self.OpenProcess = lambda *a: 0
            self.CloseHandle = lambda *a: 1

    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **kw: _FailJobK32(True), raising=False)
    assert cp.kernel_contain_process(22222)["reason"] == "create_job_failed"

    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **kw: _FailJobK32(False), raising=False)
    assert cp.kernel_contain_process(22222)["reason"] == "open_process_failed"
def test_04_coprocessor_budget_thermal_and_ledger_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="enforce")

    # Thermal safe mode engage & release
    act_hot = cp.enforce_self_budget(simulated_temp_c=90.0)
    assert any("thermal_safe_mode_engaged" in a for a in act_hot) and cp._thermal_safe_mode is True
    act_cool = cp.enforce_self_budget(simulated_temp_c=60.0)
    assert "thermal_safe_mode_released" in act_cool and cp._thermal_safe_mode is False

    # Self RAM trim branch
    monkeypatch.setattr(cp, "get_self_rss_mb", lambda: 2048.0)
    act_ram = cp.enforce_self_budget()
    assert any("self_ram_trimmed" in a for a in act_ram)

    # Whitelist / blacklist removal branches
    cp.add_to_whitelist("safe_tool.exe")
    assert cp.remove_from_whitelist("safe_tool.exe") is True
    assert cp.remove_from_whitelist("safe_tool.exe") is False
    cp.add_to_blacklist("bad_tool.exe", pid=44444)
    assert cp.remove_from_blacklist("bad_tool.exe", pid=44444) is True
    assert cp.remove_from_blacklist("bad_tool.exe") is False
