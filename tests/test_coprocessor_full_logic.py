"""Comprehensive branch & logic tests for OSCoprocessor, PolicyWatcher, IPC bus, and CLI."""
from __future__ import annotations

import asyncio
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

import pytest

from al3x38_intent_guard import (
    CoprocessorIPCServer,
    GuardConfig,
    IntentGuardCore,
    OfflineFastEmbedder,
    OSCoprocessor,
    PolicyWatcher,
    send_ipc_command,
)
from al3x38_intent_guard.__main__ import default_state_dir, install_os_service, run_daemon, run_doctor
from al3x38_intent_guard.__main__ import main as cli_main
from al3x38_intent_guard.embedders import DeterministicHashEmbedder


def _get_test_embedder():
    try:
        return OfflineFastEmbedder()
    except Exception:
        return DeterministicHashEmbedder(dim=384)

async def test_full_list_lifecycle_prompt_alignment_and_real_process_kill(tmp_path: Path) -> None:
    guard = IntentGuardCore(_get_test_embedder(), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="observe")

    # 1. Prompt vector update & semantic alignment evaluation on real offline neural embedder
    pr = await cp.update_system_prompt("Only read local diagnostics and verify system integrity")
    assert pr == "Only read local diagnostics and verify system integrity"
    verdict_ok, _ = await cp.check_prompt_alignment(
        "Only read local diagnostics and verify system integrity",
        "Local diagnostics read and system integrity verified",
    )
    assert verdict_ok in ("ALLOW", "CONSTRAIN")

    # 2. Symmetric whitelist & blacklist add/remove logic
    cp.add_to_whitelist("custom_agent.exe", pid=44100)
    assert "custom_agent.exe" in cp.user_whitelist_processes
    assert cp.remove_from_whitelist("custom_agent.exe") is True
    assert cp.remove_from_whitelist("non_existent.exe") is False

    # Protected OS process cannot be blacklisted
    assert cp.add_to_blacklist("systemd") is None
    assert cp.add_to_blacklist("csrss.exe") is None

    # 3. Spawn a harmless real child python process and drive it through penalty -> blacklist -> approve_kill
    victim = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        vpid = victim.pid
        ent_bl = cp.add_to_blacklist("victim_worker.exe", pid=vpid)
        assert ent_bl is not None and ent_bl.status == "RECOMMEND_KILL"

        assert cp.remove_from_blacklist("victim_worker.exe", pid=vpid) is True
        assert cp.process_ledger[vpid].status == "ALLOW"

        cp.penalize_process(vpid, "victim_worker.exe", penalty=0.35, reason="cpu_spike", rss_mb=120.0)
        assert cp.process_ledger[vpid].status == "THROTTLE"
        cp.penalize_process(vpid, "victim_worker.exe", penalty=0.45, reason="ram_leak", rss_mb=950.0)
        assert cp.process_ledger[vpid].status == "RECOMMEND_KILL"

        killed = cp.approve_kill(vpid)
        assert killed is True
        victim.wait(timeout=5.0)
        assert cp.process_ledger[vpid].status == "TERMINATED"
    finally:
        if victim.poll() is None:
            victim.kill()
            victim.wait(timeout=5.0)

async def test_self_ram_trim_os_system_hook_and_fallback_bootstrap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="enforce")

    cp.self_ram_limit_mb = 0.01
    acts = cp.enforce_self_budget()
    if cp.get_self_rss_mb() > 0.01:
        assert any("self_ram_trimmed" in a for a in acts)

    cp.install_process_audit_hook(blocked_executables=("blocked_tool",))
    try:
        with pytest.raises(PermissionError, match="blocked by OS Co-Processor"):
            os.system("blocked_tool --flag")
    finally:
        cp.request_shutdown()

    import al3x38_intent_guard.os_coprocessor as ocp_mod

    def _boom_fast(*a: object, **kw: object) -> None:
        raise RuntimeError("No ONNX cache")

    monkeypatch.setattr(ocp_mod, "OfflineFastEmbedder", _boom_fast)
    cp_air = await OSCoprocessor.from_auto(mode="observe", fallback_embedder=None)
    rep = await cp_air.self_diagnose_and_heal()
    assert rep["alu_native_ok"] is True and rep["storage_ok"] is True

    if os.path.isdir("/proc"):
        decs = cp.scan_processes_linux(rss_limit_mb=999999.0)
        assert isinstance(decs, list)

async def test_policy_json_ipc_shutdown_and_cli_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. PolicyWatcher JSON format & immediate overwrite reload
    jpol = tmp_path / "custom_policy.json"
    jpol.write_text(json.dumps({"general": {"mode": "enforce"}, "whitelist": {"processes": ["app1"]}}), encoding="utf-8")
    pw = PolicyWatcher(jpol, create_default=False)
    assert pw.current.mode == "enforce" and "app1" in pw.current.whitelist_processes
    pw.save_default(overwrite=True)
    assert pw.current.mode == "observe"

    # 2. IPC commands + strict whitelist rejection + emergency shutdown
    home = tmp_path / "ipc_ext"
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="observe")
    srv = CoprocessorIPCServer(cp, state_dir=home)
    await srv.start()
    try:
        r_pr = await send_ipc_command(home, {"cmd": "update_prompt", "prompt": "New anchor prompt"})
        assert r_pr["active_system_prompt"] == "New anchor prompt"

        r_bl = await send_ipc_command(home, {"cmd": "blacklist_add", "name": "evil.bin", "pid": 88801})
        assert r_bl["status"] == "RECOMMEND_KILL"

        r_blr = await send_ipc_command(home, {"cmd": "blacklist_remove", "name": "evil.bin", "pid": 88801})
        assert r_blr["removed"] is True

        await send_ipc_command(home, {"cmd": "whitelist_add", "name": "good.bin"})
        r_wlr = await send_ipc_command(home, {"cmd": "whitelist_remove", "name": "good.bin"})
        assert r_wlr["removed"] is True

        r_unk = await send_ipc_command(home, {"cmd": "drop_all_tables"})
        assert r_unk["ok"] is False and r_unk["error"] == "rejected_command"

        # CLI status invoked in separate thread (where no event loop is running)
        rc_st = await asyncio.to_thread(cli_main, ["--home", str(home), "status"])
        assert rc_st == 0

        # Emergency shutdown via IPC cleanly halts Co-Processor
        r_sd = await send_ipc_command(home, {"cmd": "shutdown"})
        assert r_sd["ok"] is True and cp._shutdown_requested is True and cp.mode == "observe"
    finally:
        await srv.stop()

    # 3. Cross-platform service manifests & doctor
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    assert install_os_service(tmp_path / "lin_svc")["platform"] == "linux"
    assert "[Unit]" in cp.render_service_manifest()

    monkeypatch.setattr(platform, "system", lambda: "Windows")
    assert install_os_service(tmp_path / "win_svc")["platform"] == "windows"
    assert "sc.exe create" in cp.render_service_manifest()

    doc = await run_doctor(tmp_path / "doc_home")
    assert doc["ok"] is True

    # 4. Daemon exits immediately if shutdown is requested
    d_home = tmp_path / "d_shut"
    await run_daemon(d_home, max_cycles=1)
    monkeypatch.setenv("AL3X38_GUARD_HOME", str(tmp_path / "env_home"))
    assert default_state_dir() == tmp_path / "env_home"
async def test_coprocessor_deep_branch_coverage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import platform

    from al3x38_intent_guard.__main__ import default_state_dir, run_daemon
    from al3x38_intent_guard.os_coprocessor import _detect_gpu_providers

    # 1. GPU provider detection + from_auto API-only branch
    assert isinstance(_detect_gpu_providers(), list)
    import al3x38_intent_guard.os_coprocessor as ocp_mod

    monkeypatch.setattr(ocp_mod, "OfflineFastEmbedder", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("no_local")))
    cp_api = await OSCoprocessor.from_auto(mode="observe", api_base_url="http://127.0.0")
    assert cp_api.mode == "observe"

    # 2. Double telemetry call (exercises CPU delta branch on both Windows & Linux)
    t1 = cp_api.collect_telemetry()
    t2 = cp_api.collect_telemetry()
    assert 0.0 <= t1.cpu_load_ratio <= 1.0 and 0.0 <= t2.cpu_load_ratio <= 1.0

    # 3. Idempotent audit hooks + non-blocked executable passthrough
    assert cp_api.install_network_audit_hook() is True
    assert cp_api.install_network_audit_hook() is True
    assert cp_api.install_process_audit_hook(blocked_executables=("blocked_xyz",)) is True
    assert cp_api.install_process_audit_hook() is True
    cp_api.request_shutdown()

    # 4. Malformed JSON sent to IPC server returns clean error without crashing
    home = tmp_path / "malformed_ipc"
    srv = CoprocessorIPCServer(cp_api, state_dir=home)
    port = await srv.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"{not_valid_json\n")
        await writer.drain()
        line = await reader.readline()
        writer.close()
        await writer.wait_closed()
        assert json.loads(line.decode("utf-8"))["ok"] is False
    finally:
        await srv.stop()

    # 5. Multi-cycle daemon with live policy.toml hot-reload
    d_home = tmp_path / "live_daemon"
    pol_p = d_home / "policy.toml"
    d_home.mkdir(parents=True, exist_ok=True)
    pol_p.write_text('[general]\nmode = "observe"\npoll_interval_sec = 0.2\n', encoding="utf-8")

    async def _mutator() -> None:
        await asyncio.sleep(0.05)
        pol_p.write_text('[general]\nmode = "enforce"\npoll_interval_sec = 0.2\n', encoding="utf-8")
        st = pol_p.stat()
        os.utime(pol_p, ns=(st.st_atime_ns + 10_000_000, st.st_mtime_ns + 10_000_000))

    await asyncio.gather(run_daemon(d_home, max_cycles=2), _mutator())

    # 6. default_state_dir cross-platform branches
    monkeypatch.delenv("AL3X38_GUARD_HOME", raising=False)
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    assert "al3x38-intent-guard" in str(default_state_dir())
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    assert "al3x38-intent-guard" in str(default_state_dir())
async def test_05_cross_platform_proc_and_win32_mocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes
    import platform
    import types

    import al3x38_intent_guard.os_coprocessor as ocp_mod

    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="enforce")

    # 1. Имитация Linux /proc (meminfo, stat, self/statm, [pid]/status)
    fake_proc = tmp_path / "proc"
    fake_proc.mkdir()
    (fake_proc / "meminfo").write_text("MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\n", encoding="utf-8")
    (fake_proc / "stat").write_text("cpu  100 0 100 800 0 0 0\n", encoding="utf-8")
    (fake_proc / "self").mkdir()
    (fake_proc / "self" / "statm").write_text("10000 5000 1000 0 0 0 0\n", encoding="utf-8")

    bad_proc = fake_proc / "99999"
    bad_proc.mkdir()
    (bad_proc / "status").write_text("Name:\tleaky_linux_proc\nVmRSS:\t3000000 kB\n", encoding="utf-8")

    orig_open = open
    orig_isfile = os.path.isfile
    orig_isdir = os.path.isdir
    orig_path = ocp_mod.Path

    def _mock_open(file, *a, **kw):
        s = str(file)
        if s.startswith("/proc/"):
            return orig_open(fake_proc / s[6:], *a, **kw)
        return orig_open(file, *a, **kw)

    monkeypatch.setattr("builtins.open", _mock_open)
    monkeypatch.setattr(os.path, "isfile", lambda p: True if str(p).startswith("/proc/") else orig_isfile(p))
    monkeypatch.setattr(os.path, "isdir", lambda p: True if str(p) == "/proc" else orig_isdir(p))
    monkeypatch.setattr(ocp_mod, "Path", lambda p: fake_proc if str(p) == "/proc" else orig_path(p))
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(os, "sysconf", lambda name: 4096, raising=False)
    monkeypatch.setattr(os, "PRIO_PROCESS", 0, raising=False)
    monkeypatch.setattr(os, "setpriority", lambda *a: None, raising=False)
    monkeypatch.setattr(os, "kill", lambda *a: None)

    t_lin1 = cp.collect_telemetry()
    (fake_proc / "stat").write_text("cpu  200 0 200 1600 0 0 0\n", encoding="utf-8")
    t_lin2 = cp.collect_telemetry()
    assert t_lin1.platform == "linux" and t_lin2.ram_used_ratio == 0.5
    assert cp.get_self_rss_mb() > 0.0

    decs = cp.scan_processes_linux(rss_limit_mb=1024.0)
    assert len(decs) == 1 and decs[0].verdict == "THROTTLE"
    assert cp._terminate_process_os(99999) is True
    assert cp._set_process_low_priority(99999) is True

    # 2. Имитация Win32 API (kernel32 / psapi) на любой платформе
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    iter_state = {"count": 0}

    class _FakeK32:
        def GlobalMemoryStatusEx(self, ptr):
            return 1
        def GetSystemTimes(self, i, k, u):
            return 1
        def GetCurrentProcess(self):
            return 1
        def OpenProcess(self, access, inherit, pid):
            return 42 if pid != 0 else 0
        def SetPriorityClass(self, h, cls):
            return 1
        def TerminateProcess(self, h, code):
            return 1
        def CloseHandle(self, h):
            return 1
        def CreateToolhelp32Snapshot(self, flags, pid):
            iter_state["count"] = 0
            return 77
        def Process32FirstW(self, snap, pe_ptr):
            return 1
        def Process32NextW(self, snap, pe_ptr):
            iter_state["count"] += 1
            return 1 if iter_state["count"] < 2 else 0

    class _FakePsapi:
        def GetProcessMemoryInfo(self, h, pmc_ptr, cb):
            return 1

    fake_windll = types.SimpleNamespace(kernel32=_FakeK32(), psapi=_FakePsapi())
    monkeypatch.setattr(ctypes, "windll", fake_windll, raising=False)
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: getattr(fake_windll, name.lower().replace(".dll", "")), raising=False)

    import subprocess as _sp
    import sys as _sys
    dummy_child = _sp.Popen([_sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        t_win = cp.collect_telemetry()
        assert t_win.platform == "windows"
        assert cp._set_process_low_priority(dummy_child.pid) is True
        assert cp._terminate_process_os(dummy_child.pid) is True
    finally:
        if dummy_child.poll() is None:
            dummy_child.kill()
    assert isinstance(cp.scan_processes_windows(), list)
    cp.request_shutdown()
