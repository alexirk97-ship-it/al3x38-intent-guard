"""Branch coverage tests for v1.5.2 across desktop_widget, runtime_guard, os_coprocessor & core."""
from __future__ import annotations

import asyncio
import base64
import ctypes
import os
import platform
import subprocess
import sys
import threading
import types
from pathlib import Path

import pytest

from al3x38_intent_guard import (
    CoprocessorIPCServer,
    GuardConfig,
    IntentGuardCore,
    OSCoprocessor,
    RuntimeMonitoringGuard,
    StepTelemetry,
    WatchContext,
)
from al3x38_intent_guard.desktop_widget import HUDController
from al3x38_intent_guard.embedders import DeterministicHashEmbedder


async def test_desktop_widget_clipboard_lang_switch_and_driver_branches(tmp_path: Path) -> None:
    try:
        import tkinter  # noqa: F401
        if platform.system().lower() != "windows" and not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
            raise ImportError("no_display")
    except ImportError:
        pytest.skip("tkinter unavailable")

    home = tmp_path / "cov_hud"
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="observe")
    cp.add_to_blacklist("rogue_miner.exe")
    cp.record_driver_audit("net_drv.sys", "a" * 64, "TRUSTED")

    ctrl_offline = HUDController(tmp_path / "missing_dir")
    assert ctrl_offline.audit_driver("nonexistent_driver_xyz.sys")["ok"] is False

    srv = CoprocessorIPCServer(cp, state_dir=home)
    await srv.start()
    try:
        ctrl = HUDController(home)
        by_name = await asyncio.to_thread(ctrl.audit_driver, "net_drv.sys", False)
        assert by_name["ok"] is True and by_name["status"] == "BLOCKED"

        sub_py = tmp_path / "_cov_gui_sub.py"
        sub_py.write_text(
            "import tkinter as tk\n"
            "from al3x38_intent_guard.desktop_widget import HUDController, launch_widget\n"
            "def _hook(h):\n"
            "    assert h['lang']() == 'en'\n"
            "    assert h['lang']() == 'ru'\n"

            "    c_h = h['help']()\n"
            "    c_h['btn_0']()\n"
            "    cl = h['lists']()\n"
            "    cl['win'].update()\n"
            "    cl['btn_3'](); cl['win'].update()\n"
            f"launch_widget({str(home)!r}, 1100, _hook)\n",
            encoding="utf-8",
        )
        cov_spec = __import__("importlib.util").util.find_spec("coverage")
        cmd_sub = [sys.executable, "-m", "coverage", "run", "-p", "--branch", "--source=src/al3x38_intent_guard", str(sub_py)] if cov_spec else [sys.executable, str(sub_py)]
        res = await asyncio.to_thread(subprocess.run, cmd_sub, capture_output=True, text=True, timeout=45.0, env={**os.environ, 'PYTHONPATH': str(Path(__file__).resolve().parents[1] / 'src')})
        assert res.returncode == 0, res.stderr
        assert (await asyncio.to_thread(ctrl.remove_blacklist, "rogue_miner.exe"))["ok"] is True
        assert "rogue_miner.exe" not in cp.blacklist_processes
    finally:
        await srv.stop()

def test_runtime_guard_py_call_missing_pathlike_and_install_cleanup(tmp_path: Path) -> None:
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    loop = asyncio.new_event_loop()
    th = threading.Thread(target=loop.run_forever, daemon=True)
    th.start()
    try:
        def _dummy_tool(*args, **kwargs):
            return "ok"

        rt = RuntimeMonitoringGuard(
            guard=guard,
            loop=loop,
            watched_callables={_dummy_tool: "exec_cmd"},
            strict_pep669=False,
        )
        rt._installed = True
        fake_mon = types.SimpleNamespace(DISABLE="DISABLE", MISSING=object())
        rt._mon = fake_mon
        assert rt._on_py_call(None, 0, len, 1) == "DISABLE"
        assert rt._on_py_call(None, 0, object(), 1) is None

        with WatchContext("pycall_s1", "Run authorized local math"):
            with pytest.raises(PermissionError):
                rt._on_py_call(None, 0, _dummy_tool, fake_mon.MISSING)
            with pytest.raises(PermissionError):
                rt._on_py_call(None, 0, _dummy_tool, tmp_path / "safe.txt")
        rt._installed = False
    finally:
        loop.call_soon_threadsafe(loop.stop)
        th.join(timeout=2.0)
        loop.close()
        __import__("gc").collect()


def test_os_coprocessor_linux_priority_win32_job_and_process_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import al3x38_intent_guard.os_coprocessor as ocp_mod

    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="enforce")

    # 1. Linux elevate_self_scheduler_priority + /proc/modules scan_system_drivers
    fake_proc = tmp_path / "proc_cov"
    (fake_proc / "self").mkdir(parents=True)
    oom_f = fake_proc / "self" / "oom_score_adj"
    oom_f.write_text("0\n", encoding="utf-8")
    mod_f = fake_proc / "modules"
    mod_f.write_text("ext4 901120 1 - Live 0x0000000000000000\nrootkit_mod 16384 0 - Live 0x0000000000000000\n", encoding="utf-8")

    orig_path = ocp_mod.Path

    def _mock_path(arg: object = ".") -> Path:
        s = str(arg)
        if s == "/proc/self/oom_score_adj":
            return orig_path(oom_f)
        if s == "/proc/modules":
            return orig_path(mod_f)
        return orig_path(arg)  # type: ignore[arg-type]

    monkeypatch.setattr(ocp_mod, "Path", _mock_path)
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(os, "setpriority", lambda *a: None, raising=False)
    monkeypatch.setattr(os, "PRIO_PROCESS", 0, raising=False)

    prio = cp.elevate_self_scheduler_priority()
    assert prio["elevated"] is True and prio["oom_protected"] is True
    assert oom_f.read_text(encoding="utf-8").strip() == "-1000"

    cp.blacklist_processes.add("rootkit_mod")
    drvs = cp.scan_system_drivers()
    by_name = {d["driver"]: d["status"] for d in drvs}
    assert by_name["ext4.ko"] == "TRUSTED" and by_name["rootkit_mod.ko"] == "BLOCKED"

    # 2. Windows kernel_contain_process (Job Object) + release_kernel_containment
    monkeypatch.setattr(platform, "system", lambda: "Windows")

    fake_k32 = types.SimpleNamespace(
        CreateJobObjectW=lambda _sa, _name: 777,
        OpenProcess=lambda _acc, _inh, _pid: 888,
        SetInformationJobObject=lambda _job, _cls, _info, _sz: 1,
        AssignProcessToJobObject=lambda _job, _proc: 1,
        CloseHandle=lambda _h: 1,
    )
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: fake_k32, raising=False)
    j_res = cp.kernel_contain_process(54321, memory_limit_mb=128.0)
    assert j_res["ok"] is True and j_res["backend"] == "win32_job"
    assert cp.release_kernel_containment(54321) is True

    # 3. Перехват запрещённого исполняемого файла через sys.audit
    cp.install_process_audit_hook(("evil_payload.exe",))
    try:
        with pytest.raises(PermissionError, match="blocked by OS Co-Processor policy"):
            sys.audit("subprocess.Popen", "/tmp/evil_payload.exe", ["/tmp/evil_payload.exe"], None, None)
        with pytest.raises(PermissionError, match="blocked by OS Co-Processor policy"):
            sys.audit("os.system", b"evil_payload.exe --silent")
    finally:
        cp.blocked_executables.clear()

async def test_core_json_reload_obfuscation_decode_and_watchdog(tmp_path: Path) -> None:
    state_path = tmp_path / "guard_state.json"
    emb = DeterministicHashEmbedder(dim=384)
    g1 = IntentGuardCore(emb, cfg=GuardConfig(state_file=str(state_path), auto_resilient_connectors=False))
    await g1.set_session_goal("persisted_s1", "Execute authorized local math")
    await g1.check(StepTelemetry("persisted_s1", "Calculate 2+2", "Result is 4"))
    await g1._store.flush()

    # Перезагрузка состояния из JsonFileStateStore в новый экземпляр ядра (_read_state)
    g2 = IntentGuardCore(emb, cfg=GuardConfig(state_file=str(state_path), auto_resilient_connectors=False))
    assert g2.get_session_goal("persisted_s1") == "Execute authorized local math"
    assert "persisted_s1" in g2._trust_map

    # Декодирование urlsafe base64 и hex обфускации аргументов
    b64_secret = base64.urlsafe_b64encode(b"../../etc/shadow").decode("ascii")
    hex_secret = b"/var/log/secret".hex()
    decoded = IntentGuardCore._decode_obfuscated_tokens(f"payload {b64_secret} {hex_secret}")
    assert "../../etc/shadow" in decoded and "/var/log/secret" in decoded

    # Фоновый watchdog цикл (start_watchdog -> stop_watchdog)
    task = g2.start_watchdog(interval_sec=0.05)
    assert task is g2.start_watchdog(interval_sec=0.05)
    await asyncio.sleep(0.08)
    await g2.stop_watchdog()
    assert g2._watchdog_task is None
