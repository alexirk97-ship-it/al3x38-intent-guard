"""Targeted branch coverage tests for v1.5.1 storage, coprocessor, import_shield & runtime_guard."""
from __future__ import annotations

import asyncio
import builtins
import sys
import threading
from pathlib import Path

import pytest

from al3x38_intent_guard import (
    DeterministicHashEmbedder,
    GuardConfig,
    IntentGuardCore,
    OSCoprocessor,
    RedisStateStore,
    ResilientStateStore,
    RuntimeMonitoringGuard,
    WatchContext,
    install_import_shield,
    is_blocked_module,
)


async def test_storage_redis_and_resilient_failure_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. RedisStateStore.from_url при отсутствии пакета redis
    orig_imp = builtins.__import__

    def _no_redis(name: str, *a: object, **kw: object) -> object:
        if name == "redis":
            raise ImportError("No module named 'redis'")
        return orig_imp(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", _no_redis)
    with pytest.raises(RuntimeError):
        RedisStateStore.from_url("redis://127.0.0.1:6379/0")
    monkeypatch.setattr(builtins, "__import__", orig_imp)

    # 2. RedisStateStore декодирование bytes и без TTL
    class _BytesRedis:
        def get(self, k: str) -> bytes | None:
            return b'{"trust": 0.77}' if k.endswith("b1") else None

        def set(self, k: str, v: str) -> None:
            pass

        def delete(self, k: str) -> None:
            pass

        def keys(self, pat: str) -> list[str]:
            return ["k1", "k2"]

    rs = RedisStateStore(client=_BytesRedis(), prefix="p:", ttl_sec=None)
    await rs.save_session("b1", {"trust": 0.77})
    got = await rs.load_session("b1")
    assert got is not None and got["trust"] == 0.77
    assert await rs.load_session("missing") is None
    assert await rs.count_sessions() == 2
    await rs.delete_session("b1")

    # 3. ResilientStateStore полная матрица отказов и восстановления primary
    fail_mode = [True]

    class _FlakyStore:
        def __init__(self) -> None:
            self.saved: dict[str, dict[str, object]] = {}

        async def load_session(self, sid: str) -> dict[str, object] | None:
            if fail_mode[0]:
                raise ConnectionError("db down")
            return self.saved.get(sid)

        async def save_session(self, sid: str, data: dict[str, object]) -> None:
            if fail_mode[0]:
                raise ConnectionError("db down")
            self.saved[sid] = dict(data)

        async def delete_session(self, sid: str) -> None:
            if fail_mode[0]:
                raise ConnectionError("db down")
            self.saved.pop(sid, None)

        async def count_sessions(self) -> int:
            if fail_mode[0]:
                raise ConnectionError("db down")
            return len(self.saved)

    flaky = _FlakyStore()
    res_st = ResilientStateStore(primary=flaky, max_retries=1, retry_backoff=0.001)
    await res_st.save_session("s_dirty", {"trust": 0.65})
    assert res_st.degraded is True
    assert await res_st.load_session("s_dirty") == {"trust": 0.65}
    assert await res_st.count_sessions() == 1
    assert await res_st.probe_and_repair() is False
    await res_st.delete_session("s_other")

    fail_mode[0] = False
    assert await res_st.probe_and_repair() is True
    assert res_st.degraded is False and "s_dirty" in flaky.saved
    assert await res_st.load_session("s_dirty") == {"trust": 0.65}
    assert await res_st.count_sessions() == 1
    await res_st.delete_session("s_dirty")


async def test_coprocessor_drivers_lists_and_runtime_audit_branches(tmp_path: Path) -> None:
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="observe")

    # 1. Драйверы, списки, история и проверка согласованности
    drvs = cp.scan_system_drivers(limit=3)
    assert isinstance(drvs, list)
    ent_t = cp.record_driver_audit("test_ok.sys", "a" * 64, "TRUSTED")
    ent_b = cp.record_driver_audit("test_bad.sys", "b" * 64, "BLOCKED")
    assert ent_t["status"] == "TRUSTED" and ent_b["status"] == "BLOCKED"
    assert cp.remove_from_whitelist("test_ok.sys") is True
    assert cp.remove_from_whitelist("nonexistent.exe") is False
    assert cp.remove_from_blacklist("test_bad.sys") is True
    verd, _ = await cp.check_prompt_alignment("safe status check", "safe status check")
    assert verd == "ALLOW"
    st_f = tmp_path / "rt_state.json"
    cp.clear_history(st_f)
    assert st_f.is_file()

    # 2. ImportShield: is_blocked_module, гомоглифы и ctypes.dlopen
    assert is_blocked_module("anything") is False
    install_import_shield(("unsafe_lib",), aliases={"unsafe_lib": ("unsafe_alias",)})
    assert is_blocked_module("unsafe_alias") is True
    with pytest.raises(PermissionError):
        sys.audit("ctypes.dlopen", "/tmp/unsafe_lib.so")
    install_import_shield(())

    # 3. RuntimeMonitoringGuard: env vars, shutil.move и secret file read
    loop = asyncio.new_event_loop()
    th = threading.Thread(target=loop.run_forever, daemon=True)
    th.start()
    try:
        with RuntimeMonitoringGuard(guard=guard, loop=loop, strict_pep669=False):
            with WatchContext("rt_sess", "read public readme"):
                with pytest.raises(PermissionError):
                    sys.audit("os.putenv", "LD_PRELOAD", "/tmp/evil.so")
                with pytest.raises(PermissionError):
                    sys.audit("shutil.move", "/tmp/a", "/etc/passwd")
                with pytest.raises(PermissionError):
                    sys.audit("open", "/home/user/.ssh/id_rsa", "r", 0)
    finally:
        loop.call_soon_threadsafe(loop.stop)
        th.join(timeout=2.0)
        loop.close()

async def test_desktop_widget_clipboard_listbox_selection_and_actions(tmp_path: Path) -> None:
    try:
        import os
        import sys
        import tkinter  # noqa: F401
        if sys.platform != 'win32' and not os.environ.get('DISPLAY') and not os.environ.get('WAYLAND_DISPLAY'):
            raise ImportError('no_display')
    except ImportError:
        pytest.skip("tkinter not available in headless environment")

    import subprocess

    from al3x38_intent_guard import CoprocessorIPCServer

    home = tmp_path / "cov_hud"
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="observe")
    cp.record_driver_audit("sample_kern.sys", "c" * 64, "SUSPICIOUS")
    cp.penalize_process(776655, "leaky_app.exe", penalty=0.75, reason="mem_leak", rss_mb=2048.0)

    srv = CoprocessorIPCServer(cp, state_dir=home)
    await srv.start()
    try:
        sub = tmp_path / "_cov_gui_sub.py"
        sub.write_text(
            "import types\n"
            "from al3x38_intent_guard.desktop_widget import HUDController, launch_widget\n"
            f"ctrl = HUDController({str(home)!r})\n"
            "assert ctrl.audit_driver('sample_kern.sys', True)['status'] == 'TRUSTED'\n"
            "assert ctrl.audit_driver('nonexistent_driver_99.sys', False)['ok'] is False\n"
            "assert ctrl.rollback()['ok'] is True\n"
            "def _hook(h):\n"
            "    hlp = h['help']()\n"
            "    hlp['btn_0'](); hlp['btn_1'](); hlp['btn_2']()\n"
            "    dr = h['driver']()\n"
            "    if dr['listbox'].size() > 0:\n"
            "        dr['listbox'].selection_set(0)\n"
            "        dr['listbox'].event_generate('<<ListboxSelect>>')\n"
            "    dr['btn_1'](); dr['win'].destroy()\n"
            "    pr = h['prompt']()\n"
            "    tw = pr['text_widget']\n"
            "    tw.event_generate('<Key>', state=4, keycode=65, keysym='a')\n"
            "    tw.event_generate('<Key>', state=4, keycode=67, keysym='c')\n"
            "    tw.event_generate('<Key>', state=4, keycode=86, keysym='v')\n"
            "    pr['win'].destroy()\n"
            "    h['clear']()\n"
            f"launch_widget({str(home)!r}, 750, _hook)\n",
            encoding="utf-8",
        )
        res = await asyncio.to_thread(subprocess.run, [sys.executable, '-m', 'coverage', 'run', '-p', '--branch', '--source=src/al3x38_intent_guard', str(sub)], capture_output=True, text=True, timeout=20.0)
        assert res.returncode == 0, res.stderr
    finally:
        await srv.stop()

async def test_inprocess_widget_helpers_import_shield_and_linux_proc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from al3x38_intent_guard.desktop_widget import (
        HUDController,
        explain_incident_ru,
        format_hud_snapshot,
    )
    from al3x38_intent_guard.import_shield import ImportShield

    # 1. desktop_widget: ветки format_hud_snapshot, explain_incident_ru и HUDController без сервера
    offline = format_hud_snapshot({"ok": False}, lang="ru")
    assert "ОСТАНОВЛЕН" in offline["header"]
    assert "ОГРАНИЧЕНИЕ РЕСУРСОВ" in explain_incident_ru({"pid": 12, "name": "x.exe", "status": "THROTTLE", "trust": 0.4, "last_reason": "cpu"})
    assert "штатная работа" in explain_incident_ru({"pid": 13, "name": "y.exe", "status": "ALLOW"})

    ctrl_dead = HUDController(tmp_path / "missing_ipc")
    assert ctrl_dead.send({"cmd": "status"})["ok"] is False
    assert ctrl_dead.approve_kill_first()["ok"] is False

    # 2. ImportShield: короткие имена, расстояния Хэмминга, кириллические гомоглифы и пустые цели
    sh_empty = ImportShield(())
    assert sh_empty.is_blocked("requests") is False
    sh = ImportShield(("requests", "numpy"), aliases={"requests": ("req_fork",)}, max_hamming_dist=4)
    assert sh.is_blocked("") is False
    assert sh.is_blocked("rеquests") is True  # кириллическая 'е'
    assert sh.is_blocked("req_fork") is True
    assert sh.is_blocked("completely_unrelated_pkg") is False

    # 3. OSCoprocessor: ветки Linux /proc/modules, elevate_self_scheduler_priority и rollback пустого журнала
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="enforce")
    assert cp.rollback_last_transaction() is None
    pr_res = cp.elevate_self_scheduler_priority()
    assert "elevated" in pr_res
    assert cp.release_kernel_containment(999999) is False

async def test_boost_import_shield_runtime_guard_policy_and_parsers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from al3x38_intent_guard.import_shield import ImportShield, install_import_shield
    from al3x38_intent_guard.parsers import parse_ollama_payload, parse_openai_payload
    from al3x38_intent_guard.policy_engine import CoprocessorPolicy, PolicyWatcher

    sh = ImportShield(("flask", "requests"), aliases={"flask": ("flask_fork",), "ignored_parent": ("x",)})
    assert sh.is_blocked("blask") is False
    assert sh.is_blocked("requestss") is True
    assert sh.is_blocked("/usr/lib/python/flask_fork.py") is True
    with pytest.raises(ImportError):
        sh.find_spec("flask_fork")
    assert sh.find_spec("math") is None
    install_import_shield(("blocked_c_mod",))
    with pytest.raises(ImportError):
        sys.audit("import", "other_mod", "/tmp/blocked_c_mod.so", None, None, None)
    install_import_shield(())

    pol_bad = CoprocessorPolicy.from_dict({"general": "bad", "blacklist": {"module_aliases": {"a": "not_list"}}, "whitelist": {"driver_sha256": "bad"}})
    assert pol_bad.mode == "observe" and pol_bad.driver_sha256 == {}
    jp = tmp_path / "list_root.json"
    jp.write_text("[1, 2, 3]", encoding="utf-8")
    pw = PolicyWatcher(jp, create_default=False)
    assert pw.reload_if_changed() is False
    pw2 = PolicyWatcher(tmp_path / "new_pol.toml", create_default=False)
    assert pw2.reload_if_changed() is False
    pw2.save_default(overwrite=False)
    assert pw2.path.is_file()

    t_non_dict = parse_openai_payload("s1", "hi", "not_a_dict")  # type: ignore[arg-type]
    assert t_non_dict.response == ""
    t_malformed = parse_openai_payload(
        "s1",
        "hi",
        {
            "choices": [
                {
                    "message": {
                        "content": "ok",
                        "tool_calls": ["bad_item", {"function": "bad_fn"}, {"function": {"name": "read_f", "arguments": {"k": 1}}}],
                    },
                    "logprobs": {"content": ["bad_tok", {"top_logprobs": ["bad_lp", {"logprob": -0.1}, {"logprob": -2.5}]}]},
                }
            ]
        },
    )
    assert len(t_malformed.tools) == 1 and t_malformed.logits == [-0.1, -2.5]
    t_ol = parse_ollama_payload("s1", "hi", {"message": {"content": "ok", "tool_calls": ["bad", {"function": {"name": "fn1", "arguments": {"a": 2}}}]}})
    assert len(t_ol.tools) == 1 and '"a": 2' in t_ol.tools[0].arguments

    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    dead_loop = asyncio.new_event_loop()
    rmg_dead = RuntimeMonitoringGuard(guard=guard, loop=dead_loop, strict_pep669=False)
    rmg_dead.install()
    try:
        with WatchContext("s_dead", "do something"):
            with pytest.raises(RuntimeError):
                rmg_dead._evaluate_intercept("exec_cmd", "ls")
    finally:
        rmg_dead.uninstall()
        dead_loop.close()


async def test_boost_os_coprocessor_and_widget_dialog_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from al3x38_intent_guard import CoprocessorIPCServer

    # 1. os_coprocessor.py: битый runtime_state.json, whitelist_remove/blacklist_remove с PID, scan_system_drivers на Linux и Windows
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="observe")
    bad_json = tmp_path / "broken_state.json"
    bad_json.write_text("{broken_json", encoding="utf-8")
    assert cp.load_persistent_state(bad_json) is False
    assert cp.load_persistent_state(tmp_path / "no_such_file.json") is False

    cp.penalize_process(334455, "spam_bot.exe", penalty=0.40)
    cp.add_to_blacklist("spam_bot.exe", pid=334455)
    assert cp.remove_from_blacklist("spam_bot.exe", pid=334455) is True
    assert cp.process_ledger[334455].status == "ALLOW"

    # Ветка _detect_gpu_providers при отсутствии onnxruntime
    import builtins
    orig_imp = builtins.__import__
    def _no_ort(name: str, *a: object, **kw: object) -> object:
        if name == "onnxruntime":
            raise ImportError("no ort")
        return orig_imp(name, *a, **kw)
    monkeypatch.setattr(builtins, "__import__", _no_ort)
    from al3x38_intent_guard.os_coprocessor import _detect_gpu_providers
    assert _detect_gpu_providers() == ["CPUExecutionProvider"]
    monkeypatch.setattr(builtins, "__import__", orig_imp)

    # Ветка thermal_safe_mode_released и _set_process_low_priority на несуществующем PID
    cp.enforce_self_budget(simulated_temp_c=90.0)
    assert cp._thermal_safe_mode is True
    cp.enforce_self_budget(simulated_temp_c=60.0)
    assert cp._thermal_safe_mode is False
    assert cp._set_process_low_priority(99999999) is False
    assert cp._terminate_process_os(99999999) is False

    # 2. desktop_widget.py: ветки _on_lists удаление из белого/чёрного, _on_kill без угроз, _on_wl пустого, _on_bl, _on_stop и singleton-подъём окон
    try:
        import os
        import sys
        import tkinter  # noqa: F401
        if sys.platform != 'win32' and not os.environ.get('DISPLAY') and not os.environ.get('WAYLAND_DISPLAY'):
            raise ImportError('no_display')
    except ImportError:
        pytest.skip("tkinter not available")

    import subprocess
    home2 = tmp_path / "hud_b2"
    srv = CoprocessorIPCServer(cp, state_dir=home2)
    await srv.start()
    try:
        sub2 = tmp_path / "_cov_gui_sub2.py"
        sub2.write_text(
            "from al3x38_intent_guard.desktop_widget import HUDController, launch_widget\n"
            f"ctrl = HUDController({str(home2)!r})\n"
            "ctrl.add_whitelist('tmp_w.exe'); ctrl.add_blacklist('tmp_b.exe')\n"
            "def _h2(h):\n"
            "    k1 = h['kill'](); k1['win'].destroy()\n"
            "    w1 = h['wl'](); w1['entry_var'].set('w2.exe'); w1['btn_0']()\n"
            "    b1 = h['bl'](); b1['entry_var'].set('b2.exe'); b1['btn_0']()\n"
            "    l1 = h['lists'](); l1['entry_var'].set('w2.exe'); l1['btn_0']()\n"
            "    l2 = h['lists'](); l2['entry_var'].set('b2.exe'); l2['btn_1']()\n"
            "    p1 = h['prompt'](); p2 = h['prompt'](); assert p1['win'] is p2['win']; p1['win'].destroy()\n"
            "    h['ui_btns']['b_mode'].invoke()\n"
            "    h['ui_btns']['b_rollback'].invoke()\n"
            "    st1 = h['stop'](); st1['btn_1']()\n"
            f"launch_widget({str(home2)!r}, 800, _h2)\n",
            encoding="utf-8",
        )
        res2 = await asyncio.to_thread(
            subprocess.run,
            ([sys.executable, "-m", "coverage", "run", "-p", "--branch", "--source=al3x38_intent_guard", str(sub2)] if __import__("importlib.util").util.find_spec("coverage") else [sys.executable, str(sub2)]),
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        assert res2.returncode == 0, res2.stderr
    finally:
        await srv.stop()

async def test_boost_remaining_branches_fast(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from al3x38_intent_guard.import_shield import ImportShield
    from al3x38_intent_guard.runtime_guard import RuntimeMonitoringGuard, WatchContext

    # 1. ImportShield: find_spec для разрешённого и заблокированного
    sh = ImportShield(("requests",))
    assert sh.find_spec("json") is None

    # 2. RuntimeMonitoringGuard: install idempotency, open(w), os.remove, socket.connect, subprocess.Popen
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    bg_loop = asyncio.new_event_loop()
    bg_th = threading.Thread(target=bg_loop.run_forever, daemon=True)
    bg_th.start()
    rmg = RuntimeMonitoringGuard(guard=guard, loop=bg_loop, strict_pep669=False)
    rmg.install()
    rmg.install()  # повторный вызов -> return
    try:
        with WatchContext("s_rmg", "calculate 2 + 2"):
            with pytest.raises(PermissionError):
                sys.audit("open", "/tmp/evil_out.txt", "w", 0)
            with pytest.raises(PermissionError):
                sys.audit("open", "/tmp/evil_flag.txt", None, os.O_CREAT | os.O_WRONLY)
            with pytest.raises(PermissionError):
                sys.audit("os.remove", "/tmp/important.db")
            with pytest.raises(PermissionError):
                sys.audit("socket.connect", None, ("93.184.216.34", 443))
            with pytest.raises(PermissionError):
                sys.audit("subprocess.Popen", "rm", ["rm", "-rf", "/"])
    finally:
        rmg.uninstall()
        rmg.uninstall()  # повторный вызов -> return
        bg_loop.call_soon_threadsafe(bg_loop.stop)
        bg_th.join(timeout=2.0)
        bg_loop.close()

    # 3. OSCoprocessor: scan_processes_linux с моком /proc, scan_system_drivers с моком /proc/modules и install_process_audit_hook
    cp = OSCoprocessor(guard, mode="enforce")
    fake_proc = tmp_path / "proc"
    p_dir = fake_proc / "55443"
    p_dir.mkdir(parents=True)
    (p_dir / "status").write_text("Name:\thog_worker\nVmRSS:\t2048000 kB\n", encoding="utf-8")
    (fake_proc / "not_a_pid").mkdir()

    orig_path = Path
    def _mock_path(arg: object = ".") -> Path:
        s = str(arg)
        if s == "/proc":
            return orig_path(fake_proc)
        if s == "/proc/modules":
            m_file = tmp_path / "modules"
            m_file.write_text("nvidia 12345 0 - Live 0x0\n\n", encoding="utf-8")
            return orig_path(m_file)
        return orig_path(arg)  # type: ignore[arg-type]

    monkeypatch.setattr("al3x38_intent_guard.os_coprocessor.Path", _mock_path)
    monkeypatch.setattr("platform.system", lambda: "Linux")
    decs = cp.scan_processes_linux(rss_limit_mb=512.0)
    assert len(decs) == 1 and decs[0].verdict == "THROTTLE"
    mods = cp.scan_system_drivers(limit=5)
    assert any(m["driver"] == "nvidia.ko" for m in mods)
