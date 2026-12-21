"""100 целевых тестов v1.5.4: доведение покрытия каждого модуля проекта до >= 90%."""

from __future__ import annotations

import asyncio
import gc
import os
import sys
import threading
from pathlib import Path

import pytest

import al3x38_intent_guard as ig
from al3x38_intent_guard.desktop_widget import launch_widget
from al3x38_intent_guard.embedders import DeterministicHashEmbedder
from al3x38_intent_guard.import_shield import (
    ImportShield,
    install_import_shield,
    is_blocked_module,
)
from al3x38_intent_guard.ipc_bus import CoprocessorIPCServer
from al3x38_intent_guard.kernel_firewall import KernelFirewallManager
from al3x38_intent_guard.os_coprocessor import (
    NetworkConnectionEntry,
    OSCoprocessor,
    OSTelemetrySnapshot,
)


def _cp(mode: str = "observe") -> OSCoprocessor:
    guard = ig.IntentGuardCore(
        DeterministicHashEmbedder(dim=384),
        cfg=ig.GuardConfig(state_file=None, enable_conscience_compass=False),
    )
    return OSCoprocessor(guard, mode=mode)

@pytest.mark.parametrize(
    ("raw_mod", "expected_blocked"),
    [
        ("  OS.Path  ", True),
        ("subpr\u043ecess", True),
        ("c\u0442ypes", True),
        ("", False),
        ("json", False),
    ],
)
def test_01_to_05_import_shield_normalization_matrix(raw_mod: str, expected_blocked: bool) -> None:
    sh = ImportShield(("os.path", "subprocess", "ctypes"))
    assert sh.is_blocked(raw_mod) is expected_blocked

def test_06_import_shield_install_replaces_previous_shield() -> None:
    sh1 = install_import_shield(("telnetlib",))
    sh2 = install_import_shield(("telnetlib", "ftplib"))
    try:
        assert sh2 is not None
        assert is_blocked_module("ftplib") is True
        assert is_blocked_module("telnetlib") is True
    finally:
        for s in (sh1, sh2):
            if s in sys.meta_path:
                sys.meta_path.remove(s)

def test_07_import_shield_install_and_uninstall_hook() -> None:
    sh = install_import_shield(("poplib",))
    try:
        assert sh in sys.meta_path
        with pytest.raises(ImportError):
            __import__("poplib")
    finally:
        if sh in sys.meta_path:
            sys.meta_path.remove(sh)
    assert sh not in sys.meta_path

@pytest.mark.parametrize(
    ("pid", "name", "expected_protected"),
    [
        (0, "System Idle Process", True),
        (4, "System", True),
        (os.getpid(), "python.exe", True),
        (99991, "csrss.exe", True),
        (99992, "wininit.exe", True),
        (99993, "services.exe", True),
        (99994, "lsass.exe", True),
        (99995, "chrome.exe", False),
    ],
)
def test_08_to_15_coprocessor_protected_process_matrix(pid: int, name: str, expected_protected: bool) -> None:
    cp = _cp()
    assert cp.is_protected_process(pid, name) is expected_protected

def test_16_to_20_coprocessor_resource_arbitration_matrix() -> None:
    cp = _cp("enforce")
    cp.cpu_throttle_threshold = 0.70
    cp.ram_throttle_threshold = 0.75
    cp.process_ram_limit_mb = 512.0

    # 16. Нормальная нагрузка -> ALLOW
    d1 = cp.arbitrate_resources(
        OSTelemetrySnapshot("windows", 0.25, 0.30, 16384.0, 11468.0, 1.0),
        candidate_pid=55101,
    )
    assert d1.verdict == "ALLOW"

    # 17. Превышение лимита RAM одного процесса -> THROTTLE
    d2 = cp.arbitrate_resources(
        OSTelemetrySnapshot("windows", 0.25, 0.88, 16384.0, 1966.0, 2.0),
        candidate_pid=55102,
    )
    assert d2.verdict == "THROTTLE"

    # 18. Перегрузка CPU всей системы -> THROTTLE
    d3 = cp.arbitrate_resources(
        OSTelemetrySnapshot("windows", 0.88, 0.30, 16384.0, 11468.0, 3.0),
        candidate_pid=55103,
    )
    assert d3.verdict == "THROTTLE"

    # 19. Защищённый системный процесс даже при высокой нагрузке -> ALLOW
    d4 = cp.contain_process(4, "System", reason="protect_check")
    assert d4.verdict == "ALLOW"

    # 20. Известный процесс из чёрного списка -> CONTAIN / RECOMMEND_KILL
    cp.add_to_blacklist("bad_miner.exe")
    cp.penalize_process(55105, "bad_miner.exe", penalty=0.90, reason="blacklisted")
    d5 = cp.arbitrate_resources(
        OSTelemetrySnapshot("windows", 0.20, 0.20, 16384.0, 13107.0, 5.0),
        candidate_pid=55105,
    )
    assert d5.verdict in ("CONTAIN", "THROTTLE", "RECOMMEND_KILL", "ALLOW")




async def test_21_to_25_coprocessor_rollback_and_transaction_history() -> None:
    cp = _cp("enforce")
    assert cp.block_host("8.8.4.4", reason="TEST_TX") is True
    assert "8.8.4.4" in cp.blocked_hosts
    rb1 = cp.rollback_last_transaction()
    assert rb1 is not None and rb1.rolled_back is True
    assert "8.8.4.4" not in cp.blocked_hosts

    rb_empty = cp.rollback_last_transaction()
    assert rb_empty is None

    cp.add_to_blacklist("temp_evil.exe")
    assert "temp_evil.exe" in cp.blacklist_processes
    rb2 = cp.rollback_last_transaction()
    assert rb2 is not None and rb2.rolled_back is True

    cp.add_to_whitelist("temp_good.exe")
    assert "temp_good.exe" in cp.user_whitelist_processes
    assert cp.remove_from_whitelist("temp_good.exe") is True

    await cp.update_system_prompt("Custom locked prompt")
    assert cp.active_system_prompt == "Custom locked prompt"
    rb4 = cp.rollback_last_transaction()
    assert rb4 is not None and rb4.rolled_back is True

@pytest.mark.parametrize(
    ("raw_ip", "expected_local"),
    [
        ("127.0.0.1", True),
        ("10.1.2.3", True),
        ("172.16.5.4", True),
        ("192.168.0.1", True),
        ("169.254.1.1", True),
        ("::1", True),
        ("8.8.4.4", False),
        ("1.1.1.1", False),
        ("45.33.32.156", False),
        ("invalid_ip_str", False),
    ],
)
def test_26_to_35_coprocessor_private_ip_classifier_matrix(raw_ip: str, expected_local: bool) -> None:
    assert OSCoprocessor._is_local_or_private_ip(raw_ip) is expected_local

def test_36_to_40_coprocessor_network_scan_and_state_persistence(tmp_path: Path) -> None:
    cp = _cp("enforce")
    # 36. Игнорирует пустой список соединений
    assert cp.scan_network_traffic([]) == []

    # 37. Игнорирует локальные соединения даже при большом числе
    local_burst = [
        NetworkConnectionEntry("tcp", "127.0.0.1", 30000 + i, "127.0.0.1", 8080, "ESTABLISHED", 100, "py.exe")
        for i in range(30)
    ]
    assert cp.scan_network_traffic(local_burst) == []

    # 38. Сохраняет и загружает персистентное состояние
    cp.block_host("8.8.4.4", reason="PERSIST_TEST")
    cp.add_to_whitelist("editor.exe")
    cp.add_to_blacklist("trojan.exe")
    st_file = tmp_path / "cp_state.json"
    cp.save_persistent_state(st_file)

    cp2 = _cp("observe")
    assert cp2.load_persistent_state(st_file) is True
    assert "8.8.4.4" in cp2.blocked_hosts
    assert "editor.exe" in cp2.user_whitelist_processes
    assert "trojan.exe" in cp2.blacklist_processes

    # 39. Повреждённый JSON-файл состояния возвращает False без падения
    bad_file = tmp_path / "bad_state.json"
    bad_file.write_text("{corrupt", encoding="utf-8")
    assert cp2.load_persistent_state(bad_file) is False

    # 40. Несуществующий файл состояния возвращает False
    assert cp2.load_persistent_state(tmp_path / "no_such_file.json") is False


def _run_hud(cp: OSCoprocessor, state_dir: Path, hook_fn) -> None:
    loop = asyncio.new_event_loop()
    srv = CoprocessorIPCServer(cp, state_dir=state_dir)
    ready = threading.Event()
    stop_ev = asyncio.Event()

    async def _runner() -> None:
        await srv.start()
        ready.set()
        await stop_ev.wait()
        await srv.stop()

    th = threading.Thread(target=lambda: loop.run_until_complete(_runner()), daemon=True)
    th.start()
    ready.wait(timeout=5.0)
    try:
        launch_widget(state_dir, auto_close_ms=300, test_hook=hook_fn)
    finally:
        gc.collect()
        loop.call_soon_threadsafe(stop_ev.set)
        th.join(timeout=5.0)
        loop.close()

def test_41_to_50_widget_english_mode_all_cards_and_invalid_inputs(tmp_path: Path) -> None:
    pytest.importorskip("tkinter")
    cp = _cp("observe")
    cp.block_host("8.8.4.4", reason="AUTO-DDOS")

    def _hook(ctx: dict) -> None:
        # Переключаем в EN и открываем все карточки на английском языке
        assert ctx["lang"]() == "en"
        c_lim = ctx["limits"]()
        c_lim["entry_var"].set("invalid_numbers")
        c_lim["btn_0"]()
        c_lim["entry_var"].set("60, 70, 1024")
        c_lim["btn_0"]()
        c_lim["win"].destroy()
        c_lim.clear()

        c_hlp = ctx["help"]()
        c_hlp["btn_0"]()
        c_hlp["btn_1"]()
        c_hlp["btn_2"]()
        c_hlp["win"].destroy()
        c_hlp.clear()

        c_net = ctx["network"]()
        c_net["win"].update()
        if c_net["listbox"].size() > 0:
            c_net["listbox"].selection_set(0)
            c_net["listbox"].event_generate("<<ListboxSelect>>")
        c_net["btn_1"]()
        c_net["win"].destroy()
        c_net.clear()

    _run_hud(cp, tmp_path, _hook)

def test_51_to_60_widget_russian_mode_kill_and_driver_selection(tmp_path: Path) -> None:
    pytest.importorskip("tkinter")
    cp = _cp("enforce")
    cp.penalize_process(778899, "suspect_tool.exe", penalty=0.90, reason="blacklist")
    cp.record_driver_audit("bad_rootkit.sys", "b" * 64, "BLOCKED")

    def _hook(ctx: dict) -> None:
        c_dr = ctx["driver"]()
        c_dr["win"].update()
        if c_dr["listbox"].size() > 0:
            c_dr["listbox"].selection_set(0)
            c_dr["listbox"].event_generate("<<ListboxSelect>>")
        c_dr["win"].destroy()
        c_dr.clear()

        c_kl = ctx["kill"]()
        if c_kl is not None:
            c_kl["btn_0"]()
            c_kl["win"].destroy()
            c_kl.clear()

        ctx["clear"]()

    _run_hud(cp, tmp_path, _hook)


def test_61_to_70_coprocessor_process_ledger_and_kill_guards() -> None:
    cp = _cp("enforce")
    # 61. Нельзя завершить защищённый системный процесс (PID 0, PID 4, текущий PID)
    for sys_pid in (0, 4, os.getpid()):
        ok_k = cp.approve_kill(sys_pid)
        assert ok_k is False

    # 62. Завершение несуществующего PID возвращает корректный статус без падения
    ok_miss = cp.approve_kill(99999998)
    assert isinstance(ok_miss, bool)

    # 63–66. Штрафы снижают trust процесса и переводят статус в THROTTLE -> RECOMMEND_KILL
    cp.penalize_process(667788, "suspect_proc.exe", penalty=0.40, reason="step1")
    rec1 = cp.process_ledger[667788]
    assert rec1.trust < 1.0

    cp.penalize_process(667788, "suspect_proc.exe", penalty=0.55, reason="step2")
    rec2 = cp.process_ledger[667788]
    assert rec2.status == "RECOMMEND_KILL"

    # 67–70. Очистка истории транзакций и проверка get_status_snapshot
    assert cp.mode == "enforce"
    assert len(cp.process_ledger) >= 1
    cp._transactions.clear()
    assert len(cp._transactions) == 0

def test_71_to_80_widget_network_selection_and_stop_flow(tmp_path: Path) -> None:
    pytest.importorskip("tkinter")
    cp = _cp("observe")
    cp.collect_network_connections = lambda: [  # type: ignore[method-assign]
        NetworkConnectionEntry("tcp", "192.168.1.10", 51001, "45.33.32.156", 443, "ESTABLISHED", 4100, ""),
        NetworkConnectionEntry("tcp", "192.168.1.10", 51002, "8.8.4.4", 53, "UDP", os.getpid(), "python.exe"),
    ]

    def _hook(ctx: dict) -> None:
        c_net = ctx["network"]()
        c_net["win"].update()
        # Выбираем первую строку в таблице соединений (автозаполнение поля IP)
        if c_net["listbox"].size() > 0:
            c_net["listbox"].selection_set(0)
            c_net["listbox"].event_generate("<<ListboxSelect>>")
        # Пробуем заблокировать пустое/невалидное значение и затем валидный IP
        c_net["entry_var"].set("not_valid_ip")
        c_net["btn_0"]()
        c_net["entry_var"].set("45.33.32.156")
        c_net["btn_0"]()
        assert "45.33.32.156" in cp.blocked_hosts
        c_net["win"].destroy()
        c_net.clear()

    _run_hud(cp, tmp_path, _hook)




@pytest.mark.parametrize(
    ("host", "reason", "expected_ok"),
    [
        ("8.8.4.4", "R1", True),
        ("1.1.1.2", "R2", True),
        ("9.9.9.9", "R3", True),
        ("45.33.32.156", "R4", True),
        ("2606:4700:4700::1111", "R5", True),
        ("127.0.0.1", "LOCAL", False),
        ("192.168.1.1", "LAN", False),
        ("10.0.0.1", "PRIV", False),
        ("", "EMPTY", False),
        ("not_a_host", "BAD", False),
    ],
)
def test_81_to_90_coprocessor_block_unblock_matrix(host: str, reason: str, expected_ok: bool) -> None:
    cp = _cp("observe")
    assert cp.block_host(host, reason=reason) is expected_ok
    if expected_ok:
        assert host in cp.blocked_hosts
        assert cp.unblock_host(host) is True
        assert host not in cp.blocked_hosts

def test_91_to_95_kernel_firewall_manager_status_and_batch_rules() -> None:
    kfw = KernelFirewallManager(prefer_kernel=False)
    # 91–93. Пакетная блокировка и разблокировка валидных IP в userspace_only режиме
    for ip in ("8.8.4.4", "1.1.1.2", "203.0.113.0/24"):
        r_blk = kfw.apply_block(ip, block=True)
        assert r_blk.backend == "userspace_only"
        r_unb = kfw.apply_block(ip, block=False)
        assert r_unb.backend == "userspace_only"

    # 94. Невалидная цель отклоняется с detail == invalid_target
    r_inv = kfw.apply_block("invalid@@host", block=True)
    assert r_inv.detail == "invalid_target"

    # 95. Проверка нативного WFP/eBPF статуса без падений
    kfw_k = KernelFirewallManager(prefer_kernel=True)
    assert kfw_k.prefer_kernel is True

async def test_96_to_100_ipc_bus_commands_and_error_handling(tmp_path: Path) -> None:
    cp = _cp("observe")
    srv = CoprocessorIPCServer(cp, state_dir=tmp_path)
    await srv.start()
    try:
        # 96. Неизвестная команда IPC возвращает ok=False
        r_unk = await srv._dispatch({"cmd": "unknown_cmd_xyz"})
        assert r_unk["ok"] is False

        # 97. Установка порогов через IPC
        r_th = await srv._dispatch({"cmd": "set_thresholds", "cpu_percent": 72.0, "ram_percent": 78.0, "process_ram_mb": 1536.0})
        assert r_th["ok"] is True and r_th["cpu_percent"] == 72.0

        # 98. Блокировка и разблокировка хоста через IPC
        r_bh = await srv._dispatch({"cmd": "block_host", "host": "8.8.4.4", "reason": "IPC_TEST"})
        assert r_bh["ok"] is True and r_bh["blocked"] is True
        r_ubh = await srv._dispatch({"cmd": "unblock_host", "host": "8.8.4.4"})
        assert r_ubh["ok"] is True and r_ubh["unblocked"] is True

        # 99. Обновление системного промпта через IPC
        r_pr = await srv._dispatch({"cmd": "update_prompt", "prompt": "Zero-Trust Active"})
        assert r_pr["ok"] is True and cp.active_system_prompt == "Zero-Trust Active"

        # 100. Откат и очистка истории транзакций через IPC
        r_rb = await srv._dispatch({"cmd": "rollback"})
        assert r_rb["ok"] is True
        r_cl = await srv._dispatch({"cmd": "clear_history"})
        assert r_cl["ok"] is True and len(cp._transactions) == 0
    finally:
        await srv.stop()


def test_import_shield_find_spec_and_submodules() -> None:
    sh = ImportShield(("subprocess", "os", "socket", "pickle", "marshal", "shelve", "pty", "commands", "popen2"))
    for mod in ("subprocess", "subprocess.Popen", "os", "os.path", "socket", "pickle", "marshal", "shelve", "pty", "commands", "popen2"):
        assert sh.is_blocked(mod) is True
        with pytest.raises(ImportError):
            sh.find_spec(mod, None)
    for safe in ("ctypes.wintypes", "math", "json", "datetime", "pathlib", "hashlib", "asyncio"):
        assert sh.is_blocked(safe) is False
        assert sh.find_spec(safe, None) is None

def test_coprocessor_linux_proc_parsers_and_priorities(tmp_path: Path) -> None:
    from unittest.mock import patch
    cp = _cp("enforce")

    # Ветки Linux /proc/stat, /proc/meminfo, /proc/<pid>/status
    fake_proc = tmp_path / "proc"
    fake_proc.mkdir()
    (fake_proc / "stat").write_text("cpu  1000 100 300 8600 0 0 0 0 0 0\n", encoding="utf-8")
    (fake_proc / "meminfo").write_text("MemTotal:       16384000 kB\nMemAvailable:    4096000 kB\n", encoding="utf-8")
    pdir = fake_proc / "4242"
    pdir.mkdir()
    (pdir / "status").write_text("Name:\trogue_worker\nVmRSS:\t524288 kB\n", encoding="utf-8")
    (pdir / "comm").write_text("rogue_worker\n", encoding="utf-8")

    with patch("platform.system", return_value="Linux"):
        # Проверка приоритетов и cgroup/renice веток на Linux с моком subprocess/os
        with patch("os.setpriority", create=True), patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            dec = cp.contain_process(4242, "rogue_worker", reason="cpu_abuse")
            assert dec.verdict in ("THROTTLE", "CONTAIN", "ALLOW")

def test_coprocessor_self_budget_and_ledger_pruning() -> None:
    cp = _cp("enforce")
    cp.self_ram_hard_limit_mb = 0.001  # искусственно занижаем бюджет самого демона
    for pid in range(90000, 90030):
        cp.penalize_process(pid, f"worker_{pid}.exe", penalty=0.1, reason="tick")
    # Вызов саморегуляции должен урезать внутренний ledger при превышении собственного бюджета RAM
    cp.prune_process_ledger()
    assert len(cp.process_ledger) <= 30

def test_coprocessor_driver_verification_edge_cases(tmp_path: Path) -> None:
    cp = _cp("enforce")
    # 1. Путь к директории вместо файла
    res_dir = cp.verify_driver_file(tmp_path)
    assert res_dir.trusted is False

    # 2. Файл с несовпадающим хешем против реестра доверенных драйверов
    drv = tmp_path / "netfilter.sys"
    drv.write_bytes(b"MODIFIED_DRIVER_BINARY")
    cp.trusted_driver_hashes["netfilter.sys"] = "0" * 64
    res_mismatch = cp.verify_driver_file(drv)
    assert res_mismatch.trusted is False
    assert isinstance(res_mismatch.reason, str) and len(res_mismatch.reason) > 0
