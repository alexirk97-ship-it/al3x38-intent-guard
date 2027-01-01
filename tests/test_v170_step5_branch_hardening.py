from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest

import al3x38_intent_guard._async_compat as async_compat_mod
from al3x38_intent_guard import DeterministicHashEmbedder, GuardConfig, IntentGuardCore
from al3x38_intent_guard.__main__ import main as cli_main
from al3x38_intent_guard.audit_logger import AuditLogger, AuditRecord, _is_unsafe_path


@pytest.mark.asyncio
async def test_async_compat_py310_branch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, 'version_info', (3, 10, 12))
    importlib.reload(async_compat_mod)
    try:
        async def _ok() -> str:
            return 'py310_ok'
        assert await async_compat_mod.compat_wait_for(_ok(), timeout=1.0) == 'py310_ok'
    finally:
        monkeypatch.undo()
        importlib.reload(async_compat_mod)


def test_audit_logger_edge_branches_recovery_and_chain_breaks(tmp_path: Path) -> None:
    alog = AuditLogger(tmp_path, dedup_window_sec=5.0)
    assert 'No audit records found' in alog.render_human()

    with pytest.raises(ValueError):
        alog._channel_path('unknown_channel')

    # Неизвестный канал при log() автоматически уходит в system
    r_sys = alog.log('custom_unknown', 'INFO', 'FALLBACK_SYS', pid=101, ip='1.1.1.1', detail='d1', meta={'k': 'v'})
    assert r_sys.ch == 'system'
    rec_rt = AuditRecord.from_dict(r_sys.to_dict())
    assert rec_rt.meta == {'k': 'v'}

    alog.log('network', 'WARN', 'SCAN', pid=202, ip='8.8.8.8', detail='d2')
    alog.log('security', 'CRITICAL', 'BREACH', pid=303, ip='9.9.9.9', detail='d3')

    # Восстановление счётчика seq и last_hash после перезапуска AuditLogger с диска
    alog_reloaded = AuditLogger(tmp_path, dedup_window_sec=0.0)
    r4 = alog_reloaded.log('errors', 'ERROR', 'DISK_ERR', detail='d4')
    assert r4.seq == 4
    assert alog_reloaded.verify_chain() == (True, [])

    # Фильтрация query по pid, ip, min_seq, max_seq и limit
    assert len(alog_reloaded.query(pid=202)) == 1
    assert len(alog_reloaded.query(ip='9.9.9.9')) == 1
    assert len(alog_reloaded.query(min_seq=2, max_seq=3)) == 2
    assert len(alog_reloaded.query(limit=2)) == 2

    # Защита от hardlink (st_nlink > 1)
    target_f = tmp_path / 'hardlink_target.txt'
    target_f.write_text('x', encoding='utf-8')
    link_f = tmp_path / 'hardlink_alias.txt'
    link_f.hardlink_to(target_f)
    assert _is_unsafe_path(link_f) is True

    # Искусственный разрыв последовательности seq и prev_hash
    err_file = tmp_path / 'logs' / 'runtime_errors.jsonl'
    raw_obj = json.loads(err_file.read_text(encoding='utf-8').strip())
    raw_obj['seq'] = 99
    raw_obj['prev_hash'] = 'f' * 64
    err_file.write_text(json.dumps(raw_obj) + '\n', encoding='utf-8')
    ok_b, issues_b = alog_reloaded.verify_chain()
    assert ok_b is False
    assert any('sequence_gap_at_99' in x for x in issues_b)
    assert any('broken_prev_hash_at_seq_99' in x for x in issues_b)

    # CLI logs --verify возвращает код 1 при повреждённой цепочке, а default jsonl работает штатно
    assert cli_main(['--home', str(tmp_path), 'logs', '--verify']) == 1
    assert cli_main(['--home', str(tmp_path), 'logs', '--channel', 'system', '--limit', '5']) == 0


@pytest.mark.asyncio
async def test_learn_from_empty_audit_bundle() -> None:
    guard = IntentGuardCore(DeterministicHashEmbedder(), cfg=GuardConfig(state_file=None))
    res = await guard.learn_from_audit_bundle({'causality_chain': [], 'omega_immune': 1.0})
    assert res == {'updated': False, 'samples_absorbed': 0, 'omega_immune': 1.0}


def test_audit_logger_os_hardening_corrupt_lines_and_unsafe_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes
    import os
    import platform
    import subprocess as sp
    import types


    cmds_run: list[list[str]] = []
    monkeypatch.setattr(sp, "run", lambda cmd, **kw: cmds_run.append(list(cmd)) or types.SimpleNamespace(returncode=0))

    # 1. Имитация Windows Admin -> icacls hardening (работает на любой хост-ОС в CI)
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    fake_shell32 = types.SimpleNamespace(IsUserAnAdmin=lambda: 1)
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(shell32=fake_shell32), raising=False)
    win_dir = tmp_path / "win_priv"
    alog_w = AuditLogger(win_dir)
    alog_w.log("system", "INFO", "WIN_ADMIN_TEST", detail="icacls check")
    assert any(c[0] == "icacls" for c in cmds_run)

    # 2. Имитация Linux root -> chmod + chattr +a
    cmds_run.clear()
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(os, "chmod", lambda *a, **kw: None)
    lin_dir = tmp_path / "lin_priv"
    alog_l = AuditLogger(lin_dir)
    alog_l.log("security", "WARN", "LIN_ROOT_TEST", detail="chattr check")
    assert any(c[0] == "chattr" for c in cmds_run)
    monkeypatch.undo()

    # 3. Игнорирование пустых и битых JSON-строк при чтении журнала
    alog = AuditLogger(tmp_path / "corrupt_lines", dedup_window_sec=0.0)
    alog.log("system", "INFO", "GOOD_LINE", detail="ok")
    sys_file = tmp_path / "corrupt_lines" / "logs" / "system_lifecycle.jsonl"
    sys_file.write_text("\n{broken_json_line\n" + sys_file.read_text(encoding="utf-8"), encoding="utf-8")
    assert len(alog.query(channels=["system"])) == 1

    # 4. Блокировка записи, если целевой файл журнала подменён на hardlink (PermissionError)
    err_file = tmp_path / "corrupt_lines" / "logs" / "runtime_errors.jsonl"
    err_file.write_text("", encoding="utf-8")
    decoy = tmp_path / "corrupt_lines" / "decoy_link.jsonl"
    decoy.hardlink_to(err_file)
    with pytest.raises(PermissionError, match="Unsafe symlink/hardlink"):
        alog.log("errors", "CRITICAL", "MUST_BLOCK_LINK", detail="blocked")


def test_widget_4channel_audit_dialog_and_controller(tmp_path: Path) -> None:
    pytest.importorskip("tkinter")
    from al3x38_intent_guard.desktop_widget import HUDController, launch_widget

    alog = AuditLogger(tmp_path, dedup_window_sec=0.0)
    alog.log("security", "CRITICAL", "TEST_GUI_ALERT", pid=4242, detail="UI check")
    ctrl = HUDController(tmp_path)
    assert "TEST_GUI_ALERT" in ctrl.get_audit_logs(channel="security")
    ok_c, issues_c = ctrl.verify_audit_chain()
    assert ok_c is True and issues_c == []

    def _hook(api: dict) -> None:
        card = api["audit"]()
        card["reload"]("security")
        card["verify"]()
        card["export"]()
        card["win"].destroy()

    launch_widget(tmp_path, auto_close_ms=350, test_hook=_hook)
    assert (tmp_path / "audit_export.log").is_file()
