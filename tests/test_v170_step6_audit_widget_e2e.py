from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from al3x38_intent_guard.audit_logger import AuditLogger
from al3x38_intent_guard.desktop_widget import launch_widget


def _find_text_widget(win: Any) -> Any:
    import tkinter as tk
    for child in win.winfo_children():
        if isinstance(child, tk.Text):
            return child
        for sub in child.winfo_children():
            if isinstance(sub, tk.Text):
                return sub
    raise AssertionError('tk.Text widget not found in audit dialog')


def test_audit_dialog_tabs_live_refresh_hmac_tamper_lang_and_export(tmp_path: Path) -> None:
    tk = pytest.importorskip("tkinter")
    alog = AuditLogger(tmp_path, dedup_window_sec=0.0)
    alog.log('system', 'INFO', 'BOOT_OK', pid=1001, detail='System booted')
    alog.log('security', 'CRITICAL', 'CANARY_HIT', pid=2002, detail='Canary leaked')
    alog.log('network', 'WARN', 'SYN_FLOOD', ip='203.0.113.99', detail='Burst blocked')

    results: dict[str, object] = {}

    def _hook(api: dict) -> None:
        # 1. Открываем окно аудита и проверяем повторный вызов (фокус существующего окна, без дубля)
        card = api['audit']()
        card_same = api['audit']()
        results['same_window'] = card['win'] is card_same['win']
        txt_w = _find_text_widget(card['win'])

        # 2. Вкладка Все -> видны все 3 канала
        all_body = txt_w.get('1.0', 'end').strip()
        results['has_all'] = ('BOOT_OK' in all_body) and ('CANARY_HIT' in all_body) and ('SYN_FLOOD' in all_body)

        # 3. Фильтрация по вкладкам Security, Network, System и пустому каналу Errors
        card['reload']('security')
        sec_body = txt_w.get('1.0', 'end').strip()
        results['only_sec'] = ('CANARY_HIT' in sec_body) and ('BOOT_OK' not in sec_body)

        card['reload']('network')
        net_body = txt_w.get('1.0', 'end').strip()
        results['only_net'] = ('SYN_FLOOD' in net_body) and ('CANARY_HIT' not in net_body)

        card['reload']('errors')
        err_empty_ru = txt_w.get('1.0', 'end').strip()
        results['empty_ru'] = 'В этом канале пока нет записей' in err_empty_ru

        # 4. Живое обновление: пишем новое событие в Errors и обновляем окно
        alog.log('errors', 'ERROR', 'DISK_IO_WARN', detail='Retry sector 7')
        card['reload']('errors')
        err_live = txt_w.get('1.0', 'end').strip()
        results['live_err'] = 'DISK_IO_WARN' in err_live

        # 5. Переключение языка главного окна на EN -> диалог аудита мгновенно переводится
        api['lang']()
        results['title_en'] = '4-Channel Audit Logs' in card['win'].title()
        api['lang']()
        results['title_ru'] = '4-канальный аудит' in card['win'].title()

        # 6. Проверка HMAC до подмены и тревога после ручной порчи файла на диске
        card['verify']()
        lbl_status = [c for c in card['win'].winfo_children() if isinstance(c, tk.Label)][0]
        results['hmac_ok'] = 'подтверждена' in lbl_status.cget('text')

        sec_f = tmp_path / 'logs' / 'security_incidents.jsonl'
        sec_f.write_text(sec_f.read_text(encoding='utf-8').replace('Canary leaked', 'Tampered text'), encoding='utf-8')
        card['verify']()
        results['hmac_tamper'] = 'ТРЕВОГА' in lbl_status.cget('text')

        # 7. Экспорт журнала в .log
        card['reload']('')
        card['export']()
        card['win'].destroy()

    launch_widget(tmp_path, auto_close_ms=600, test_hook=_hook)

    assert results['same_window'] is True
    assert results['has_all'] is True
    assert results['only_sec'] is True
    assert results['only_net'] is True
    assert results['empty_ru'] is True
    assert results['live_err'] is True
    assert results['title_en'] is True
    assert results['title_ru'] is True
    assert results['hmac_ok'] is True
    assert results['hmac_tamper'] is True
    exp_txt = (tmp_path / 'audit_export.log').read_text(encoding='utf-8')
    assert 'DISK_IO_WARN' in exp_txt and 'SYN_FLOOD' in exp_txt
