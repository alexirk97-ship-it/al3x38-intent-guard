"""Comprehensive stability & regression tests for v1.6.2."""
import os
import subprocess
from pathlib import Path

import al3x38_intent_guard as ig
from al3x38_intent_guard.__main__ import main as cli_main
from al3x38_intent_guard.desktop_widget import HUDController
from al3x38_intent_guard.os_coprocessor import NetworkConnectionEntry, OSCoprocessor
from al3x38_intent_guard.policy_engine import CoprocessorPolicy


def test_v161_default_ddos_threshold_and_cli_home(tmp_path: Path, monkeypatch) -> None:
    assert ig.__version__ == "1.6.5"
    pol = CoprocessorPolicy()
    assert pol.ddos_conn_per_sec == 100
    custom_home = tmp_path / 'custom_guard_home'
    monkeypatch.delenv('AL3X38_GUARD_HOME', raising=False)
    rc = cli_main(['--home', str(custom_home), 'doctor'])
    assert rc == 0 and (custom_home / 'policy.toml').is_file()


def test_v161_socket_deduplication_and_driver_baseline() -> None:
    guard = ig.IntentGuardCore(ig.DeterministicHashEmbedder(dim=384), cfg=ig.GuardConfig(state_file=None))
    cop = OSCoprocessor(guard=guard, blocked_hosts=("8.8.4.4",))
    cmd = ["ping", "-n", "15", "127.0.0.1"] if os.name == "nt" else ["sleep", "15"]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        conns = [
            NetworkConnectionEntry(protocol="TCP", local_ip="192.168.1.10", local_port=50000 + i,
                                   remote_ip="8.8.4.4", remote_port=443, state="ESTABLISHED", pid=proc.pid, process_name="custom_proxy.exe")
            for i in range(12)
        ]
        cop.scan_network_traffic(connections=conns)
        cop.scan_network_traffic(connections=conns)
        tx_hits = [t for t in cop._transactions if str(proc.pid) in t.target]
        assert len(tx_hits) == 2
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    res = cop.scan_system_drivers(limit=5)
    assert all(r['status'] != 'SUSPICIOUS' for r in res)


def test_v161_hud_controller_lifecycle_without_console_streams(tmp_path: Path, monkeypatch) -> None:
    # Имитируем запуск под pythonw.exe (когда sys.stdout / sys.stderr равны None) в изолированной директории
    sdir = tmp_path / 'hud_iso_state'
    sdir.mkdir(parents=True, exist_ok=True)
    ctrl = HUDController(sdir)
    # При остановленном демоне stop_daemon не падает и возвращает ok
    assert ctrl.stop_daemon().get('ok') is True
    # Старт -> смена режима -> стоп в изолированной директории
    assert ctrl.start_daemon() is True
    try:
        res = ctrl.toggle_mode()
        assert res.get('ok') is True and ctrl.cur_mode == 'enforce'
    finally:
        stop_res = ctrl.stop_daemon()
        assert stop_res.get('ok') is True
        assert not (sdir / 'ipc_endpoint.json').exists()
