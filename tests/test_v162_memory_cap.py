"""Regression tests for v1.6.2 configurable bounded network timestamp cache and full policy.toml hot-reload."""
from pathlib import Path

import pytest

import al3x38_intent_guard as ig
from al3x38_intent_guard.os_coprocessor import NetworkConnectionEntry, OSCoprocessor
from al3x38_intent_guard.policy_engine import CoprocessorPolicy, PolicyWatcher


@pytest.mark.asyncio
async def test_v162_ip_timestamp_cache_bounded_and_full_policy_hot_reloaded(tmp_path: Path) -> None:
    assert ig.__version__ == "1.6.5"
    assert CoprocessorPolicy().max_tracked_ips == 16384
    p_toml = tmp_path / 'policy.toml'
    pw = PolicyWatcher(p_toml, create_default=True)
    raw = p_toml.read_text(encoding='utf-8')
    raw = (
        raw.replace('mode = "observe"', 'mode = "enforce"')
        .replace('cpu_throttle_threshold = 0.85', 'cpu_throttle_threshold = 0.72')
        .replace('ram_throttle_threshold = 0.88', 'ram_throttle_threshold = 0.79')
        .replace('ddos_conn_per_sec = 100', 'ddos_conn_per_sec = 250')
        .replace('max_tracked_ips = 16384', 'max_tracked_ips = 512')
        .replace('hosts = []', 'hosts = ["198.51.100.77"]', 1)
    )
    p_toml.write_text(raw, encoding='utf-8')
    assert pw.reload_if_changed() is True
    assert pw.current.mode == 'enforce'
    assert pw.current.cpu_throttle_threshold == 0.72
    assert pw.current.ram_throttle_threshold == 0.79
    assert pw.current.ddos_conn_per_sec == 250
    assert pw.current.max_tracked_ips == 512

    guard = ig.IntentGuardCore(ig.DeterministicHashEmbedder(dim=384), cfg=ig.GuardConfig(state_file=None))
    cop = OSCoprocessor(guard=guard)
    await cop.apply_policy(pw.current)
    assert cop.mode == 'enforce'
    assert cop.cpu_throttle_threshold == 0.72
    assert cop.ram_throttle_threshold == 0.79
    assert cop.ddos_conn_per_sec == 250
    assert cop.max_tracked_ips == 512
    assert '198.51.100.77' in cop.blocked_hosts

    for batch in range(6):
        conns = [
            NetworkConnectionEntry(protocol="TCP", local_ip="192.168.1.10", local_port=20000 + i,
                                   remote_ip=f"198.51.{batch}.{(i % 250) + 1}", remote_port=443,
                                   state="ESTABLISHED", pid=4321, process_name="browser.exe")
            for i in range(400)
        ]
        cop.scan_network_traffic(connections=conns)
    assert len(cop._ip_conn_timestamps) <= 512
    assert len(cop._last_network_alerts) <= 256
