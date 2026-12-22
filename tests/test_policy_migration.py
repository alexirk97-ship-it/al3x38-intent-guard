from pathlib import Path
import subprocess
import sys
import time
from al3x38_intent_guard.__main__ import claim_single_instance
from al3x38_intent_guard.policy_engine import PolicyWatcher

def test_policy_watcher_auto_migrates_missing_keys_cleanly(tmp_path: Path) -> None:
    p = tmp_path / "policy.toml"
    p.write_text(
        '[general]\n'
        'mode = "enforce"\n'
        'poll_interval_sec = 5.0\n\n'
        '[hardware_limits]\n'
        'cpu_throttle_threshold = 0.77\n\n'
        '[whitelist]\n'
        'hosts = ["127.0.0.1", "10.0.0.5"]\n',
        encoding="utf-8",
    )

    watcher = PolicyWatcher(p, create_default=True)
    assert watcher.current.mode == "enforce"
    assert watcher.current.cpu_throttle_threshold == 0.77
    assert "10.0.0.5" in watcher.current.whitelist_hosts
    assert watcher.current.max_tracked_ips == 16384

    migrated_txt = p.read_text(encoding="utf-8")
    # Новые ключи должны идти плотно после cpu_throttle_threshold без разрыва внутри [hardware_limits]
    assert "process_ram_limit_mb = 4096.0\nddos_conn_per_sec = 100\nmax_tracked_ips = 16384\nddos_window_sec = 2.0\n\n[whitelist]" in migrated_txt

def test_claim_single_instance_replaces_stale_pid(tmp_path: Path) -> None:
    # Запускаем безобидный фоновый процесс sleep, имитирующий зависший старый демон
    stale_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        pid_file = tmp_path / "daemon.pid"
        pid_file.write_text(str(stale_proc.pid), encoding="utf-8")

        new_pid_file = claim_single_instance(tmp_path, "daemon")
        assert new_pid_file == pid_file
        assert int(pid_file.read_text(encoding="utf-8")) != stale_proc.pid
        # Старый процесс должен завершиться
        stale_proc.wait(timeout=3.0)
        assert stale_proc.poll() is not None
    finally:
        if stale_proc.poll() is None:
            stale_proc.kill()


def test_ipc_syncs_ui_changes_to_policy_toml(tmp_path: Path) -> None:
    import asyncio
    from al3x38_intent_guard.ipc_bus import CoprocessorIPCServer
    from al3x38_intent_guard.os_coprocessor import OSCoprocessor
    from al3x38_intent_guard.policy_engine import PolicyWatcher

    pw = PolicyWatcher(tmp_path / "policy.toml", create_default=True)
    from al3x38_intent_guard import DeterministicHashEmbedder, GuardConfig, IntentGuardCore
    cp = OSCoprocessor(IntentGuardCore(DeterministicHashEmbedder(dim=64), cfg=GuardConfig(state_file=None)), mode="observe")
    cp.policy_watcher = pw
    srv = CoprocessorIPCServer(cp, state_dir=tmp_path)

    async def _run() -> None:
        await srv._dispatch({"cmd": "set_thresholds", "cpu_percent": 75.0, "ram_percent": 78.0, "process_ram_mb": 528.0})
        await srv._dispatch({"cmd": "set_mode", "mode": "enforce"})
        await srv._dispatch({"cmd": "whitelist_add", "name": "myapp.exe"})
        await srv._dispatch({"cmd": "blacklist_add", "name": "evil.exe"})

    asyncio.run(_run())
    saved_toml = (tmp_path / "policy.toml").read_text(encoding="utf-8")
    assert 'mode = "enforce"' in saved_toml
    assert "cpu_throttle_threshold = 0.75" in saved_toml
    assert "ram_throttle_threshold = 0.78" in saved_toml
    assert "process_ram_limit_mb = 528.0" in saved_toml
    assert "myapp.exe" in saved_toml
    assert "evil.exe" in saved_toml
