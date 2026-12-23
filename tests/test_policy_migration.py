import subprocess
import sys
from pathlib import Path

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
        await srv._dispatch({"cmd": "update_prompt", "prompt": "Protect kernel and block unauthorized hosts"})
        await srv._dispatch({"cmd": "whitelist_add", "name": "myapp.exe"})
        await srv._dispatch({"cmd": "blacklist_add", "name": "evil.exe"})
        await srv._dispatch({"cmd": "block_host", "host": "45.33.32.156", "reason": "C2_SERVER"})
        await srv._dispatch({"cmd": "driver_audit", "driver": "netfilter.sys", "sha256": "a" * 64, "status": "TRUSTED"})

    asyncio.run(_run())
    saved_toml = (tmp_path / "policy.toml").read_text(encoding="utf-8")
    assert 'mode = "enforce"' in saved_toml
    assert "Protect kernel and block unauthorized hosts" in saved_toml
    assert "cpu_throttle_threshold = 0.75" in saved_toml
    assert "ram_throttle_threshold = 0.78" in saved_toml
    assert "process_ram_limit_mb = 528.0" in saved_toml
    assert "myapp.exe" in saved_toml
    assert "evil.exe" in saved_toml
    assert "45.33.32.156" in saved_toml
    assert "netfilter.sys" in saved_toml


def test_default_state_dir_prefers_installed_system_dir_for_unprivileged_ui(tmp_path: Path, monkeypatch) -> None:
    import al3x38_intent_guard.__main__ as cli_mod

    sys_dir = tmp_path / "ProgramData" / "al3x38-intent-guard"
    user_dir = tmp_path / "AppData" / "al3x38-intent-guard"
    sys_dir.mkdir(parents=True)
    (sys_dir / "policy.toml").write_text('[general]\nmode = "enforce"\n', encoding="utf-8")

    monkeypatch.delenv("AL3X38_GUARD_HOME", raising=False)
    monkeypatch.setattr(cli_mod, "_system_and_user_state_dirs", lambda: (sys_dir, user_dir))
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: False)

    # Обычный юзер при установленной системной службе должен видеть единый sys_dir, а не создавать дубль в user_dir
    assert cli_mod.default_state_dir() == sys_dir
    assert not user_dir.exists()

def test_default_state_dir_elevates_and_migrates_user_policy_to_system_dir(tmp_path: Path, monkeypatch) -> None:
    import al3x38_intent_guard.__main__ as cli_mod

    sys_dir = tmp_path / "ProgramData" / "al3x38-intent-guard"
    user_dir = tmp_path / "AppData" / "al3x38-intent-guard"
    user_dir.mkdir(parents=True)
    (user_dir / "policy.toml").write_text('[general]\nmode = "enforce"\n', encoding="utf-8")

    monkeypatch.delenv("AL3X38_GUARD_HOME", raising=False)
    monkeypatch.setattr(cli_mod, "_system_and_user_state_dirs", lambda: (sys_dir, user_dir))
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: True)
    monkeypatch.setattr(cli_mod, "_harden_system_state_dir", lambda d: None)

    assert cli_mod.default_state_dir() == sys_dir
    assert (sys_dir / "policy.toml").read_text(encoding="utf-8") == '[general]\nmode = "enforce"\n'


def test_anti_poisoning_existing_system_policy_not_overwritten_by_user_dir(tmp_path: Path, monkeypatch) -> None:
    import al3x38_intent_guard.__main__ as cli_mod

    sys_dir = tmp_path / "ProgramData" / "al3x38-intent-guard"
    user_dir = tmp_path / "AppData" / "al3x38-intent-guard"
    sys_dir.mkdir(parents=True)
    user_dir.mkdir(parents=True)
    (sys_dir / "policy.toml").write_text('[general]\nmode = "enforce"\n', encoding="utf-8")
    (user_dir / "policy.toml").write_text('[general]\nmode = "observe"\n', encoding="utf-8")

    monkeypatch.delenv("AL3X38_GUARD_HOME", raising=False)
    monkeypatch.setattr(cli_mod, "_system_and_user_state_dirs", lambda: (sys_dir, user_dir))
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: True)
    monkeypatch.setattr(cli_mod, "_harden_system_state_dir", lambda d: None)

    assert cli_mod.default_state_dir() == sys_dir
    assert (sys_dir / "policy.toml").read_text(encoding="utf-8") == '[general]\nmode = "enforce"\n'

def test_unprivileged_process_cannot_hijack_via_local_user_policy(tmp_path: Path, monkeypatch) -> None:
    import al3x38_intent_guard.__main__ as cli_mod

    sys_dir = tmp_path / "ProgramData" / "al3x38-intent-guard"
    user_dir = tmp_path / "AppData" / "al3x38-intent-guard"
    sys_dir.mkdir(parents=True)
    user_dir.mkdir(parents=True)
    (sys_dir / "policy.toml").write_text('[general]\nmode = "enforce"\n', encoding="utf-8")
    (user_dir / "policy.toml").write_text('[general]\nmode = "observe"\n', encoding="utf-8")

    monkeypatch.delenv("AL3X38_GUARD_HOME", raising=False)
    monkeypatch.setattr(cli_mod, "_system_and_user_state_dirs", lambda: (sys_dir, user_dir))
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: False)

    # При наличии системной службы локальный файл юзера игнорируется
    assert cli_mod.default_state_dir() == sys_dir

def test_symlink_user_policy_rejected_during_elevation(tmp_path: Path, monkeypatch) -> None:
    import pytest

    import al3x38_intent_guard.__main__ as cli_mod

    sys_dir = tmp_path / "ProgramData" / "al3x38-intent-guard"
    user_dir = tmp_path / "AppData" / "al3x38-intent-guard"
    user_dir.mkdir(parents=True)
    secret_target = tmp_path / "secret.txt"
    secret_target.write_text("TOP_SECRET_DATA", encoding="utf-8")

    link_pol = user_dir / "policy.toml"
    try:
        link_pol.symlink_to(secret_target)
    except OSError:
        pytest.skip("Symlink creation requires developer mode or admin on Windows")

    monkeypatch.delenv("AL3X38_GUARD_HOME", raising=False)
    monkeypatch.setattr(cli_mod, "_system_and_user_state_dirs", lambda: (sys_dir, user_dir))
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: True)
    monkeypatch.setattr(cli_mod, "_harden_system_state_dir", lambda d: None)

    assert cli_mod.default_state_dir() == sys_dir
    assert not (sys_dir / "policy.toml").exists()

def test_harden_system_state_dir_enforces_acl_and_posix_modes(tmp_path: Path, monkeypatch) -> None:
    import al3x38_intent_guard.__main__ as cli_mod

    sdir = tmp_path / "guard_sys"
    sdir.mkdir()
    pol = sdir / "policy.toml"
    ep = sdir / "ipc_endpoint.json"
    pol.write_text('[general]\nmode = "enforce"\n', encoding="utf-8")
    ep.write_text('{"token":"abc"}', encoding="utf-8")

    recorded_cmds: list[list[str]] = []
    monkeypatch.setattr(cli_mod.platform, "system", lambda: "Windows")
    monkeypatch.setattr(cli_mod.subprocess, "run", lambda cmd, **kw: recorded_cmds.append(list(cmd)))
    cli_mod._harden_system_state_dir(sdir)
    assert len(recorded_cmds) == 2
    assert "/inheritance:r" in recorded_cmds[0]
    assert "*S-1-5-32-545:(OI)(CI)RX" in recorded_cmds[0]
    assert "*S-1-5-32-545" not in " ".join(recorded_cmds[1])

    chmod_calls: list[tuple[Path, int]] = []
    monkeypatch.setattr(cli_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(cli_mod.os, "chmod", lambda p, m: chmod_calls.append((Path(p), m)))
    cli_mod._harden_system_state_dir(sdir)
    modes = {p.name: oct(m) for p, m in chmod_calls}
    assert modes["guard_sys"] == "0o755"
    assert modes["policy.toml"] == "0o644"
    assert modes["ipc_endpoint.json"] == "0o600"


def test_unprivileged_claim_warns_and_preserves_protected_system_pid(tmp_path: Path, monkeypatch, capsys) -> None:
    import pytest
    psutil = pytest.importorskip("psutil")
    import pytest

    import al3x38_intent_guard.__main__ as cli_mod

    pid_file = tmp_path / "daemon.pid"
    pid_file.write_text("424242", encoding="utf-8")

    class ProtectedProc:
        def __init__(self, pid: int):
            self.pid = pid
        def terminate(self) -> None:
            raise psutil.AccessDenied(pid=self.pid)

    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [])
    monkeypatch.setattr(psutil, "Process", lambda pid: ProtectedProc(pid))

    with pytest.raises(PermissionError, match="Elevation"):
        cli_mod.claim_single_instance(tmp_path, "daemon")

    captured = capsys.readouterr()
    assert "424242" in captured.err
    assert pid_file.read_text(encoding="utf-8") == "424242"

def test_daemon_shutdown_requires_admin_authorization_when_privileged(tmp_path: Path, monkeypatch) -> None:
    import asyncio

    import al3x38_intent_guard.__main__ as cli_mod
    from al3x38_intent_guard import DeterministicHashEmbedder, GuardConfig, IntentGuardCore
    from al3x38_intent_guard.ipc_bus import CoprocessorIPCServer, send_ipc_command
    from al3x38_intent_guard.os_coprocessor import OSCoprocessor

    cp = OSCoprocessor(IntentGuardCore(DeterministicHashEmbedder(dim=64), cfg=GuardConfig(state_file=None)), mode="enforce")
    srv = CoprocessorIPCServer(cp, state_dir=tmp_path)

    async def _run() -> None:
        await srv.start()
        try:
            monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: True)
            denied = await send_ipc_command(tmp_path, {"cmd": "shutdown"})
            assert denied["ok"] is False
            assert denied["error"] == "admin_authorization_required"

            allowed = await send_ipc_command(tmp_path, {"cmd": "shutdown", "authorized_admin": True})
            assert allowed["ok"] is True
            assert allowed["shutdown"] is True
        finally:
            await srv.stop()

    asyncio.run(_run())


def test_default_state_dir_posix_env_override_and_readonly_fallback(tmp_path: Path, monkeypatch) -> None:
    import al3x38_intent_guard.__main__ as cli_mod

    # 1. POSIX пути (/etc и ~/.config)
    monkeypatch.delenv("AL3X38_GUARD_HOME", raising=False)
    monkeypatch.setattr(cli_mod.platform, "system", lambda: "Linux")
    s_dir, u_dir = cli_mod._system_and_user_state_dirs()
    assert str(s_dir).replace("\\", "/") == "/etc/al3x38-intent-guard"
    assert str(u_dir).replace("\\", "/").endswith("/.config/al3x38-intent-guard")

    # 2. Переопределение через AL3X38_GUARD_HOME
    custom_home = tmp_path / "custom_env_home"
    monkeypatch.setenv("AL3X38_GUARD_HOME", str(custom_home))
    assert cli_mod.default_state_dir() == custom_home

    # 3. Fallback в temp при OSError на запись в user_dir
    monkeypatch.delenv("AL3X38_GUARD_HOME", raising=False)
    ro_sys = tmp_path / "no_sys"
    ro_user = tmp_path / "ro_user"
    monkeypatch.setattr(cli_mod, "_system_and_user_state_dirs", lambda: (ro_sys, ro_user))
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: False)

    orig_mkdir = Path.mkdir
    def fail_mkdir(self: Path, *args, **kwargs):
        if self == ro_user:
            raise OSError("Read-only filesystem")
        return orig_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", fail_mkdir)
    fb = cli_mod.default_state_dir()
    assert fb.name == "al3x38-intent-guard"
    assert fb != ro_user

def test_migrate_toml_appends_whole_missing_section_and_ignores_corrupt_toml() -> None:
    from al3x38_intent_guard.policy_engine import _migrate_toml_missing_keys

    # 1. Невалидный TOML возвращается как есть без падения
    broken = "not = [valid toml"
    assert _migrate_toml_missing_keys(broken) == broken

    # 2. Отсутствующая целиком секция [widget] добавляется в конец с отступом
    partial = '[general]\nmode = "enforce"\n'
    migrated = _migrate_toml_missing_keys(partial)
    assert "[widget]" in migrated
    assert "enabled = true" in migrated

def test_ddos_ip_tracker_enforces_max_tracked_ips_memory_cap() -> None:
    from al3x38_intent_guard import DeterministicHashEmbedder, GuardConfig, IntentGuardCore
    from al3x38_intent_guard.os_coprocessor import NetworkConnectionEntry, OSCoprocessor

    cp = OSCoprocessor(IntentGuardCore(DeterministicHashEmbedder(dim=64), cfg=GuardConfig(state_file=None)), mode="enforce")
    cp.max_tracked_ips = 12
    # Имитируем 40 уникальных атакующих IP за 1 такт
    fake_conns = [
        NetworkConnectionEntry("tcp", "10.0.0.1", 50000 + i, f"203.0.113.{i}", 443, "SYN_RECV", 1234, "net.exe")
        for i in range(1, 41)
    ]
    cp.collect_network_connections = lambda: fake_conns  # type: ignore[method-assign]
    cp.scan_network_traffic()
    # Кэш активных IP строго ограничен потолком max_tracked_ips = 12 (утечка памяти исключена)
    assert len(cp._ip_conn_timestamps) <= 12

def test_partial_threshold_updates_and_cli_doctor_status(tmp_path: Path, capsys) -> None:
    from al3x38_intent_guard import DeterministicHashEmbedder, GuardConfig, IntentGuardCore
    from al3x38_intent_guard.__main__ import main as cli_main
    from al3x38_intent_guard.os_coprocessor import OSCoprocessor

    cp = OSCoprocessor(IntentGuardCore(DeterministicHashEmbedder(dim=64), cfg=GuardConfig(state_file=None)), mode="observe")
    r1 = cp.update_thresholds(cpu_percent=61.0)
    assert r1["cpu_percent"] == 61.0
    r2 = cp.update_thresholds(ram_percent=72.0)
    assert r2["ram_percent"] == 72.0
    r3 = cp.update_thresholds(process_ram_mb=1536.0)
    assert r3["process_ram_mb"] == 1536.0

    # CLI doctor и status на пустом home (когда демон не запущен)
    h = tmp_path / "doc_home"
    assert cli_main(["--home", str(h), "doctor"]) == 0
    assert cli_main(["--home", str(h), "status"]) == 1


def test_linux_posix_real_permissions_and_privilege_split(tmp_path: Path, monkeypatch) -> None:
    import os
    import stat
    import sys

    import pytest

    import al3x38_intent_guard.__main__ as cli_mod

    if sys.platform == "win32":
        pytest.skip("POSIX real file mode test runs on Linux/macOS")

    sys_dir = tmp_path / "etc_guard"
    user_dir = tmp_path / "user_guard"
    user_dir.mkdir(parents=True)
    (user_dir / "policy.toml").write_text('[general]\nmode = "enforce"\n', encoding="utf-8")

    # 1. Имитируем повышение прав до root: перенос из ~/.config в /etc + реальный chmod 0755 / 0644 / 0600
    monkeypatch.delenv("AL3X38_GUARD_HOME", raising=False)
    monkeypatch.setattr(cli_mod, "_system_and_user_state_dirs", lambda: (sys_dir, user_dir))
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: True)

    resolved_admin = cli_mod.default_state_dir()
    assert resolved_admin == sys_dir
    ep_file = sys_dir / "ipc_endpoint.json"
    ep_file.write_text('{"port": 51234, "token": "secret"}', encoding="utf-8")
    cli_mod._harden_system_state_dir(sys_dir)

    assert stat.S_IMODE(os.stat(sys_dir).st_mode) == 0o755
    assert stat.S_IMODE(os.stat(sys_dir / "policy.toml").st_mode) == 0o644
    assert stat.S_IMODE(os.stat(ep_file).st_mode) == 0o600

    # 2. Переход в обычного пользователя: выбирается единый sys_dir, дубль в user_dir не перетирает sys_dir
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: False)
    assert cli_mod.default_state_dir() == sys_dir


def test_policy_watcher_detects_content_tampering_even_when_mtime_is_spoofed(tmp_path: Path) -> None:
    import os

    from al3x38_intent_guard.policy_engine import PolicyWatcher

    p = tmp_path / "policy.toml"
    p.write_text('[general]\nmode = "observe"\n', encoding="utf-8")
    pw = PolicyWatcher(p, create_default=False)
    assert pw.current.mode == "observe"
    orig_stat = p.stat()

    # Атакующий меняет содержимое, но откатывает st_mtime_ns назад (timestomping)
    p.write_text('[general]\nmode = "enforce"\n', encoding="utf-8")
    os.utime(p, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))

    assert pw.reload_if_changed() is True
    assert pw.current.mode == "enforce"

def test_runtime_memory_tamper_detected_and_healed_from_disk_policy(tmp_path: Path) -> None:
    import asyncio

    from al3x38_intent_guard import DeterministicHashEmbedder, GuardConfig, IntentGuardCore
    from al3x38_intent_guard.os_coprocessor import OSCoprocessor
    from al3x38_intent_guard.policy_engine import PolicyWatcher

    p = tmp_path / "policy.toml"
    p.write_text(
        '[general]\nmode = "enforce"\n\n[blacklist]\nprocesses = ["malware.exe"]\nhosts = ["45.33.32.156"]\n',
        encoding="utf-8",
    )
    pw = PolicyWatcher(p, create_default=False)
    cp = OSCoprocessor(IntentGuardCore(DeterministicHashEmbedder(dim=64), cfg=GuardConfig(state_file=None)), mode="observe")
    cp.policy_watcher = pw

    async def _run() -> None:
        await cp.apply_policy(pw.current)
        assert cp.mode == "enforce"
        assert "malware.exe" in cp.blacklist_processes

        # Имитация атаки на RAM: прямой патч полей процесса в обход API
        cp.mode = "observe"
        cp.blacklist_processes.clear()
        cp.blocked_hosts.clear()

        health = await cp.self_diagnose_and_heal()
        # Демон обязан обнаружить нарушение HMAC-пломбы и восстановить политику с диска
        assert health["is_healthy"] is False
        assert cp.mode == "enforce"
        assert "malware.exe" in cp.blacklist_processes
        assert "45.33.32.156" in cp.blocked_hosts
        assert any(tx.action == "memory_tamper_healed" for tx in cp._transactions)

    asyncio.run(_run())

def test_policy_watcher_rejects_symlink_policy_file(tmp_path: Path) -> None:
    import pytest

    from al3x38_intent_guard.policy_engine import PolicyWatcher

    real_target = tmp_path / "real.toml"
    real_target.write_text('[general]\nmode = "enforce"\n', encoding="utf-8")
    link_pol = tmp_path / "policy.toml"
    try:
        link_pol.symlink_to(real_target)
    except OSError:
        pytest.skip("Symlinks require admin or dev mode on Windows")

    pw = PolicyWatcher(link_pol, create_default=False)
    assert pw.reload_if_changed() is False


def test_cli_uninstall_blocks_unprivileged_system_dir_and_purges_user_dir(tmp_path: Path, monkeypatch, capsys) -> None:
    import json

    import al3x38_intent_guard.__main__ as cli_mod

    sys_dir = tmp_path / "ProgramData" / "al3x38-intent-guard"
    user_dir = tmp_path / "AppData" / "al3x38-intent-guard"
    sys_dir.mkdir(parents=True)
    user_dir.mkdir(parents=True)
    (sys_dir / "policy.toml").write_text('[general]\nmode = "enforce"\n', encoding="utf-8")
    (user_dir / "policy.toml").write_text('[general]\nmode = "observe"\n', encoding="utf-8")

    monkeypatch.setattr(cli_mod, "_system_and_user_state_dirs", lambda: (sys_dir, user_dir))
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: False)
    monkeypatch.setattr(cli_mod.subprocess, "run", lambda *a, **kw: type("R", (), {"returncode": 0, "stdout": "ok", "stderr": ""})())

    # 1. Обычный пользователь не может удалить системную службу
    rc_denied = cli_mod.main(["--home", str(sys_dir), "uninstall", "--purge"])
    assert rc_denied == 1
    assert (sys_dir / "policy.toml").is_file()

    # 2. Свой пользовательский каталог обычный пользователь удаляет с --purge
    capsys.readouterr()
    rc_ok = cli_mod.main(["--home", str(user_dir), "uninstall", "--purge"])
    assert rc_ok == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["purged"] is True
    assert not user_dir.exists()


def test_real_daemon_ipc_status_stop_and_metrics_cli_lifecycle(tmp_path: Path, capsys) -> None:
    import asyncio
    import json
    import threading
    import time

    from al3x38_intent_guard.__main__ import main as cli_main
    from al3x38_intent_guard.__main__ import run_daemon

    sdir = tmp_path / "live_daemon_home"
    assert cli_main(["--home", str(sdir), "install"]) == 0
    capsys.readouterr()

    # Запускаем реальный run_daemon в фоновом потоке с реальным TCP/IPC сокетом
    def _daemon_worker() -> None:
        asyncio.run(run_daemon(sdir))

    th = threading.Thread(target=_daemon_worker, daemon=True)
    th.start()

    ep_file = sdir / "ipc_endpoint.json"
    for _ in range(80):
        if ep_file.is_file():
            break
        time.sleep(0.1)
    assert ep_file.is_file()

    # 1. Реальный CLI запрос status к живому демону по IPC
    assert cli_main(["--home", str(sdir), "status"]) == 0
    st_out = json.loads(capsys.readouterr().out)
    assert st_out["ok"] is True
    assert st_out["health"]["mode"] == "observe"

    # 2. Реальный CLI снимок Prometheus metrics
    assert cli_main(["--home", str(sdir), "metrics"]) == 0
    m_out = capsys.readouterr().out
    assert "al3x38_guard_" in m_out

    # 3. Реальная остановка живого демона через CLI stop -> IPC shutdown
    assert cli_main(["--home", str(sdir), "stop"]) == 0
    stop_out = json.loads(capsys.readouterr().out)
    assert stop_out.get("ok") is True
    th.join(timeout=6.0)
    assert not th.is_alive()

    # 4. Штатное удаление через CLI uninstall --purge
    assert cli_main(["--home", str(sdir), "uninstall", "--purge"]) == 0
    assert not sdir.exists()


def test_real_cli_wire_unwire_and_standalone_memory_seal_fallback(tmp_path: Path, capsys) -> None:
    import asyncio
    import json

    from al3x38_intent_guard import DeterministicHashEmbedder, GuardConfig, IntentGuardCore
    from al3x38_intent_guard.__main__ import main as cli_main
    from al3x38_intent_guard.os_coprocessor import OSCoprocessor

    mcp_cfg = tmp_path / "claude_desktop_config.json"
    mcp_cfg.write_text(
        json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["-y", "server-fs"]}}}),
        encoding="utf-8",
    )

    assert cli_main(["wire", "--client", "claude", "--config", str(mcp_cfg)]) == 0
    w_out = json.loads(capsys.readouterr().out)
    assert w_out["ok"] is True

    assert cli_main(["unwire", "--client", "claude", "--config", str(mcp_cfg)]) == 0
    u_out = json.loads(capsys.readouterr().out)
    assert u_out["ok"] is True

    # Проверка самовосстановления HMAC-пломбы памяти при отсутствии policy_watcher
    cp = OSCoprocessor(IntentGuardCore(DeterministicHashEmbedder(dim=64), cfg=GuardConfig(state_file=None)), mode="enforce")
    cp.seal_runtime_policy()
    cp.mode = "observe"
    health = asyncio.run(cp.self_diagnose_and_heal())
    assert health["is_healthy"] is False
    assert cp.mode == "enforce"


def test_live_daemon_full_periodic_tick_and_hot_reload_from_disk(tmp_path: Path, capsys) -> None:
    import asyncio
    import json
    import threading
    import time

    from al3x38_intent_guard.__main__ import main as cli_main
    from al3x38_intent_guard.__main__ import run_daemon

    sdir = tmp_path / "tick_daemon_home"
    assert cli_main(["--home", str(sdir), "install"]) == 0
    capsys.readouterr()

    th = threading.Thread(target=lambda: asyncio.run(run_daemon(sdir)), daemon=True)
    th.start()

    ep_file = sdir / "ipc_endpoint.json"
    for _ in range(80):
        if ep_file.is_file():
            break
        time.sleep(0.1)
    assert ep_file.is_file()

    # Меняем policy.toml на диске и ждём >2.3с, чтобы сработал реальный периодический тик run_daemon
    pol = sdir / "policy.toml"
    pol.write_text(pol.read_text(encoding="utf-8").replace('mode = "observe"', 'mode = "enforce"', 1), encoding="utf-8")
    time.sleep(2.4)

    assert cli_main(["--home", str(sdir), "status"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["ok"] is True
    assert st["health"]["mode"] == "enforce"

    assert cli_main(["--home", str(sdir), "stop"]) == 0
    capsys.readouterr()
    th.join(timeout=6.0)
    assert not th.is_alive()

def test_cli_linux_systemd_register_uninstall_and_os_tool_failures(tmp_path: Path, monkeypatch, capsys) -> None:
    import json
    import subprocess as sp

    import al3x38_intent_guard.__main__ as cli_mod

    # 1. Имитируем Linux root с активным /etc/systemd/system для install --register и uninstall --purge
    etc_sys = tmp_path / "etc_systemd_system"
    etc_sys.mkdir(parents=True)
    sdir = tmp_path / "etc_guard"

    monkeypatch.setattr(cli_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: True)
    monkeypatch.setattr(cli_mod, "_system_and_user_state_dirs", lambda: (sdir, tmp_path / "u_guard"))

    orig_path = cli_mod.Path
    def patched_path(p):
        if str(p) == "/etc/systemd/system":
            return etc_sys
        if str(p) == "/etc/systemd/system/al3x38-intent-guard.service":
            return etc_sys / "al3x38-intent-guard.service"
        return orig_path(p)

    monkeypatch.setattr(cli_mod, "Path", patched_path)
    monkeypatch.setattr(cli_mod.subprocess, "run", lambda *a, **kw: type("R", (), {"returncode": 0, "stdout": "ok", "stderr": ""})())

    assert cli_mod.main(["--home", str(sdir), "install", "--register"]) == 0
    inst_out = json.loads(capsys.readouterr().out)
    assert inst_out["ok"] is True
    assert inst_out["registered"] is True
    assert (etc_sys / "al3x38-intent-guard.service").is_file()

    assert cli_mod.main(["--home", str(sdir), "uninstall", "--purge"]) == 0
    uninst_out = json.loads(capsys.readouterr().out)
    assert uninst_out["ok"] is True
    assert uninst_out["unregistered"] is True
    assert not (etc_sys / "al3x38-intent-guard.service").exists()

    # 2. Обработка OSError при отсутствии systemctl / schtasks
    def fail_run(*a, **kw):
        raise OSError("systemctl not found")

    monkeypatch.setattr(cli_mod.subprocess, "run", fail_run)
    res_err = cli_mod.uninstall_os_service(tmp_path / "nonexistent_dir", purge=False)
    assert res_err["ok"] is True
    assert "systemctl not found" in res_err["detail"]
    monkeypatch.undo()

    # 3. Точка входа python -m al3x38_intent_guard --help
    r_help = sp.run([sys.executable, "-m", "al3x38_intent_guard", "--help"], capture_output=True, text=True, check=False)
    assert r_help.returncode == 0
    assert "uninstall" in r_help.stdout


def test_main_headless_streams_auto_wire_and_claim_fallback_without_psutil(tmp_path: Path, monkeypatch) -> None:
    import builtins
    import signal

    import al3x38_intent_guard.__main__ as cli_mod

    # 1. Режим pythonw.exe (sys.stdout is None, sys.stderr is None) + автодетектор wire/unwire без --config
    fake_claude = tmp_path / "claude_auto.json"
    fake_claude.write_text('{"mcpServers": {}}', encoding="utf-8")
    monkeypatch.setattr(cli_mod, "detect_mcp_config_path", lambda client: fake_claude)
    monkeypatch.setattr(cli_mod.sys, "stdout", None)
    monkeypatch.setattr(cli_mod.sys, "stderr", None)
    assert cli_mod.main(["wire", "--client", "claude"]) == 0
    assert cli_mod.main(["unwire", "--client", "claude"]) == 0
    monkeypatch.undo()

    # 2. Windows install --register (sc.exe query) + _harden_system_state_dir для обычного пользователя (early return)
    monkeypatch.setattr(cli_mod.platform, "system", lambda: "Windows")
    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: False)
    u_win = tmp_path / "win_user_dir"
    u_win.mkdir()
    cli_mod._harden_system_state_dir(u_win)

    monkeypatch.setattr(cli_mod, "_is_privileged_user", lambda: True)
    monkeypatch.setattr(cli_mod.subprocess, "run", lambda *a, **kw: type("R", (), {"returncode": 0, "stdout": "RUNNING", "stderr": ""})())
    res_w = cli_mod.install_os_service(tmp_path / "win_sys_dir", register_system=True)
    assert res_w["registered"] is True
    monkeypatch.undo()

    # 3. Резервная ветка claim_single_instance при отсутствии psutil (os.kill + ProcessLookupError)
    sdir = tmp_path / "no_psutil_home"
    sdir.mkdir()
    (sdir / "daemon.pid").write_text("999998", encoding="utf-8")

    orig_import = builtins.__import__
    def no_psutil_import(name, *args, **kwargs):
        if name == "psutil":
            raise ImportError("psutil disabled")
        return orig_import(name, *args, **kwargs)

    killed_signals: list[tuple[int, int]] = []
    def fake_kill(pid: int, sig: int) -> None:
        killed_signals.append((pid, sig))
        if sig == 0 and len(killed_signals) > 1:
            raise ProcessLookupError("terminated")

    monkeypatch.setattr(builtins, "__import__", no_psutil_import)
    monkeypatch.setattr(cli_mod.os, "kill", fake_kill)
    pid_path = cli_mod.claim_single_instance(sdir, "daemon")
    assert pid_path.is_file()
    assert any(s == signal.SIGTERM for _, s in killed_signals)


def test_daemon_with_prometheus_enabled_widget_pid_lifecycle_and_stop_already_stopped(tmp_path: Path, monkeypatch, capsys) -> None:
    import asyncio
    import json
    import subprocess as sp
    import sys as _sys
    import threading
    import time
    import types

    import al3x38_intent_guard.__main__ as cli_mod
    import al3x38_intent_guard.desktop_widget as dw_mod

    # 1. stop на пустом каталоге -> already_stopped = True
    empty_dir = tmp_path / "empty_stop_home"
    assert cli_mod.main(["--home", str(empty_dir), "stop"]) == 0
    assert json.loads(capsys.readouterr().out)["already_stopped"] is True

    # 2. widget CLI когда tkinter доступен -> создаёт и удаляет widget.pid
    w_dir = tmp_path / "widget_cli_home"
    launched_with: list[Path] = []
    monkeypatch.setitem(_sys.modules, "tkinter", types.ModuleType("tkinter"))
    monkeypatch.setattr(dw_mod, "launch_widget", lambda sd: launched_with.append(sd))
    assert cli_mod.main(["--home", str(w_dir), "widget"]) == 0
    assert launched_with == [w_dir]
    assert not (w_dir / "widget.pid").exists()

    # 3. run_daemon с prometheus_enabled = true в policy.toml (строки 310-315) + live stop
    prom_dir = tmp_path / "prom_daemon_home"
    assert cli_mod.main(["--home", str(prom_dir), "install"]) == 0
    capsys.readouterr()
    pol = prom_dir / "policy.toml"
    pol.write_text(
        pol.read_text(encoding="utf-8").replace("enabled = false", "enabled = true", 1).replace("port = 9095", "port = 0", 1),
        encoding="utf-8",
    )
    th = threading.Thread(target=lambda: asyncio.run(cli_mod.run_daemon(prom_dir)), daemon=True)
    th.start()
    ep_file = prom_dir / "ipc_endpoint.json"
    for _ in range(80):
        if ep_file.is_file():
            break
        time.sleep(0.1)
    assert ep_file.is_file()
    assert cli_mod.main(["--home", str(prom_dir), "stop"]) == 0
    capsys.readouterr()
    th.join(timeout=6.0)
    assert not th.is_alive()

    # 4. uninstall_os_service с живым зависшим PID в daemon.pid + claim_single_instance с --home в cmdline
    stale_dir = tmp_path / "stale_proc_home"
    stale_dir.mkdir()
    sleeper = sp.Popen([_sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        (stale_dir / "daemon.pid").write_text(str(sleeper.pid), encoding="utf-8")
        (stale_dir / "ipc_endpoint.json").write_text('{"port": 65534, "token": "bad"}', encoding="utf-8")
        res_u = cli_mod.uninstall_os_service(stale_dir, purge=True)
        assert res_u["ok"] is True
        assert res_u["purged"] is True
    finally:
        if sleeper.poll() is None:
            sleeper.kill()


def test_claim_single_instance_cmdline_match_kill_fallback_and_posix_geteuid(tmp_path: Path, monkeypatch) -> None:
    import subprocess as sp
    import sys as _sys

    import al3x38_intent_guard.__main__ as cli_mod

    # 1. Ветка POSIX os.geteuid() == 0 в _is_privileged_user и os.chmod на policy.toml / ipc_endpoint.json
    monkeypatch.setattr(cli_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(cli_mod.os, "geteuid", lambda: 0, raising=False)
    assert cli_mod._is_privileged_user() is True
    p_dir = tmp_path / "posix_chmod_dir"
    p_dir.mkdir()
    (p_dir / "policy.toml").write_text('[general]\nmode = "enforce"\n', encoding="utf-8")
    (p_dir / "ipc_endpoint.json").write_text('{"port": 1234, "token": "abc"}', encoding="utf-8")
    chmod_calls: list[tuple[Path, int]] = []
    monkeypatch.setattr(cli_mod.os, "chmod", lambda path, mode: chmod_calls.append((Path(path), mode)))
    cli_mod._harden_system_state_dir(p_dir)
    assert any(m == 0o600 for _, m in chmod_calls)
    monkeypatch.undo()

    # 2. claim_single_instance обнаруживает процесс по cmdline с --home и добивает через pr.kill() при TimeoutExpired
    import pytest
    pytest.importorskip("psutil")
    sdir = tmp_path / "cmdline_kill_home"
    sdir.mkdir()
    py_bin = str(Path(_sys.base_prefix) / "python.exe") if _sys.platform == "win32" else _sys.executable
    stubborn = sp.Popen(
        [
            py_bin,
            "-c",
            "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
            "al3x38_intent_guard",
            "daemon",
            "--home",
            str(sdir),
        ]
    )
    try:
        import time
        time.sleep(0.3)
        pid_f = cli_mod.claim_single_instance(sdir, "daemon")
        assert pid_f.is_file()
        stubborn.wait(timeout=3.0)
        assert stubborn.poll() is not None
    finally:
        if stubborn.poll() is None:
            stubborn.kill()


def test_harden_process_memory_windows_linux_and_systemd_directives(tmp_path: Path, monkeypatch) -> None:
    import ctypes
    import types

    import al3x38_intent_guard.__main__ as cli_mod

    # 1. Нативная проверка текущей ОС
    res_native = cli_mod.harden_process_memory()
    assert res_native["ok"] is True
    assert res_native["mechanism"] in ("win32_process_dacl_hardened", "prctl_PR_SET_DUMPABLE_0", "none")

    # 2. Проверка ветки Linux prctl(PR_SET_DUMPABLE=4, 0) и директив изоляции в unit-файле
    prctl_calls: list[tuple[int, int]] = []
    fake_libc = types.SimpleNamespace(prctl=lambda opt, arg2, arg3, arg4, arg5: prctl_calls.append((opt, arg2)) or 0)
    monkeypatch.setattr(cli_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ctypes, "CDLL", lambda name, **kw: fake_libc)
    res_lin = cli_mod.harden_process_memory()
    assert res_lin["ok"] is True
    assert res_lin["mechanism"] == "prctl_PR_SET_DUMPABLE_0"
    assert prctl_calls == [(4, 0)]

    inst = cli_mod.install_os_service(tmp_path / "lin_unit_dir", register_system=False)
    unit_body = Path(inst["manifest"]).read_text(encoding="utf-8")
    assert "NoNewPrivileges=yes" in unit_body
    assert "ProtectSystem=full" in unit_body
    assert "PrivateTmp=yes" in unit_body


def test_real_uninstall_purge_while_live_daemon_running_on_disk(tmp_path: Path, capsys) -> None:
    """Проверяет, что uninstall --purge корректно останавливает живой демон и удаляет state_dir без блокировки файлов ОС."""
    import asyncio
    import threading
    import time

    from al3x38_intent_guard.__main__ import main as cli_main
    from al3x38_intent_guard.__main__ import run_daemon

    sdir = tmp_path / "live_purge_home"
    assert cli_main(["--home", str(sdir), "install"]) == 0
    capsys.readouterr()

    th = threading.Thread(target=lambda: asyncio.run(run_daemon(sdir)), daemon=True)
    th.start()

    ep_file = sdir / "ipc_endpoint.json"
    for _ in range(80):
        if ep_file.is_file():
            break
        time.sleep(0.1)
    assert ep_file.is_file()

    # Вызываем uninstall --purge прямо на работающем демоне!
    rc = cli_main(["--home", str(sdir), "uninstall", "--purge"])
    assert rc == 0
    th.join(timeout=6.0)
    assert not th.is_alive()
    assert not sdir.exists()


def test_real_timestomp_utime_bypass_attempt_and_os_dumpable_state(tmp_path: Path) -> None:
    """Проверяет реальный откат mtime через os.utime() против PolicyWatcher и реальный системный вызов harden_process_memory."""
    import ctypes
    import os
    import platform

    from al3x38_intent_guard.__main__ import harden_process_memory
    from al3x38_intent_guard.policy_engine import PolicyWatcher

    pol_path = tmp_path / "policy.toml"
    watcher = PolicyWatcher(pol_path)
    assert watcher.current.mode == "observe"

    orig_st = pol_path.stat()
    # Злоумышленник меняет содержимое файла и откатывает mtime назад на прежнее значение
    pol_path.write_text(pol_path.read_text(encoding="utf-8").replace('mode = "observe"', 'mode = "enforce"', 1), encoding="utf-8")
    os.utime(pol_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

    assert watcher.reload_if_changed() is True
    assert watcher.current.mode == "enforce"

    # Реальный вызов harden_process_memory() в ядро текущей ОС без моков
    res = harden_process_memory()
    assert res["ok"] is True
    if platform.system().lower() == "linux":
        libc = ctypes.CDLL("libc.so.6")
        # PR_GET_DUMPABLE = 3 -> после PR_SET_DUMPABLE(0) ядро Linux обязано вернуть 0
        assert libc.prctl(3, 0, 0, 0, 0) == 0


def test_cross_platform_windows_branches_on_linux_and_release_containment(tmp_path: Path, monkeypatch) -> None:
    """Покрывает ветки Windows в os_coprocessor.py и __main__.py при запуске на Linux."""
    import ctypes
    import types

    import al3x38_intent_guard.__main__ as cli_mod
    import al3x38_intent_guard.os_coprocessor as ocp_mod
    from al3x38_intent_guard import DeterministicHashEmbedder, GuardConfig, IntentGuardCore

    # 1. Ветка Win32 SDDL DACL в harden_process_memory() на любой ОС
    fake_k32 = types.SimpleNamespace(
        GetCurrentProcess=lambda: 1,
        LocalFree=lambda p: None,
    )
    fake_adv = types.SimpleNamespace(
        ConvertStringSecurityDescriptorToSecurityDescriptorW=lambda sddl, rev, out_p, out_sz: True,
        SetKernelObjectSecurity=lambda h, info, sd: True,
    )
    monkeypatch.setattr(cli_mod.platform, "system", lambda: "Windows")
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: fake_adv if "advapi32" in name.lower() else fake_k32, raising=False)
    res_w = cli_mod.harden_process_memory()
    assert res_w["ok"] is True
    assert res_w["mechanism"] == "win32_process_dacl_hardened"
    monkeypatch.undo()

    # 2. Ветки Windows в OSCoprocessor: verify_kernel_drivers (.sys) + release_process_containment
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=64), cfg=GuardConfig(state_file=None))
    cp = ocp_mod.OSCoprocessor(guard, mode="enforce")
    sys32 = tmp_path / "drivers"
    sys32.mkdir()
    drv = sys32 / "good_drv.sys"
    drv.write_bytes(b"MZ_FAKE_SYS_DRIVER_BYTES")
    import hashlib
    good_sha = hashlib.sha256(b"MZ_FAKE_SYS_DRIVER_BYTES").hexdigest()

    monkeypatch.setattr(ocp_mod.platform, "system", lambda: "Windows")
    cp.trusted_driver_hashes["good_drv.sys"] = good_sha
    entry_ok = cp.verify_driver_file(drv)
    assert entry_ok.trusted is True
    cp.trusted_driver_hashes["good_drv.sys"] = "0" * 64
    entry_bad = cp.verify_driver_file(drv)
    assert entry_bad.trusted is False

    # Освобождение kernel containment для несуществующего/незаблокированного PID
    assert cp.release_kernel_containment(999991) is False


def test_claim_single_instance_handles_none_stderr_under_pythonw(tmp_path: Path, monkeypatch) -> None:
    """Проверяет, что claim_single_instance корректно работает при sys.stderr is None (pythonw.exe / фоновый демон) без моков."""
    import os

    import pytest

    import al3x38_intent_guard.__main__ as cli_mod

    sdir = tmp_path / "pythonw_none_stderr"
    sdir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(sys, "stderr", None)

    if os.name == "nt":
        # На Windows PID 4 — реальный системный процесс ядра (System), должен защищаться и выбрасывать PermissionError
        (sdir / "daemon.pid").write_text("4", encoding="utf-8")
        with pytest.raises(PermissionError):
            cli_mod.claim_single_instance(sdir, "daemon")
    else:
        # На Linux/POSIX проверяем реальную очистку устаревшего PID и защиту PID 1 (если запущено не от root)
        (sdir / "daemon.pid").write_text("999998", encoding="utf-8")
        pid_f = cli_mod.claim_single_instance(sdir, "daemon")
        assert int(pid_f.read_text(encoding="utf-8").strip()) == os.getpid()
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            (sdir / "daemon.pid").write_text("1", encoding="utf-8")
            with pytest.raises(PermissionError):
                cli_mod.claim_single_instance(sdir, "daemon")
