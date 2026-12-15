"""E2E tests for CLI installer, autonomous daemon, IPC bus, and HUD snapshot formatting."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from al3x38_intent_guard import CoprocessorIPCServer, GuardConfig, IntentGuardCore, OSCoprocessor, send_ipc_command
from al3x38_intent_guard.__main__ import main as cli_main
from al3x38_intent_guard.__main__ import run_daemon
from al3x38_intent_guard.desktop_widget import format_hud_snapshot
from al3x38_intent_guard.embedders import DeterministicHashEmbedder


def test_cli_install_and_doctor(tmp_path: Path) -> None:
    home = tmp_path / "guard_home"
    assert cli_main(["--home", str(home), "install"]) == 0
    assert (home / "policy.toml").is_file()
    assert cli_main(["--home", str(home), "doctor"]) == 0

async def test_ipc_bus_and_hud_snapshot(tmp_path: Path) -> None:
    home = tmp_path / "ipc_home"
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    cp = OSCoprocessor(guard, mode="observe")
    await cp.guard.set_session_goal("os_coprocessor_global", "Execute authorized local backups only")
    cp.active_system_prompt = "Execute authorized local backups only"
    cp.penalize_process(77701, "rogue_app.exe", penalty=0.75, reason="memory_spike", rss_mb=3000.0)

    srv = CoprocessorIPCServer(cp, state_dir=home)
    port = await srv.start()
    assert port > 0
    try:
        st = await send_ipc_command(home, {"cmd": "status"})
        assert st["ok"] is True and st["health"]["is_healthy"] is True
        snap = format_hud_snapshot(st)
        assert "OBSERVE" in snap["header"] and snap["recommended_pids"] == [(77701, "rogue_app.exe")]

        ev = await send_ipc_command(home, {"cmd": "evaluate_intent", "prompt": "check disk", "response": "ok"})
        assert ev["ok"] is True

        m_resp = await send_ipc_command(home, {"cmd": "set_mode", "mode": "enforce"})
        assert m_resp["mode"] == "enforce"

        wl_resp = await send_ipc_command(home, {"cmd": "whitelist_add", "name": "rogue_app.exe", "pid": 77701})
        assert wl_resp["ok"] is True and cp.process_ledger[77701].status == "ALLOW"

        rb_resp = await send_ipc_command(home, {"cmd": "rollback"})
        assert rb_resp["ok"] is True

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write((json.dumps({"cmd": "status", "token": "wrong_token"}) + "\n").encode("utf-8"))
        await writer.drain()
        bad_line = await reader.readline()
        writer.close()
        await writer.wait_closed()
        assert json.loads(bad_line.decode("utf-8"))["ok"] is False
    finally:
        await srv.stop()

    d_home = tmp_path / "daemon_home"
    await run_daemon(d_home, max_cycles=1)
    assert (d_home / "policy.toml").is_file()
    assert "ДЕМОН ОСТАНОВЛЕН" in format_hud_snapshot({"ok": False, "error": "offline"})["header"]
