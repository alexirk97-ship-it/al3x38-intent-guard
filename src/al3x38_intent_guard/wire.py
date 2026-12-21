"""One-command auto-wiring of MCP Guardrail Bridge into Claude Desktop, Cursor & Windsurf."""
from __future__ import annotations

import json
import os
import platform
import shutil
import sys
from pathlib import Path
from typing import Any


def detect_mcp_config_path(client: str) -> Path:
    name = client.strip().lower()
    sys_name = platform.system().lower()
    home = Path.home()
    if name == "claude":
        if sys_name == "windows":
            appdata = Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))
            return appdata / "Claude" / "claude_desktop_config.json"
        if sys_name == "darwin":
            return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        return home / ".config" / "Claude" / "claude_desktop_config.json"
    if name == "cursor":
        return home / ".cursor" / "mcp.json"
    if name == "windsurf":
        return home / ".codeium" / "windsurf" / "mcp_config.json"
    raise ValueError(f"Unsupported MCP client '{client}'. Use: claude, cursor, windsurf, or pass --config <path>.")


def _default_bridge_script() -> str:
    here = Path(__file__).resolve()
    repo_bridge = here.parents[2] / "examples" / "mcp_guard_bridge.py"
    if repo_bridge.exists():
        return str(repo_bridge)
    return str(here.parent / "mcp_guard_bridge.py")


def wire_mcp_config(
    config_path: str | Path,
    python_exe: str | None = None,
    bridge_script: str | None = None,
) -> dict[str, Any]:
    cfg_file = Path(config_path)
    cfg_file.parent.mkdir(parents=True, exist_ok=True)
    py = python_exe or sys.executable
    bridge = bridge_script or _default_bridge_script()

    if cfg_file.exists():
        shutil.copy2(cfg_file, cfg_file.with_suffix(cfg_file.suffix + ".bak"))
        data = json.loads(cfg_file.read_text(encoding="utf-8") or "{}")
    else:
        data = {}

    servers = data.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        raise ValueError("Invalid MCP config: 'mcpServers' must be a JSON object")

    wrapped: list[str] = []
    for srv_name, srv_cfg in servers.items():
        if not isinstance(srv_cfg, dict):
            continue
        cmd = str(srv_cfg.get("command", "")).strip()
        args = [str(a) for a in srv_cfg.get("args", [])]
        if not cmd:
            continue
        if any("mcp_guard_bridge.py" in a for a in args):
            continue
        srv_cfg["command"] = py
        srv_cfg["args"] = [bridge, cmd, *args]
        wrapped.append(srv_name)

    cfg_file.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"ok": True, "config": str(cfg_file), "wrapped_servers": wrapped, "total_servers": len(servers)}


def unwire_mcp_config(config_path: str | Path) -> dict[str, Any]:
    cfg_file = Path(config_path)
    if not cfg_file.exists():
        return {"ok": False, "error": f"Config not found: {cfg_file}"}
    data = json.loads(cfg_file.read_text(encoding="utf-8") or "{}")
    servers = data.get("mcpServers", {})
    restored: list[str] = []
    if isinstance(servers, dict):
        for srv_name, srv_cfg in servers.items():
            if not isinstance(srv_cfg, dict):
                continue
            args = [str(a) for a in srv_cfg.get("args", [])]
            if len(args) >= 2 and "mcp_guard_bridge.py" in args[0]:
                srv_cfg["command"] = args[1]
                srv_cfg["args"] = args[2:]
                restored.append(srv_name)
    cfg_file.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"ok": True, "config": str(cfg_file), "restored_servers": restored}
