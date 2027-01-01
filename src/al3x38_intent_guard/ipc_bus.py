"""Authenticated local IPC bus for real-time Co-Processor telemetry, intent checks, and operator commands."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
from dataclasses import asdict
from pathlib import Path
from typing import Any

from ._async_compat import compat_wait_for
from .core import StepTelemetry
from .os_coprocessor import OSCoprocessor

ALLOWED_IPC_COMMANDS: frozenset[str] = frozenset({
    "status", "approve_kill", "whitelist_add", "whitelist_remove",
    "blacklist_add", "blacklist_remove", "rollback", "set_mode",
    "update_prompt", "set_thresholds", "driver_audit", "scan_drivers", "get_drivers", "clear_history", "evaluate_intent", "list_running_processes", "list_network_connections", "block_host", "unblock_host", "shutdown",
})

class CoprocessorIPCServer:
    """Lightweight asyncio JSON-line IPC server authenticated via local BLAKE2b token."""

    def __init__(self, coprocessor: OSCoprocessor, state_dir: str | Path, host: str = "127.0.0.1", port: int = 0) -> None:
        self.coprocessor = coprocessor
        self.state_dir = Path(state_dir)
        self.persist_file = self.state_dir / 'runtime_state.json'
        self.coprocessor.load_persistent_state(self.persist_file)
        self.coprocessor.scan_system_drivers(limit=15)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.host = host
        self.port = int(port)
        self.token: str = secrets.token_hex(24)
        self.endpoint_file = self.state_dir / "ipc_endpoint.json"
        self._server: asyncio.AbstractServer | None = None

    def _sync_policy_toml(self) -> None:
        """Persists all live UI adjustments (mode, prompt, thresholds, processes, network hosts, paths, drivers) to policy.toml."""
        pol_path = self.state_dir / "policy.toml"
        if pol_path.is_symlink() or not pol_path.is_file():
            return
        try:
            if getattr(pol_path.stat(), "st_nlink", 1) > 1:
                return
            raw_bytes = pol_path.read_bytes()
            pw = getattr(self.coprocessor, "policy_watcher", None)
            if pw is not None and getattr(pw, "_last_digest", None):
                if pw._digest_bytes(raw_bytes) != pw._last_digest:
                    return
            raw = raw_bytes.decode("utf-8")
            cp = self.coprocessor
            wl_hosts = sorted(getattr(cp, "whitelist_hosts", set()))
            bl_hosts = sorted(getattr(cp, "blocked_hosts", set()))
            wl_paths = sorted(getattr(cp, "whitelist_paths", set()))
            bl_execs = sorted(getattr(cp, "blacklist_executables", set()))
            drv_hashes = dict(sorted(getattr(cp, "trusted_driver_hashes", {}).items()))
            drv_inline = "{ " + ", ".join(f"{json.dumps(k)} = {json.dumps(v)}" for k, v in drv_hashes.items()) + " }" if drv_hashes else "{}"

            out_lines: list[str] = []
            cur_sec = ""
            for ln in raw.splitlines():
                s = ln.strip()
                if s.startswith("[") and s.endswith("]"):
                    cur_sec = s[1:-1].strip()
                    out_lines.append(ln)
                    continue
                if "=" in s and not s.startswith("#"):
                    k = s.split("=", 1)[0].strip()
                    if cur_sec == "general" and k == "mode":
                        out_lines.append(f"mode = {json.dumps(cp.mode)}")
                        continue
                    if cur_sec == "intent" and k == "system_prompt":
                        out_lines.append(f"system_prompt = {json.dumps(cp.active_system_prompt, ensure_ascii=False)}")
                        continue
                    if cur_sec == "hardware_limits" and k == "cpu_throttle_threshold":
                        out_lines.append(f"cpu_throttle_threshold = {cp.cpu_throttle_threshold:.2f}")
                        continue
                    if cur_sec == "hardware_limits" and k == "ram_throttle_threshold":
                        out_lines.append(f"ram_throttle_threshold = {cp.ram_throttle_threshold:.2f}")
                        continue
                    if cur_sec == "hardware_limits" and k == "process_ram_limit_mb":
                        out_lines.append(f"process_ram_limit_mb = {cp.process_ram_limit_mb:.1f}")
                        continue
                    if cur_sec == "whitelist" and k == "processes":
                        out_lines.append(f"processes = {json.dumps(sorted(cp.user_whitelist_processes), ensure_ascii=False)}")
                        continue
                    if cur_sec == "whitelist" and k == "hosts":
                        out_lines.append(f"hosts = {json.dumps(wl_hosts, ensure_ascii=False)}")
                        continue
                    if cur_sec == "whitelist" and k == "paths":
                        out_lines.append(f"paths = {json.dumps(wl_paths, ensure_ascii=False)}")
                        continue
                    if cur_sec == "whitelist" and k == "driver_sha256":
                        out_lines.append(f"driver_sha256 = {drv_inline}")
                        continue
                    if cur_sec == "blacklist" and k == "processes":
                        out_lines.append(f"processes = {json.dumps(sorted(cp.blacklist_processes), ensure_ascii=False)}")
                        continue
                    if cur_sec == "blacklist" and k == "hosts":
                        out_lines.append(f"hosts = {json.dumps(bl_hosts, ensure_ascii=False)}")
                        continue
                    if cur_sec == "blacklist" and k == "executables":
                        out_lines.append(f"executables = {json.dumps(bl_execs, ensure_ascii=False)}")
                        continue
                out_lines.append(ln)
            new_bytes = ("\n".join(out_lines).rstrip() + "\n").encode("utf-8")
            pol_path.write_bytes(new_bytes)
            pw_inst = getattr(cp, "policy_watcher", None)
            if pw_inst is not None:
                pw_inst._last_mtime_ns = pol_path.stat().st_mtime_ns
                pw_inst._last_digest = pw_inst._digest_bytes(new_bytes)
            if hasattr(cp, "seal_runtime_policy"):
                cp.seal_runtime_policy()
        except Exception:
            pass

    async def start(self) -> int:
        if self.coprocessor.active_system_prompt:
            await self.coprocessor.guard.set_session_goal("os_coprocessor_global", self.coprocessor.active_system_prompt)
        asyncio.create_task(asyncio.to_thread(self.coprocessor.scan_system_drivers, 0))
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        meta = {"host": self.host, "port": self.port, "token": self.token, "pid": os.getpid()}
        raw_meta = json.dumps(meta).encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.endpoint_file, flags, 0o600)
        try:
            os.write(fd, raw_meta)
        finally:
            os.close(fd)
        try:
            os.chmod(self.endpoint_file, 0o600)
            if os.name == "nt":
                import shutil as _sh
                import subprocess as _sp
                icacls = _sh.which("icacls")
                if icacls:
                    _sp.run(
                        [icacls, str(self.endpoint_file), "/inheritance:r", "/grant:r", "*S-1-3-4:F", "*S-1-5-18:F"],
                        capture_output=True,
                        check=False,
                    )
        except OSError:
            pass
        return self.port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self.endpoint_file.exists():
            try:
                self.endpoint_file.unlink()
            except OSError:
                pass

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await compat_wait_for(reader.readline(), timeout=3.0)
            if not raw:
                return
            req = json.loads(raw.decode("utf-8"))
            if not isinstance(req, dict) or not secrets.compare_digest(str(req.get("token", "")), self.token):
                resp: dict[str, Any] = {"ok": False, "error": "unauthorized"}
            else:
                resp = await self._dispatch(req)
                if str(req.get('cmd', '')) in ('set_mode', 'update_prompt', 'whitelist_add', 'whitelist_remove', 'blacklist_add', 'blacklist_remove', 'approve_kill', 'rollback', 'driver_audit', 'set_thresholds', 'block_host', 'unblock_host'):
                    self.coprocessor.save_persistent_state(self.persist_file)
            writer.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
            await writer.drain()
        except Exception as exc:
            try:
                writer.write((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode("utf-8"))
                await writer.drain()
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _dispatch(self, req: dict[str, Any]) -> dict[str, Any]:
        cmd = str(req.get("cmd", "status")).strip().lower()
        if cmd not in ALLOWED_IPC_COMMANDS:
            return {"ok": False, "error": "rejected_command"}
        cp = self.coprocessor
        if cmd == "shutdown":
            from .__main__ import _is_privileged_user
            if _is_privileged_user() and not bool(req.get("authorized_admin", False)):
                return {"ok": False, "error": "admin_authorization_required"}
            cp._record_tx("shutdown", "os_coprocessor", {"authorized_admin": bool(req.get("authorized_admin", False))})
            cp.request_shutdown()
            return {"ok": True, "shutdown": True}
        if cmd == "status":
            health = await cp.self_diagnose_and_heal()
            conns = cp.collect_network_connections()
            return {"ok": True, "health": health, "whitelist": sorted(self.coprocessor.user_whitelist_processes), "blacklist": sorted(self.coprocessor.blacklist_processes), "thresholds": {"cpu_percent": round(self.coprocessor.cpu_throttle_threshold * 100.0, 1), "ram_percent": round(self.coprocessor.ram_throttle_threshold * 100.0, 1), "process_ram_mb": round(self.coprocessor.process_ram_limit_mb, 1)}, "network": {"active_connections": len(conns), "blocked_hosts": sorted(cp.blocked_hosts), "blocked_host_reasons": dict(getattr(cp, "blocked_host_reasons", {})), "auto_blocked_ips": sorted(cp._auto_blocked_ips), "firewall_backend": getattr(cp, "firewall_backend", "unknown"), "alerts": [asdict(a) for a in list(cp._last_network_alerts)[-10:]]}, "active_system_prompt": cp.active_system_prompt, "processes": [asdict(e) for e in cp.process_ledger.values()], "transactions": [asdict(t) for t in list(cp._transactions)[-15:]]}
        if cmd == "list_running_processes":
            limit = max(10, min(500, int(req.get("limit", 200))))
            return {"ok": True, "processes": cp.list_running_processes(limit=limit)}
        if cmd == "list_network_connections":
            limit = max(10, min(500, int(req.get("limit", 150))))
            conns = cp.sort_network_connections(cp.collect_network_connections())[:limit]
            return {
                "ok": True,
                "connections": [asdict(c) for c in conns],
                "blocked_hosts": sorted(cp.blocked_hosts),
                "blocked_host_reasons": dict(getattr(cp, "blocked_host_reasons", {})),
                "auto_blocked_ips": sorted(cp._auto_blocked_ips),
                "firewall_backend": getattr(cp, "firewall_backend", "unknown"),
                "alerts": [asdict(a) for a in list(cp._last_network_alerts)[-15:]],
            }
        if cmd == "block_host":
            host = str(req.get("host", "")).strip()
            reason = str(req.get("reason", "MANUAL BLOCK")).strip() or "MANUAL BLOCK"
            if cp.block_host(host, reason=reason, auto=False):
                self._sync_policy_toml()
                return {"ok": True, "blocked": True, "host": host, "reason": reason}
            return {"ok": False, "error": "invalid_or_whitelisted_host"}
        if cmd == "unblock_host":
            host = str(req.get("host", "")).strip()
            ub = cp.unblock_host(host)
            self._sync_policy_toml()
            return {"ok": True, "unblocked": ub, "host": host}
        if cmd == "approve_kill":
            pid = int(req.get("pid", 0))
            return {"ok": True, "killed": cp.approve_kill(pid), "pid": pid}
        if cmd == "whitelist_add":
            name = str(req.get("name", ""))
            pv = req.get("pid")
            cp.add_to_whitelist(name, int(pv) if pv is not None else None)
            self._sync_policy_toml()
            return {"ok": True, "whitelisted": name}
        if cmd == "whitelist_remove":
            name = str(req.get("name", ""))
            self._sync_policy_toml()
            return {"ok": True, "removed": cp.remove_from_whitelist(name), "name": name}
        if cmd == "blacklist_add":
            name = str(req.get("name", ""))
            pv = req.get("pid")
            ent = cp.add_to_blacklist(name, int(pv) if pv is not None else None)
            self._sync_policy_toml()
            return {"ok": True, "blacklisted": name, "status": ent.status if ent else "QUEUED"}
        if cmd == "blacklist_remove":
            name = str(req.get("name", ""))
            pv = req.get("pid")
            self._sync_policy_toml()
            return {"ok": True, "removed": cp.remove_from_blacklist(name, int(pv) if pv is not None else None), "name": name}
        if cmd == "update_prompt":
            pr = await cp.update_system_prompt(str(req.get("prompt", "")))
            self._sync_policy_toml()
            return {"ok": True, "active_system_prompt": pr}
        if cmd == "rollback":
            rev = cp.rollback_last_transaction()
            self._sync_policy_toml()
            return {"ok": True, "rolled_back": asdict(rev) if rev is not None else None}
        if cmd == "set_mode":
            cp.mode = "enforce" if str(req.get("mode", "observe")).lower() == "enforce" else "observe"
            self._sync_policy_toml()
            return {"ok": True, "mode": cp.mode}
        if cmd == "evaluate_intent":
            verdict, reason = await cp.guard.check(StepTelemetry(str(req.get("session_id", "os_coprocessor_global")), str(req.get("prompt", "")), str(req.get("response", ""))))
            return {"ok": True, "verdict": verdict.value, "reason": reason}
        if cmd == "get_drivers":
            return {"ok": True, "drivers": list(self.coprocessor.driver_audit_log.values())}
        if cmd == "scan_drivers":
            drvs = await asyncio.to_thread(self.coprocessor.scan_system_drivers, 0)
            self.coprocessor.save_persistent_state(self.persist_file)
            return {"ok": True, "drivers": drvs}
        if cmd == "driver_audit":
            drv_ent = self.coprocessor.record_driver_audit(str(req.get("driver", "")), str(req.get("sha256", "")), str(req.get("status", "TRUSTED")))
            self._sync_policy_toml()
            return {"ok": True, **drv_ent}
        if cmd == "set_thresholds":
            res_t = self.coprocessor.update_thresholds(req.get("cpu_percent"), req.get("ram_percent"), req.get("process_ram_mb"))
            self._sync_policy_toml()
            return {"ok": True, **res_t}
        if cmd == "clear_history":
            self.coprocessor.clear_history(self.persist_file)
            return {"ok": True}
        return {"ok": False, "error": f"unknown_cmd:{cmd}"}

async def send_ipc_command(state_dir: str | Path, payload: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
    meta = json.loads((Path(state_dir) / "ipc_endpoint.json").read_text(encoding="utf-8"))
    req = dict(payload)
    req["token"] = meta["token"]
    reader, writer = await compat_wait_for(asyncio.open_connection(meta["host"], int(meta["port"]), limit=4 * 1024 * 1024), timeout=timeout)
    try:
        writer.write((json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8"))
        await writer.drain()
        line = await compat_wait_for(reader.readline(), timeout=timeout)
        return json.loads(line.decode("utf-8"))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
