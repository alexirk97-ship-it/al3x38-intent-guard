"""CLI and autonomous daemon entry point for al3x38-intent-guard (Windows & Linux)."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

from .audit_logger import AuditLogger
from .core import GuardConfig
from .ipc_bus import CoprocessorIPCServer, send_ipc_command
from .os_coprocessor import KernelProcessEventListener, OSCoprocessor
from .policy_engine import PolicyWatcher
from .prometheus_exporter import PrometheusMetricsServer, render_prometheus_metrics
from .wire import detect_mcp_config_path, unwire_mcp_config, wire_mcp_config


def _system_and_user_state_dirs() -> tuple[Path, Path]:
    if platform.system().lower() == "windows":
        user_dir = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")) / "al3x38-intent-guard"
        sys_dir = Path(os.environ.get("ProgramData") or r"C:\ProgramData") / "al3x38-intent-guard"
        return sys_dir, user_dir
    return Path("/etc/al3x38-intent-guard"), Path.home() / ".config" / "al3x38-intent-guard"


def _is_privileged_user() -> bool:
    if platform.system().lower() == "windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    return bool(hasattr(os, "geteuid") and os.geteuid() == 0)


def _harden_system_state_dir(state_dir: Path) -> None:
    """Enforces tamper-resistant permissions on system state dir so unprivileged malware cannot alter policy.toml."""
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        pol = state_dir / "policy.toml"
        ep = state_dir / "ipc_endpoint.json"
        if platform.system().lower() == "windows":
            subprocess.run(
                ["icacls", str(state_dir), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX"],
                capture_output=True,
                check=False,
            )
            if ep.is_file():
                subprocess.run(
                    ["icacls", str(ep), "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"],
                    capture_output=True,
                    check=False,
                )
        else:
            os.chmod(state_dir, 0o755)  # nosec B103 - allow world traverse to read-only policy.toml; ipc_endpoint.json is 0600
            if pol.is_file():
                os.chmod(pol, 0o644)
            if ep.is_file():
                os.chmod(ep, 0o600)
    except Exception:
        pass


def default_state_dir() -> Path:
    env_dir = os.environ.get("AL3X38_GUARD_HOME", "").strip()
    if env_dir:
        return Path(env_dir)
    sys_dir, user_dir = _system_and_user_state_dirs()
    is_admin = _is_privileged_user()
    if is_admin:
        sys_pol = sys_dir / "policy.toml"
        user_pol = user_dir / "policy.toml"
        if not sys_pol.exists() and user_pol.is_file() and not user_pol.is_symlink():
            try:
                sys_dir.mkdir(parents=True, exist_ok=True)
                sys_pol.write_text(user_pol.read_text(encoding="utf-8"), encoding="utf-8")
            except OSError:
                pass
        _harden_system_state_dir(sys_dir)
        return sys_dir
    if (sys_dir / "policy.toml").is_file() or (sys_dir / "ipc_endpoint.json").is_file():
        return sys_dir
    try:
        user_dir.mkdir(parents=True, exist_ok=True)
        probe = user_dir / ".write_probe.tmp"
        probe.write_text("1", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return user_dir
    except OSError:
        import tempfile
        return Path(tempfile.gettempdir()) / "al3x38-intent-guard"


async def build_coprocessor_from_policy(state_dir: Path) -> tuple[OSCoprocessor, PolicyWatcher]:
    state_dir.mkdir(parents=True, exist_ok=True)
    watcher = PolicyWatcher(state_dir / "policy.toml", create_default=True)
    pol = watcher.current
    cfg = GuardConfig(
        state_file=str(state_dir / "intent_guard_state.json"),
        max_semantic_drift=pol.max_semantic_drift,
        min_harmony_threshold=pol.min_harmony_threshold,
        blocked_modules=pol.blocked_modules,
        blocked_module_aliases=pol.blocked_module_aliases,
        auto_heal_interval=pol.auto_heal_interval,
    )
    cp = await OSCoprocessor.from_auto(
        mode=pol.mode,
        dsn=pol.db_dsn or None,
        api_base_url=pol.api_base_url or None,
        api_key=pol.api_key,
        api_model=pol.api_model,
        cfg=cfg,
    )
    cp.policy_watcher = watcher
    cp.audit_logger = AuditLogger(
        watcher.path.parent,
        quotas_mb={"security": pol.audit_security_max_mb, "network": pol.audit_network_max_mb, "system": pol.audit_system_max_mb, "errors": pol.audit_errors_max_mb},
        dedup_window_sec=pol.audit_dedup_window_sec,
    )
    cp.guard.attach_audit_logger(cp.audit_logger)
    await cp.apply_policy(pol)
    return cp, watcher

def uninstall_os_service(state_dir: Path, purge: bool = False) -> dict[str, Any]:
    """Stops running daemon/widget, unregisters OS service/scheduler task, and optionally purges state_dir."""
    sys_dir, _ = _system_and_user_state_dirs()
    is_sys = state_dir.resolve() == sys_dir.resolve()
    if is_sys and not _is_privileged_user():
        return {"ok": False, "error": "admin_authorization_required", "state_dir": str(state_dir)}

    sys_name = platform.system().lower()
    unregistered = False
    detail = "not_registered"

    if (state_dir / "ipc_endpoint.json").is_file():
        try:
            asyncio.run(send_ipc_command(state_dir, {"cmd": "shutdown", "authorized_admin": True}, timeout=3.0))
        except Exception:
            pass

    for role in ("widget", "daemon"):
        pid_f = state_dir / f"{role}.pid"
        if pid_f.is_file():
            try:
                old_pid = int(pid_f.read_text(encoding="utf-8").strip())
                if old_pid > 0 and old_pid != os.getpid():
                    import psutil
                    pr = psutil.Process(old_pid)
                    pr.terminate()
                    try:
                        pr.wait(timeout=1.5)
                    except Exception:
                        pr.kill()
            except Exception:
                pass
            pid_f.unlink(missing_ok=True)

    if sys_name == "windows":
        try:
            subprocess.run(["sc.exe", "stop", "Al3x38IntentCoprocessor"], capture_output=True, text=True, errors="replace", check=False)
            subprocess.run(["sc.exe", "delete", "Al3x38IntentCoprocessor"], capture_output=True, text=True, errors="replace", check=False)
            res = subprocess.run(["schtasks", "/Delete", "/TN", "al3x38-intent-guard", "/F"], capture_output=True, text=True, encoding="cp866", errors="replace", check=False)
            unregistered = res.returncode == 0
            detail = (res.stdout or res.stderr or "").strip() or ("deleted" if unregistered else "not_found")
        except Exception as exc:
            detail = str(exc)
    else:
        unit_dst = Path("/etc/systemd/system/al3x38-intent-guard.service")
        try:
            subprocess.run(["systemctl", "disable", "--now", "al3x38-intent-guard"], capture_output=True, check=False)
            if unit_dst.is_file():
                unit_dst.unlink(missing_ok=True)
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
            unregistered = True
            detail = "systemd_disabled"
        except Exception as exc:
            detail = str(exc)

    purged = False
    if purge and state_dir.exists():
        import shutil
        shutil.rmtree(state_dir, ignore_errors=True)
        purged = not state_dir.exists()

    return {
        "ok": True,
        "platform": sys_name,
        "state_dir": str(state_dir),
        "unregistered": unregistered,
        "detail": detail,
        "purged": purged,
    }

def install_os_service(state_dir: Path, register_system: bool = False) -> dict[str, Any]:
    state_dir.mkdir(parents=True, exist_ok=True)
    watcher = PolicyWatcher(state_dir / "policy.toml", create_default=True)
    py = sys.executable
    sys_name = platform.system().lower()
    if sys_name == "windows":
        unit_file = state_dir / "install_service.cmd"
        cmd_text = (
            f'sc.exe create Al3x38IntentCoprocessor binPath= "\"{py}\" -m al3x38_intent_guard daemon --home \"{state_dir}\"" start= auto\n'
            "sc.exe failure Al3x38IntentCoprocessor reset= 60 actions= restart/1000/restart/2000/restart/5000\n"
            "sc.exe start Al3x38IntentCoprocessor\n"
        )
        unit_file.write_text(cmd_text, encoding="utf-8")
        registered = False
        if register_system:
            res = subprocess.run(["sc.exe", "query", "Al3x38IntentCoprocessor"], capture_output=True, text=True, encoding="cp866", errors="replace")
            registered = res.returncode == 0
        return {"ok": True, "platform": "windows", "state_dir": str(state_dir), "policy": str(watcher.path), "manifest": str(unit_file), "registered": registered}

    unit_file = state_dir / "al3x38-intent-guard.service"
    unit_text = (
        "[Unit]\nDescription=AL3X38 Intent Guard OS Co-Processor\nAfter=network.target\n\n"
        "[Service]\nType=simple\nNoNewPrivileges=yes\nProtectSystem=full\nPrivateTmp=yes\n"
        f"Environment=AL3X38_GUARD_HOME={state_dir}\n"
        f"ExecStart={py} -m al3x38_intent_guard daemon --home {state_dir}\n"
        "Restart=always\nRestartSec=1\n\n[Install]\nWantedBy=multi-user.target\n"
    )
    unit_file.write_text(unit_text, encoding="utf-8")
    _harden_system_state_dir(state_dir)
    registered = False
    if register_system and _is_privileged_user():
        try:
            sys_unit_dir = Path("/etc/systemd/system")
            if sys_unit_dir.is_dir():
                (sys_unit_dir / "al3x38-intent-guard.service").write_text(unit_text, encoding="utf-8")
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
                res_en = subprocess.run(["systemctl", "enable", "--now", "al3x38-intent-guard"], capture_output=True, check=False)
                registered = res_en.returncode == 0
        except Exception:
            registered = False
    return {"ok": True, "platform": sys_name, "state_dir": str(state_dir), "policy": str(watcher.path), "manifest": str(unit_file), "registered": registered}

def claim_single_instance(state_dir: Path, role: str) -> Path:
    """Terminates stale user-owned instances or raises a clear privilege warning if a system instance is protected."""
    state_dir.mkdir(parents=True, exist_ok=True)
    pid_file = state_dir / f"{role}.pid"
    my_pid = os.getpid()
    stale_pids: set[int] = set()

    if pid_file.is_file():
        try:
            old_pid = int(pid_file.read_text(encoding="utf-8").strip())
            if old_pid > 0 and old_pid != my_pid:
                stale_pids.add(old_pid)
        except Exception:
            pass

    try:
        import psutil
        norm_target = str(state_dir.resolve()).lower()
        is_default_dir = state_dir.resolve() == default_state_dir().resolve()
        for pr in psutil.process_iter(["pid", "cmdline"]):
            pid = int(pr.info.get("pid") or 0)
            if pid <= 0 or pid == my_pid:
                continue
            cmd = " ".join(pr.info.get("cmdline") or [])
            if "al3x38_intent_guard" not in cmd or f" {role}" not in f" {cmd}":
                continue
            cmd_low = cmd.lower()
            if "--home" in cmd_low:
                if norm_target in cmd_low:
                    stale_pids.add(pid)
            elif is_default_dir:
                stale_pids.add(pid)
    except Exception:
        pass

    protected_pids: list[int] = []
    for spid in sorted(stale_pids):
        try:
            import psutil
            pr = psutil.Process(spid)
            pr.terminate()
            try:
                pr.wait(timeout=1.5)
            except Exception:
                pr.kill()
        except Exception as exc:
            err_name = type(exc).__name__
            if isinstance(exc, PermissionError) or "AccessDenied" in err_name:
                protected_pids.append(spid)
            else:
                try:
                    import signal
                    os.kill(spid, signal.SIGTERM)
                except PermissionError:
                    protected_pids.append(spid)
                except Exception:
                    pass

    if protected_pids:
        pids_str = ", ".join(str(x) for x in protected_pids)
        msg = (
            f"[AL3X38-GUARD] Active privileged {role} process(es) detected (PID: {pids_str}). "
            f"Elevation (Administrator / sudo) is required to stop or replace them."
        )
        print(msg, file=sys.stderr)
        raise PermissionError(msg)

    pid_file.write_text(str(my_pid), encoding="utf-8")
    return pid_file

def harden_process_memory() -> dict[str, Any]:
    """Applies OS-native anti-dump & process descriptor hardening without kernel drivers or reboots."""
    sys_name = platform.system().lower()
    if sys_name == "linux":
        try:
            import ctypes
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            # PR_SET_DUMPABLE = 4 -> disables core dumps & non-root ptrace attachment to RAM
            rc = libc.prctl(4, 0, 0, 0, 0)
            return {"ok": rc == 0, "platform": "linux", "mechanism": "prctl_PR_SET_DUMPABLE_0"}
        except Exception as exc:
            return {"ok": False, "platform": "linux", "error": str(exc)}
    if sys_name == "windows":
        try:
            import ctypes
            from ctypes import wintypes
            advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
                wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.ULONG),
            ]
            advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
            advapi32.SetKernelObjectSecurity.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID]
            advapi32.SetKernelObjectSecurity.restype = wintypes.BOOL
            kernel32.LocalFree.argtypes = [wintypes.HLOCAL]

            # Protected DACL: Generic All only for Owner (OW), Builtin Admins (BA), and SYSTEM (SY)
            sddl = "D:P(A;;GA;;;OW)(A;;GA;;;BA)(A;;GA;;;SY)"
            p_sd = wintypes.LPVOID()
            if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(p_sd), None):
                return {"ok": False, "platform": "windows", "error": f"sddl_err_{ctypes.get_last_error()}"}
            try:
                ok_sec = bool(advapi32.SetKernelObjectSecurity(kernel32.GetCurrentProcess(), 4, p_sd))
            finally:
                kernel32.LocalFree(p_sd)
            return {"ok": ok_sec, "platform": "windows", "mechanism": "win32_process_dacl_hardened"}
        except Exception as exc:
            return {"ok": False, "platform": "windows", "error": str(exc)}
    return {"ok": True, "platform": sys_name, "mechanism": "none"}

async def run_daemon(state_dir: Path, max_cycles: int | None = None) -> None:
    _pid_path = claim_single_instance(state_dir, "daemon")
    cp, watcher = await build_coprocessor_from_policy(state_dir)
    if cp.audit_logger is not None:
        cp.audit_logger.install_global_excepthooks()
        cp.audit_logger.log("system", "INFO", "DAEMON_STARTED", pid=os.getpid(), detail=f"mode={watcher.current.mode}")
    ipc = CoprocessorIPCServer(cp, state_dir=state_dir)
    await ipc.start()
    prom_srv: PrometheusMetricsServer | None = None
    if watcher.current.prometheus_enabled:
        prom_srv = PrometheusMetricsServer(cp, host=watcher.current.prometheus_host, port=watcher.current.prometheus_port, auth_token=watcher.current.prometheus_token)
        try:
            await prom_srv.start()
        except OSError:
            prom_srv = None
    ev_listener = KernelProcessEventListener()
    loop = asyncio.get_running_loop()
    ev_listener.start(loop)
    cycles = 0
    try:
        while not cp._shutdown_requested and (max_cycles is None or cycles < max_cycles):
            if watcher.reload_if_changed():
                await cp.apply_policy(watcher.current)
                if cp.audit_logger is not None:
                    p_now = watcher.current
                    cp.audit_logger.quotas_mb["security"] = max(0.25, float(p_now.audit_security_max_mb))
                    cp.audit_logger.quotas_mb["network"] = max(0.25, float(p_now.audit_network_max_mb))
                    cp.audit_logger.quotas_mb["system"] = max(0.25, float(p_now.audit_system_max_mb))
                    cp.audit_logger.quotas_mb["errors"] = max(0.25, float(p_now.audit_errors_max_mb))
                    cp.audit_logger.dedup_window_sec = max(0.0, float(p_now.audit_dedup_window_sec))
            cp.enforce_self_budget()
            cp.scan_all_processes()
            cp.scan_network_traffic()
            if cycles % 16 == 0:
                await cp.self_diagnose_and_heal()
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            await ev_listener.wait_next_event(watcher.current.poll_interval_sec)
    except Exception as _daemon_exc:
        if cp.audit_logger is not None:
            cp.audit_logger.log("errors", "CRITICAL", "DAEMON_CRASH", pid=os.getpid(), detail=str(_daemon_exc), fsync=True)
        raise
    finally:
        if cp.audit_logger is not None and state_dir.exists():
            cp.audit_logger.log("system", "INFO", "DAEMON_STOPPED", pid=os.getpid(), detail="Clean shutdown")
        ev_listener.stop(loop)
        if prom_srv is not None:
            await prom_srv.stop()
        await ipc.stop()
        _pid_path.unlink(missing_ok=True)

async def run_doctor(state_dir: Path) -> dict[str, Any]:
    cp, watcher = await build_coprocessor_from_policy(state_dir)
    health = await cp.self_diagnose_and_heal()
    return {"ok": bool(health.get("is_healthy")), "state_dir": str(state_dir), "policy": str(watcher.path), "health": health}

def main(argv: list[str] | None = None) -> int:
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    parser = argparse.ArgumentParser(prog="al3x38-guard", description="AL3X38 Intent Guard OS Co-Processor CLI")
    parser.add_argument("--home", type=Path, default=None, help="Directory for policy.toml and IPC state")
    sub = parser.add_subparsers(dest="command")
    p_inst = sub.add_parser("install", help="Generate default policy.toml and OS service manifest")
    p_inst.add_argument("--register", action="store_true", help="Register service in OS scheduler / systemd")
    p_uninst = sub.add_parser("uninstall", help="Stop daemon, unregister OS service, and optionally purge config")
    p_uninst.add_argument("--purge", action="store_true", help="Also delete state directory and policy.toml")
    sub.add_parser("daemon", help="Run autonomous OS Co-Processor daemon with IPC bus")
    sub.add_parser("doctor", help="Run full self-diagnosis and connector repair")
    sub.add_parser("status", help="Query live status from running Co-Processor daemon")
    sub.add_parser("stop", help="Gracefully stop running Co-Processor daemon")
    sub.add_parser("widget", help="Launch desktop HUD widget connected to the daemon")
    for _wcmd in ("wire", "unwire"):
        _wp = sub.add_parser(_wcmd)
        _wp.add_argument("--client", default="claude")
        _wp.add_argument("--config", default="")
    sub.add_parser("metrics", help="Render Prometheus 0.0.4 metrics snapshot")
    p_logs = sub.add_parser("logs", help="Inspect or verify 4-channel audit logs (human / JSONL / LLM SecOps)")
    p_logs.add_argument("--human", action="store_true", help="Render human-readable timeline")
    p_logs.add_argument("--verify", action="store_true", help="Verify HMAC-BLAKE2b chain integrity")
    p_logs.add_argument("--format", default="jsonl", choices=["jsonl", "llm", "human"], help="Output format")
    p_logs.add_argument("--channel", default="", help="Filter by channel: security, network, system, errors")
    p_logs.add_argument("--pid", type=int, default=None, help="Filter by process PID")
    p_logs.add_argument("--ip", default=None, help="Filter by remote IP")
    p_logs.add_argument("--min-seq", type=int, default=None, help="Start from sequence number")
    p_logs.add_argument("--since", default=None, help="Filter records within window, e.g. 1h, 30m, 2d")
    p_logs.add_argument("--limit", type=int, default=100, help="Maximum records to return")

    args = parser.parse_args(argv)
    if args.command in ("wire", "unwire"):
        target = Path(args.config) if args.config else detect_mcp_config_path(args.client)
        res = wire_mcp_config(target) if args.command == "wire" else unwire_mcp_config(target)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    cmd = args.command or "doctor"
    sdir = args.home if args.home is not None else default_state_dir()

    if cmd == "uninstall":
        res_u = uninstall_os_service(sdir, purge=bool(getattr(args, "purge", False)))
        print(json.dumps(res_u, ensure_ascii=False, indent=2))
        return 0 if res_u.get("ok") else 1
    if cmd == "logs":
        alog = AuditLogger(sdir)
        if getattr(args, "verify", False):
            ok_v, issues_v = alog.verify_chain()
            print(json.dumps({"ok": ok_v, "issues": issues_v}, ensure_ascii=False, indent=2))
            return 0 if ok_v else 1
        chs = [c.strip() for c in str(getattr(args, "channel", "")).split(",") if c.strip()] or None
        fmt = "human" if getattr(args, "human", False) else str(getattr(args, "format", "jsonl"))
        if fmt == "human":
            print(alog.render_human(channels=chs, pid=args.pid, ip=args.ip, limit=args.limit))
            return 0
        if fmt == "llm":
            print(json.dumps(alog.export_secops_bundle(channels=chs, min_seq=args.min_seq, since=args.since, limit=args.limit), ensure_ascii=False, indent=2))
            return 0
        recs = alog.query(channels=chs, pid=args.pid, ip=args.ip, min_seq=args.min_seq, since=args.since, limit=args.limit)
        for r in recs:
            print(json.dumps(r.to_dict(), ensure_ascii=False))
        return 0
    if cmd == "install":
        print(json.dumps(install_os_service(sdir, register_system=bool(getattr(args, "register", False))), ensure_ascii=False, indent=2))
        return 0
    if cmd == "daemon":
        asyncio.run(run_daemon(sdir))
        return 0
    if cmd == "stop":
        if not (sdir / "ipc_endpoint.json").is_file():
            print(json.dumps({"ok": True, "already_stopped": True}, ensure_ascii=False, indent=2))
            return 0
        resp = asyncio.run(send_ipc_command(sdir, {"cmd": "shutdown", "authorized_admin": _is_privileged_user()}))
        print(json.dumps(resp, ensure_ascii=False, indent=2))
        return 0 if resp.get("ok") else 1
    if cmd == "status":
        if not (sdir / "ipc_endpoint.json").is_file():
            print(json.dumps({"ok": False, "error": "daemon_not_running", "state_dir": str(sdir)}, ensure_ascii=False, indent=2))
            return 1
        print(json.dumps(asyncio.run(send_ipc_command(sdir, {"cmd": "status"})), ensure_ascii=False, indent=2))
        return 0
    if cmd == "metrics":
        cp_m, _ = asyncio.run(build_coprocessor_from_policy(sdir))
        print(render_prometheus_metrics(cp_m), end="")
        return 0
    if cmd == "widget":
        try:
            import tkinter  # noqa: F401
        except ImportError:
            print(json.dumps({"ok": False, "error": "tkinter_unavailable", "hint": "Install python3-tk (e.g. sudo apt install -y python3-tk) or use headless CLI: al3x38-guard status / doctor"}, ensure_ascii=False))
            return 1
        _wpid = claim_single_instance(sdir, "widget")
        try:
            from .desktop_widget import launch_widget
            launch_widget(sdir)
        finally:
            _wpid.unlink(missing_ok=True)
        return 0
    rep = asyncio.run(run_doctor(sdir))
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0 if rep["ok"] else 1

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
