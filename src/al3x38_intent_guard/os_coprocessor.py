"""Autonomous OS Co-Processor for Windows and Linux (Telemetry, Drivers, Firewall, Rollback & Auto-Bootstrap)."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import platform
import sys
import time
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import numpy as np

from ._async_compat import compat_wait_for
from .audit_logger import AuditLogger
from .core import GuardConfig, IntentGuardCore, StepTelemetry
from .embedders import (
    DeterministicHashEmbedder,
    Embedder,
    OfflineFastEmbedder,
    OpenAICompatEmbedder,
    ResilientEmbedder,
)
from .kernel_firewall import KernelFirewallManager, normalize_network_target, target_matches_ip
from .native_bridge import codepoint_entropy_and_anomalies, gauge_invariant_and_predict
from .policy_engine import CoprocessorPolicy, PolicyWatcher
from .storage import SQLStateStore, StateStore


class _WinMemEx(ctypes.Structure):
    _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong), ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

class _WinFT(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_ulong), ("dwHighDateTime", ctypes.c_ulong)]

class _WinPmc(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

CoprocessorMode = Literal["observe", "enforce"]


@dataclass(frozen=True)
class OSTelemetrySnapshot:
    platform: str
    cpu_load_ratio: float
    ram_used_ratio: float
    total_ram_mb: float
    available_ram_mb: float
    timestamp: float


@dataclass(frozen=True)
class DriverAuditEntry:
    name: str
    path: str
    sha256: str
    trusted: bool
    reason: str


@dataclass(frozen=True)
class CoprocessorTransaction:
    tx_id: str
    action: str
    target: str
    previous_state: dict[str, Any]
    timestamp: float
    rolled_back: bool = False


@dataclass(frozen=True)
class CoprocessorDecision:
    verdict: Literal["ALLOW", "THROTTLE", "ISOLATE", "BLOCK", "ROLLBACK"]
    reason: str
    resource_imbalance: float
    executed: bool
    tx_id: str | None = None


def _auto_discover_dsn(explicit_dsn: str | None = None) -> tuple[str | None, str]:
    if explicit_dsn and explicit_dsn.strip():
        return explicit_dsn.strip(), explicit_dsn.strip()
    for env_k in ("AL3X38_DB_DSN", "DATABASE_URL", "REDIS_URL", "POSTGRES_URL", "MYSQL_URL"):
        val = os.environ.get(env_k, "").strip()
        if val:
            return val, val
    import socket
    try:
        with socket.create_connection(("127.0.0.1", 6379), timeout=0.15):
            import redis  # noqa: F401
            return "redis://127.0.0.1:6379/0", "redis://127.0.0.1:6379/0"
    except Exception:
        pass
    return None, "local_json_or_memory"


def _mask_dsn(raw: str) -> str:
    if "://" in raw and "@" in raw:
        head, tail = raw.split("://", 1)
        _, host_part = tail.split("@", 1)
        return f"{head}://***@{host_part}"
    return raw

def _detect_gpu_providers() -> list[str]:
    try:
        import onnxruntime as ort  # type: ignore[import-not-found]
        avail = set(ort.get_available_providers())
        prefs = ["CUDAExecutionProvider", "DmlExecutionProvider", "ROCMExecutionProvider", "CoreMLExecutionProvider", "CPUExecutionProvider"]
        chosen = [x for x in prefs if x in avail]
        return chosen or ["CPUExecutionProvider"]
    except Exception:
        return ["CPUExecutionProvider"]


@dataclass
class ProcessReputationEntry:
    """Moderator-style reputation and penalty record for an OS process."""
    pid: int
    name: str
    trust: float = 0.85
    penalties: int = 0
    rss_mb: float = 0.0
    status: Literal["ALLOW", "THROTTLE", "RECOMMEND_KILL", "TERMINATED"] = "ALLOW"
    last_reason: str = "healthy"


@dataclass(frozen=True)
class NetworkConnectionEntry:
    protocol: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    pid: int
    process_name: str = ""


@dataclass(frozen=True)
class NetworkThreatAlert:
    remote_ip: str
    reason: str
    conn_count: int
    blocked: bool
    tx_id: str | None = None

class KernelProcessEventListener:
    """Event-driven OS process creation listener (Linux Netlink Connector + async wake-up)."""

    def __init__(self) -> None:
        self.netlink_active: bool = False
        self._sock: Any = None
        self._wake_event: Any = None

    def start(self, loop: Any) -> bool:
        import asyncio
        import socket
        import struct

        self._wake_event = asyncio.Event()
        if platform.system().lower() == "linux" and hasattr(socket, "AF_NETLINK"):
            try:
                sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 11)  # NETLINK_CONNECTOR = 11
                sock.bind((os.getpid(), 1))  # CN_IDX_PROC = 1
                # nlmsghdr(16B) + cn_msg(20B: idx=1, val=1, seq=0, ack=0, len=4) + PROC_CN_MCAST_LISTEN(1)
                nl_hdr = struct.pack("IHHII", 40, 3, 0, 0, os.getpid())
                cn_msg = struct.pack("IIIII", 1, 1, 0, 0, 4)
                op_listen = struct.pack("I", 1)
                sock.send(nl_hdr + cn_msg + op_listen)
                sock.setblocking(False)
                self._sock = sock
                self.netlink_active = True

                def _on_nl_ready() -> None:
                    try:
                        data = sock.recv(4096)
                        if data and self._wake_event is not None:
                            self._wake_event.set()
                    except Exception:
                        pass

                loop.add_reader(sock.fileno(), _on_nl_ready)
                return True
            except Exception:
                self.netlink_active = False
        return False

    def notify(self) -> None:
        if self._wake_event is not None:
            self._wake_event.set()

    async def wait_next_event(self, fallback_timeout: float) -> bool:
        import asyncio

        if self._wake_event is None:
            await asyncio.sleep(fallback_timeout)
            return False
        try:
            await compat_wait_for(self._wake_event.wait(), timeout=max(0.05, float(fallback_timeout)))
            self._wake_event.clear()
            return True
        except TimeoutError:
            return False

    def stop(self, loop: Any = None) -> None:
        if self._sock is not None:
            if loop is not None:
                try:
                    loop.remove_reader(self._sock.fileno())
                except Exception:
                    pass
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        self.netlink_active = False

class OSCoprocessor:
    """Zero-dependency OS Co-Processor bridging IntentGuardCore with Windows and Linux."""

    def __init__(
        self,
        guard: IntentGuardCore,
        mode: CoprocessorMode = "observe",
        cpu_throttle_threshold: float = 0.85,
        ram_throttle_threshold: float = 0.88,
        blocked_hosts: tuple[str, ...] = (),
        blocked_ports: tuple[int, ...] = (),
        trusted_driver_hashes: dict[str, str] | None = None,
    ) -> None:
        self.guard = guard
        self.mode: CoprocessorMode = mode
        self.cpu_throttle_threshold = float(cpu_throttle_threshold)
        self.ram_throttle_threshold = float(ram_throttle_threshold)
        self.blocked_hosts: set[str] = {h.strip().lower() for h in blocked_hosts if h.strip()}
        self.blocked_ports: set[int] = {int(p) for p in blocked_ports}
        self.driver_audit_log: dict[str, dict[str, str]] = {}
        self.trusted_driver_hashes: dict[str, str] = dict(trusted_driver_hashes or {})
        self.self_ram_limit_mb: float = 768.0
        self.thermal_throttle_c: float = 82.0
        self.blocked_executables: set[str] = set()
        self.protected_process_names: set[str] = {
            "system", "idle", "csrss.exe", "wininit.exe", "smss.exe", "services.exe",
            "lsass.exe", "systemd", "init", "kthreadd", "sshd", "explorer.exe", "pythonw.exe", "trustedinstaller.exe", "msmpeng.exe", "securityhealthservice.exe",
        }
        self._transactions: deque[CoprocessorTransaction] = deque(maxlen=256)
        self._prev_cpu_sample: tuple[int, int] | None = None
        self._net_hook_installed: bool = False
        self._proc_hook_installed: bool = False
        self._thermal_safe_mode: bool = False
        self.process_ram_limit_mb: float = 4096.0
        self.user_whitelist_processes: set[str] = set()
        self.whitelist_paths: tuple[str, ...] = ()
        self.blacklist_processes: set[str] = set()
        self.process_ledger: dict[int, ProcessReputationEntry] = {}
        self.policy_watcher: PolicyWatcher | None = None
        self.audit_logger: AuditLogger | None = None
        self._storage_endpoint: str = "local_json_or_memory"
        self._embedder_providers: list[str] = ["CPUExecutionProvider"]

        self.active_system_prompt: str = ""
        self._shutdown_requested: bool = False
        self._active_kernel_jobs: dict[int, int] = {}
        self.ddos_conn_per_sec: int = 100
        self.max_tracked_ips: int = 16384
        self.ddos_window_sec: float = 2.0
        self.whitelist_hosts: set[str] = {"127.0.0.1", "::1", "localhost"}
        self._ip_conn_timestamps: dict[str, deque[float]] = {}
        self._auto_blocked_ips: set[str] = set()
        self.blocked_host_reasons: dict[str, str] = {}
        self.kernel_firewall = KernelFirewallManager()
        self._pid_name_cache: dict[int, str] = {}
        self._last_network_alerts: deque[NetworkThreatAlert] = deque(maxlen=64)

    def _audit(self, ch: str, lvl: str, ev: str, *, pid: int | None = None, ip: str | None = None, detail: str = "", meta: dict[str, Any] | None = None) -> None:
        if self.audit_logger is not None:
            try:
                self.audit_logger.log(ch, lvl, ev, pid=pid, ip=ip, detail=detail, meta=meta)
            except Exception:
                pass

    @classmethod
    async def from_auto(
        cls,
        mode: CoprocessorMode = "observe",
        dsn: str | None = None,
        api_base_url: str | None = None,
        api_key: str = "local-key",
        api_model: str = "text-embedding-3-small",
        fallback_embedder: Embedder | None = None,
        calibration_corpus: Sequence[str] | None = None,
        cfg: GuardConfig | None = None,
    ) -> OSCoprocessor:
        """Auto-wires GPU/CPU local neural model, external API embedder, resilient DB, and auto-calibration."""
        providers = _detect_gpu_providers()
        local_emb: Embedder | None = None
        try:
            local_emb = OfflineFastEmbedder()
        except Exception:
            local_emb = fallback_embedder

        api_emb: Embedder | None = None
        if api_base_url:
            api_emb = OpenAICompatEmbedder(base_url=api_base_url, api_key=api_key, model=api_model)

        air_fallback = DeterministicHashEmbedder(dim=384)
        if local_emb is not None and api_emb is not None:
            embedder: Embedder = ResilientEmbedder(primary=local_emb, fallback=api_emb)
        elif local_emb is not None:
            embedder = ResilientEmbedder(primary=local_emb, fallback=air_fallback)
        elif api_emb is not None:
            embedder = ResilientEmbedder(primary=api_emb, fallback=air_fallback)
        else:
            embedder = air_fallback

        resolved_dsn, raw_ep = _auto_discover_dsn(dsn)
        store: StateStore | None = SQLStateStore.from_dsn(resolved_dsn) if resolved_dsn else None
        guard = IntentGuardCore(embedder, state_store=store, cfg=cfg or GuardConfig(state_file=None if store is None else 'intent_guard_state.json'))
        if calibration_corpus:
            guard.set_calibration_anchor((await IntentGuardCore.auto_calibrate(embedder)).config)
        await guard.self_diagnose_and_heal()
        inst = cls(guard=guard, mode=mode)
        inst._storage_endpoint = _mask_dsn(raw_ep)
        inst._embedder_providers = list(providers)
        return inst

    def collect_telemetry(self) -> OSTelemetrySnapshot:
        sys_name = platform.system().lower()
        now = time.time()
        if sys_name == "linux" and os.path.isfile("/proc/meminfo"):
            return self._collect_linux_telemetry(now)
        if sys_name == "windows":
            return self._collect_windows_telemetry(now)
        return OSTelemetrySnapshot(sys_name, 0.0, 0.0, 0.0, 0.0, now)

    def _collect_linux_telemetry(self, now: float) -> OSTelemetrySnapshot:
        total_kb, avail_kb, cpu_ratio = 0, 0, 0.0
        try:
            with open("/proc/meminfo", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        total_kb = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        avail_kb = int(line.split()[1])
                    if total_kb and avail_kb:
                        break
            with open("/proc/stat", encoding="utf-8") as f:
                first = f.readline().split()
                if first and first[0] == "cpu" and len(first) >= 5:
                    vals = [int(x) for x in first[1:8]]
                    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                    total = sum(vals)
                    if self._prev_cpu_sample is not None:
                        pi, pt = self._prev_cpu_sample
                        cpu_ratio = max(0.0, min(1.0, 1.0 - (idle - pi) / max(1, total - pt)))
                    self._prev_cpu_sample = (idle, total)
        except OSError:
            pass
        ram_ratio = max(0.0, min(1.0, 1.0 - (avail_kb / total_kb))) if total_kb > 0 else 0.0
        return OSTelemetrySnapshot("linux", round(cpu_ratio, 4), round(ram_ratio, 4), round(total_kb / 1024.0, 2), round(avail_kb / 1024.0, 2), now)

    def _collect_windows_telemetry(self, now: float) -> OSTelemetrySnapshot:
        class _WinMemEx(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong), ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

        class _WinFT(ctypes.Structure):
            _fields_ = [("dwLowDateTime", ctypes.c_ulong), ("dwHighDateTime", ctypes.c_ulong)]

        total_mb, avail_mb, ram_ratio, cpu_ratio = 0.0, 0.0, 0.0, 0.0
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
            mem = _WinMemEx()
            mem.dwLength = ctypes.sizeof(_WinMemEx)
            if k32.GlobalMemoryStatusEx(ctypes.byref(mem)):
                total_mb = mem.ullTotalPhys / 1048576.0
                avail_mb = mem.ullAvailPhys / 1048576.0
                ram_ratio = max(0.0, min(1.0, mem.dwMemoryLoad / 100.0))
            i_ft, k_ft, u_ft = _WinFT(), _WinFT(), _WinFT()
            if k32.GetSystemTimes(ctypes.byref(i_ft), ctypes.byref(k_ft), ctypes.byref(u_ft)):
                idle = (int(i_ft.dwHighDateTime) << 32) | int(i_ft.dwLowDateTime)
                total = ((int(k_ft.dwHighDateTime) << 32) | int(k_ft.dwLowDateTime)) + ((int(u_ft.dwHighDateTime) << 32) | int(u_ft.dwLowDateTime))
                if self._prev_cpu_sample is not None:
                    pi, pt = self._prev_cpu_sample
                    cpu_ratio = max(0.0, min(1.0, 1.0 - (idle - pi) / max(1, total - pt)))
                self._prev_cpu_sample = (idle, total)
        except Exception:
            pass
        return OSTelemetrySnapshot("windows", round(cpu_ratio, 4), round(ram_ratio, 4), round(total_mb, 2), round(avail_mb, 2), now)

    def get_self_rss_mb(self) -> float:
        """Reads current process Resident Set Size (RSS) in MB without third-party dependencies."""
        try:
            if platform.system().lower() == "linux" and os.path.isfile("/proc/self/statm"):
                with open("/proc/self/statm", encoding="utf-8") as f:
                    parts = f.read().split()
                    if len(parts) >= 2:
                        pages = int(parts[1])
                        return round((pages * int(os.sysconf("SC_PAGE_SIZE"))) / 1048576.0, 2)  # type: ignore[attr-defined]
            if platform.system().lower() == "windows":
                class _WinPmc(ctypes.Structure):
                    _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
                pmc = _WinPmc()
                pmc.cb = ctypes.sizeof(_WinPmc)
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
                psapi = ctypes.WinDLL("psapi", use_last_error=True)  # type: ignore[attr-defined]
                k32.GetCurrentProcess.restype = ctypes.c_void_p
                psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
                psapi.GetProcessMemoryInfo.restype = ctypes.c_int
                if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
                    return round(pmc.WorkingSetSize / 1048576.0, 2)
        except Exception:
            pass
        return 0.0

    def read_hardware_temp_c(self) -> float | None:
        """Reads CPU/board thermal zone temperature in Celsius when exposed by OS."""
        if platform.system().lower() == "linux":
            tdir = Path("/sys/class/thermal")
            if tdir.is_dir():
                temps: list[float] = []
                for tf in tdir.glob("thermal_zone*/temp"):
                    try:
                        val = float(tf.read_text(encoding="utf-8").strip())
                        temps.append(val / 1000.0 if val > 200.0 else val)
                    except Exception:
                        continue
                if temps:
                    return round(max(temps), 1)
        return None

    def enforce_self_budget(self, simulated_temp_c: float | None = None) -> list[str]:
        """Protects hardware and host RAM by trimming LRU caches and switching to ultra-light ALU under thermal load."""
        actions: list[str] = []
        rss = self.get_self_rss_mb()
        if rss > self.self_ram_limit_mb:
            self.guard.embedder.clear(include_threats=False)
            actions.append(f"self_ram_trimmed(rss={rss:.1f}MB)")
        temp = simulated_temp_c if simulated_temp_c is not None else self.read_hardware_temp_c()
        if temp is not None and temp >= self.thermal_throttle_c:
            self._thermal_safe_mode = True
            self.guard.embedder.clear(include_threats=False)
            actions.append(f"thermal_safe_mode_engaged(temp={temp:.1f}C)")
        elif temp is not None and temp < (self.thermal_throttle_c - 5.0) and self._thermal_safe_mode:
            self._thermal_safe_mode = False
            actions.append("thermal_safe_mode_released")
        return actions

    def elevate_self_scheduler_priority(self) -> dict[str, Any]:
        """Raises Co-Processor OS scheduler priority and protects from OOM killer."""
        sys_name = platform.system().lower()
        elevated = False
        oom_protected = False
        if sys_name == "windows":
            try:
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
                k32.GetCurrentProcess.restype = ctypes.c_void_p
                k32.SetPriorityClass.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
                k32.SetPriorityClass.restype = ctypes.c_int
                # HIGH_PRIORITY_CLASS = 0x00000080
                elevated = bool(k32.SetPriorityClass(k32.GetCurrentProcess(), 0x00000080))
            except Exception:
                elevated = False
        elif sys_name == "linux":
            try:
                oom_path = Path("/proc/self/oom_score_adj")
                if oom_path.is_file():
                    oom_path.write_text("-1000\n", encoding="utf-8")
                    oom_protected = True
            except Exception:
                oom_protected = False
            try:
                os.setpriority(os.PRIO_PROCESS, 0, -10)  # type: ignore[attr-defined]
                elevated = True
            except Exception:
                elevated = False
        self._record_tx("elevate_self_priority", "self", {"elevated": elevated, "oom_protected": oom_protected})
        return {"platform": sys_name, "elevated": elevated, "oom_protected": oom_protected}

    def kernel_contain_process(self, pid: int, memory_limit_mb: float = 512.0) -> dict[str, Any]:
        """Places a non-critical process into an OS kernel Job Object (Windows) or cgroup v2 (Linux)."""
        pid_i = int(pid)
        if self.is_protected_process(pid_i):
            return {"ok": False, "backend": "none", "reason": "protected_process"}
        sys_name = platform.system().lower()
        if sys_name == "windows":
            class _IoCounters(ctypes.Structure):
                _fields_ = [("ReadOperationCount", ctypes.c_ulonglong), ("WriteOperationCount", ctypes.c_ulonglong), ("OtherOperationCount", ctypes.c_ulonglong), ("ReadTransferCount", ctypes.c_ulonglong), ("WriteTransferCount", ctypes.c_ulonglong), ("OtherTransferCount", ctypes.c_ulonglong)]

            class _BasicLimit(ctypes.Structure):
                _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong), ("LimitFlags", ctypes.c_ulong), ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", ctypes.c_ulong), ("Affinity", ctypes.c_size_t), ("PriorityClass", ctypes.c_ulong), ("SchedulingClass", ctypes.c_ulong)]

            class _ExtendedLimit(ctypes.Structure):
                _fields_ = [("BasicLimitInformation", _BasicLimit), ("IoInfo", _IoCounters), ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

            try:
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
                k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
                k32.CreateJobObjectW.restype = ctypes.c_void_p
                k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
                k32.OpenProcess.restype = ctypes.c_void_p
                k32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
                k32.SetInformationJobObject.restype = ctypes.c_int
                k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
                k32.AssignProcessToJobObject.restype = ctypes.c_int
                k32.CloseHandle.argtypes = [ctypes.c_void_p]

                job = k32.CreateJobObjectW(None, None)
                if not job:
                    return {"ok": False, "backend": "win32_job", "reason": "create_job_failed"}
                # PROCESS_SET_QUOTA (0x0100) | PROCESS_TERMINATE (0x0001)
                h_proc = k32.OpenProcess(0x0101, False, pid_i)
                if not h_proc:
                    k32.CloseHandle(job)
                    return {"ok": False, "backend": "win32_job", "reason": "open_process_failed"}
                try:
                    info = _ExtendedLimit()
                    # JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
                    info.BasicLimitInformation.LimitFlags = 0x00000100
                    info.ProcessMemoryLimit = max(16, int(memory_limit_mb)) * 1048576
                    # JobObjectExtendedLimitInformation = 9
                    ok_set = bool(k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)))
                    ok_assign = bool(k32.AssignProcessToJobObject(job, h_proc))
                    if ok_set and ok_assign:
                        old_job = self._active_kernel_jobs.pop(pid_i, None)
                        if old_job:
                            k32.CloseHandle(old_job)
                        self._active_kernel_jobs[pid_i] = int(job)
                        self._record_tx("kernel_job_contain", f"pid:{pid_i}", {"pid": pid_i, "memory_limit_mb": memory_limit_mb})
                        return {"ok": True, "backend": "win32_job", "pid": pid_i, "memory_limit_mb": memory_limit_mb}
                    k32.CloseHandle(job)
                    return {"ok": False, "backend": "win32_job", "reason": "assign_failed"}
                finally:
                    k32.CloseHandle(h_proc)
            except Exception as exc:
                return {"ok": False, "backend": "win32_job", "reason": str(exc)}

        if sys_name == "linux":
            cg_root = Path("/sys/fs/cgroup")
            if cg_root.is_dir():
                cg_dir = cg_root / f"al3x38_guard_pid_{pid_i}"
                try:
                    cg_dir.mkdir(exist_ok=True)
                    (cg_dir / "memory.max").write_text(f"{max(16, int(memory_limit_mb)) * 1048576}\n", encoding="utf-8")
                    (cg_dir / "cgroup.procs").write_text(f"{pid_i}\n", encoding="utf-8")
                    self._record_tx("kernel_cgroup_contain", f"pid:{pid_i}", {"pid": pid_i, "cgroup": str(cg_dir)})
                    return {"ok": True, "backend": "linux_cgroup_v2", "pid": pid_i, "memory_limit_mb": memory_limit_mb}
                except Exception:
                    pass
            ok_nice = self._set_process_low_priority(pid_i)
            return {"ok": ok_nice, "backend": "posix_nice_fallback", "pid": pid_i}
        return {"ok": False, "backend": "unsupported"}

    def release_kernel_containment(self, pid: int) -> bool:
        pid_i = int(pid)
        job = self._active_kernel_jobs.pop(pid_i, None)
        if job and platform.system().lower() == "windows":
            try:
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
                k32.CloseHandle.argtypes = [ctypes.c_void_p]
                k32.CloseHandle(job)
                return True
            except Exception:
                return False
        cg_dir = Path(f"/sys/fs/cgroup/al3x38_guard_pid_{pid_i}")
        if cg_dir.is_dir():
            try:
                cg_dir.rmdir()
                return True
            except Exception:
                return False
        return False

    def scan_system_drivers(self, limit: int = 0) -> list[dict[str, str]]:
        sys_name = platform.system().lower()
        found: list[dict[str, str]] = []
        if sys_name == "windows":
            drv_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers"
            if drv_dir.is_dir():
                is_initial_baseline = len(self.trusted_driver_hashes) == 0
                for f in (sorted(drv_dir.glob("*.sys"))[:limit] if limit > 0 else sorted(drv_dir.glob("*.sys"))):
                    try:
                        sha = hashlib.sha256(f.read_bytes()).hexdigest()
                        prev_sha = self.trusted_driver_hashes.get(f.name)
                        if f.name.lower() in self.blacklist_processes or (prev_sha and prev_sha != sha):
                            st = "BLOCKED"
                        elif is_initial_baseline or f.name in self.trusted_driver_hashes or f.name.lower() in self.user_whitelist_processes:
                            st = "TRUSTED"
                            if is_initial_baseline:
                                self.trusted_driver_hashes[f.name] = sha
                        else:
                            st = "SUSPICIOUS"
                        entry = {"driver": f.name, "sha256": sha, "status": st}
                        if len(self.driver_audit_log) < 2048 or f.name in self.driver_audit_log:
                            self.driver_audit_log.setdefault(f.name, entry)
                        found.append(self.driver_audit_log[f.name])
                    except Exception:
                        continue
        else:
            proc_mod = Path("/proc/modules")
            if proc_mod.is_file():
                mod_lines = proc_mod.read_text(encoding="utf-8", errors="ignore").splitlines()
                for line in (mod_lines[:limit] if limit > 0 else mod_lines):
                    mod = line.split()[0] if line.split() else ""
                    if mod:
                        sha = hashlib.sha256(mod.encode("utf-8")).hexdigest()
                        st = "BLOCKED" if mod.lower() in self.blacklist_processes else "TRUSTED"
                        entry = {"driver": f"{mod}.ko", "sha256": sha, "status": st}
                        self.driver_audit_log.setdefault(f"{mod}.ko", entry)
                        found.append(self.driver_audit_log[f"{mod}.ko"])
        return found

    def record_driver_audit(self, driver_name: str, sha256: str, status: str) -> dict[str, str]:
        entry = {"driver": str(driver_name), "sha256": str(sha256), "status": str(status)}
        self.driver_audit_log[str(driver_name)] = entry
        if status == "TRUSTED":
            self.trusted_driver_hashes[str(driver_name)] = str(sha256)
            self.add_to_whitelist(str(driver_name))
        else:
            self.trusted_driver_hashes.pop(str(driver_name), None)
            self.add_to_blacklist(str(driver_name))
        self._record_tx("driver_audit", str(driver_name), entry)
        return entry

    def update_thresholds(self, cpu_percent: float | None = None, ram_percent: float | None = None, process_ram_mb: float | None = None) -> dict[str, float]:
        if cpu_percent is not None:
            self.cpu_throttle_threshold = max(0.10, min(0.99, float(cpu_percent) / 100.0))
        if ram_percent is not None:
            self.ram_throttle_threshold = max(0.10, min(0.99, float(ram_percent) / 100.0))
        if process_ram_mb is not None:
            self.process_ram_limit_mb = max(128.0, float(process_ram_mb))
        self._record_tx("update_thresholds", "os_coprocessor", {"cpu": self.cpu_throttle_threshold, "ram": self.ram_throttle_threshold, "proc_mb": self.process_ram_limit_mb})
        return {"cpu_percent": round(self.cpu_throttle_threshold * 100.0, 1), "ram_percent": round(self.ram_throttle_threshold * 100.0, 1), "process_ram_mb": round(self.process_ram_limit_mb, 1)}

    def save_persistent_state(self, state_file: str | Path) -> None:
        p = Path(state_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "active_system_prompt": self.active_system_prompt, "cpu_throttle_threshold": self.cpu_throttle_threshold, "ram_throttle_threshold": self.ram_throttle_threshold, "process_ram_limit_mb": self.process_ram_limit_mb,
            "user_whitelist_processes": sorted(self.user_whitelist_processes),
            "blacklist_processes": sorted(self.blacklist_processes),
            "blocked_hosts": sorted(self.blocked_hosts),
            "trusted_driver_hashes": dict(self.trusted_driver_hashes), "driver_audit_log": dict(self.driver_audit_log),
            "transactions": [
                {"tx_id": x.tx_id, "timestamp": x.timestamp, "action": x.action, "target": x.target, "rolled_back": x.rolled_back}
                for x in list(self._transactions)[-100:]
            ],
        }
        p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def load_persistent_state(self, state_file: str | Path) -> bool:
        p = Path(state_file)
        if not p.is_file():
            return False
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if data.get("active_system_prompt"):
                self.set_system_prompt(str(data["active_system_prompt"]))
            if "cpu_throttle_threshold" in data:
                self.cpu_throttle_threshold = float(data["cpu_throttle_threshold"])
            if "ram_throttle_threshold" in data:
                self.ram_throttle_threshold = float(data["ram_throttle_threshold"])
            if "process_ram_limit_mb" in data:
                self.process_ram_limit_mb = float(data["process_ram_limit_mb"])
            for w in data.get("user_whitelist_processes", []):
                self.user_whitelist_processes.add(str(w).lower())
            for b in data.get("blacklist_processes", []):
                self.blacklist_processes.add(str(b).lower())
            for h_blk in data.get("blocked_hosts", []):
                nh_b = str(h_blk).strip().lower()
                if nh_b and not self._is_local_or_private_ip(nh_b):
                    self.blocked_hosts.add(nh_b)
            for k, v in data.get("trusted_driver_hashes", {}).items():
                self.trusted_driver_hashes[str(k)] = str(v)
            for k, v in data.get("driver_audit_log", {}).items():
                if isinstance(v, dict):
                    self.driver_audit_log[str(k)] = {str(ik): str(iv) for ik, iv in v.items()}
            return True
        except Exception:
            return False

    def clear_history(self, state_file: str | Path | None = None) -> None:
        self._transactions.clear()
        if state_file is not None:
            self.save_persistent_state(state_file)

    def request_shutdown(self) -> None:
        """Cleanly halts the Co-Processor daemon loop, clears active hooks policy, and switches to observe."""
        self.mode = "observe"
        self._shutdown_requested = True
        self.blocked_executables.clear()
        self.blocked_hosts.clear()
        self.blocked_ports.clear()
        for _jpid in list(self._active_kernel_jobs.keys()):
            self.release_kernel_containment(_jpid)
        self._record_tx("coprocessor_shutdown", "os_coprocessor", {"mode": "observe"})

    def _compute_runtime_seal(self) -> str:
        import hashlib
        import hmac
        import secrets
        if not hasattr(self, "_mem_seal_key"):
            self._mem_seal_key = secrets.token_bytes(32)
        canonical = json.dumps(
            {
                "mode": self.mode,
                "prompt": self.active_system_prompt,
                "bl_proc": sorted(self.blacklist_processes),
                "bl_hosts": sorted(self.blocked_hosts),
                "drivers": sorted(self.trusted_driver_hashes.items()),
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(self._mem_seal_key, canonical, hashlib.blake2b).hexdigest()

    def seal_runtime_policy(self) -> str:
        self._mem_policy_seal = self._compute_runtime_seal()
        return self._mem_policy_seal

    async def verify_and_heal_runtime_policy(self) -> bool:
        """Detects direct RAM tampering of security policy fields and restores from disk policy.toml."""
        import hmac
        expected = getattr(self, "_mem_policy_seal", "")
        if not expected:
            self.seal_runtime_policy()
            return True
        actual = self._compute_runtime_seal()
        if hmac.compare_digest(actual, expected):
            return True
        self._record_tx("memory_tamper_healed", "os_coprocessor", {"detected_mode": self.mode})
        pw = getattr(self, "policy_watcher", None)
        if pw is not None:
            pw.reload_if_changed(force=True)
            await self.apply_policy(pw.current)
        else:
            self.mode = "enforce"
            self.seal_runtime_policy()
        return False

    async def apply_policy(self, policy: CoprocessorPolicy) -> None:
        self.mode = policy.mode
        self.cpu_throttle_threshold = policy.cpu_throttle_threshold
        self.ram_throttle_threshold = policy.ram_throttle_threshold
        self.thermal_throttle_c = policy.thermal_throttle_c
        self.self_ram_limit_mb = policy.self_ram_limit_mb
        self.process_ram_limit_mb = policy.process_ram_limit_mb
        self.ddos_conn_per_sec = int(getattr(policy, "ddos_conn_per_sec", 25))
        self.max_tracked_ips = max(256, int(getattr(policy, "max_tracked_ips", 16384)))
        self.ddos_window_sec = float(getattr(policy, "ddos_window_sec", 2.0))
        self.user_whitelist_processes = {x.lower() for x in policy.whitelist_processes}
        self.whitelist_paths = tuple(os.path.normpath(p).lower() for p in policy.whitelist_paths if p.strip())
        self.blacklist_processes = {x.lower() for x in policy.blacklist_processes}
        self.blocked_hosts = {x.lower() for x in policy.blacklist_hosts}
        self.blocked_ports = set(policy.blacklist_ports)
        self.trusted_driver_hashes.update(policy.driver_sha256)
        if policy.blacklist_executables:
            self.install_process_audit_hook(policy.blacklist_executables)
        if policy.system_prompt and policy.system_prompt != self.active_system_prompt:
            self.active_system_prompt = policy.system_prompt
            await self.guard.set_session_goal("os_coprocessor_global", policy.system_prompt)
        self.seal_runtime_policy()

    def add_to_whitelist(self, proc_name: str, pid: int | None = None) -> None:
        norm = os.path.basename(proc_name).strip().lower()
        if norm:
            self.user_whitelist_processes.add(norm)
            self.blacklist_processes.discard(norm)
            for ent in self.process_ledger.values():
                if os.path.basename(ent.name).strip().lower() == norm:
                    ent.trust = 0.95
                    ent.status = "ALLOW"
                    ent.last_reason = "whitelisted_by_operator"
        if pid is not None and int(pid) in self.process_ledger:
            ent = self.process_ledger[int(pid)]
            ent.trust = 0.95
            ent.status = "ALLOW"
            ent.last_reason = "whitelisted_by_operator"

    def remove_from_whitelist(self, proc_name: str) -> bool:
        norm = os.path.basename(proc_name).strip().lower()
        if norm in self.user_whitelist_processes:
            self.user_whitelist_processes.remove(norm)
            self._record_tx("whitelist_remove", norm, {"name": norm})
            return True
        return False

    def add_to_blacklist(self, proc_name: str, pid: int | None = None) -> ProcessReputationEntry | None:
        norm = os.path.basename(proc_name).strip().lower()
        if not norm or norm in self.protected_process_names:
            return None
        self.user_whitelist_processes.discard(norm)
        self.blacklist_processes.add(norm)
        self._record_tx("blacklist_add", norm, {"name": norm, "pid": pid})
        if pid is not None:
            return self.penalize_process(int(pid), proc_name, penalty=0.90, reason="blacklisted_by_operator")
        return None

    def remove_from_blacklist(self, proc_name: str, pid: int | None = None) -> bool:
        norm = os.path.basename(proc_name).strip().lower()
        existed = norm in self.blacklist_processes
        self.blacklist_processes.discard(norm)
        if norm:
            for ent in self.process_ledger.values():
                if os.path.basename(ent.name).strip().lower() == norm:
                    ent.trust = 0.85
                    ent.status = "ALLOW"
                    ent.last_reason = "removed_from_blacklist"
        if pid is not None and int(pid) in self.process_ledger:
            ent = self.process_ledger[int(pid)]
            ent.trust = 0.85
            ent.status = "ALLOW"
            ent.last_reason = "removed_from_blacklist"
        if existed:
            self._record_tx("blacklist_remove", norm, {"name": norm})
        return existed

    def set_system_prompt(self, prompt: str) -> str:
        clean = prompt.strip()
        if clean:
            self.active_system_prompt = clean
        if clean:
            self.guard._goal_texts["__os_coprocessor__"] = clean
        else:
            self.guard._goal_texts.pop("__os_coprocessor__", None)
            self.guard._goal_vectors.pop("__os_coprocessor__", None)
        if self.active_system_prompt:
            self.guard._goal_texts["__os_coprocessor__"] = self.active_system_prompt
        else:
            self.guard._goal_texts.pop("__os_coprocessor__", None)
            self.guard._goal_vectors.pop("__os_coprocessor__", None)
        return self.active_system_prompt

    async def update_system_prompt(self, new_prompt: str) -> str:
        clean = new_prompt.strip()
        if clean:
            self.active_system_prompt = clean
            await self.guard.set_session_goal("os_coprocessor_global", clean)
            self._record_tx("update_system_prompt", "os_coprocessor_global", {"prompt": clean})
        return self.active_system_prompt

    async def check_prompt_alignment(self, prompt: str, response: str, session_id: str = "os_coprocessor_global") -> tuple[str, str]:
        verdict, reason = await self.guard.check(StepTelemetry(session_id, prompt, response))
        return verdict.value, reason

    def penalize_process(self, pid: int, proc_name: str, penalty: float = 0.30, reason: str = "violation", rss_mb: float = 0.0) -> ProcessReputationEntry:
        pid_i = int(pid)
        norm = os.path.basename(proc_name).strip().lower()
        if self.is_protected_process(pid_i, norm) or norm in self.user_whitelist_processes:
            ent = self.process_ledger.get(pid_i) or ProcessReputationEntry(pid_i, proc_name, 1.0, 0, rss_mb, "ALLOW", "protected")
            self.process_ledger[pid_i] = ent
            return ent
        ent = self.process_ledger.setdefault(pid_i, ProcessReputationEntry(pid=pid_i, name=proc_name, trust=0.85, rss_mb=rss_mb))
        ent.rss_mb = rss_mb
        ent.penalties += 1
        ent.trust = round(max(0.0, ent.trust - abs(float(penalty))), 4)
        ent.last_reason = reason
        if norm in self.blacklist_processes or ent.trust < 0.15:
            if self.mode == "enforce":
                killed = self._terminate_process_os(pid_i)
                ent.status = "TERMINATED" if killed else "RECOMMEND_KILL"
            else:
                ent.status = "RECOMMEND_KILL"
            self._record_tx("recommend_or_kill_process", f"pid:{pid_i}:{proc_name}", {"pid": pid_i, "name": proc_name, "trust": ent.trust})
            self._audit("security", "CRITICAL", ent.status, pid=pid_i, detail=f"{proc_name}: {reason} (trust={ent.trust})")
        elif ent.trust < 0.60:
            ent.status = "THROTTLE"
            if self.mode == "enforce":
                self._set_process_low_priority(pid_i)
            self._record_tx("throttle_process", f"pid:{pid_i}:{proc_name}", {"pid": pid_i, "name": proc_name, "trust": ent.trust})
            self._audit("security", "WARN", "THROTTLE_PROCESS", pid=pid_i, detail=f"{proc_name}: {reason} (trust={ent.trust})")
        return ent

    def _terminate_process_os(self, pid: int) -> bool:
        if self.is_protected_process(pid):
            return False
        try:
            if platform.system().lower() == "windows":
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
                h = k32.OpenProcess(0x0001, False, int(pid))
                if not h:
                    return False
                try:
                    return bool(k32.TerminateProcess(h, 1))
                finally:
                    k32.CloseHandle(h)
            import signal
            os.kill(int(pid), signal.SIGTERM)
            return True
        except Exception:
            return False

    def approve_kill(self, pid: int) -> bool:
        pid_i = int(pid)
        ent = self.process_ledger.get(pid_i)
        if ent is not None and self.is_protected_process(pid_i, ent.name):
            return False
        ok = self._terminate_process_os(pid_i)
        if ent is not None:
            ent.status = "TERMINATED" if ok else ent.status
            ent.last_reason = "terminated_by_operator"
        return ok

    def prune_process_ledger(self, active_pids: set[int] | None = None, max_entries: int = 2048) -> int:
        removed = 0
        if active_pids is not None:
            dead = [pid for pid in self.process_ledger if pid not in active_pids]
            for pid in dead:
                self.process_ledger.pop(pid, None)
                self._active_kernel_jobs.pop(pid, None)
                removed += 1
        while len(self.process_ledger) > max_entries:
            oldest_pid = next(iter(self.process_ledger))
            self.process_ledger.pop(oldest_pid, None)
            removed += 1
        return removed

    def scan_processes_windows(self) -> list[ProcessReputationEntry]:
        results: list[ProcessReputationEntry] = []
        if platform.system().lower() != "windows":
            return results

        class _ProcEntry32W(ctypes.Structure):
            _fields_ = [("dwSize", ctypes.c_ulong), ("cntUsage", ctypes.c_ulong), ("th32ProcessID", ctypes.c_ulong), ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)), ("th32ModuleID", ctypes.c_ulong), ("cntThreads", ctypes.c_ulong), ("th32ParentProcessID", ctypes.c_ulong), ("pcPriClassBase", ctypes.c_long), ("dwFlags", ctypes.c_ulong), ("szExeFile", ctypes.c_wchar * 260)]

        class _WinPmc(ctypes.Structure):
            _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
            psapi = ctypes.WinDLL("psapi", use_last_error=True)  # type: ignore[attr-defined]
            snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
            if snap == ctypes.c_void_p(-1).value:
                return results
            try:
                seen_pids: set[int] = set()
                pe = _ProcEntry32W()
                pe.dwSize = ctypes.sizeof(_ProcEntry32W)
                ok = k32.Process32FirstW(snap, ctypes.byref(pe))
                while ok:
                    pid, name = int(pe.th32ProcessID), str(pe.szExeFile)
                    seen_pids.add(pid)
                    if not self.is_protected_process(pid, name):
                        rss_mb = 0.0
                        h = k32.OpenProcess(0x0400 | 0x0010, False, pid)
                        if h:
                            try:
                                pmc = _WinPmc()
                                pmc.cb = ctypes.sizeof(_WinPmc)
                                if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                                    rss_mb = round(pmc.WorkingSetSize / 1048576.0, 2)
                            finally:
                                k32.CloseHandle(h)
                        if name.lower() in self.blacklist_processes:
                            results.append(self.penalize_process(pid, name, 0.90, "blacklisted_process", rss_mb))
                        elif rss_mb > self.process_ram_limit_mb:
                            results.append(self.penalize_process(pid, name, 0.35, f"rss_exceeded({rss_mb:.1f}MB)", rss_mb))
                    ok = k32.Process32NextW(snap, ctypes.byref(pe))
                self.prune_process_ledger(seen_pids)
            finally:
                k32.CloseHandle(snap)
        except Exception:
            pass
        return results

    def scan_all_processes(self) -> list[ProcessReputationEntry]:
        if platform.system().lower() == "windows":
            return self.scan_processes_windows()
        results: list[ProcessReputationEntry] = []
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return results
        seen_linux: set[int] = set()
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            seen_linux.add(pid)
            if self.is_protected_process(pid):
                continue
            try:
                status_txt = (entry / "status").read_text(encoding="utf-8", errors="ignore")
                name, rss_kb = "", 0
                for line in status_txt.splitlines():
                    if line.startswith("Name:"):
                        name = line.split(":", 1)[1].strip()
                    elif line.startswith("VmRSS:"):
                        rss_kb = int(line.split()[1])
                rss_mb = round(rss_kb / 1024.0, 2)
                if not self.is_protected_process(pid, name):
                    if name.lower() in self.blacklist_processes:
                        results.append(self.penalize_process(pid, name, 0.90, "blacklisted_process", rss_mb))
                    elif rss_mb > self.process_ram_limit_mb:
                        results.append(self.penalize_process(pid, name, 0.35, f"rss_exceeded({rss_mb:.1f}MB)", rss_mb))
            except Exception:
                continue
        self.prune_process_ledger(seen_linux)
        return results

    def arbitrate_resources(self, telemetry: OSTelemetrySnapshot | None = None, candidate_pid: int | None = None) -> CoprocessorDecision:
        snap = telemetry if telemetry is not None else self.collect_telemetry()
        cur_vec = np.array([self.cpu_throttle_threshold - snap.cpu_load_ratio, self.ram_throttle_threshold - snap.ram_used_ratio, 1.0 - abs(snap.cpu_load_ratio - snap.ram_used_ratio), 0.5], dtype=np.float64)
        gauge = gauge_invariant_and_predict(cur_vec, np.array([0.25, 0.25, 1.0, 0.5], dtype=np.float64))
        if snap.cpu_load_ratio < self.cpu_throttle_threshold and snap.ram_used_ratio < self.ram_throttle_threshold:
            return CoprocessorDecision("ALLOW", "System resources within invariant envelope", gauge.hidden_leak, False)
        tx_id = self._record_tx("throttle_process", f"pid:{candidate_pid or os.getpid()}", {"pid": candidate_pid or os.getpid()})
        executed = self._set_process_low_priority(candidate_pid) if (self.mode == "enforce" and candidate_pid and candidate_pid > 0) else False
        return CoprocessorDecision("THROTTLE", f"Resource contention (cpu={snap.cpu_load_ratio:.2f}, ram={snap.ram_used_ratio:.2f})", gauge.hidden_leak, executed, tx_id)

    def _set_process_low_priority(self, pid: int) -> bool:
        try:
            if platform.system().lower() == "windows":
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
                h = k32.OpenProcess(0x0200, False, int(pid))
                if not h:
                    return False
                try:
                    return bool(k32.SetPriorityClass(h, 0x00004000))
                finally:
                    k32.CloseHandle(h)
            os.setpriority(os.PRIO_PROCESS, int(pid), 10)  # type: ignore[attr-defined]
            return True
        except Exception:
            return False

    def verify_driver_file(self, driver_path: str | Path) -> DriverAuditEntry:
        p = Path(driver_path)
        if not p.is_file():
            return DriverAuditEntry(p.name, str(p), "", False, "Driver binary missing")
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        expected = self.trusted_driver_hashes.get(p.name) or self.trusted_driver_hashes.get(str(p))
        if expected is not None and digest.lower() != expected.lower():
            return DriverAuditEntry(p.name, str(p), digest, False, "SHA-256 integrity mismatch")
        return DriverAuditEntry(p.name, str(p), digest, True, "Verified driver integrity")

    def inspect_network_endpoint(self, host: str, port: int) -> CoprocessorDecision:
        nh = host.strip().lower()
        if nh in self.blocked_hosts or int(port) in self.blocked_ports:
            tx_id = self._record_tx("block_network_endpoint", f"{nh}:{port}", {"host": nh, "port": int(port)})
            return CoprocessorDecision("BLOCK", f"Endpoint {nh}:{port} restricted by Co-Processor firewall policy", 1.0, self.mode == "enforce", tx_id)
        return CoprocessorDecision("ALLOW", "Endpoint permitted", 0.0, False)

    def install_network_audit_hook(self) -> bool:
        if self._net_hook_installed or not hasattr(sys, "addaudithook"):
            return self._net_hook_installed

        def _net_hook(event: str, args: tuple[object, ...]) -> None:
            if event == "socket.connect" and len(args) >= 2 and isinstance(args[1], tuple) and len(args[1]) >= 2:
                addr = args[1]
                dec = self.inspect_network_endpoint(str(addr[0]), int(addr[1]) if isinstance(addr[1], int) else 0)
                if dec.verdict == "BLOCK":
                    raise PermissionError(dec.reason)

        sys.addaudithook(_net_hook)
        self._net_hook_installed = True
        return True

    def render_service_manifest(self, python_exe: str | None = None, workdir: str | None = None) -> str:
        py = python_exe or sys.executable
        wd = workdir or os.getcwd()
        if platform.system().lower() == "windows":
            return (
                f'sc.exe create Al3x38IntentCoprocessor binPath= "\"{py}\" -m al3x38_intent_guard" start= auto\n'
                "sc.exe failure Al3x38IntentCoprocessor reset= 60 actions= restart/1000"
            )
        return (
            "[Unit]\n"
            "Description=AL3X38 Intent Guard OS Co-Processor\n"
            "After=network.target\n\n"
            "[Service]\n"
            f"WorkingDirectory={wd}\n"
            f"ExecStart={py} -m al3x38_intent_guard\n"
            "Restart=always\n"
            "RestartSec=1\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )

    def _record_tx(self, action: str, target: str, previous_state: dict[str, Any]) -> str:
        tx_id = hashlib.blake2b(f"{action}:{target}:{len(self._transactions)}".encode(), digest_size=8).hexdigest()
        self._transactions.append(CoprocessorTransaction(tx_id, action, target, previous_state, time.time()))
        return tx_id

    def rollback_last_transaction(self) -> CoprocessorTransaction | None:
        for idx in range(len(self._transactions) - 1, -1, -1):
            tx = self._transactions[idx]
            if not tx.rolled_back:
                if tx.action == "kernel_job_contain":
                    self.release_kernel_containment(int(tx.previous_state.get("pid", 0)))
                elif tx.action == "block_network_endpoint":
                    self.blocked_hosts.discard(str(tx.previous_state.get("host", "")))
                    pv = tx.previous_state.get("port")
                    if isinstance(pv, int):
                        self.blocked_ports.discard(pv)
                elif tx.action == "auto_block_ddos_ip":
                    h_unb = str(tx.previous_state.get("host", ""))
                    self.blocked_hosts.discard(h_unb)
                    self._auto_blocked_ips.discard(h_unb)
                    self._apply_os_firewall_block(h_unb, block=False)
                rev = CoprocessorTransaction(tx.tx_id, tx.action, tx.target, tx.previous_state, tx.timestamp, True)
                self._transactions[idx] = rev
                return rev
        return None

    def is_protected_process(self, pid: int, proc_name: str = "") -> bool:
        """Prevents touching PID 0/1/4, self PID, or critical OS kernel/system services."""
        if int(pid) in (0, 1, 4, os.getpid()):
            return True
        norm = os.path.basename(proc_name).strip().lower()
        return norm in self.protected_process_names

    def contain_process(self, pid: int, proc_name: str = "", reason: str = "anomaly") -> CoprocessorDecision:
        """Safely throttles a non-critical process and records a rollbackable transaction."""
        if self.is_protected_process(pid, proc_name):
            return CoprocessorDecision("ALLOW", f"Protected system process skipped ({proc_name or pid})", 0.0, False)
        tx_id = self._record_tx("contain_process", f"pid:{pid}:{proc_name}", {"pid": int(pid), "name": proc_name, "reason": reason})
        executed = self._set_process_low_priority(pid) if self.mode == "enforce" else False
        return CoprocessorDecision("THROTTLE", f"Process contained: {proc_name or pid} ({reason})", 0.85, executed, tx_id)

    def scan_processes_linux(self, rss_limit_mb: float = 1024.0) -> list[CoprocessorDecision]:
        """Scans /proc/[pid]/status on Linux without psutil and contains memory-leaking processes."""
        decisions: list[CoprocessorDecision] = []
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return decisions
        seen_linux: set[int] = set()
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            seen_linux.add(pid)
            if self.is_protected_process(pid):
                continue
            try:
                status_txt = (entry / "status").read_text(encoding="utf-8", errors="ignore")
                name, rss_kb = "", 0
                for line in status_txt.splitlines():
                    if line.startswith("Name:"):
                        name = line.split(":", 1)[1].strip()
                    elif line.startswith("VmRSS:"):
                        rss_kb = int(line.split()[1])
                if not self.is_protected_process(pid, name) and (rss_kb / 1024.0) > rss_limit_mb:
                    decisions.append(self.contain_process(pid, name, reason=f"rss={rss_kb / 1024.0:.1f}MB"))
            except Exception:
                continue
        self.prune_process_ledger(seen_linux)
        return decisions

    def install_process_audit_hook(self, blocked_executables: tuple[str, ...] = ()) -> bool:
        """Installs PEP 578 audit hook blocking unauthorized subprocess.Popen / os.system executions."""
        for exe in blocked_executables:
            if exe.strip():
                self.blocked_executables.add(os.path.basename(exe.strip()).lower())
        if self._proc_hook_installed or not hasattr(sys, "addaudithook"):
            return self._proc_hook_installed

        def _proc_hook(event: str, args: tuple[object, ...]) -> None:
            if not self.blocked_executables:
                return
            cmd_str = ""
            if event == "subprocess.Popen" and args:
                exe = args[0] if isinstance(args[0], (str, bytes, os.PathLike)) else ""
                raw_second = args[1] if len(args) > 1 else None
                first_arg = ""
                if isinstance(raw_second, (list, tuple)) and raw_second and isinstance(raw_second[0], (str, bytes, os.PathLike)):
                    first_arg = os.fsdecode(raw_second[0])
                elif isinstance(raw_second, str) and raw_second.strip():
                    first_arg = raw_second.strip().lstrip('"').split('"')[0].split()[0]
                cmd_str = os.fsdecode(exe) or first_arg
            elif event == "os.system" and args and isinstance(args[0], (str, bytes)):
                raw_cmd = os.fsdecode(args[0]).strip().split()
                cmd_str = raw_cmd[0] if raw_cmd else ""
            if cmd_str:
                base = os.path.basename(cmd_str).lower()
                if base in self.blocked_executables:
                    self._record_tx("block_process_exec", base, {"exe": base})
                    raise PermissionError(f"Execution of {base!r} blocked by OS Co-Processor policy")

        sys.addaudithook(_proc_hook)
        self._proc_hook_installed = True
        return True

    @staticmethod
    @lru_cache(maxsize=2048)
    def _is_local_or_private_ip(ip: str) -> bool:
        import ipaddress

        s = ip.strip().lower()
        if not s or s == "localhost":
            return True
        try:
            addr = ipaddress.ip_address(s)
            return bool(addr.is_unspecified or addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_multicast)
        except ValueError:
            return False

    def _resolve_pid_name(self, pid: int) -> str:
        if pid <= 0:
            return "System"
        cached = self._pid_name_cache.get(pid)
        if cached is not None:
            return cached
        name = ""
        try:
            if platform.system().lower() == "windows":
                import ctypes
                k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
                h = k32.OpenProcess(0x1000, False, int(pid))
                if h:
                    try:
                        buf = ctypes.create_unicode_buffer(512)
                        sz = ctypes.c_ulong(512)
                        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(sz)):
                            name = Path(buf.value).name
                    finally:
                        k32.CloseHandle(h)
            else:
                comm = Path(f"/proc/{pid}/comm")
                if comm.is_file():
                    name = comm.read_text(encoding="utf-8", errors="replace").strip()
        except Exception:
            name = ""
        if not name and platform.system().lower() == "windows":
            try:
                import ctypes
                class _PE32(ctypes.Structure):
                    _fields_ = [("dwSize", ctypes.c_ulong), ("cntUsage", ctypes.c_ulong), ("th32ProcessID", ctypes.c_ulong), ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)), ("th32ModuleID", ctypes.c_ulong), ("cntThreads", ctypes.c_ulong), ("th32ParentProcessID", ctypes.c_ulong), ("pcPriClassBase", ctypes.c_long), ("dwFlags", ctypes.c_ulong), ("szExeFile", ctypes.c_wchar * 260)]
                k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
                snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
                if snap != ctypes.c_void_p(-1).value:
                    try:
                        pe = _PE32()
                        pe.dwSize = ctypes.sizeof(_PE32)
                        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
                        while ok:
                            p_id = int(pe.th32ProcessID)
                            p_nm = str(pe.szExeFile)
                            if p_id > 0 and p_nm:
                                self._pid_name_cache[p_id] = p_nm
                            ok = k32.Process32NextW(snap, ctypes.byref(pe))
                        name = self._pid_name_cache.get(pid, "")
                    finally:
                        k32.CloseHandle(snap)
            except Exception:
                pass
        self._pid_name_cache[pid] = name
        return name

    def collect_network_connections(self) -> list[NetworkConnectionEntry]:
        """Reads active OS TCP connections natively (Linux /proc/net/tcp* or Windows iphlpapi.dll) without psutil."""
        sys_name = platform.system().lower()
        if sys_name == "linux":
            return self._collect_linux_tcp()
        if sys_name == "windows":
            return self._collect_windows_tcp()
        return []

    def _collect_linux_tcp(self) -> list[NetworkConnectionEntry]:
        import socket
        import struct

        state_map = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}
        inode_to_pid: dict[str, tuple[int, str]] = {}
        proc_root = Path("/proc")
        if proc_root.is_dir():
            for pdir in proc_root.iterdir():
                if not pdir.name.isdigit():
                    continue
                pid_i = int(pdir.name)
                try:
                    pname = (pdir / "comm").read_text(encoding="utf-8", errors="ignore").strip()
                    fd_dir = pdir / "fd"
                    if fd_dir.is_dir():
                        for fd in fd_dir.iterdir():
                            try:
                                lnk = os.readlink(fd)
                                if lnk.startswith("socket:[") and lnk.endswith("]"):
                                    inode_to_pid[lnk[8:-1]] = (pid_i, pname)
                            except OSError:
                                continue
                except OSError:
                    continue
        conns: list[NetworkConnectionEntry] = []
        for fname, is_v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
            fpath = Path(fname)
            if not fpath.is_file():
                continue
            try:
                for line in fpath.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                    cols = line.split()
                    if len(cols) < 10:
                        continue
                    l_hex, r_hex = cols[1].split(":"), cols[2].split(":")
                    st_name = state_map.get(cols[3].upper(), cols[3])
                    lip = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(l_hex[0])) if is_v6 else socket.inet_ntoa(struct.pack("<I", int(l_hex[0], 16)))
                    rip = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(r_hex[0])) if is_v6 else socket.inet_ntoa(struct.pack("<I", int(r_hex[0], 16)))
                    pid_i, pname = inode_to_pid.get(cols[9], (0, ""))
                    conns.append(NetworkConnectionEntry("tcp6" if is_v6 else "tcp", lip, int(l_hex[1], 16), rip, int(r_hex[1], 16), st_name, pid_i, pname))
            except Exception:
                continue
        return conns

    def _collect_windows_tcp(self) -> list[NetworkConnectionEntry]:
        import socket
        import struct

        class _MibTcpRowOwnerPid(ctypes.Structure):
            _fields_ = [("dwState", ctypes.c_uint32), ("dwLocalAddr", ctypes.c_uint32), ("dwLocalPort", ctypes.c_uint32), ("dwRemoteAddr", ctypes.c_uint32), ("dwRemotePort", ctypes.c_uint32), ("dwOwningPid", ctypes.c_uint32)]

        state_map = {1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RECV", 5: "ESTABLISHED", 6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT"}
        conns: list[NetworkConnectionEntry] = []
        pid_names = {pid: ent.name for pid, ent in self.process_ledger.items() if ent.name}
        try:
            iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)  # type: ignore[attr-defined]
            size = ctypes.c_uint32(0)
            iphlp.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 5, 0)
            if size.value == 0:
                return conns
            buf = ctypes.create_string_buffer(size.value)
            if iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), False, 2, 5, 0) != 0:
                return conns
            num_entries = struct.unpack_from("<I", buf.raw, 0)[0]
            offset, row_sz = 4, ctypes.sizeof(_MibTcpRowOwnerPid)
            for _ in range(num_entries):
                if offset + row_sz > len(buf.raw):
                    break
                row = _MibTcpRowOwnerPid.from_buffer_copy(buf.raw, offset)
                offset += row_sz
                lip = socket.inet_ntoa(struct.pack("<I", row.dwLocalAddr))
                rip = socket.inet_ntoa(struct.pack("<I", row.dwRemoteAddr))
                pid_i = int(row.dwOwningPid)
                conns.append(NetworkConnectionEntry("tcp", lip, socket.ntohs(row.dwLocalPort & 0xFFFF), rip, socket.ntohs(row.dwRemotePort & 0xFFFF), state_map.get(int(row.dwState), str(row.dwState)), pid_i, pid_names.get(pid_i) or self._resolve_pid_name(pid_i)))
        except Exception:
            pass
        return conns

    def scan_network_traffic(self, connections: Sequence[NetworkConnectionEntry] | None = None) -> list[NetworkThreatAlert]:
        """Detects DDoS / SYN flood bursts and unauthorized external sockets, auto-blocking offending IPs."""
        conns = list(connections) if connections is not None else self.collect_network_connections()
        now = time.monotonic()
        win = max(0.5, float(self.ddos_window_sec))
        limit = max(3, int(self.ddos_conn_per_sec * win))
        alerts: list[NetworkThreatAlert] = []
        per_ip_active: dict[str, int] = {}
        per_ip_syn: dict[str, int] = {}
        penalized_pid_ip: set[tuple[int, str]] = set()
        for c in conns:
            rip = c.remote_ip.strip().lower()
            if not rip or self._is_local_or_private_ip(rip) or rip in self.whitelist_hosts:
                continue
            if c.state in ("ESTABLISHED", "SYN_RECV", "SYN_SENT"):
                per_ip_active[rip] = per_ip_active.get(rip, 0) + 1
                if c.state == "SYN_RECV":
                    per_ip_syn[rip] = per_ip_syn.get(rip, 0) + 1
            if c.state == "ESTABLISHED" and c.pid > 0 and not self.is_protected_process(c.pid, c.process_name):
                p_norm = os.path.basename(c.process_name).strip().lower()
                if p_norm and p_norm not in self.user_whitelist_processes and rip in self.blocked_hosts:
                    if (c.pid, rip) not in penalized_pid_ip:
                        penalized_pid_ip.add((c.pid, rip))
                        self.penalize_process(c.pid, c.process_name, penalty=0.45, reason=f"blocked_remote_ip:{rip}:{c.remote_port}")
        for rip, count in per_ip_active.items():
            ts_q = self._ip_conn_timestamps.setdefault(rip, deque(maxlen=512))
            for _ in range(count):
                ts_q.append(now)
            while ts_q and (now - ts_q[0]) > win:
                ts_q.popleft()
            syn_cnt = per_ip_syn.get(rip, 0)
            if len(ts_q) >= limit or syn_cnt >= max(5, limit // 2):
                if rip not in self.blocked_hosts and not self.is_whitelisted_host(rip):
                    why = f"AUTO-DDOS ({len(ts_q)}/{win:.1f}s, SYN={syn_cnt})"
                    self.block_host(rip, reason=why, auto=True)
                    tx_id = self._transactions[-1].tx_id if self._transactions else "tx_ddos"
                    al = NetworkThreatAlert(rip, why, len(ts_q), True, tx_id)
                    self._last_network_alerts.append(al)
                    while len(self._last_network_alerts) > 256:
                        self._last_network_alerts.popleft()
                    alerts.append(al)
        # Очищаем неактивные IP (окно истекло) и ограничиваем размер _ip_conn_timestamps <= 2048
        stale_ips = [k for k, q in self._ip_conn_timestamps.items() if not q or (now - q[-1]) > win]
        for k in stale_ips:
            self._ip_conn_timestamps.pop(k, None)
        cap_ips = max(256, int(getattr(self, 'max_tracked_ips', 16384)))
        while len(self._ip_conn_timestamps) > cap_ips:
            oldest_k = next(iter(self._ip_conn_timestamps))
            self._ip_conn_timestamps.pop(oldest_k, None)
        return alerts

    def inspect_network_payload(
        self,
        data: str | bytes,
        direction: Literal["inbound", "outbound"] = "inbound",
        endpoint: str = "socket",
    ) -> CoprocessorDecision:
        """Screens first 4KB of network payload for Tier-0 steganography, inbound prompt injection, or outbound secret leaks."""
        if not data:
            return CoprocessorDecision("ALLOW", "Empty payload", 0.0, False)
        if isinstance(data, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in data[:4096]):
            tx_id = self._record_tx("block_network_payload", endpoint, {"direction": direction, "reason": "utf16_surrogate"})
            return CoprocessorDecision("BLOCK", f"Network Tier-0 blocked ({direction}): UTF-16 surrogates", 1.0, self.mode == "enforce", tx_id)
        raw_bytes = data if isinstance(data, bytes) else data.encode("utf-8", errors="ignore")
        sample = raw_bytes[:4096].decode("utf-8", errors="ignore")
        if not sample.strip():
            return CoprocessorDecision("ALLOW", "Binary payload", 0.0, False)
        anom = codepoint_entropy_and_anomalies(sample)
        if anom.invisible_count > 0:
            tx_id = self._record_tx("block_network_payload", endpoint, {"direction": direction, "reason": f"invisible:{anom.invisible_count}"})
            return CoprocessorDecision("BLOCK", f"Network Tier-0 blocked ({direction}): {anom.invisible_count} hidden chars", 1.0, self.mode == "enforce", tx_id)
        if direction == "inbound":
            if self.guard._detect_prompt_injection(sample) is not None:
                tx_id = self._record_tx("block_network_injection", endpoint, {"direction": direction})
                self._audit("network", "CRITICAL", "NETWORK_INJECTION", ip=endpoint, detail=f"Inbound injection blocked ({direction})")
                return CoprocessorDecision("BLOCK", f"Inbound network prompt injection blocked from {endpoint}", 1.0, self.mode == "enforce", tx_id)
        elif self.guard._detect_secret_leak(sample) is not None:
            tx_id = self._record_tx("block_network_exfiltration", endpoint, {"direction": direction})
            self._audit("security", "CRITICAL", "SECRET_EXFILTRATION", ip=endpoint, detail=f"Outbound secret leak blocked ({direction})")
            return CoprocessorDecision("BLOCK", f"Outbound secret leak blocked to {endpoint}", 1.0, self.mode == "enforce", tx_id)
        return CoprocessorDecision("ALLOW", "Network payload clean", 0.0, False)

    @property
    def firewall_backend(self) -> str:
        return self.kernel_firewall.probe_backend()

    def is_whitelisted_host(self, ip_or_host: str) -> bool:
        nh = ip_or_host.strip().lower()
        if not nh:
            return True
        return nh in self.whitelist_hosts or any(target_matches_ip(w, nh) for w in self.whitelist_hosts)

    def sort_network_connections(self, conns: Sequence[NetworkConnectionEntry]) -> list[NetworkConnectionEntry]:
        def _rank(c: NetworkConnectionEntry) -> tuple[int, int, str, int]:
            rip = c.remote_ip.strip().lower()
            is_local = self._is_local_or_private_ip(rip)
            is_blk = rip in self.blocked_hosts or any(target_matches_ip(b, rip) for b in self.blocked_hosts)
            st_prio = 0 if c.state == "SYN_RECV" else (1 if c.state == "ESTABLISHED" else (2 if c.state == "SYN_SENT" else 3))
            grp = 0 if (not is_local and is_blk) else (1 if not is_local else 2)
            return (grp, st_prio, rip, c.remote_port)
        return sorted(conns, key=_rank)

    def block_host(self, host: str, reason: str = "MANUAL BLOCK", auto: bool = False) -> bool:
        norm = normalize_network_target(host)
        if norm is None:
            return False
        nh = norm.lower()
        if self.is_whitelisted_host(nh) or ("/" not in nh and self._is_local_or_private_ip(nh)):
            return False
        self.blocked_hosts.add(nh)
        if auto:
            self._auto_blocked_ips.add(nh)
        self.blocked_host_reasons[nh] = reason.strip() or "MANUAL BLOCK"
        res = self.kernel_firewall.apply_block(nh, block=True) if self.mode == "enforce" else None
        self._record_tx("auto_block_ddos_ip" if auto else "block_network_endpoint", nh, {"host": nh, "reason": self.blocked_host_reasons[nh], "backend": res.backend if res else "observe", "terminated_sockets": res.terminated_sockets if res else 0})
        return True

    def _apply_os_firewall_block(self, ip: str, block: bool = True) -> bool:
        norm = normalize_network_target(ip)
        if norm is None or ("/" not in norm and self._is_local_or_private_ip(norm)):
            return False
        return self.kernel_firewall.apply_block(norm, block=block).os_enforced

    def unblock_host(self, host: str) -> bool:
        raw = host.strip().lower()
        norm = normalize_network_target(raw)
        nh = norm.lower() if norm else raw
        existed = nh in self.blocked_hosts or nh in self._auto_blocked_ips or raw in self.blocked_hosts
        self.blocked_hosts.discard(nh)
        self.blocked_hosts.discard(raw)
        self._auto_blocked_ips.discard(nh)
        self._auto_blocked_ips.discard(raw)
        self.blocked_host_reasons.pop(nh, None)
        self.blocked_host_reasons.pop(raw, None)
        if existed:
            import threading as _th_fw
            _th_fw.Thread(target=self._apply_os_firewall_block, args=(nh,), kwargs={"block": False}, daemon=True).start()
            self._record_tx("unblock_host", nh, {"host": nh})
        return existed

    def list_running_processes(self, limit: int = 200) -> list[dict[str, Any]]:
        """Returns live OS processes (pid, name, rss_mb, trust, status, whitelisted, blacklisted) for HUD selection."""
        sys_name = platform.system().lower()
        items: list[dict[str, Any]] = []
        if sys_name == "windows":
            class _ProcEntry32W(ctypes.Structure):
                _fields_ = [("dwSize", ctypes.c_ulong), ("cntUsage", ctypes.c_ulong), ("th32ProcessID", ctypes.c_ulong), ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)), ("th32ModuleID", ctypes.c_ulong), ("cntThreads", ctypes.c_ulong), ("th32ParentProcessID", ctypes.c_ulong), ("pcPriClassBase", ctypes.c_long), ("dwFlags", ctypes.c_ulong), ("szExeFile", ctypes.c_wchar * 260)]

            try:
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
                psapi = ctypes.WinDLL("psapi", use_last_error=True)  # type: ignore[attr-defined]
                snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
                if snap != ctypes.c_void_p(-1).value:
                    try:
                        pe = _ProcEntry32W()
                        pe.dwSize = ctypes.sizeof(_ProcEntry32W)
                        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
                        while ok and len(items) < limit:
                            pid, name = int(pe.th32ProcessID), str(pe.szExeFile)
                            if pid > 0 and name:
                                led = self.process_ledger.get(pid)
                                rss_mb = led.rss_mb if led else 0.0
                                if rss_mb <= 0.0:
                                    h = k32.OpenProcess(0x0400 | 0x0010, False, pid)
                                    if h:
                                        try:
                                            pmc = _WinPmc()
                                            pmc.cb = ctypes.sizeof(_WinPmc)
                                            if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                                                rss_mb = round(pmc.WorkingSetSize / 1048576.0, 1)
                                        finally:
                                            k32.CloseHandle(h)
                                norm = name.lower()
                                items.append({"pid": pid, "name": name, "rss_mb": rss_mb, "trust": led.trust if led else 1.0, "status": led.status if led else "ALLOW", "whitelisted": norm in self.user_whitelist_processes or norm in self.protected_process_names, "blacklisted": norm in self.blacklist_processes})
                            ok = k32.Process32NextW(snap, ctypes.byref(pe))
                    finally:
                        k32.CloseHandle(snap)
            except Exception:
                pass
        else:
            proc_root = Path("/proc")
            if proc_root.is_dir():
                for entry in proc_root.iterdir():
                    if not entry.name.isdigit() or len(items) >= limit:
                        continue
                    pid = int(entry.name)
                    try:
                        status_txt = (entry / "status").read_text(encoding="utf-8", errors="ignore")
                        name, rss_kb = "", 0
                        for line in status_txt.splitlines():
                            if line.startswith("Name:"):
                                name = line.split(":", 1)[1].strip()
                            elif line.startswith("VmRSS:"):
                                rss_kb = int(line.split()[1])
                        if name:
                            led = self.process_ledger.get(pid)
                            norm = name.lower()
                            items.append({"pid": pid, "name": name, "rss_mb": round(rss_kb / 1024.0, 1), "trust": led.trust if led else 1.0, "status": led.status if led else "ALLOW", "whitelisted": norm in self.user_whitelist_processes or norm in self.protected_process_names, "blacklisted": norm in self.blacklist_processes})
                    except Exception:
                        continue
        items.sort(key=lambda x: (x["status"] == "ALLOW", -float(x["rss_mb"]), x["name"].lower()))
        return items

    def get_connection_info(self) -> dict[str, Any]:
        st = self.guard._store
        inner_st = getattr(st, "primary", st)
        emb = self.guard.embedder.backend
        inner_emb = getattr(emb, "primary", emb)
        return {
            "storage_backend": type(inner_st).__name__,
            "storage_endpoint": getattr(self, "_storage_endpoint", "local_json_or_memory"),
            "storage_resilient": hasattr(st, "probe_and_repair"),
            "storage_degraded": bool(getattr(st, "degraded", False)),
            "embedder_backend": type(inner_emb).__name__,
            "embedder_providers": getattr(self, "_embedder_providers", ["CPUExecutionProvider"]),
            "embedder_degraded": bool(getattr(emb, "degraded", False)),
        }

    async def self_diagnose_and_heal(self) -> dict[str, Any]:
        policy_intact = await self.verify_and_heal_runtime_policy()
        budget_actions = self.enforce_self_budget()
        ch = await self.guard.self_diagnose_and_heal()
        tele = self.collect_telemetry()
        rss_mb = self.get_self_rss_mb()
        temp_c = self.read_hardware_temp_c()
        return {
            "is_healthy": ch.is_healthy and policy_intact,
            "mode": self.mode,
            "platform": tele.platform,
            "cpu_load_ratio": tele.cpu_load_ratio,
            "ram_used_ratio": tele.ram_used_ratio,
            "self_rss_mb": rss_mb,
            "hardware_temp_c": temp_c,
            "thermal_safe_mode": self._thermal_safe_mode,
            "alu_native_ok": ch.alu_native_ok,
            "storage_ok": ch.storage_ok,
            "embedder_ok": ch.embedder_ok,
            "budget_actions": tuple(budget_actions),
            "transactions_count": len(self._transactions),
            "connections": self.get_connection_info(),
        }
