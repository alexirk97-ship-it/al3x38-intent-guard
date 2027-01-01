"""Экспортёр телеметрии al3x38-intent-guard в формате Prometheus Text Exposition Format 0.0.4."""

from __future__ import annotations

import asyncio
import platform
import secrets
from typing import TYPE_CHECKING

from ._async_compat import compat_wait_for
from .native_bridge import is_native_accelerated

if TYPE_CHECKING:
    from .os_coprocessor import OSCoprocessor

def _escape_label(val: str) -> str:
    return val.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')

def render_prometheus_metrics(coprocessor: OSCoprocessor) -> str:
    """Формирует текстовый снимок метрик Prometheus 0.0.4 из состояния сопроцессора и ядра."""
    telem = coprocessor.collect_telemetry()
    cpu_ratio = float(telem.cpu_load_ratio)
    ram_ratio = float(telem.ram_used_ratio)
    rss_mb = float(coprocessor.get_self_rss_mb())
    temp_c = coprocessor.read_hardware_temp_c()
    temp_val = float(temp_c) if isinstance(temp_c, (int, float)) else -1.0

    guard = coprocessor.guard
    mode_enforce = 1 if coprocessor.mode == "enforce" else 0
    alu_native = 1 if is_native_accelerated() else 0
    thermal_safe = 1 if getattr(coprocessor, "thermal_safe_mode", False) else 0
    healthy_val = 1 if (cpu_ratio < 0.99 and ram_ratio < 0.99) else 0

    trust_map: dict[str, float] = getattr(guard, "_trust_map", {})
    active_sessions = len(trust_map)
    mean_trust = (sum(trust_map.values()) / active_sessions) if active_sessions > 0 else 1.0
    suspended_sessions = sum(1 for v in trust_map.values() if v <= getattr(guard.cfg, "suspend_limit", 0.2))

    blocked_hosts_cnt = len(coprocessor.blocked_hosts)
    whitelist_hosts_cnt = len(getattr(coprocessor, "whitelist_hosts", set()))
    whitelist_proc_cnt = len(coprocessor.user_whitelist_processes)
    blacklist_proc_cnt = len(coprocessor.blacklist_processes)
    tx_count = len(getattr(coprocessor, "_transactions", ()))
    alerts_count = len(getattr(coprocessor, "_last_network_alerts", ()))
    fw_backend = str(getattr(coprocessor, "firewall_backend", "unknown"))

    lines = [
        "# HELP al3x38_guard_info Runtime metadata for al3x38-intent-guard.",
        "# TYPE al3x38_guard_info gauge",
        f'al3x38_guard_info{{platform="{_escape_label(platform.system().lower())}",mode="{_escape_label(coprocessor.mode)}",firewall_backend="{_escape_label(fw_backend)}"}} 1',
        "# HELP al3x38_guard_healthy Overall health status (1=healthy, 0=degraded).",
        "# TYPE al3x38_guard_healthy gauge",
        f"al3x38_guard_healthy {healthy_val}",
        "# HELP al3x38_guard_enforce_mode Active containment mode (1=enforce, 0=observe).",
        "# TYPE al3x38_guard_enforce_mode gauge",
        f"al3x38_guard_enforce_mode {mode_enforce}",
        "# HELP al3x38_guard_native_alu_active Native C++20 SIMD ALU status (1=active, 0=numpy_fallback).",
        "# TYPE al3x38_guard_native_alu_active gauge",
        f"al3x38_guard_native_alu_active {alu_native}",
        "# HELP al3x38_guard_cpu_load_ratio Normalized host CPU load ratio.",
        "# TYPE al3x38_guard_cpu_load_ratio gauge",
        f"al3x38_guard_cpu_load_ratio {cpu_ratio:.6f}",
        "# HELP al3x38_guard_ram_used_ratio Normalized host RAM usage ratio.",
        "# TYPE al3x38_guard_ram_used_ratio gauge",
        f"al3x38_guard_ram_used_ratio {ram_ratio:.6f}",
        "# HELP al3x38_guard_self_rss_mb Resident Set Size memory of guard daemon in MB.",
        "# TYPE al3x38_guard_self_rss_mb gauge",
        f"al3x38_guard_self_rss_mb {rss_mb:.3f}",
        "# HELP al3x38_guard_hardware_temp_celsius Hardware sensor temperature in Celsius (-1 if unavailable).",
        "# TYPE al3x38_guard_hardware_temp_celsius gauge",
        f"al3x38_guard_hardware_temp_celsius {temp_val:.2f}",
        "# HELP al3x38_guard_thermal_safe_mode Thermal protection state (1=active, 0=normal).",
        "# TYPE al3x38_guard_thermal_safe_mode gauge",
        f"al3x38_guard_thermal_safe_mode {thermal_safe}",
        "# HELP al3x38_guard_sessions_active Number of tracked agent sessions in RAM.",
        "# TYPE al3x38_guard_sessions_active gauge",
        f"al3x38_guard_sessions_active {active_sessions}",
        "# HELP al3x38_guard_sessions_suspended Number of suspended low-trust sessions.",
        "# TYPE al3x38_guard_sessions_suspended gauge",
        f"al3x38_guard_sessions_suspended {suspended_sessions}",
        "# HELP al3x38_guard_sessions_mean_trust Mean trust score across active sessions.",
        "# TYPE al3x38_guard_sessions_mean_trust gauge",
        f"al3x38_guard_sessions_mean_trust {mean_trust:.6f}",
        "# HELP al3x38_guard_blocked_hosts_total Number of currently blocked IP addresses or CIDR ranges.",
        "# TYPE al3x38_guard_blocked_hosts_total gauge",
        f"al3x38_guard_blocked_hosts_total {blocked_hosts_cnt}",
        "# HELP al3x38_guard_whitelist_hosts_total Number of trusted whitelisted IP addresses or CIDR ranges.",
        "# TYPE al3x38_guard_whitelist_hosts_total gauge",
        f"al3x38_guard_whitelist_hosts_total {whitelist_hosts_cnt}",
        "# HELP al3x38_guard_whitelist_processes_total Number of whitelisted process names.",
        "# TYPE al3x38_guard_whitelist_processes_total gauge",
        f"al3x38_guard_whitelist_processes_total {whitelist_proc_cnt}",
        "# HELP al3x38_guard_blacklist_processes_total Number of blacklisted process names.",
        "# TYPE al3x38_guard_blacklist_processes_total gauge",
        f"al3x38_guard_blacklist_processes_total {blacklist_proc_cnt}",
        "# HELP al3x38_guard_transactions_total Total recorded OS coprocessor containment transactions.",
        "# TYPE al3x38_guard_transactions_total counter",
        f"al3x38_guard_transactions_total {tx_count}",
        "# HELP al3x38_guard_alerts_buffered Number of recent security alerts in ring buffer.",
        "# TYPE al3x38_guard_alerts_buffered gauge",
        f"al3x38_guard_alerts_buffered {alerts_count}",
    ]
    return "\n".join(lines) + "\n"

class PrometheusMetricsServer:
    """Встроенный asyncio HTTP-сервер для отдачи /metrics и /healthz без сторонних библиотек."""

    def __init__(self, coprocessor: OSCoprocessor, host: str = "127.0.0.1", port: int = 9108, auth_token: str = "") -> None:
        self.coprocessor = coprocessor
        self.host = host
        self.port = int(port)
        self.auth_token = auth_token.strip()
        self._server: asyncio.AbstractServer | None = None

    @property
    def bound_port(self) -> int:
        srv_socks = getattr(self._server, "sockets", None)
        if self._server and srv_socks:
            return int(srv_socks[0].getsockname()[1])
        return self.port

    async def start(self) -> None:
        if self._server is not None:
            return
        self._server = await asyncio.start_server(self._handle_client, host=self.host, port=self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_line = await compat_wait_for(reader.readline(), timeout=5.0)
            if not raw_line:
                return
            parts = raw_line.decode("utf-8", errors="replace").strip().split()
            path = parts[1] if len(parts) >= 2 else "/"
            auth_hdr = ""
            while True:
                hdr = await compat_wait_for(reader.readline(), timeout=5.0)
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
                k, _, v = hdr.decode("utf-8", errors="replace").partition(":")
                if k.strip().lower() == "authorization":
                    auth_hdr = v.strip()
            if self.auth_token:
                expected = f"Bearer {self.auth_token}"
                if not secrets.compare_digest(auth_hdr, expected):
                    body = b"Unauthorized\n"
                    resp = f"HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body
                    writer.write(resp)
                    await writer.drain()
                    return
            if path.startswith("/metrics"):
                body = render_prometheus_metrics(self.coprocessor).encode("utf-8")
                status, ctype = "200 OK", "text/plain; version=0.0.4; charset=utf-8"
            elif path.startswith("/health"):
                body = b'{"ok":true}\n'
                status, ctype = "200 OK", "application/json; charset=utf-8"
            else:
                body = b"Not Found\n"
                status, ctype = "404 Not Found", "text/plain; charset=utf-8"
            resp = (
                f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + body
            writer.write(resp)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
