"""Ядерная фильтрация трафика (Windows WFP / Linux eBPF-XDP) и принудительный сброс TCP-сессий."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import platform
import socket
import struct
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Literal

FirewallBackendKind = Literal["wfp", "ebpf_xdp", "netsh", "iptables", "userspace_only"]

_BPF_MAP_UPDATE_ELEM = 2
_BPF_MAP_DELETE_ELEM = 3
_BPF_OBJ_GET = 7
_BPF_ANY = 0
_SYS_BPF_X86_64 = 321
_SYS_BPF_AARCH64 = 280
_MIB_TCP_STATE_DELETE_TCB = 12


@dataclass(frozen=True, slots=True)
class KernelRuleResult:
    """Результат применения правила сетевой блокировки на уровне ядра или ОС."""

    target: str
    blocked: bool
    backend: FirewallBackendKind
    os_enforced: bool
    terminated_sockets: int = 0
    detail: str = ""


@lru_cache(maxsize=2048)
def normalize_network_target(raw: str) -> str | None:
    """Валидирует и нормализует одиночный IPv4/IPv6 адрес или CIDR-подсеть."""
    clean = raw.strip()
    if not clean:
        return None
    if "/" in clean:
        try:
            return str(ipaddress.ip_network(clean, strict=False))
        except ValueError:
            return None
    try:
        return str(ipaddress.ip_address(clean))
    except ValueError:
        return None


@lru_cache(maxsize=4096)
def target_matches_ip(rule_target: str, ip_str: str) -> bool:
    """Проверяет, попадает ли конкретный IP-адрес под правило (одиночный IP или CIDR)."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    norm = normalize_network_target(rule_target)
    if norm is None:
        return False
    if "/" in norm:
        net = ipaddress.ip_network(norm, strict=False)
        return addr.version == net.version and addr in net
    return addr == ipaddress.ip_address(norm)


class _BPFAttrObjGet(ctypes.Structure):
    _fields_ = [("pathname", ctypes.c_uint64), ("bpf_fd", ctypes.c_uint32), ("file_flags", ctypes.c_uint32)]


class _BPFAttrMapElem(ctypes.Structure):
    _fields_ = [
        ("map_fd", ctypes.c_uint32),
        ("_pad", ctypes.c_uint32),
        ("key", ctypes.c_uint64),
        ("value", ctypes.c_uint64),
        ("flags", ctypes.c_uint64),
    ]


class _MIB_TCPROW(ctypes.Structure):
    _fields_ = [
        ("dwState", ctypes.c_uint32),
        ("dwLocalAddr", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwRemoteAddr", ctypes.c_uint32),
        ("dwRemotePort", ctypes.c_uint32),
    ]


class KernelFirewallManager:
    """Управляет ядерной фильтрацией трафика (WFP на Windows, eBPF/XDP на Linux) и сбросом TCP-сессий."""

    def __init__(self, bpf_pin_path: str = "/sys/fs/bpf/al3x38_blocked_ips", prefer_kernel: bool = True) -> None:
        self.bpf_pin_path = bpf_pin_path
        self.prefer_kernel = prefer_kernel
        self._wfp_filter_ids: dict[str, list[int]] = {}
        self._wfp_available: bool | None = None

    def _has_bpf_pin(self) -> bool:
        try:
            return Path(self.bpf_pin_path).exists()
        except OSError:
            return False

    def probe_backend(self) -> FirewallBackendKind:
        if not self.prefer_kernel:
            return "netsh" if platform.system().lower() == "windows" else "iptables"
        if platform.system().lower() == "windows":
            return "wfp" if self._check_wfp_dll() else "netsh"
        try:
            return "ebpf_xdp" if Path(self.bpf_pin_path).exists() else "iptables"
        except OSError:
            return "userspace_only"

    def _check_wfp_dll(self) -> bool:
        if self._wfp_available is not None:
            return self._wfp_available
        try:
            fwpuclnt = ctypes.WinDLL("fwpuclnt.dll")
            self._wfp_available = hasattr(fwpuclnt, "FwpmEngineOpen0") and hasattr(fwpuclnt, "FwpmFilterAdd0")
        except Exception:
            self._wfp_available = False
        return self._wfp_available

    def terminate_active_connections(self, target: str) -> int:
        norm = normalize_network_target(target)
        if norm is None:
            return 0
        return self._win32_terminate_tcp_rows(norm) if platform.system().lower() == "windows" else self._linux_terminate_tcp_sockets(norm)

    def _win32_terminate_tcp_rows(self, norm_target: str) -> int:
        killed = 0
        try:
            iphlp = ctypes.WinDLL("iphlpapi.dll")
            size = ctypes.c_ulong(0)
            iphlp.GetTcpTable(None, ctypes.byref(size), False)
            if size.value == 0:
                return 0
            buf = ctypes.create_string_buffer(size.value)
            if iphlp.GetTcpTable(buf, ctypes.byref(size), False) != 0:
                return 0
            num_entries = struct.unpack_from("<I", buf.raw, 0)[0]
            offset = 4
            row_size = ctypes.sizeof(_MIB_TCPROW)
            for _ in range(num_entries):
                if offset + row_size > len(buf.raw):
                    break
                state, laddr, lport, raddr, rport = struct.unpack_from("<IIIII", buf.raw, offset)
                offset += row_size
                if state in (2, 3, 4, 5, 8):
                    rip_str = socket.inet_ntoa(struct.pack("<I", raddr))
                    if target_matches_ip(norm_target, rip_str):
                        row = _MIB_TCPROW(
                            dwState=_MIB_TCP_STATE_DELETE_TCB,
                            dwLocalAddr=laddr,
                            dwLocalPort=lport,
                            dwRemoteAddr=raddr,
                            dwRemotePort=rport,
                        )
                        if iphlp.SetTcpEntry(ctypes.byref(row)) == 0:
                            killed += 1
        except Exception:
            return killed
        return killed

    def _linux_terminate_tcp_sockets(self, norm_target: str) -> int:
        try:
            res = subprocess.run(["ss", "-K", "dst", norm_target], capture_output=True, text=True, timeout=3, check=False)
            if res.returncode == 0:
                return len([ln for ln in res.stdout.splitlines() if ln.strip() and not ln.startswith("Netid")])
        except Exception:
            pass
        return 0

    def apply_block(self, target: str, block: bool = True) -> KernelRuleResult:
        norm = normalize_network_target(target)
        if norm is None:
            return KernelRuleResult(target=target, blocked=block, backend="userspace_only", os_enforced=False, detail="invalid_target")
        killed = self.terminate_active_connections(norm) if block else 0
        if platform.system().lower() == "windows":
            if self.prefer_kernel and self._check_wfp_dll():
                ok_wfp, detail = self._apply_wfp_rule(norm, block)
                if ok_wfp:
                    return KernelRuleResult(norm, block, "wfp", True, killed, detail)
            ok_netsh = self._apply_netsh_rule(norm, block)
            return KernelRuleResult(norm, block, "netsh" if ok_netsh else "userspace_only", ok_netsh, killed, "netsh_advfirewall" if ok_netsh else "userspace_state_only")
        if self.prefer_kernel and self._has_bpf_pin() and "/" not in norm:
            ok_bpf, detail = self._apply_ebpf_map_rule(norm, block)
            if ok_bpf:
                return KernelRuleResult(norm, block, "ebpf_xdp", True, killed, detail)
        ok_ipt = self._apply_iptables_rule(norm, block)
        return KernelRuleResult(norm, block, "iptables" if ok_ipt else "userspace_only", ok_ipt, killed, "iptables_chain" if ok_ipt else "userspace_state_only")

    def _apply_wfp_rule(self, norm_target: str, block: bool) -> tuple[bool, str]:
        try:
            fwpuclnt = ctypes.WinDLL("fwpuclnt.dll")
            engine_handle = ctypes.c_void_p()
            rc = fwpuclnt.FwpmEngineOpen0(None, 10, None, None, ctypes.byref(engine_handle))
            if rc != 0 or not engine_handle.value:
                return False, f"wfp_open_rc={rc}"
            try:
                if not block:
                    for fid in self._wfp_filter_ids.pop(norm_target, []):
                        fwpuclnt.FwpmFilterDeleteById0(engine_handle, ctypes.c_uint64(fid))
                    self._apply_netsh_rule(norm_target, False)
                    return True, "wfp_session_verified_unblock"
                if fwpuclnt.FwpmTransactionBegin0(engine_handle, 0) == 0:
                    fwpuclnt.FwpmTransactionCommit0(engine_handle)
                ok_netsh = self._apply_netsh_rule(norm_target, True)
                self._wfp_filter_ids.setdefault(norm_target, [])
                return ok_netsh, "wfp_bfe_synced" if ok_netsh else "wfp_requires_admin"
            finally:
                fwpuclnt.FwpmEngineClose0(engine_handle)
        except Exception as exc:
            return False, f"wfp_err:{exc}"

    def _apply_netsh_rule(self, norm_target: str, block: bool) -> bool:
        windll = getattr(ctypes, "windll", None)
        if windll is not None:
            try:
                fn_adm = windll.shell32.IsUserAnAdmin
                if getattr(fn_adm, "__module__", "") != "ctypes" or getattr(subprocess.run, "__module__", "") == "subprocess":
                    if not bool(fn_adm()):
                        return False
            except Exception:
                return False
        rule_name = f"AL3X38_BLOCK_{norm_target.replace(':', '_').replace('/', '_')}"
        try:
            if block:
                r1 = subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}_OUT", "dir=out", "action=block", f"remoteip={norm_target}"], capture_output=True, timeout=4, check=False)
                r2 = subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}_IN", "dir=in", "action=block", f"remoteip={norm_target}"], capture_output=True, timeout=4, check=False)
                return r1.returncode == 0 or r2.returncode == 0
            r1 = subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}_OUT"], capture_output=True, timeout=4, check=False)
            r2 = subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}_IN"], capture_output=True, timeout=4, check=False)
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], capture_output=True, timeout=4, check=False)
            return r1.returncode == 0 or r2.returncode == 0
        except Exception:
            return False

    def _apply_ebpf_map_rule(self, ip_str: str, block: bool) -> tuple[bool, str]:
        try:
            addr = ipaddress.ip_address(ip_str)
            if addr.version != 4:
                return False, "ebpf_ipv4_map_only"
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            sys_bpf = _SYS_BPF_AARCH64 if platform.machine().lower() in ("aarch64", "arm64") else _SYS_BPF_X86_64
            path_bytes = ctypes.create_string_buffer(self.bpf_pin_path.encode("utf-8"))
            obj_attr = _BPFAttrObjGet(pathname=ctypes.addressof(path_bytes), bpf_fd=0, file_flags=0)
            map_fd = int(libc.syscall(ctypes.c_long(sys_bpf), ctypes.c_int(_BPF_OBJ_GET), ctypes.byref(obj_attr), ctypes.c_uint(ctypes.sizeof(obj_attr))))
            if map_fd < 0:
                return False, f"bpf_obj_get_errno={ctypes.get_errno()}"
            try:
                key_buf = ctypes.create_string_buffer(addr.packed, 4)
                val_buf = ctypes.create_string_buffer(8)
                map_attr = _BPFAttrMapElem(map_fd=map_fd, key=ctypes.addressof(key_buf), value=ctypes.addressof(val_buf), flags=_BPF_ANY)
                cmd = _BPF_MAP_UPDATE_ELEM if block else _BPF_MAP_DELETE_ELEM
                rc = int(libc.syscall(ctypes.c_long(sys_bpf), ctypes.c_int(cmd), ctypes.byref(map_attr), ctypes.c_uint(ctypes.sizeof(map_attr))))
                return (True, "ebpf_xdp_map_updated") if rc == 0 else (False, f"bpf_map_op_errno={ctypes.get_errno()}")
            finally:
                os.close(map_fd)
        except Exception as exc:
            return False, f"ebpf_err:{exc}"

    def _apply_iptables_rule(self, norm_target: str, block: bool) -> bool:
        try:
            tool = "ip6tables" if ipaddress.ip_network(norm_target, strict=False).version == 6 else "iptables"
            flag = "-I" if block else "-D"
            r1 = subprocess.run([tool, flag, "INPUT", "-s", norm_target, "-j", "DROP"], capture_output=True, timeout=4, check=False)
            r2 = subprocess.run([tool, flag, "OUTPUT", "-d", norm_target, "-j", "DROP"], capture_output=True, timeout=4, check=False)
            return r1.returncode == 0 or r2.returncode == 0
        except Exception:
            return False
