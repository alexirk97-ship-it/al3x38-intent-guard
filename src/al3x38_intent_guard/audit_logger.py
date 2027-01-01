"""4-Channel Tamper-Evident Audit Logger & SecOps/MCP Telemetry Pipeline (v1.7.0)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CHANNEL_FILES: dict[str, str] = {
    "security": "security_incidents.jsonl",
    "network": "network_perimeter.jsonl",
    "system": "system_lifecycle.jsonl",
    "errors": "runtime_errors.jsonl",
}

DEFAULT_CHANNEL_QUOTAS_MB: dict[str, float] = {
    "security": 15.0,
    "network": 15.0,
    "system": 10.0,
    "errors": 15.0,
}

GENESIS_HASH = "0" * 64

def _parse_since_seconds(since_spec: str | float | int | None) -> float | None:
    if since_spec is None:
        return None
    if isinstance(since_spec, (int, float)):
        return max(0.0, float(since_spec))
    s = str(since_spec).strip().lower()
    if not s:
        return None
    mult = 1.0
    if s.endswith("ms"):
        mult = 0.001
        s = s[:-2]
    elif s[-1:] in ("s", "m", "h", "d"):
        unit = s[-1]
        s = s[:-1]
        mult = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}[unit]
    return max(0.0, float(s) * mult)


def _is_unsafe_path(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        if path.exists():
            st = path.lstat()
            if getattr(st, "st_nlink", 1) > 1:
                return True
    except OSError:
        return True
    return False


def _harden_audit_path(path: Path, is_dir: bool = False) -> None:
    """Applies OS-level anti-overwrite/append-only hardening when running with privileges."""
    try:
        sys_name = platform.system().lower()
        if sys_name == "windows":
            is_admin = False
            if platform.system().lower() == "windows":
                import ctypes
                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            if is_admin and path.exists():
                subprocess.run(
                    [
                        "icacls", str(path), "/inheritance:r",
                        "/grant:r", "SYSTEM:(OI)(CI)F" if is_dir else "SYSTEM:F",
                        "/grant:r", "*S-1-5-32-544:(OI)(CI)F" if is_dir else "*S-1-5-32-544:F",
                        "/grant:r", "Users:(OI)(CI)R" if is_dir else "Users:R",
                    ],
                    capture_output=True,
                    check=False,
                )
        else:
            _geteuid = getattr(os, "geteuid", None)
            if callable(_geteuid) and _geteuid() == 0 and path.exists():
                os.chmod(path, 0o750 if is_dir else 0o640)
                if not is_dir and path.is_file():
                    subprocess.run(["chattr", "+a", str(path)], capture_output=True, check=False)
    except Exception:
        pass


@dataclass(slots=True)
class AuditRecord:
    seq: int
    ts: str
    ch: str
    lvl: str
    ev: str
    rep: int = 1
    pid: int | None = None
    ip: str | None = None
    detail: str = ""
    meta: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = GENESIS_HASH
    mac: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "seq": self.seq,
            "ts": self.ts,
            "ch": self.ch,
            "lvl": self.lvl,
            "ev": self.ev,
            "rep": self.rep,
        }
        if self.pid is not None:
            d["pid"] = self.pid
        if self.ip is not None:
            d["ip"] = self.ip
        if self.detail:
            d["detail"] = self.detail
        if self.meta:
            d["meta"] = self.meta
        d["prev_hash"] = self.prev_hash
        d["mac"] = self.mac
        return d

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuditRecord:
        return cls(
            seq=int(data.get("seq", 0)),
            ts=str(data.get("ts", "")),
            ch=str(data.get("ch", "system")),
            lvl=str(data.get("lvl", "INFO")),
            ev=str(data.get("ev", "")),
            rep=int(data.get("rep", 1)),
            pid=int(data["pid"]) if data.get("pid") is not None else None,
            ip=str(data["ip"]) if data.get("ip") is not None else None,
            detail=str(data.get("detail", "")),
            meta=dict(data["meta"]) if isinstance(data.get("meta"), Mapping) else {},
            prev_hash=str(data.get("prev_hash", GENESIS_HASH)),
            mac=str(data.get("mac", "")),
        )

    def format_human(self) -> str:
        ts_disp = self.ts
        try:
            dt_local = datetime.fromisoformat(self.ts).astimezone()
            ts_disp = dt_local.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            pass
        parts = [f"[#{self.seq}]", ts_disp, f"[{self.ch.upper()}]", f"[{self.lvl}]", self.ev]
        if self.pid is not None:
            parts.append(f"pid={self.pid}")
        if self.ip is not None:
            parts.append(f"ip={self.ip}")
        if self.rep > 1:
            parts.append(f"(x{self.rep})")
        if self.detail:
            parts.append(f"- {self.detail}")
        return " ".join(parts)


class AuditLogger:
    """4-channel structured audit subsystem with independent quotas, flood dedup, and HMAC-BLAKE2b chain."""

    def __init__(
        self,
        state_dir: Path | str,
        quotas_mb: Mapping[str, float] | None = None,
        dedup_window_sec: float = 5.0,
        hmac_key: bytes | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.logs_dir = self.state_dir / "logs"
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        _harden_audit_path(self.logs_dir, is_dir=True)

        self.quotas_mb: dict[str, float] = dict(DEFAULT_CHANNEL_QUOTAS_MB)
        if quotas_mb:
            for ch_name, val in quotas_mb.items():
                if ch_name in CHANNEL_FILES:
                    self.quotas_mb[ch_name] = max(0.001, float(val))

        self.dedup_window_sec = max(0.0, float(dedup_window_sec))
        self._lock = threading.Lock()
        self._hmac_key = hmac_key if hmac_key is not None else self._load_or_create_key()
        self._seq: int = 0
        self._last_hash: str = GENESIS_HASH
        self._last_dedup: dict[str, tuple[float, tuple[Any, ...], AuditRecord]] = {}
        self._recover_chain_head()


    def install_global_excepthooks(self) -> None:
        """Captures uncaught main-thread and background-thread exceptions into the errors channel with fsync."""
        orig_sys_hook = sys.excepthook
        orig_thr_hook = getattr(threading, "excepthook", None)

        def _sys_hook(exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
            try:
                self.log("errors", "CRITICAL", "UNCAUGHT_EXCEPTION", pid=os.getpid(), detail=f"{getattr(exc_type, '__name__', exc_type)}: {exc_val}", fsync=True)
            except Exception:
                pass
            orig_sys_hook(exc_type, exc_val, exc_tb)

        def _thr_hook(args: Any) -> None:
            try:
                t_name = getattr(getattr(args, "thread", None), "name", "thread")
                e_type = getattr(args, "exc_type", Exception)
                e_val = getattr(args, "exc_value", "")
                self.log("errors", "ERROR", "THREAD_EXCEPTION", pid=os.getpid(), detail=f"[{t_name}] {getattr(e_type, '__name__', e_type)}: {e_val}", fsync=True)
            except Exception:
                pass
            if callable(orig_thr_hook):
                orig_thr_hook(args)

        sys.excepthook = _sys_hook
        if hasattr(threading, "excepthook"):
            threading.excepthook = _thr_hook

    def _load_or_create_key(self) -> bytes:
        key_file = self.state_dir / ".audit_hmac.key"
        if key_file.is_file() and not _is_unsafe_path(key_file):
            raw = key_file.read_bytes().strip()
            if len(raw) >= 32:
                return raw[:64]
        new_key = secrets.token_hex(32).encode("ascii")
        try:
            if not _is_unsafe_path(key_file):
                tmp_k = key_file.with_suffix(".key.tmp")
                tmp_k.write_bytes(new_key)
                os.replace(tmp_k, key_file)
                _harden_audit_path(key_file, is_dir=False)
        except OSError:
            pass
        return new_key

    def _compute_mac(self, rec: AuditRecord) -> str:
        payload_obj = {
            "seq": rec.seq,
            "ts": rec.ts,
            "ch": rec.ch,
            "lvl": rec.lvl,
            "ev": rec.ev,
            "rep": rec.rep,
            "pid": rec.pid,
            "ip": rec.ip,
            "detail": rec.detail,
            "meta": rec.meta,
        }
        canonical = json.dumps(payload_obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        h = hmac.new(self._hmac_key, digestmod=hashlib.blake2b)
        h.update(rec.prev_hash.encode("ascii"))
        h.update(b"|")
        h.update(canonical)
        return h.hexdigest()

    def _recover_chain_head(self) -> None:
        all_recs = self._read_all_records_unlocked()
        if all_recs:
            tail = all_recs[-1]
            self._seq = tail.seq
            self._last_hash = tail.mac or GENESIS_HASH

    def _channel_path(self, ch: str) -> Path:
        if ch not in CHANNEL_FILES:
            raise ValueError(f"Unknown audit channel: {ch}")
        return self.logs_dir / CHANNEL_FILES[ch]

    def _enforce_channel_quota(self, ch: str) -> None:
        path = self._channel_path(ch)
        if not path.is_file() or _is_unsafe_path(path):
            return
        max_bytes = int(self.quotas_mb.get(ch, 15.0) * 1024 * 1024)
        if max_bytes <= 0:
            return
        try:
            if path.stat().st_size <= max_bytes:
                return
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            if len(lines) <= 1:
                return
            cut = max(1, len(lines) // 4)
            tmp = path.with_suffix(".jsonl.tmp")
            tmp.write_text("\n".join(lines[cut:]) + "\n", encoding="utf-8")
            os.replace(tmp, path)
            _harden_audit_path(path, is_dir=False)
        except OSError:
            pass

    def log(
        self,
        ch: str,
        lvl: str,
        ev: str,
        *,
        pid: int | None = None,
        ip: str | None = None,
        detail: str = "",
        meta: Mapping[str, Any] | None = None,
        fsync: bool | None = None,
    ) -> AuditRecord:
        if ch not in CHANNEL_FILES:
            ch = "system"
        lvl_norm = str(lvl or "INFO").upper()
        ev_norm = str(ev or "EVENT")
        meta_dict = dict(meta) if meta else {}
        now_mono = time.monotonic()
        now_iso = datetime.now(timezone.utc).isoformat(timespec="milliseconds")

        with self._lock:
            dedup_sig = (ch, lvl_norm, ev_norm, pid, ip, detail)
            prev_entry = self._last_dedup.get(ch)
            if (
                self.dedup_window_sec > 0.0
                and prev_entry is not None
                and (now_mono - prev_entry[0]) <= self.dedup_window_sec
                and prev_entry[1] == dedup_sig
            ):
                prev_entry[2].rep += 1
                self._last_dedup[ch] = (now_mono, dedup_sig, prev_entry[2])
                rep_count = prev_entry[2].rep
            else:
                rep_count = 1

            self._seq += 1
            rec = AuditRecord(
                seq=self._seq,
                ts=now_iso,
                ch=ch,
                lvl=lvl_norm,
                ev=ev_norm,
                rep=rep_count,
                pid=pid,
                ip=ip,
                detail=detail,
                meta=meta_dict,
                prev_hash=self._last_hash,
            )
            rec.mac = self._compute_mac(rec)
            self._last_hash = rec.mac
            if rep_count == 1:
                self._last_dedup[ch] = (now_mono, dedup_sig, rec)

            self._enforce_channel_quota(ch)
            self.logs_dir.mkdir(parents=True, exist_ok=True)
            path = self._channel_path(ch)
            if _is_unsafe_path(path):
                raise PermissionError(f"Unsafe symlink/hardlink detected for audit log: {path}")

            line = json.dumps(rec.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n"
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
            try:
                os.write(fd, line.encode("utf-8"))
                if fsync or ch == "errors" or lvl_norm in ("CRITICAL", "ERROR"):
                    os.fsync(fd)
            finally:
                os.close(fd)
            _harden_audit_path(path, is_dir=False)
            return rec


    def _read_all_records_unlocked(self, channels: Sequence[str] | None = None) -> list[AuditRecord]:
        target_chs = [c for c in (channels or list(CHANNEL_FILES.keys())) if c in CHANNEL_FILES]
        records: list[AuditRecord] = []
        for ch in target_chs:
            path = self._channel_path(ch)
            if not path.is_file() or _is_unsafe_path(path):
                continue
            for raw_ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
                s = raw_ln.strip()
                if not s:
                    continue
                try:
                    records.append(AuditRecord.from_dict(json.loads(s)))
                except Exception:
                    continue
        records.sort(key=lambda r: r.seq)
        return records

    def query(
        self,
        *,
        channels: Sequence[str] | None = None,
        pid: int | None = None,
        ip: str | None = None,
        min_seq: int | None = None,
        max_seq: int | None = None,
        since: str | float | int | None = None,
        limit: int = 200,
    ) -> list[AuditRecord]:
        since_sec = _parse_since_seconds(since)
        cutoff_ts = (datetime.now(timezone.utc).timestamp() - since_sec) if since_sec is not None else None
        with self._lock:
            recs = self._read_all_records_unlocked(channels=channels)
            out: list[AuditRecord] = []
            for r in recs:
                if pid is not None and r.pid != pid:
                    continue
                if ip is not None and r.ip != ip:
                    continue
                if min_seq is not None and r.seq < min_seq:
                    continue
                if max_seq is not None and r.seq > max_seq:
                    continue
                if cutoff_ts is not None and r.ts:
                    try:
                        if datetime.fromisoformat(r.ts).timestamp() < cutoff_ts:
                            continue
                    except Exception:
                        pass
                out.append(r)
            if limit > 0 and len(out) > limit:
                return out[-limit:]
            return out

    def verify_chain(self) -> tuple[bool, list[str]]:
        """Verifies global monotonic sequence and HMAC-BLAKE2b prev_hash chain across all 4 channels."""
        with self._lock:
            recs = self._read_all_records_unlocked()
            issues: list[str] = []
            expected_prev = GENESIS_HASH
            prev_seq = 0
            for idx, rec in enumerate(recs):
                if idx == 0:
                    if rec.seq <= 0:
                        issues.append(f"invalid_initial_seq:{rec.seq}")
                else:
                    if rec.seq != prev_seq + 1:
                        issues.append(f"sequence_gap_at_{rec.seq}:expected_{prev_seq + 1}")
                    if not hmac.compare_digest(rec.prev_hash, expected_prev):
                        issues.append(f"broken_prev_hash_at_seq_{rec.seq}")
                calc_mac = self._compute_mac(rec)
                if not hmac.compare_digest(rec.mac, calc_mac):
                    issues.append(f"mac_mismatch_at_seq_{rec.seq}")
                expected_prev = rec.mac
                prev_seq = rec.seq
            return (len(issues) == 0), issues

    def render_human(
        self,
        *,
        channels: Sequence[str] | None = None,
        pid: int | None = None,
        ip: str | None = None,
        limit: int = 100,
    ) -> str:
        recs = self.query(channels=channels, pid=pid, ip=ip, limit=limit)
        if not recs:
            return "[al3x38-guard logs] No audit records found."
        return "\n".join(r.format_human() for r in recs)

    def export_secops_bundle(
        self,
        *,
        channels: Sequence[str] | None = None,
        min_seq: int | None = None,
        since: str | float | int | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Builds a structured SecOps / MCP analysis bundle with causality chain and reflexive immunity metric."""
        recs = self.query(channels=channels, min_seq=min_seq, since=since, limit=limit)
        affected_pids = sorted({r.pid for r in recs if r.pid is not None})
        affected_ips = sorted({r.ip for r in recs if r.ip is not None})
        incidents = [r for r in recs if r.ch in ("security", "network") and r.lvl in ("WARN", "WARNING", "CRITICAL", "ERROR")]

        seen_vectors: set[str] = set()
        repeat_breaches = 0
        for inc in incidents:
            sig = f"{inc.ch}:{inc.ev}:{inc.ip or ''}"
            if sig in seen_vectors or inc.rep > 1:
                repeat_breaches += 1
            seen_vectors.add(sig)

        omega_immune = round(1.0 - (repeat_breaches / (len(incidents) + 1e-9)), 4) if incidents else 1.0
        omega_immune = max(0.0, min(1.0, omega_immune))

        patches: list[str] = []
        for ip_addr in affected_ips:
            patches.append(f'blacklist.hosts += ["{ip_addr}"]')
        for inc in incidents:
            if "CANARY" in inc.ev or "TAMPER" in inc.ev:
                patches.append('general.mode = "enforce"')
                break

        return {
            "schema": "al3x38.secops.v1",
            "total_records": len(recs),
            "incident_count": len(incidents),
            "omega_immune": omega_immune,
            "affected_pids": affected_pids,
            "affected_ips": affected_ips,
            "attack_vector": incidents[-1].ev if incidents else "NONE",
            "recommended_policy_patch": sorted(set(patches)),
            "causality_chain": [r.to_dict() for r in recs],
        }
