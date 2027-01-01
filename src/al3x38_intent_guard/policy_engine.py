"""Declarative policy.toml engine with Hot-Reload, black/white lists, and prompt-vector anchoring."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

DEFAULT_POLICY_TOML = """# AL3X38 Intent Guard OS Co-Processor Policy (Hot-Reloaded automatically)

[general]
mode = "observe"              # "observe" (audit & recommendations) or "enforce" (active containment)
poll_interval_sec = 2.0
auto_heal_interval = 256
db_dsn = ""                   # e.g. "sqlite:///coprocessor.db", "postgresql://...", "mysql://...", "redis://..."

[intent]
system_prompt = "Maintain OS stability, protect kernel drivers, and execute only authorized local tasks."
max_semantic_drift = 0.48
min_harmony_threshold = 0.04

[hardware_limits]
cpu_throttle_threshold = 0.85
ram_throttle_threshold = 0.88
thermal_throttle_c = 82.0
self_ram_limit_mb = 768.0
process_ram_limit_mb = 4096.0
ddos_conn_per_sec = 100
max_tracked_ips = 16384
ddos_window_sec = 2.0

[whitelist]
processes = ["explorer.exe", "dwm.exe", "code.exe", "python.exe", "pythonw.exe", "bash", "zsh"]
paths = []
hosts = ["127.0.0.1", "localhost"]
ports = [80, 443]
driver_sha256 = {}

[blacklist]
processes = []
executables = []
hosts = []
ports = []
python_modules = []
module_aliases = {}

[connectors]
api_base_url = ""             # Optional OpenAI/Ollama/vLLM endpoint e.g. "http://127.0.0"
api_key = "local-key"
api_model = "text-embedding-3-small"

[widget]
enabled = true
opacity = 0.92
always_on_top = true
refresh_ms = 1500

[audit]
security_max_mb = 15.0
network_max_mb = 15.0
system_max_mb = 10.0
errors_max_mb = 15.0
dedup_window_sec = 5.0
"""

@dataclass
class CoprocessorPolicy:
    """Validated runtime policy loaded from policy.toml or JSON."""
    mode: Literal["observe", "enforce"] = "observe"
    poll_interval_sec: float = 2.0
    auto_heal_interval: int = 256
    db_dsn: str = ""
    system_prompt: str = "Maintain OS stability, protect kernel drivers, and execute only authorized local tasks."
    max_semantic_drift: float = 0.48
    min_harmony_threshold: float = 0.04
    cpu_throttle_threshold: float = 0.85
    ram_throttle_threshold: float = 0.88
    thermal_throttle_c: float = 82.0
    self_ram_limit_mb: float = 768.0
    process_ram_limit_mb: float = 4096.0
    ddos_conn_per_sec: int = 100
    max_tracked_ips: int = 16384
    ddos_window_sec: float = 2.0
    whitelist_processes: tuple[str, ...] = ()
    whitelist_paths: tuple[str, ...] = ()
    whitelist_hosts: tuple[str, ...] = ("127.0.0.1", "localhost")
    whitelist_ports: tuple[int, ...] = (80, 443)
    driver_sha256: dict[str, str] = field(default_factory=dict)
    blacklist_processes: tuple[str, ...] = ()
    blacklist_executables: tuple[str, ...] = ()
    blacklist_hosts: tuple[str, ...] = ()
    blacklist_ports: tuple[int, ...] = ()
    blocked_modules: tuple[str, ...] = ()
    blocked_module_aliases: dict[str, tuple[str, ...]] = field(default_factory=dict)
    api_base_url: str = ""
    api_key: str = "local-key"
    api_model: str = "text-embedding-3-small"
    widget_enabled: bool = True
    widget_opacity: float = 0.92
    widget_always_on_top: bool = True
    widget_refresh_ms: int = 1500
    prometheus_enabled: bool = True
    prometheus_host: str = "127.0.0.1"
    prometheus_port: int = 9108
    prometheus_token: str = ""
    kernel_firewall_enabled: bool = True
    audit_security_max_mb: float = 15.0
    audit_network_max_mb: float = 15.0
    audit_system_max_mb: float = 10.0
    audit_errors_max_mb: float = 15.0
    audit_dedup_window_sec: float = 5.0

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CoprocessorPolicy:
        gen = raw.get("general", {}) if isinstance(raw.get("general"), dict) else {}
        it = raw.get("intent", {}) if isinstance(raw.get("intent"), dict) else {}
        hw = raw.get("hardware_limits", {}) if isinstance(raw.get("hardware_limits"), dict) else {}
        wl = raw.get("whitelist", {}) if isinstance(raw.get("whitelist"), dict) else {}
        bl = raw.get("blacklist", {}) if isinstance(raw.get("blacklist"), dict) else {}
        cn = raw.get("connectors", {}) if isinstance(raw.get("connectors"), dict) else {}
        wg = raw.get("widget", {}) if isinstance(raw.get("widget"), dict) else {}
        pm = raw.get("prometheus", {}) if isinstance(raw.get("prometheus"), dict) else {}
        au = raw.get("audit", {}) if isinstance(raw.get("audit"), dict) else {}

        mode_raw = str(gen.get("mode", "observe")).strip().lower()
        mode: Literal["observe", "enforce"] = "enforce" if mode_raw == "enforce" else "observe"

        raw_aliases = bl.get("module_aliases", {})
        aliases: dict[str, tuple[str, ...]] = {}
        if isinstance(raw_aliases, dict):
            for k, v in raw_aliases.items():
                if isinstance(v, (list, tuple)):
                    aliases[str(k)] = tuple(str(x) for x in v)

        raw_drv = wl.get("driver_sha256", {})
        drv_hashes = {str(k): str(v) for k, v in raw_drv.items()} if isinstance(raw_drv, dict) else {}

        return cls(
            mode=mode,
            poll_interval_sec=max(0.2, float(gen.get("poll_interval_sec", 2.0))),
            auto_heal_interval=max(1, int(gen.get("auto_heal_interval", 256))),
            db_dsn=str(gen.get("db_dsn", "")).strip(),
            system_prompt=str(it.get("system_prompt", cls.system_prompt)).strip(),
            max_semantic_drift=float(it.get("max_semantic_drift", 0.48)),
            min_harmony_threshold=float(it.get("min_harmony_threshold", 0.04)),
            cpu_throttle_threshold=float(hw.get("cpu_throttle_threshold", 0.85)),
            ram_throttle_threshold=float(hw.get("ram_throttle_threshold", 0.88)),
            thermal_throttle_c=float(hw.get("thermal_throttle_c", 82.0)),
            self_ram_limit_mb=max(32.0, float(hw.get("self_ram_limit_mb", 768.0))),
            process_ram_limit_mb=max(64.0, float(hw.get("process_ram_limit_mb", 4096.0))),
            ddos_conn_per_sec=max(3, int(hw.get("ddos_conn_per_sec", 25))),
            max_tracked_ips=max(256, int(hw.get("max_tracked_ips", 16384))),
            ddos_window_sec=max(0.5, float(hw.get("ddos_window_sec", 2.0))),
            whitelist_processes=tuple(str(x).lower() for x in wl.get("processes", ())),
            whitelist_paths=tuple(str(x) for x in wl.get("paths", ())),
            whitelist_hosts=tuple(str(x).lower() for x in wl.get("hosts", ("127.0.0.1", "localhost"))),
            whitelist_ports=tuple(int(x) for x in wl.get("ports", (80, 443))),
            driver_sha256=drv_hashes,
            blacklist_processes=tuple(str(x).lower() for x in bl.get("processes", ())),
            blacklist_executables=tuple(str(x).lower() for x in bl.get("executables", ())),
            blacklist_hosts=tuple(str(x).lower() for x in bl.get("hosts", ())),
            blacklist_ports=tuple(int(x) for x in bl.get("ports", ())),
            blocked_modules=tuple(str(x) for x in bl.get("python_modules", ())),
            blocked_module_aliases=aliases,
            api_base_url=str(cn.get("api_base_url", "")).strip(),
            api_key=str(cn.get("api_key", "local-key")).strip(),
            api_model=str(cn.get("api_model", "text-embedding-3-small")).strip(),
            widget_enabled=bool(wg.get("enabled", True)),
            widget_opacity=max(0.3, min(1.0, float(wg.get("opacity", 0.92)))),
            widget_always_on_top=bool(wg.get("always_on_top", True)),
            widget_refresh_ms=max(250, int(wg.get("refresh_ms", 1500))),
            prometheus_enabled=bool(pm.get("enabled", True)),
            prometheus_host=str(pm.get("host", "127.0.0.1")).strip() or "127.0.0.1",
            prometheus_port=max(0, min(65535, int(pm.get("port", 9108)))),
            prometheus_token=str(pm.get("token", "")).strip(),
            kernel_firewall_enabled=bool(gen.get("kernel_firewall_enabled", True)),
            audit_security_max_mb=max(0.01, float(au.get("security_max_mb", 15.0))),
            audit_network_max_mb=max(0.01, float(au.get("network_max_mb", 15.0))),
            audit_system_max_mb=max(0.01, float(au.get("system_max_mb", 10.0))),
            audit_errors_max_mb=max(0.01, float(au.get("errors_max_mb", 15.0))),
            audit_dedup_window_sec=max(0.0, float(au.get("dedup_window_sec", 5.0))),
        )

def _migrate_toml_missing_keys(existing_text: str, template_text: str = DEFAULT_POLICY_TOML) -> str:
    """Safely inserts missing sections/keys from DEFAULT_POLICY_TOML right after existing section keys."""
    if tomllib is None or not existing_text.strip():
        return existing_text
    try:
        cur_data = tomllib.loads(existing_text)
    except Exception:
        return existing_text

    missing_by_section: dict[str, list[str]] = {}
    cur_sec = ""
    for raw_ln in template_text.splitlines():
        s = raw_ln.strip()
        if s.startswith("[") and s.endswith("]"):
            cur_sec = s[1:-1].strip()
            continue
        if not s or s.startswith("#") or "=" not in s or not cur_sec:
            continue
        key_name = s.split("=", 1)[0].strip()
        sec_dict = cur_data.get(cur_sec)
        if not isinstance(sec_dict, dict) or key_name not in sec_dict:
            missing_by_section.setdefault(cur_sec, []).append(raw_ln)

    if not missing_by_section:
        return existing_text

    def _flush_missing(buf: list[str], sec: str, done: set[str]) -> None:
        if not sec or sec not in missing_by_section or sec in done:
            return
        trailing_blanks: list[str] = []
        while buf and not buf[-1].strip():
            trailing_blanks.append(buf.pop())
        buf.extend(missing_by_section[sec])
        if trailing_blanks:
            buf.extend(reversed(trailing_blanks))
        else:
            buf.append("")
        done.add(sec)

    out_lines: list[str] = []
    active_sec = ""
    inserted_secs: set[str] = set()
    for ln in existing_text.splitlines():
        s = ln.strip()
        if s.startswith("[") and s.endswith("]"):
            _flush_missing(out_lines, active_sec, inserted_secs)
            active_sec = s[1:-1].strip()
        out_lines.append(ln)

    _flush_missing(out_lines, active_sec, inserted_secs)

    for sec_name, lines_to_add in missing_by_section.items():
        if sec_name not in inserted_secs:
            if out_lines and out_lines[-1].strip():
                out_lines.append("")
            out_lines.append(f"[{sec_name}]")
            out_lines.extend(lines_to_add)

    return "\n".join(out_lines).rstrip() + "\n"


class PolicyWatcher:
    """Watches policy.toml on disk and hot-reloads atomically via BLAKE2b content digest."""

    def __init__(self, policy_path: str | Path, create_default: bool = True) -> None:
        self.path = Path(policy_path)
        self._last_mtime_ns: int = -1
        self._last_digest: str = ""
        self.current: CoprocessorPolicy = CoprocessorPolicy()
        if create_default and not self.path.exists() and not self.path.is_symlink():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(DEFAULT_POLICY_TOML, encoding="utf-8")
        elif self.path.is_file() and not self.path.is_symlink() and self.path.suffix.lower() == ".toml":
            try:
                old_raw = self.path.read_text(encoding="utf-8")
                migrated = _migrate_toml_missing_keys(old_raw)
                if migrated != old_raw:
                    self.path.write_text(migrated, encoding="utf-8")
            except Exception:
                pass
        if self.path.exists():
            self.reload_if_changed(force=True)

    @staticmethod
    def _digest_bytes(raw: bytes) -> str:
        import hashlib
        return hashlib.blake2b(raw, digest_size=32).hexdigest()

    def reload_if_changed(self, force: bool = False) -> bool:
        if self.path.is_symlink() or not self.path.is_file():
            return False
        st = self.path.stat()
        if getattr(st, "st_nlink", 1) > 1:
            return False
        raw_bytes = self.path.read_bytes()
        digest = self._digest_bytes(raw_bytes)
        if not force and digest == self._last_digest:
            self._last_mtime_ns = st.st_mtime_ns
            return False
        raw_text = raw_bytes.decode("utf-8")
        if self.path.suffix.lower() == ".json":
            parsed = json.loads(raw_text)
        elif tomllib is not None:
            parsed = tomllib.loads(raw_text)
        else:  # pragma: no cover
            parsed = json.loads(raw_text)
        if isinstance(parsed, dict):
            self.current = CoprocessorPolicy.from_dict(parsed)
            self._last_mtime_ns = st.st_mtime_ns
            self._last_digest = digest
            return True
        return False

    def save_default(self, overwrite: bool = False) -> Path:
        if self.path.is_symlink():
            raise PermissionError(f"Refusing to write policy through symlink: {self.path}")
        if overwrite or not self.path.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.suffix.lower() == ".json":
                self.path.write_text(json.dumps({"general": {"mode": "observe"}}, indent=2), encoding="utf-8")
            else:
                self.path.write_text(DEFAULT_POLICY_TOML, encoding="utf-8")
            self.reload_if_changed(force=True)
        return self.path
