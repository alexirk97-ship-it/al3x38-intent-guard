"""Desktop HUD Widget (tkinter, zero dependencies) with Russian operator explanations and interactive cards."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import time
from pathlib import Path
from typing import Any

from . import __version__
from .policy_engine import PolicyWatcher

HELP_TEXT_RU = (
    "AL3X38 INTENT GUARD - АВТОНОМНЫЙ СОПРОЦЕССОР БЕЗОПАСНОСТИ ОС\n\n"
    "1. ВЕКТОР ЗАДАЧИ (ПРОМПТ):\n"
    "   Задаёт смысловую границу разрешённых действий в ОС (до 4000 символов).\n"
    "   Локальная модель (all-MiniLM-L6-v2) точнее всего работает с английскими\n"
    "   промптами; при подключении облачной/мультиязычной модели  на любом языке.\n\n"
    "2. РЕЖИМЫ РАБОТЫ:\n"
    "    • НАБЛЮДЕНИЕ (OBSERVE) - аудит нагрузки, драйверов и процессов с уведомлениями.\n"
    "    • АКТИВНАЯ ЗАЩИТА (ENFORCE) - сдерживание процессов через планировщик ядра ОС\n"
    "     (Job Objects / cgroups v2), блокировка чёрного списка и запрещённых портов.\n\n"
    "3. ДРАЙВЕРЫ (SHA-256), СПИСКИ И ЛИМИТЫ:\n"
    "    • Драйвер SHA-256 - проверка (.sys / .ko) по SHA-256 и занесение в списки.\n"
    "    • Списки (Б/Ч) и Лимиты CPU/RAM - просмотр/удаление и пороги нагрузки.\n\n"
    "4. ГОТОВЫЕ ШАБЛОНЫ ПРОМПТОВ (скопируйте в Задать промпт):\n"
    "   [Строгий карантин / защита ключей и браузера]:\n"
    "   Strict local isolation mode. Allow only read-only document viewing and offline calculations. Block external uploads, clipboard exfiltration, registry edits, and access to SSH keys or browser profiles.\n\n"
    "   [Безопасная разработка / Python & C++]:\n"
    "   Authorized local software development inside project workspace. Allow Python, pytest, C++ compilation, and local git. Block edits to System32, kernel drivers, startup registry, and unauthorized outbound connections.\n\n"
    "   [Игровой / мультимедиа режим без фонового мусора]:\n"
    "   High-performance local multimedia and gaming mode. Prioritize foreground rendering and playback. Throttle heavy background indexers and telemetry collectors while keeping core OS kernel services intact."
)

HELP_TEXT_EN = (
    "AL3X38 INTENT GUARD - AUTONOMOUS OS SECURITY COPROCESSOR\n\n"
    "1. TASK VECTOR (SYSTEM PROMPT):\n"
    "   Defines the semantic boundary of allowed OS actions (up to 4000 chars).\n"
    "   Local MiniLM works best with English prompts; cloud or multilingual\n"
    "   embedders support Russian and English prompts equally.\n\n"
    "2. OPERATION MODES:\n"
    "    • OBSERVE - audits CPU/RAM load, kernel drivers and processes with alerts.\n"
    "    • ENFORCE - contains anomalous processes via OS kernel scheduler\n"
    "     (Job Objects / cgroups v2), enforces blacklists and port blocks.\n\n"
    "3. DRIVERS (SHA-256), LISTS & THRESHOLDS:\n"
    "    • Driver SHA-256 - hashes (.sys / .ko) files and updates whitelist/blacklist.\n"
    "    • Lists (W/B) & CPU/RAM Limits - inspect/remove entries and tune thresholds.\n\n"
    "4. READY-TO-USE PROMPT TEMPLATES (copy into Edit Prompt):\n"
    "   [Strict Isolation / Credential Protection]:\n"
    "   Strict local isolation mode. Allow only read-only document viewing and offline calculations. Block external uploads, clipboard exfiltration, registry edits, and access to SSH keys or browser profiles.\n\n"
    "   [Safe Local Development / Python & C++]:\n"
    "   Authorized local software development inside project workspace. Allow Python, pytest, C++ compilation, and local git. Block edits to System32, kernel drivers, startup registry, and unauthorized outbound connections.\n\n"
    "   [High-Performance Gaming & Multimedia]:\n"
    "   High-performance local multimedia and gaming mode. Prioritize foreground rendering and playback. Throttle heavy background indexers and telemetry collectors while keeping core OS kernel services intact."
)

I18N: dict[str, dict[str, str]] = {
    "ru": {
        "title": "AL3X38 Intent Guard - Автономный сопроцессор безопасности ОС",
        "stopped_badge": "■ ОСТАНОВЛЕНО",
        "stopped_metrics": "Статус: Служба остановлена. Нажмите Старт демон для запуска.",
        "start_daemon": "Старт демон",
        "stop_daemon": "Стоп демон",
        "prm_frame": " Управляющий вектор задачи (Промпт) и диагностика ",
        "copy_prm": "Копировать промпт",
        "prm_prefix": "Активный промпт:",
        "prm_unset": "Активный промпт: не задан (нажмите Задать промпт)",
        "perimeter_ok": "Угроз и сбоев служб не обнаружено. Периметр стабилен.",
        "no_flagged": "Оштрафованных или опасных процессов нет.",
        "no_tx": "Транзакций пока нет.",
        "proc_frame": " Контроль процессов и угроз ",
        "not_frame": " Лента уведомлений (история) ",
        "tx_frame": " Журнал транзакций и откатов ",
        "b_mode": "Режим защиты",
        "b_kill": "Завершить PID",
        "b_wl": "В белый список",
        "b_bl": "В чёрный список",
        "b_procs": "Процессы ОС",
        "b_lists": "Списки (Б/Ч)",
        "b_network": "Сеть / DDoS",
        "b_limits": "Лимиты CPU/RAM",
        "b_prompt": "Задать промпт",
        "b_driver": "Драйвер SHA-256",
        "b_rollback": "Откатить",
        "b_clear": "Очистить историю",
        "b_policy": "Policy.toml",
        "b_help": "Справка (?)",
    },
    "en": {
        "title": "AL3X38 Intent Guard - Autonomous OS Security Coprocessor",
        "stopped_badge": "■ STOPPED",
        "stopped_metrics": "Status: Coprocessor daemon stopped. Click Start Daemon to launch.",
        "start_daemon": "Start Daemon",
        "stop_daemon": "Stop Daemon",
        "prm_frame": " Task Vector (System Prompt) & Diagnostics ",
        "copy_prm": "Copy Prompt",
        "prm_prefix": "Active prompt:",
        "prm_unset": "Active prompt: not set (click Edit Prompt)",
        "perimeter_ok": "No active threats or anomalies detected. Perimeter stable.",
        "no_flagged": "No flagged or high-risk processes.",
        "no_tx": "No transactions recorded yet.",
        "proc_frame": " Process & Threat Control ",
        "not_frame": " Notifications & Alerts (History) ",
        "tx_frame": " Transactions & Rollbacks ",
        "b_mode": "Toggle Mode",
        "b_kill": "Terminate PID",
        "b_wl": "Add Whitelist",
        "b_bl": "Add Blacklist",
        "b_procs": "OS Processes",
        "b_lists": "Lists (W/B)",
        "b_network": "Network / DDoS",
        "b_limits": "CPU/RAM Limits",
        "b_prompt": "Edit Prompt",
        "b_driver": "Driver SHA-256",
        "b_rollback": "Rollback",
        "b_clear": "Clear History",
        "b_policy": "Policy.toml",
        "b_help": "Help (?)",
    },
}

def explain_incident_ru(proc: dict[str, Any]) -> str:
    pid = int(proc.get("pid", 0))
    name = str(proc.get("name", "неизвестный процесс"))
    status = str(proc.get("status", "ALLOW"))
    reason = str(proc.get("last_reason", "штатная работа"))
    trust = float(proc.get("trust", 1.0))
    if status == "RECOMMEND_KILL":
        return f"ТРЕБУЕТСЯ ПОДТВЕРЖДЕНИЕ ОПЕРАТОРА!\nСлужба: {name} (PID {pid}) | Доверие: {trust:.2f}\nПричина: {reason}"
    if status == "THROTTLE":
        return f"ОГРАНИЧЕНИЕ РЕСУРСОВ: {name} (PID {pid}) | Доверие: {trust:.2f}\nПричина: {reason}. Приоритет снижен ядром ОС."
    return f"Служба {name} (PID {pid}): {reason}"


def format_hud_snapshot(payload: dict[str, Any], lang: str = 'ru') -> dict[str, Any]:
    if not payload.get("ok"):
        is_en0 = lang == "en"
        return {"header": "AL3X38 INTENT GUARD [DAEMON STOPPED]" if is_en0 else "AL3X38 INTENT GUARD [ДЕМОН ОСТАНОВЛЕН]", "metrics": "Status: Coprocessor daemon stopped. Click Start Daemon to launch." if is_en0 else "Статус: Служба остановлена. Нажмите Старт демон для запуска.", "prompt": "", "flagged": [], "recommended_pids": [], "explanations_ru": [], "transactions": []}
    h = payload.get("health", {})
    is_en = lang == "en"
    mode_ru = ("ACTIVE PROTECTION (ENFORCE)" if is_en else "АКТИВНАЯ ЗАЩИТА (ENFORCE)") if str(h.get("mode", "observe")).lower() == "enforce" else ("OBSERVATION (OBSERVE)" if is_en else "НАБЛЮДЕНИЕ (OBSERVE)")
    cpu, ram, rss = float(h.get("cpu_load_ratio", 0.0)) * 100.0, float(h.get("ram_used_ratio", 0.0)) * 100.0, float(h.get("self_rss_mb", 0.0))
    temp = h.get("hardware_temp_c")
    temp_str = f" | {'Temp.' if is_en else 'Темп.'}: {temp:.1f}C" if isinstance(temp, (int, float)) else ""
    alu_tag = "C++20 SIMD" if h.get("alu_native_ok") else "NumPy"
    flagged, rec_pids, explanations = [], [], []
    for proc in payload.get("processes", []):
        st = str(proc.get("status", "ALLOW"))
        if st != "ALLOW":
            pid, name, trust, reason = int(proc.get("pid", 0)), str(proc.get("name", "unknown")), float(proc.get("trust", 0.0)), str(proc.get("last_reason", ""))
            flagged.append(f"[{st}] PID {pid} ({name}) {'trust' if is_en else 'доверие'}={trust:.2f}  {reason}")
            explanations.append(explain_incident_ru(proc))
            if st == "RECOMMEND_KILL":
                rec_pids.append((pid, name))
    net = payload.get("network", {}) if isinstance(payload.get("network"), dict) else {}
    conn_cnt = int(net.get("active_connections", 0))
    blk_cnt = len(net.get("blocked_hosts", []))
    net_label = f"{'Net' if is_en else 'Сеть'}: {conn_cnt} conn / {blk_cnt} blk"
    tx_lines = [f"{t.get('action')} -> {t.get('target')} ({('ROLLED BACK' if is_en else 'ОТКАЧЕНО') if t.get('rolled_back') else ('EXECUTED' if is_en else 'ВЫПОЛНЕНО')})" for t in payload.get("transactions", [])[-6:]]
    return {"header": f"AL3X38 INTENT GUARD [{mode_ru}] ({alu_tag})", "metrics": f"CPU: {cpu:.1f}% | RAM: {ram:.1f}% | {'Kernel RSS' if is_en else 'Память ядра'}: {rss:.1f} {'MB' if is_en else 'МБ'}{temp_str}", "net_label": net_label, "prompt": str(payload.get("active_system_prompt", "")), "flagged": flagged, "recommended_pids": rec_pids, "explanations_ru": explanations, "transactions": tx_lines, "whitelist": list(payload.get("whitelist", [])), "blacklist": list(payload.get("blacklist", [])), "thresholds": dict(payload.get("thresholds", {"cpu_percent": 85.0, "ram_percent": 90.0, "process_ram_mb": 4096.0}))}


class HUDController:
    def __init__(self, state_dir: str | Path) -> None:
        self.state_dir = Path(state_dir)
        self.cur_mode: str = "observe"
        self.recommended_pids: list[tuple[int, str]] = []
        self.last_explanation_ru: str = ""

    def send(self, cmd: dict[str, Any]) -> dict[str, Any]:
        import socket as _sock
        ep_file = Path(self.state_dir) / "ipc_endpoint.json"
        if not ep_file.is_file():
            return {"ok": False, "error": "daemon_not_running"}
        timeout = 2.5 if cmd.get("cmd") == "status" else 4.0
        try:
            meta = json.loads(ep_file.read_text(encoding="utf-8"))
            req = dict(cmd)
            req["token"] = meta["token"]
            raw = (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")
            with _sock.create_connection((str(meta["host"]), int(meta["port"])), timeout=timeout) as s:
                s.settimeout(timeout)
                s.sendall(raw)
                chunks: list[bytes] = []
                total = 0
                while total < 4 * 1024 * 1024:
                    part = s.recv(65536)
                    if not part:
                        break
                    chunks.append(part)
                    total += len(part)
                    if b"\n" in part:
                        break
            line = b"".join(chunks).split(b"\n", 1)[0].strip()
            if not line:
                return {"ok": False, "error": "empty_ipc_response"}
            return json.loads(line.decode("utf-8"))
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def fetch_snapshot(self, lang: str = 'ru') -> dict[str, Any]:
        raw = self.send({"cmd": "status"})
        if raw.get("ok"):
            self.cur_mode = str(raw.get("health", {}).get("mode", "observe"))
        snap = format_hud_snapshot(raw, lang=lang)
        self.recommended_pids = snap["recommended_pids"]
        self.last_explanation_ru = snap["explanations_ru"][0] if snap["explanations_ru"] else I18N.get(lang, I18N["ru"])["perimeter_ok"]
        return snap

    def toggle_mode(self) -> dict[str, Any]:
        nxt = "observe" if self.cur_mode == "enforce" else "enforce"
        res = self.send({"cmd": "set_mode", "mode": nxt})
        if res.get("ok"):
            self.cur_mode = str(res.get("mode", nxt))
        return res

    def update_prompt(self, new_prompt: str) -> dict[str, Any]:
        res = self.send({"cmd": "update_prompt", "prompt": new_prompt})
        if res.get("ok"):
            chk = self.send({"cmd": "evaluate_intent", "prompt": new_prompt, "response": new_prompt})
            res["eval_verdict"] = chk.get("verdict", "ALLOW")
            res["eval_reason"] = chk.get("reason", "Вектор принят ядром")
        return res

    def audit_driver(self, driver_path: str | Path, trust: bool = True) -> dict[str, Any]:
        raw_s = str(driver_path).strip()
        p = Path(raw_s)
        if not p.is_file() and platform.system().lower() == "windows":
            cand = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / raw_s
            if cand.is_file():
                p = cand
        if p.is_file():
            sha = hashlib.sha256(p.read_bytes()).hexdigest()
        else:
            existing = {d["driver"]: d["sha256"] for d in self.send({"cmd": "get_drivers"}).get("drivers", [])}
            if raw_s not in existing:
                return {"ok": False, "error": f"Файл драйвера не найден: {p}"}
            sha = existing[raw_s]
        status = "TRUSTED" if trust else "BLOCKED"
        self.send({"cmd": "driver_audit", "driver": p.name, "sha256": sha, "status": status})
        return {"ok": True, "driver": p.name, "sha256": sha, "trusted": trust, "status": status}

    def add_whitelist(self, name: str, pid: int | None = None) -> dict[str, Any]:
        return self.send({"cmd": "whitelist_add", "name": name, "pid": pid})

    def remove_whitelist(self, name: str) -> dict[str, Any]:
        return self.send({"cmd": "whitelist_remove", "name": name})

    def add_blacklist(self, name: str, pid: int | None = None) -> dict[str, Any]:
        return self.send({"cmd": "blacklist_add", "name": name, "pid": pid})

    def remove_blacklist(self, name: str, pid: int | None = None) -> dict[str, Any]:
        return self.send({"cmd": "blacklist_remove", "name": name, "pid": pid})

    def approve_kill_first(self) -> dict[str, Any]:
        return self.send({"cmd": "approve_kill", "pid": self.recommended_pids[0][0]}) if self.recommended_pids else {"ok": False, "error": "no_recommended_processes"}

    def rollback(self) -> dict[str, Any]:
        return self.send({"cmd": "rollback"})

    def set_thresholds(self, cpu_pct: float, ram_pct: float, proc_mb: float) -> dict[str, Any]:
        return self.send({"cmd": "set_thresholds", "cpu_percent": cpu_pct, "ram_percent": ram_pct, "process_ram_mb": proc_mb})

    def clear_history(self) -> dict[str, Any]:
        return self.send({"cmd": "clear_history"})

    def get_audit_logs(self, channel: str = "", limit: int = 120) -> str:
        from .audit_logger import AuditLogger
        alog = AuditLogger(self.state_dir)
        chs = [channel] if channel else None
        return alog.render_human(channels=chs, limit=limit)

    def verify_audit_chain(self) -> tuple[bool, list[str]]:
        from .audit_logger import AuditLogger
        return AuditLogger(self.state_dir).verify_chain()

    def start_daemon(self) -> bool:
        import sys
        ep_f = self.state_dir / "ipc_endpoint.json"
        if ep_f.is_file() and self.send({"cmd": "status"}).get("ok"):
            return True
        if ep_f.is_file():
            try:
                ep_f.unlink(missing_ok=True)
            except OSError:
                pass
        sys_prog_dir = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "al3x38-intent-guard"
        is_sys_dir = self.state_dir.resolve() == sys_prog_dir.resolve()
        if platform.system().lower() == "windows" and is_sys_dir:
            try:
                res_sch = subprocess.run(["schtasks", "/run", "/tn", "al3x38-intent-guard"], capture_output=True, text=True, encoding="cp866", errors="replace", check=False)
                if res_sch.returncode != 0:
                    subprocess.run(["schtasks", "/end", "/tn", "al3x38-intent-guard"], capture_output=True, text=True, encoding="cp866", errors="replace", check=False)
                    res_sch = subprocess.run(["schtasks", "/run", "/tn", "al3x38-intent-guard"], capture_output=True, text=True, encoding="cp866", errors="replace", check=False)
                if res_sch.returncode == 0:
                    for _ in range(25):
                        time.sleep(0.1)
                        if ep_f.is_file() and self.send({"cmd": "status"}).get("ok"):
                            return True
            except Exception:
                pass
        py_exe = sys.executable.replace("python.exe", "pythonw.exe") if platform.system().lower() == "windows" else sys.executable
        if not Path(py_exe).is_file():
            py_exe = sys.executable
        kw: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "close_fds": True,
        }
        if platform.system().lower() == "windows":
            kw["creationflags"] = 0x08000000 | 0x00000200
        else:
            kw["start_new_session"] = True
        child_env = os.environ.copy()
        pkg_parent = str(Path(__file__).resolve().parents[1])
        prev_pp = child_env.get("PYTHONPATH", "")
        child_env["PYTHONPATH"] = f"{pkg_parent}{os.pathsep}{prev_pp}" if prev_pp else pkg_parent
        child_env["AL3X38_GUARD_HOME"] = str(self.state_dir)
        proc = subprocess.Popen([py_exe, "-m", "al3x38_intent_guard", "daemon"], env=child_env, **kw)
        if not isinstance(getattr(proc, "pid", None), int):
            return True
        def _log_start_err(why: str) -> None:
            try:
                from .audit_logger import AuditLogger
                AuditLogger(self.state_dir).log("errors", "ERROR", "DAEMON_START_FAILED", pid=os.getpid(), detail=why, fsync=True)
            except Exception:
                pass

        deadline = time.monotonic() + 40.0
        while time.monotonic() < deadline:
            if (self.state_dir / "ipc_endpoint.json").is_file() and self.send({"cmd": "status"}).get("ok"):
                return True
            if callable(getattr(proc, "poll", None)) and proc.poll() is not None:
                _log_start_err(f"Background daemon exited early with code {proc.poll()}")
                return False
            time.sleep(0.15)
        _log_start_err("Background daemon did not respond within startup timeout")
        return False

    def stop_daemon(self) -> dict[str, Any]:
        ep_file = self.state_dir / "ipc_endpoint.json"
        pid_file = self.state_dir / "daemon.pid"
        res = self.send({"cmd": "shutdown", "authorized_admin": True}) if ep_file.is_file() else {"ok": True, "stopped": True}
        if pid_file.is_file():
            try:
                dpid = int(pid_file.read_text(encoding="utf-8").strip())
                if dpid > 0 and dpid != os.getpid():
                    if platform.system().lower() == "windows":
                        subprocess.run(["taskkill", "/F", "/PID", str(dpid)], capture_output=True, creationflags=0x08000000, check=False)
                    else:
                        os.kill(dpid, 15)
            except Exception:
                pass
        pid_file.unlink(missing_ok=True)
        ep_file.unlink(missing_ok=True)
        return res


def launch_widget(state_dir: str | Path, auto_close_ms: int | None = None, test_hook: Any = None) -> None:
    import sys
    import tkinter as tk

    if os.name == "nt":
        _tcl_root = Path(sys.base_prefix) / "tcl"
        if _tcl_root.is_dir():
            for _sub in _tcl_root.iterdir():
                if _sub.is_dir() and _sub.name.startswith("tcl8."):
                    os.environ.setdefault("TCL_LIBRARY", str(_sub))
                elif _sub.is_dir() and _sub.name.startswith("tk8."):
                    os.environ.setdefault("TK_LIBRARY", str(_sub))
    sdir = Path(state_dir)
    pol = PolicyWatcher(sdir / "policy.toml", create_default=True).current
    ctrl = HUDController(sdir)

    lang_file = sdir / "ui_lang.txt"
    lang_state = [lang_file.read_text("utf-8").strip() if lang_file.is_file() else "ru"]
    if lang_state[0] not in ("ru", "en"):
        lang_state[0] = "ru"
    def _tr(k: str) -> str:
        return I18N[lang_state[0]].get(k, k)
    def _build_shield_icon() -> tk.PhotoImage:
        img = tk.PhotoImage(width=32, height=32)
        bg_c, rim_c, fill_c, core_c = "#070b14", "#38bdf8", "#0f2942", "#fbbf24"
        img.put(bg_c, to=(0, 0, 32, 32))
        for y in range(3, 29):
            half_w = 11 if y < 15 else max(1, int(11 * (29 - y) / 14))
            x0, x1 = 16 - half_w, 16 + half_w
            img.put(fill_c, to=(x0, y, x1, y + 1))
            img.put(rim_c, to=(x0, y, min(32, x0 + 2), y + 1))
            img.put(rim_c, to=(max(0, x1 - 2), y, x1, y + 1))
            if y in (3, 4):
                img.put(rim_c, to=(x0, y, x1, y + 1))
        for dy in range(-4, 5):
            span = 4 - abs(dy)
            img.put(core_c, to=(16 - span, 15 + dy, 16 + span + 1, 15 + dy + 1))
        return img

    if platform.system().lower() == "windows":
        _tcl_base = Path(sys.base_prefix) / "tcl"
        if (_tcl_base / "tcl8.6").is_dir():
            os.environ.setdefault("TCL_LIBRARY", str(_tcl_base / "tcl8.6"))
        if (_tcl_base / "tk8.6").is_dir():
            os.environ.setdefault("TK_LIBRARY", str(_tcl_base / "tk8.6"))
    root = tk.Tk()
    root.title(_tr("title"))
    root.geometry("900x670+45+45")
    root.minsize(720, 520)
    root.configure(bg="#070b14")
    try:
        _app_icon = _build_shield_icon()
        root.iconphoto(True, _app_icon)
    except Exception:
        _app_icon = None
    root.attributes("-alpha", pol.widget_opacity)
    if pol.widget_always_on_top:
        root.attributes("-topmost", True)

    hdr_var = tk.StringVar(value=f"AL3X38 INTENT GUARD v{__version__}")
    badge_var = tk.StringVar(value="● ПОДКЛЮЧЕНИЕ")
    met_var = tk.StringVar(value="Ожидание телеметрии ядра...")
    prm_var = tk.StringVar(value="Управляющий промпт: загрузка...")
    exp_var = tk.StringVar(value="Статус периметра: инициализация...")

    # 1. Верхняя SOC-панель статуса, шкал нагрузки и управления демоном
    top_bar = tk.Frame(root, bg="#0f172a", highlightthickness=1, highlightbackground="#1e293b")
    top_bar.pack(fill="x", padx=12, pady=(10, 6))
    accent_top = tk.Frame(top_bar, bg="#38bdf8", height=2)
    accent_top.pack(fill="x")
    row_top = tk.Frame(top_bar, bg="#0f172a")
    row_top.pack(fill="x", padx=10, pady=(7, 2))
    daemon_btn_txt = tk.StringVar(value="Стоп демон")
    _daemon_starting = [False]
    def _toggle_daemon() -> None:
        if _daemon_starting[0]:
            return
        if "ОСТАНОВЛЕНО" in badge_var.get() or "STOPPED" in badge_var.get() or "ПОДКЛЮЧЕНИЕ" in badge_var.get() or "Старт" in daemon_btn_txt.get() or "Start" in daemon_btn_txt.get():
            import threading as _th
            is_en = lang_state[0] == "en"
            _daemon_starting[0] = True
            daemon_btn_txt.set("⏳ STARTING..." if is_en else "⏳ ЗАПУСК...")
            daemon_btn.configure(state="disabled", bg="#1d4ed8")
            badge_var.set("◐ STARTING DAEMON..." if is_en else "◐ ЗАПУСК ДЕМОНА...")
            badge_lbl.configure(fg="#38bdf8")
            _push_notice("Starting background coprocessor..." if is_en else "Запуск фонового сопроцессора...")

            def _bg_start() -> None:
                ok_st = False
                try:
                    ok_st = bool(ctrl.start_daemon())
                except Exception:
                    ok_st = False

                def _finish_start(started: bool = ok_st) -> None:
                    _daemon_starting[0] = False
                    if not root.winfo_exists():
                        return
                    daemon_btn.configure(state="normal")
                    en_now = lang_state[0] == "en"
                    if started:
                        _push_notice("Coprocessor daemon started." if en_now else "Фоновый сопроцессор успешно запущен.")
                    else:
                        daemon_btn_txt.set("Start Daemon" if en_now else "Старт демон")
                        daemon_btn.configure(bg="#15803d")
                        _push_notice("Failed to start daemon (check Admin rights / Errors)." if en_now else "Не удалось запустить демон (проверьте права Админа / Ошибки).")
                    _refresh()

                if root.winfo_exists():
                    root.after(0, _finish_start)

            _th.Thread(target=_bg_start, daemon=True).start()
        else:
            _on_stop()
    daemon_btn = tk.Button(row_top, textvariable=daemon_btn_txt, command=_toggle_daemon, bg="#991b1b", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=3, cursor="hand2")
    daemon_btn.pack(side="right")
    lang_btn_txt = tk.StringVar(value="RU / EN")
    lang_btn = tk.Button(row_top, textvariable=lang_btn_txt, bg="#1e293b", fg="#e2e8f0", font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=3, cursor="hand2")
    lang_btn.pack(side="right", padx=6)
    tk.Label(row_top, textvariable=hdr_var, fg="#f8fafc", bg="#0f172a", font=("Segoe UI", 10, "bold"), anchor="w").pack(side="left", fill="x", expand=True)

    row_sub = tk.Frame(top_bar, bg="#0f172a")
    row_sub.pack(fill="x", padx=10, pady=(2, 4))
    badge_lbl = tk.Label(row_sub, textvariable=badge_var, fg="#2dd4bf", bg="#0f172a", font=("Consolas", 9, "bold"), anchor="w")
    badge_lbl.pack(side="left")
    met_lbl = tk.Label(row_sub, textvariable=met_var, fg="#94a3b8", bg="#0f172a", font=("Consolas", 8), wraplength=540, justify="left", anchor="w", cursor="hand2")
    met_lbl.pack(side="left", padx=(10, 0), fill="x", expand=True)
    met_lbl.bind("<Button-1>", lambda _e: _on_network())

    net_var = tk.StringVar(value="Сеть: 0 conn / 0 blk")
    row_gauges = tk.Frame(top_bar, bg="#0f172a")
    row_gauges.pack(fill="x", padx=10, pady=(0, 8))
    cpu_bar = tk.Canvas(row_gauges, width=180, height=12, bg="#1e293b", highlightthickness=0)
    cpu_bar.pack(side="left", padx=(0, 10))
    ram_bar = tk.Canvas(row_gauges, width=180, height=12, bg="#1e293b", highlightthickness=0)
    ram_bar.pack(side="left", padx=(0, 12))
    net_lbl = tk.Label(row_gauges, textvariable=net_var, fg="#38bdf8", bg="#0f172a", font=("Consolas", 8, "bold"), anchor="w", cursor="hand2")
    net_lbl.pack(side="left", fill="x", expand=True)
    net_lbl.bind("<Button-1>", lambda _e: _on_network())

    # 2. Карточка управляющего промпта и пояснений
    prm_card = tk.LabelFrame(root, text=_tr("prm_frame"), fg="#63b3ed", bg="#111722", font=("Segoe UI", 8, "bold"), bd=1, relief="groove")
    prm_card.pack(fill="x", padx=12, pady=4)
    prm_top = tk.Frame(prm_card, bg="#111722")
    prm_top.pack(fill="x", padx=8, pady=(4, 2))
    prm_lbl = tk.Label(prm_top, textvariable=prm_var, fg="#bae6fd", bg="#111722", font=("Consolas", 9), wraplength=610, justify="left", anchor="w")
    prm_lbl.pack(side="left", fill="x", expand=True)
    def _copy_cur_prompt() -> None:
        cur_p = ctrl.fetch_snapshot().get("prompt", "")
        root.clipboard_clear()
        root.clipboard_append(cur_p)
        _push_notice("Промпт скопирован в буфер обмена." if lang_state[0] == "ru" else "Prompt copied to clipboard.")
    copy_prm_btn = tk.Button(prm_top, text=_tr("copy_prm"), command=_copy_cur_prompt, bg="#2c5282", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=2)
    copy_prm_btn.pack(side="right", padx=(6, 0))
    exp_lbl = tk.Label(prm_card, textvariable=exp_var, fg="#cbd5e1", bg="#182030", font=("Segoe UI", 8, "bold"), wraplength=770, justify="left", anchor="w", padx=8, pady=5)
    exp_lbl.pack(fill="x", padx=8, pady=(2, 6))


    def _bind_clipboard(w: Any, readonly: bool = False) -> None:
        def _copy(_e: Any = None) -> str:
            try:
                sel = w.selection_get() if isinstance(w, tk.Entry) else w.get("sel.first", "sel.last")
                if sel:
                    root.clipboard_clear()
                    root.clipboard_append(sel)
            except Exception:
                pass
            return "break"
        def _paste(_e: Any = None) -> str:
            if not readonly:
                try:
                    txt_cb = root.clipboard_get()
                    if isinstance(w, tk.Entry):
                        if w.selection_present():
                            w.delete("sel.first", "sel.last")
                        w.insert(tk.INSERT, txt_cb)
                    else:
                        w.insert(tk.INSERT, txt_cb)
                except Exception:
                    pass
            return "break"
        def _sel_all(_e: Any = None) -> str:
            if isinstance(w, tk.Entry):
                w.select_range(0, tk.END)
            else:
                w.tag_add("sel", "1.0", "end-1c")
            return "break"
        def _on_key(e: Any) -> str | None:
            ctrl_held = bool(e.state & 0x4)
            if ctrl_held and e.keycode in (67, 45):
                return _copy()
            if ctrl_held and e.keycode == 86:
                return _paste()
            if ctrl_held and e.keycode == 65:
                return _sel_all()
            if readonly and e.keysym not in ("Up", "Down", "Left", "Right", "Prior", "Next", "Home", "End"):
                return "break"
            return None
        w.bind("<Key>", _on_key)
        menu = tk.Menu(w, tearoff=0, bg="#1e293b", fg="white")
        menu.add_command(label="Копировать / Copy", command=_copy)
        if not readonly:
            menu.add_command(label="Вставить / Paste", command=_paste)
        menu.add_command(label="Выделить всё / Select All", command=_sel_all)
        w.bind("<Button-3>", lambda e: menu.tk_popup(e.x_root, e.y_root))

    def _popup_card(title: str, body: str, buttons: list[tuple[str, str, Any]], entry_default: str | None = None, key: str | None = None) -> dict[str, Any]:
        dlg_key = key or title
        prev = active_dialogs.get(dlg_key)
        if prev is not None and prev["win"].winfo_exists():
            prev["win"].lift()
            prev["win"].focus_force()
            return prev
        win = tk.Toplevel(root)
        win.title(title)
        win.geometry("500x320+120+120")
        win.configure(bg="#131926")
        win.transient(root)
        tk.Label(win, text=title, fg="#4fd1c5", bg="#131926", font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x", padx=14, pady=(12, 4))
        win.geometry("640x420+100+100")
        frm_b = tk.Frame(win, bg="#131926")
        frm_b.pack(fill="both", expand=True, padx=14, pady=4)
        sb_b = tk.Scrollbar(frm_b, orient="vertical")
        txt = tk.Text(frm_b, bg="#0d121c", fg="#e2e8f0", selectbackground="#2b6cb0", selectforeground="white", font=("Consolas", 8), height=11, wrap="word", relief="flat", padx=8, pady=6, yscrollcommand=sb_b.set)
        sb_b.config(command=txt.yview)
        sb_b.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        txt.insert("1.0", body)
        _bind_clipboard(txt, readonly=True)
        entry_var = tk.StringVar(value=entry_default or "")
        if entry_default is not None:
            ent = tk.Entry(win, textvariable=entry_var, bg="#1e293b", fg="#ffffff", insertbackground="white", font=("Consolas", 9))
            ent.pack(fill="x", padx=14, pady=4)
            _bind_clipboard(ent, readonly=False)
        btn_row = tk.Frame(win, bg="#131926")
        btn_row.pack(fill="x", padx=14, pady=(6, 12))
        card: dict[str, Any] = {"title": title, "win": win, "entry_var": entry_var}
        for idx, (b_txt, b_col, b_cb) in enumerate(buttons):
            def _act(cb: Any = b_cb) -> None:
                if callable(cb):
                    cb(entry_var.get())
                if win.winfo_exists():
                    win.destroy()
            tk.Button(btn_row, text=b_txt, command=_act, bg=b_col, fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4).pack(side="left", padx=3)
            card[f"btn_{idx}"] = _act
        active_dialogs[dlg_key] = card
        opened_cards.append(card)
        return card

    _refresh_busy = [False]
    def _refresh() -> bool:
        try:
            if auto_close_ms is None and root.winfo_exists() and root.state() == "iconic":
                root.after(pol.widget_refresh_ms, _refresh)
                return False
        except Exception:
            pass
        if _refresh_busy[0]:
            if auto_close_ms is None:
                root.after(pol.widget_refresh_ms, _refresh)
            return False
        _refresh_busy[0] = True
        import threading as _th
        def _bg() -> None:
            try:
                snap_bg = ctrl.fetch_snapshot(lang=lang_state[0])
            finally:
                _refresh_busy[0] = False
            try:
                if root.winfo_exists():
                    root.after(0, _apply_snapshot, snap_bg)
            except Exception:
                pass
        _th.Thread(target=_bg, daemon=True).start()
        return True

    def _apply_snapshot(snap: dict[str, Any]) -> None:
        stopped = "ОСТАНОВЛЕН" in snap["header"] or "STOPPED" in snap["header"]
        hdr_var.set(f"AL3X38 INTENT GUARD v{__version__}")
        if stopped and _daemon_starting[0]:
            is_en_s = lang_state[0] == "en"
            badge_var.set("◐ STARTING DAEMON..." if is_en_s else "◐ ЗАПУСК ДЕМОНА...")
            badge_lbl.configure(fg="#38bdf8")
            daemon_btn_txt.set("⏳ STARTING..." if is_en_s else "⏳ ЗАПУСК...")
            daemon_btn.configure(bg="#1d4ed8")
            if auto_close_ms is None:
                root.after(pol.widget_refresh_ms, _refresh)
            return
        badge_var.set(_tr("stopped_badge") if stopped else f"● {snap['header'].replace('AL3X38 INTENT GUARD ', '')}")
        badge_lbl.configure(fg="#f56565" if stopped else "#4fd1c5")
        daemon_btn_txt.set(_tr("start_daemon") if stopped else _tr("stop_daemon"))
        daemon_btn.configure(bg="#2f855a" if stopped else "#742a2a")
        met_var.set(_tr("stopped_metrics") if stopped else snap["metrics"])
        prm_var.set(f"{_tr('prm_prefix')} {snap['prompt']}" if snap["prompt"] else _tr("prm_unset"))
        exp_var.set(ctrl.last_explanation_ru)
        exp_lbl.configure(fg="#feb2b2" if snap["recommended_pids"] else "#cbd5e1", bg="#2d1a1e" if snap["recommended_pids"] else "#182030")
        _set_lines(proc_box, snap["flagged"] or [_tr("no_flagged")])
        _set_lines(tx_box, snap["transactions"] or [_tr("no_tx")])
        accent_top.configure(bg="#ef4444" if snap["recommended_pids"] else ("#64748b" if stopped else "#38bdf8"))
        net_var.set(str(snap.get("net_label", "")))
        import re as _re_g
        m_cpu = _re_g.search(r"CPU:\s*([0-9.]+)%", snap["metrics"])
        m_ram = _re_g.search(r"RAM:\s*([0-9.]+)%", snap["metrics"])
        cpu_v = min(100.0, float(m_cpu.group(1))) if m_cpu else 0.0
        ram_v = min(100.0, float(m_ram.group(1))) if m_ram else 0.0
        for cv, val, lbl in ((cpu_bar, cpu_v, "CPU"), (ram_bar, ram_v, "RAM")):
            col_b = "#ef4444" if val >= 85.0 else ("#f59e0b" if val >= 65.0 else "#10b981")
            bar_w = int(180 * val / 100.0)
            items = getattr(cv, "_bar_items", None)
            if items is None:
                r_id = cv.create_rectangle(0, 0, bar_w, 12, fill=col_b, width=0)
                t_id = cv.create_text(90, 6, text=f"{lbl} {val:.0f}%", fill="#f8fafc", font=("Consolas", 7, "bold"))
                cv._bar_items = (r_id, t_id)  # type: ignore[attr-defined]
            else:
                r_id, t_id = items
                cv.coords(r_id, 0, 0, bar_w, 12)
                cv.itemconfigure(r_id, fill=col_b)
                cv.itemconfigure(t_id, text=f"{lbl} {val:.0f}%")
        if snap["recommended_pids"]:
            pid, name = snap["recommended_pids"][0]
            if f"{pid}:{name}" != last_alert_sig[0]:
                last_alert_sig[0] = f"{pid}:{name}"
                _push_notice(f"ТРЕВОГА: {name} (PID {pid})  нажмите Завершить PID или В белый список!")
        _adlg_live = active_dialogs.get("audit_logs")
        if _adlg_live is not None and _adlg_live["win"].winfo_exists():
            try:
                _adlg_live["reload"](force=False)
            except Exception:
                pass
        _tick_counter[0] += 1
        if _tick_counter[0] % 25 == 0:
            _trim_widget_memory()
        if auto_close_ms is None:
            root.after(pol.widget_refresh_ms, _refresh)


    def _selected_proc() -> tuple[int, str] | None:
        txt_line = selected_proc_line[0]
        if txt_line:
            import re as _re
            m = _re.search(r"PID\s+(\d+)", txt_line)
            if m:
                pid_found = int(m.group(1))
                m_nm = _re.search(r"PID\s+\d+\s*\(([^)]+)\)", txt_line)
                return pid_found, (m_nm.group(1) if m_nm else "proc")
        return ctrl.recommended_pids[0] if ctrl.recommended_pids else None

    def _on_kill() -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        target = _selected_proc()
        if not target:
            _push_notice("No processes awaiting termination." if is_en else "Нет процессов, ожидающих подтверждения.")
            return _popup_card("Terminate Process" if is_en else "Завершение процесса", "No processes currently require termination." if is_en else "Сейчас нет процессов, требующих остановки.", [("Close" if is_en else "Закрыть", "#4a5568", None)])
        pid, name = target
        return _popup_card("Operator Confirmation" if is_en else "Подтверждение оператора", f"{ctrl.last_explanation_ru}\n\n{'Terminate' if is_en else 'Завершить'} {name} (PID {pid})?", [("Confirm & Terminate" if is_en else "Подтвердить и завершить", "#c53030", lambda _v: (ctrl.send({"cmd": "approve_kill", "pid": pid}), _push_notice(f"Terminated {name} (PID {pid})." if is_en else f"Оператор завершил {name} (PID {pid})."), _refresh())), ("Cancel" if is_en else "Отмена", "#4a5568", None)])

    def _open_process_picker(target_list: str) -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        is_wl = target_list == "whitelist"
        title = ("Add to WHITELIST" if is_en else "Добавить в БЕЛЫЙ список") if is_wl else ("Add to BLACKLIST" if is_en else "Добавить в ЧЁРНЫЙ список")
        win = tk.Toplevel(root)
        win.title(title)
        win.geometry("680x440+100+100")
        win.configure(bg="#131926")
        win.transient(root)

        hdr = (
            "Select a running OS process below or type executable name:"
            if is_en else "Выберите рабочий процесс ОС из списка ниже или введите имя вручную:"
        )
        tk.Label(win, text=hdr, fg="#4fd1c5", bg="#131926", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x", padx=14, pady=(10, 4))

        frm_l = tk.Frame(win, bg="#131926")
        frm_l.pack(fill="both", expand=True, padx=14, pady=4)
        sb = tk.Scrollbar(frm_l, orient="vertical")
        lb = tk.Listbox(frm_l, bg="#0d121c", fg="#e2e8f0", selectbackground="#2b6cb0", selectforeground="white", font=("Consolas", 8), height=12, border=0, highlightthickness=1, yscrollcommand=sb.set)
        sb.config(command=lb.yview)
        sb.pack(side="right", fill="y")
        lb.pack(side="left", fill="both", expand=True)

        entry_var = tk.StringVar(win, value="")
        selected_pid: list[int | None] = [None]
        rows_meta: list[tuple[int, str]] = []

        def _populate_procs() -> None:
            if not win.winfo_exists():
                return
            resp = ctrl.send({"cmd": "list_running_processes", "limit": 200})
            procs = resp.get("processes", []) if resp.get("ok") else []
            for idx_p, p in enumerate(procs):
                pid_i = int(p.get("pid", 0))
                name_s = str(p.get("name", ""))
                rss_f = float(p.get("rss_mb", 0.0))
                st_s = str(p.get("status", "ALLOW"))
                tag_s = " [WL]" if p.get("whitelisted") else (" [BL]" if p.get("blacklisted") else "")
                rows_meta.append((pid_i, name_s))
                lb.insert(tk.END, f"[{st_s}] PID {pid_i:<6} | {name_s:<26} | {rss_f:6.1f} MB{tag_s}")
                if p.get("blacklisted"):
                    lb.itemconfig(idx_p, fg="#fc8181")
                elif p.get("whitelisted"):
                    lb.itemconfig(idx_p, fg="#81e6d9")

        win.after(15, _populate_procs)

        def _on_pick(_e: Any = None) -> None:
            sel = lb.curselection()
            if sel and sel[0] < len(rows_meta):
                pid_i, name_s = rows_meta[sel[0]]
                selected_pid[0] = pid_i
                entry_var.set(name_s)

        lb.bind("<<ListboxSelect>>", _on_pick)
        ent = tk.Entry(win, textvariable=entry_var, bg="#1e293b", fg="#ffffff", insertbackground="white", font=("Consolas", 9))
        ent.pack(fill="x", padx=14, pady=6)
        _bind_clipboard(ent, readonly=False)

        def _add_wl() -> None:
            val = entry_var.get().strip()
            if val:
                ctrl.add_whitelist(val, selected_pid[0])
                _push_notice(f"Whitelisted: {val}" if is_en else f"Добавлено в БЕЛЫЙ список: {val}")
                _refresh()
            if win.winfo_exists():
                win.destroy()

        def _add_bl() -> None:
            val = entry_var.get().strip()
            if val:
                ctrl.add_blacklist(val, selected_pid[0])
                _push_notice(f"Blacklisted: {val}" if is_en else f"Добавлено в ЧЁРНЫЙ список: {val}")
                _refresh()
            if win.winfo_exists():
                win.destroy()

        btn_row = tk.Frame(win, bg="#0f172a")
        btn_row.pack(fill="x", padx=14, pady=(4, 12))
        tk.Button(btn_row, text="Add Whitelist" if is_en else "В белый список", command=_add_wl, bg="#059669", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=12, pady=4, cursor="hand2").pack(side="left", padx=3)
        tk.Button(btn_row, text="Add Blacklist" if is_en else "В чёрный список", command=_add_bl, bg="#dc2626", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=12, pady=4, cursor="hand2").pack(side="left", padx=3)
        tk.Button(btn_row, text="Close" if is_en else "Закрыть", command=win.destroy, bg="#475569", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=12, pady=4, cursor="hand2").pack(side="right", padx=3)

        primary_fn = _add_bl if target_list == "blacklist" else _add_wl
        card: dict[str, Any] = {"title": title, "win": win, "entry_var": entry_var, "listbox": lb, "btn_0": primary_fn}
        opened_cards.append(card)
        return card

    def _on_wl() -> dict[str, Any]:
        return _open_process_picker("whitelist")

    def _on_bl() -> dict[str, Any]:
        return _open_process_picker("blacklist")

    def _on_prompt() -> dict[str, Any]:
        prev_p = active_dialogs.get("prompt")
        if prev_p is not None and prev_p["win"].winfo_exists():
            prev_p["win"].lift()
            prev_p["win"].focus_force()
            return prev_p
        cur_p = ctrl.fetch_snapshot().get("prompt", "")
        win = tk.Toplevel(root)
        win.title("Управляющий вектор (Промпт)" if lang_state[0] == "ru" else "Task Vector (System Prompt)")
        win.geometry("620x420+90+90")
        win.configure(bg="#131926")
        win.transient(root)
        hdr_p = "Вставьте системный промпт (до 4000 символов, поддерживается многострочный текст):" if lang_state[0] == "ru" else "Paste system prompt (up to 4000 chars, multi-line supported):"
        tk.Label(win, text=hdr_p, fg="#4fd1c5", bg="#131926", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x", padx=14, pady=(10, 4))
        frm_t = tk.Frame(win, bg="#131926")
        frm_t.pack(fill="both", expand=True, padx=14, pady=4)
        sb = tk.Scrollbar(frm_t, orient="vertical")
        txt_p = tk.Text(frm_t, bg="#0d121c", fg="#e2e8f0", insertbackground="white", font=("Consolas", 9), height=12, wrap="word", relief="flat", padx=8, pady=6, yscrollcommand=sb.set)
        sb.config(command=txt_p.yview)
        sb.pack(side="right", fill="y")
        txt_p.pack(side="left", fill="both", expand=True)
        txt_p.insert("1.0", cur_p)
        cnt_var = tk.StringVar(value="")
        def _upd_cnt(_e: Any = None) -> None:
            s = txt_p.get("1.0", "end-1c")
            cnt_var.set(f"Символов: {len(s)} / 4000 | Строк: {s.count(chr(10)) + 1}" if lang_state[0] == "ru" else f"Chars: {len(s)} / 4000 | Lines: {s.count(chr(10)) + 1}")
        txt_p.bind("<KeyRelease>", _upd_cnt)
        _bind_clipboard(txt_p, readonly=False)
        _upd_cnt()
        tk.Label(win, textvariable=cnt_var, fg="#94a3b8", bg="#131926", font=("Consolas", 8), anchor="w").pack(fill="x", padx=14, pady=2)
        def _paste_p() -> None:
            txt_p.delete("1.0", tk.END)
            txt_p.insert("1.0", root.clipboard_get()[:4000])
            _upd_cnt()
        def _copy_p() -> None:
            root.clipboard_clear()
            root.clipboard_append(txt_p.get("1.0", "end-1c"))
        def _apply_p() -> None:
            val = txt_p.get("1.0", "end-1c").strip()[:4000]
            if val:
                res = ctrl.update_prompt(val)
                _refresh()
                if res.get("ok"):
                    msg = f"Промпт принят нейросетью! Вердикт: {res.get('eval_verdict')} ({res.get('eval_reason')})" if lang_state[0] == "ru" else f"Prompt accepted! Verdict: {res.get('eval_verdict')} ({res.get('eval_reason')})"
                    exp_var.set(msg)
                    _push_notice(msg)
            if win.winfo_exists():
                win.destroy()
        row_b = tk.Frame(win, bg="#131926")
        row_b.pack(fill="x", padx=14, pady=(6, 12))
        tk.Button(row_b, text="Применить и проверить" if lang_state[0] == "ru" else "Apply & Verify", command=_apply_p, bg="#3182ce", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4).pack(side="left", padx=3)
        tk.Button(row_b, text="Вставить из буфера" if lang_state[0] == "ru" else "Paste Clipboard", command=_paste_p, bg="#2c7a7b", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4).pack(side="left", padx=3)
        tk.Button(row_b, text="Копировать" if lang_state[0] == "ru" else "Copy", command=_copy_p, bg="#2b6cb0", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4).pack(side="left", padx=3)
        tk.Button(row_b, text="Отмена" if lang_state[0] == "ru" else "Cancel", command=win.destroy, bg="#4a5568", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4).pack(side="left", padx=3)
        card_p: dict[str, Any] = {"title": "prompt", "win": win, "text_widget": txt_p, "btn_0": _apply_p, "btn_paste": _paste_p, "btn_copy": _copy_p, "count_var": cnt_var}
        active_dialogs["prompt"] = card_p
        opened_cards.append(card_p)
        return card_p

    def _on_driver() -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        prev_d = active_dialogs.get("driver_audit")
        if prev_d is not None and prev_d["win"].winfo_exists():
            prev_d["win"].lift()
            prev_d["win"].focus_force()
            return prev_d

        win = tk.Toplevel(root)
        win.title("Driver Audit (SHA-256)" if is_en else "Аудит драйвера (SHA-256)")
        win.geometry("840x450+80+80")
        win.configure(bg="#131926")
        win.transient(root)

        st_var = tk.StringVar(value="")
        tk.Label(win, text="Audited drivers (click a row to select or enter file path):" if is_en else "Реестр драйверов (выделите строку кликом или введите путь к файлу):", fg="#4fd1c5", bg="#131926", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x", padx=14, pady=(10, 2))
        leg_f = tk.Frame(win, bg="#131926")
        leg_f.pack(fill="x", padx=14, pady=(0, 4))
        tk.Label(leg_f, text=" TRUSTED (verified)   " if is_en else " TRUSTED (доверенный)   ", fg="#81e6d9", bg="#131926", font=("Consolas", 8, "bold")).pack(side="left")
        tk.Label(leg_f, text=" SUSPICIOUS (unverified)   " if is_en else " SUSPICIOUS (подозрительный)   ", fg="#fbd38d", bg="#131926", font=("Consolas", 8, "bold")).pack(side="left")
        tk.Label(leg_f, text=" BLOCKED (recommend remove)" if is_en else " BLOCKED (опасен / убрать)", fg="#fc8181", bg="#131926", font=("Consolas", 8, "bold")).pack(side="left")

        frm_l = tk.Frame(win, bg="#131926")
        frm_l.pack(fill="both", expand=True, padx=14, pady=4)
        sb = tk.Scrollbar(frm_l, orient="vertical")
        lb = tk.Listbox(frm_l, bg="#0d121c", fg="#e2e8f0", selectbackground="#2b6cb0", selectforeground="white", font=("Consolas", 8), height=11, border=0, highlightthickness=1, yscrollcommand=sb.set)
        sb.config(command=lb.yview)
        sb.pack(side="right", fill="y")
        lb.pack(side="left", fill="both", expand=True)

        entry_var = tk.StringVar(win, value="")
        drv_names_ref: list[str] = []

        def _reload_list(preloaded: list[dict[str, Any]] | None = None) -> None:
            cur_sel_name = entry_var.get().strip()
            lb.selection_clear(0, tk.END)
            lb.delete(0, tk.END)
            drv_names_ref.clear()
            drvs = preloaded if preloaded is not None else ctrl.send({"cmd": "get_drivers"}).get("drivers", [])
            for idx_d, d in enumerate(drvs):
                d_name = str(d.get("driver", ""))
                d_stat = str(d.get("status", "TRUSTED"))
                drv_names_ref.append(d_name)
                full_sha = str(d.get("sha256", ""))
                lb.insert(tk.END, f"[{d_stat}] {d_name} | SHA-256: {full_sha}")
                col_d = "#81e6d9" if d_stat == "TRUSTED" else ("#fc8181" if d_stat == "BLOCKED" else "#fbd38d")
                lb.itemconfig(idx_d, fg=col_d)
                if cur_sel_name and d_name == cur_sel_name:
                    lb.selection_set(idx_d)
                    lb.see(idx_d)
            st_var.set(f"Total audited drivers: {len(drvs)}" if is_en else f"Всего проверено драйверов: {len(drvs)}")

        def _on_select(_e: Any = None) -> None:
            sel = lb.curselection()
            if sel and sel[0] < len(drv_names_ref):
                entry_var.set(drv_names_ref[sel[0]])

        lb.bind("<<ListboxSelect>>", _on_select)
        tk.Label(win, textvariable=st_var, fg="#94a3b8", bg="#131926", font=("Consolas", 8), anchor="w").pack(fill="x", padx=14, pady=2)
        tk.Entry(win, textvariable=entry_var, bg="#1e293b", fg="#ffffff", insertbackground="white", font=("Consolas", 9)).pack(fill="x", padx=14, pady=4)

        def _drv(trust: bool) -> None:
            val = entry_var.get().strip()
            if not val:
                return
            res = ctrl.audit_driver(val, trust=trust)
            msg = (f"Driver {res['driver']} | SHA-256: {res['sha256'][:16]}... -> {'TRUSTED (WHITELIST)' if trust else 'BLOCKED (BLACKLIST)'}" if is_en else f"Драйвер {res['driver']} | SHA-256: {res['sha256'][:16]}... -> {'ДОВЕРЕННЫЙ (БЕЛЫЙ СПИСОК)' if trust else 'ЗАБЛОКИРОВАН (ЧЁРНЫЙ СПИСОК)'}") if res.get("ok") else str(res.get("error"))
            exp_var.set(msg)
            _push_notice(msg)
            _reload_list()
            _refresh()

        def _scan_os() -> None:
            res_s = ctrl.send({"cmd": "scan_drivers"})
            if res_s.get("ok"):
                drvs_now = list(res_s.get("drivers", []))
                msg = f"Scanned OS drivers: {len(drvs_now)} verified." if is_en else f"Сканирование драйверов ОС завершено: проверено {len(drvs_now)}."
                _push_notice(msg)
                _reload_list(drvs_now)

        btn_row = tk.Frame(win, bg="#131926")
        btn_row.pack(fill="x", padx=14, pady=(6, 12))
        tk.Button(btn_row, text="Add Whitelist" if is_en else "В белый список", command=lambda: _drv(True), bg="#2f855a", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4).pack(side="left", padx=3)
        tk.Button(btn_row, text="Add Blacklist" if is_en else "В чёрный список", command=lambda: _drv(False), bg="#9b2c2c", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4).pack(side="left", padx=3)
        def _copy_sha() -> None:
            sel = lb.curselection()
            if sel:
                root.clipboard_clear()
                root.clipboard_append(lb.get(sel[0]))
        tk.Button(btn_row, text="Scan OS Drivers" if is_en else "Сканировать драйверы ОС", command=_scan_os, bg="#2b6cb0", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4).pack(side="left", padx=3)
        tk.Button(btn_row, text="Copy SHA-256" if is_en else "Копировать SHA-256", command=_copy_sha, bg="#2c7a7b", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4).pack(side="left", padx=3)
        tk.Button(btn_row, text="Close" if is_en else "Закрыть", command=win.destroy, bg="#4a5568", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4).pack(side="right", padx=3)

        _reload_list()
        card_d: dict[str, Any] = {"title": "Driver Audit (SHA-256)" if is_en else "Аудит драйвера (SHA-256)", "win": win, "entry_var": entry_var, "listbox": lb, "btn_0": lambda: _drv(True), "btn_1": lambda: _drv(False), "btn_scan": _scan_os}
        active_dialogs["driver_audit"] = card_d
        opened_cards.append(card_d)
        return card_d

    def _on_limits() -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        snap = ctrl.fetch_snapshot(lang=lang_state[0])
        th = snap.get("thresholds", {"cpu_percent": 85.0, "ram_percent": 90.0, "process_ram_mb": 4096.0})
        def _save_lim(val: str) -> None:
            parts = [p.strip() for p in val.replace(";", ",").split(",") if p.strip()]
            if len(parts) == 3:
                res = ctrl.set_thresholds(float(parts[0]), float(parts[1]), float(parts[2]))
                if res.get("ok"):
                    _push_notice(f"Limits updated: CPU {res['cpu_percent']}% | RAM {res['ram_percent']}% | Process {res['process_ram_mb']} MB" if is_en else f"Лимиты обновлены: CPU {res['cpu_percent']}% | RAM {res['ram_percent']}% | Процесс {res['process_ram_mb']} МБ")
                    _refresh()
        body = (f"Current protection thresholds:\n System CPU load: {th.get('cpu_percent')}%\n System RAM usage: {th.get('ram_percent')}%\n Per-process RAM limit: {th.get('process_ram_mb')} MB\n\nEnter 3 comma-separated numbers (CPU%, RAM%, Process_MB):" if is_en else f"Текущие пороги срабатывания защиты:\n Нагрузка CPU системы: {th.get('cpu_percent')}%\n Заполнение RAM системы: {th.get('ram_percent')}%\n Лимит RAM на один процесс: {th.get('process_ram_mb')} МБ\n\nВведите 3 числа через запятую (CPU%, RAM%, Лимит_процесса_МБ):")
        return _popup_card("CPU & RAM Thresholds" if is_en else "Регулировка лимитов CPU и RAM", body, [("Apply Limits" if is_en else "Применить лимиты", "#2b6cb0", _save_lim), ("Cancel" if is_en else "Отмена", "#4a5568", None)], entry_default=f"{th.get('cpu_percent')}, {th.get('ram_percent')}, {th.get('process_ram_mb')}")

    def _on_lists() -> dict[str, Any]:
        existing = active_dialogs.get("lists")
        if existing is not None:
            w_ex = existing.get("win")
            if w_ex is not None and w_ex.winfo_exists():
                w_ex.deiconify()
                w_ex.lift()
                w_ex.focus_force()
                return existing
        is_en = lang_state[0] == "en"
        title = "Whitelist & Blacklist" if is_en else "Белый и Чёрный списки"
        win = tk.Toplevel(root)
        win.title(title)
        win.geometry("700x460+100+100")
        win.configure(bg="#0f172a")
        win.transient(root)

        hdr_t = (
            "Click any item below to select for removal, or add from running OS processes:"
            if is_en else "Нажмите мышкой на процесс в списке для удаления, или добавьте из процессов ОС:"
        )
        tk.Label(win, text=hdr_t, fg="#38bdf8", bg="#0f172a", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x", padx=14, pady=(10, 4))

        frm_l = tk.Frame(win, bg="#0f172a")
        frm_l.pack(fill="both", expand=True, padx=14, pady=4)
        sb = tk.Scrollbar(frm_l, orient="vertical")
        lb = tk.Listbox(frm_l, bg="#070b14", fg="#e2e8f0", selectbackground="#2563eb", selectforeground="white", font=("Consolas", 8), height=12, border=0, highlightthickness=1, yscrollcommand=sb.set)
        sb.config(command=lb.yview)
        sb.pack(side="right", fill="y")
        lb.pack(side="left", fill="both", expand=True)

        entry_var = tk.StringVar(win, value="")
        row_names: list[str] = []

        def _reload_lists() -> None:
            lb.delete(0, tk.END)
            row_names.clear()
            raw = ctrl.send({"cmd": "status"})
            live_pids: dict[str, list[str]] = {}
            for pr in raw.get("processes", []):
                nm = str(pr.get("name", "")).lower()
                live_pids.setdefault(nm, []).append(str(pr.get("pid")))
            resp_lp = ctrl.send({"cmd": "list_running_processes", "limit": 200})
            for pr in resp_lp.get("processes", []):
                nm = str(pr.get("name", "")).lower()
                pid_s = str(pr.get("pid", ""))
                if nm and pid_s and pid_s not in live_pids.get(nm, []):
                    live_pids.setdefault(nm, []).append(pid_s)
            not_run = "not running" if is_en else "не запущен"
            for n in list(raw.get("whitelist", [])):
                pids = live_pids.get(n.lower(), [])
                p_txt = f"PID: {', '.join(pids[:6])}" if pids else not_run
                row_names.append(n)
                lb.insert(tk.END, f"[WHITELIST] {n:<28} [{p_txt}]")
                lb.itemconfig(len(row_names) - 1, fg="#6ee7b7")
            for n in list(raw.get("blacklist", [])):
                pids = live_pids.get(n.lower(), [])
                p_txt = f"PID: {', '.join(pids[:6])}" if pids else not_run
                row_names.append(n)
                lb.insert(tk.END, f"[BLACKLIST] {n:<28} [{p_txt}]")
                lb.itemconfig(len(row_names) - 1, fg="#fca5a5")

        def _on_sel(_e: Any = None) -> None:
            sel = lb.curselection()
            if sel and sel[0] < len(row_names):
                entry_var.set(row_names[sel[0]])

        lb.bind("<<ListboxSelect>>", _on_sel)
        ent = tk.Entry(win, textvariable=entry_var, bg="#1e293b", fg="#ffffff", insertbackground="white", font=("Consolas", 9))
        ent.pack(fill="x", padx=14, pady=6)
        _bind_clipboard(ent, readonly=False)

        def _rm_wl() -> None:
            v = entry_var.get().strip()
            if v:
                ctrl.remove_whitelist(v)
                _push_notice(f"Removed from WHITELIST: {v}" if is_en else f"Удалено из БЕЛОГО списка: {v}")
                _refresh()
            if win.winfo_exists():
                win.destroy()

        def _rm_bl() -> None:
            v = entry_var.get().strip()
            if v:
                ctrl.remove_blacklist(v)
                _push_notice(f"Removed from BLACKLIST: {v}" if is_en else f"Удалено из ЧЁРНОГО списка: {v}")
                _refresh()
            if win.winfo_exists():
                win.destroy()

        btn_r = tk.Frame(win, bg="#0f172a")
        btn_r.pack(fill="x", padx=14, pady=(4, 12))
        tk.Button(btn_r, text="Remove Whitelist" if is_en else "Убрать из белого", command=_rm_wl, bg="#059669", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=12, pady=4, cursor="hand2").pack(side="left", padx=3)
        tk.Button(btn_r, text="Remove Blacklist" if is_en else "Убрать из чёрного", command=_rm_bl, bg="#dc2626", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=12, pady=4, cursor="hand2").pack(side="left", padx=3)
        tk.Button(btn_r, text="Close" if is_en else "Закрыть", command=win.destroy, bg="#475569", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4, cursor="hand2").pack(side="right", padx=2)

        _reload_lists()
        card: dict[str, Any] = {"title": title, "win": win, "entry_var": entry_var, "listbox": lb, "btn_0": _rm_wl, "btn_1": _rm_bl, "btn_2": win.destroy}
        active_dialogs["lists"] = card
        opened_cards.append(card)
        return card

    def _on_network() -> dict[str, Any]:
        existing_n = active_dialogs.get("network")
        if existing_n is not None:
            w_net = existing_n.get("win")
            if w_net is not None and w_net.winfo_exists():
                w_net.deiconify()
                w_net.lift()
                w_net.focus_force()
                if callable(existing_n.get("reload")):
                    existing_n["reload"]()
                return existing_n
        is_en = lang_state[0] == "en"
        title = "Network Perimeter & DDoS" if is_en else "Сетевой периметр и анти-DDoS"
        win = tk.Toplevel(root)
        win.title(title)
        win.geometry("760x480+90+90")
        win.configure(bg="#0f172a")
        win.transient(root)

        hdr_n = (
            "Active TCP connections & blocked IPs (click row to select IP, or type IP/host):"
            if is_en else "Активные TCP-соединения и заблокированные IP (нажмите мышкой на строку или введите IP):"
        )
        tk.Label(win, text=hdr_n, fg="#38bdf8", bg="#0f172a", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x", padx=14, pady=(10, 4))

        frm_n = tk.Frame(win, bg="#0f172a")
        frm_n.pack(fill="both", expand=True, padx=14, pady=4)
        sb = tk.Scrollbar(frm_n, orient="vertical")
        lb = tk.Listbox(frm_n, bg="#070b14", fg="#e2e8f0", selectbackground="#2563eb", selectforeground="white", font=("Consolas", 8), height=13, border=0, highlightthickness=1, yscrollcommand=sb.set)
        sb.config(command=lb.yview)
        sb.pack(side="right", fill="y")
        lb.pack(side="left", fill="both", expand=True)

        entry_var = tk.StringVar(win, value="")
        row_ips: list[str] = []

        def _reload_net() -> None:
            y_pos = lb.yview()[0] if lb.size() > 0 else 0.0
            resp = ctrl.send({"cmd": "list_network_connections", "limit": 250})
            if not resp.get("ok"):
                return
            lb.delete(0, tk.END)
            row_ips.clear()
            blocked_set = set(resp.get("blocked_hosts", []))
            auto_set = set(resp.get("auto_blocked_ips", []))
            reasons_map = resp.get("blocked_host_reasons", {}) if isinstance(resp.get("blocked_host_reasons"), dict) else {}
            for bip in sorted(blocked_set):
                tag = "AUTO-DDoS BLOCKED" if bip in auto_set else "BLOCKED"
                why = str(reasons_map.get(bip, "")).strip()
                if why == "MANUAL BLOCK":
                    why_loc = "MANUAL BLOCK" if is_en else "РУЧНАЯ БЛОКИРОВКА"
                elif why.startswith("AUTO-DDOS"):
                    why_loc = why if is_en else why.replace("AUTO-DDOS", "АВТО-DDoS", 1)
                else:
                    why_loc = why
                why_txt = f" | {why_loc}" if why_loc else ""
                row_ips.append(bip)
                lb.insert(tk.END, f"[{tag}] {bip}{why_txt}")
                lb.itemconfig(len(row_ips) - 1, fg="#fca5a5")
            for c in resp.get("connections", []):
                rip = str(c.get("remote_ip", ""))
                st = str(c.get("state", ""))
                if st == "LISTEN" and (not rip or rip in ("::", ".".join(["0"] * 4))):
                    continue
                proto = str(c.get("protocol", "tcp"))
                lip = str(c.get("local_ip", ""))
                lport = int(c.get("local_port", 0))
                rport = int(c.get("remote_port", 0))
                pid_i = int(c.get("pid", 0))
                def _lookup_pid_name(pid: int) -> str:
                    if pid <= 0:
                        return "System"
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
                    return name

                pname = str(c.get("process_name") or _lookup_pid_name(int(c.get("pid", 0) or 0)))
                blk_mark = " [BLOCKED]" if rip in blocked_set else ""
                row_ips.append(rip)
                lb.insert(tk.END, f"[{st:<11}] {proto} {lip}:{lport} -> {rip}:{rport} | PID {pid_i} ({pname}){blk_mark}")
                if rip in blocked_set or st == "SYN_RECV":
                    lb.itemconfig(len(row_ips) - 1, fg="#fcd34d")
            if y_pos > 0.0 and lb.size() > 0:
                lb.yview_moveto(y_pos)

        def _on_sel(_e: Any = None) -> None:
            sel = lb.curselection()
            if sel and sel[0] < len(row_ips):
                entry_var.set(row_ips[sel[0]])

        lb.bind("<<ListboxSelect>>", _on_sel)
        ent = tk.Entry(win, textvariable=entry_var, bg="#1e293b", fg="#ffffff", insertbackground="white", font=("Consolas", 9))
        ent.pack(fill="x", padx=14, pady=6)
        _bind_clipboard(ent, readonly=False)

        def _blk_ip() -> None:
            v = entry_var.get().strip()
            if v:
                r = ctrl.send({"cmd": "block_host", "host": v})
                if r.get("ok"):
                    _push_notice(f"Blocked IP/host: {v}" if is_en else f"Заблокирован IP/хост: {v}")
                    _reload_net()
                    _refresh()

        def _unblk_ip() -> None:
            v = entry_var.get().strip()
            if v:
                r = ctrl.send({"cmd": "unblock_host", "host": v})
                if r.get("ok"):
                    _push_notice(f"Unblocked IP/host: {v}" if is_en else f"Разблокирован IP/хост: {v}")
                    entry_var.set("")
                    _reload_net()
                    _refresh()

        btn_r = tk.Frame(win, bg="#0f172a")
        btn_r.pack(fill="x", padx=14, pady=(4, 12))
        tk.Button(btn_r, text="Block IP" if is_en else "Заблокировать IP", command=_blk_ip, bg="#dc2626", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4, cursor="hand2").pack(side="left", padx=2)
        tk.Button(btn_r, text="Unblock IP" if is_en else "Разблокировать IP", command=_unblk_ip, bg="#059669", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4, cursor="hand2").pack(side="left", padx=2)
        tk.Button(btn_r, text="Refresh" if is_en else "Обновить", command=_reload_net, bg="#0284c7", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4, cursor="hand2").pack(side="left", padx=2)
        tk.Button(btn_r, text="Close" if is_en else "Закрыть", command=win.destroy, bg="#475569", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4, cursor="hand2").pack(side="right", padx=2)

        win.after(15, _reload_net)
        card: dict[str, Any] = {"title": title, "win": win, "entry_var": entry_var, "listbox": lb, "reload": _reload_net, "btn_0": _blk_ip, "btn_1": _unblk_ip}
        active_dialogs["network"] = card
        opened_cards.append(card)
        return card

    def _on_clear() -> None:
        ctrl.clear_history()
        notices_mem.clear()
        _set_lines(notice_box, [])
        _save_notices()
        _refresh()

    def _on_help() -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        _push_notice("Opened AL3X38 Intent Guard operator help." if is_en else "Открыта справка оператора AL3X38 Intent Guard.")
        p1 = "Strict local isolation mode. Allow only read-only document viewing and offline calculations. Block external uploads, clipboard exfiltration, registry edits, and access to SSH keys or browser profiles."
        p2 = "Authorized local software development inside project workspace. Allow Python, pytest, C++ compilation, and local git. Block edits to System32, kernel drivers, startup registry, and unauthorized outbound connections."
        p3 = "High-performance local multimedia and gaming mode. Prioritize foreground rendering and playback. Throttle heavy background indexers and telemetry collectors while keeping core OS kernel services intact."
        def _cp_tpl(s: str) -> None:
            root.clipboard_clear()
            root.clipboard_append(s)
            _push_notice("Prompt template copied to clipboard." if is_en else "Шаблон промпта скопирован в буфер обмена.")
        btns_h = [
            ("Copy: Isolation" if is_en else "Копия: Карантин", "#2c7a7b", lambda _v: _cp_tpl(p1)),
            ("Copy: Dev" if is_en else "Копия: Разработка", "#2f855a", lambda _v: _cp_tpl(p2)),
            ("Copy: Gaming" if is_en else "Копия: Игры/Медиа", "#3182ce", lambda _v: _cp_tpl(p3)),
            ("Close" if is_en else "Закрыть", "#4a5568", None),
        ]
        return _popup_card("Help - AL3X38 Intent Guard" if is_en else "Справка - AL3X38 Intent Guard", HELP_TEXT_EN if is_en else HELP_TEXT_RU, btns_h, key="help_dialog")

    def _on_policy() -> None:
        pfile = str(sdir / "policy.toml")
        _push_notice(f"Opened config file: {pfile}" if lang_state[0] == "en" else f"Открыт файл конфигурации: {pfile}")
        os.startfile(pfile) if platform.system().lower() == "windows" else subprocess.Popen(["xdg-open", pfile])  # type: ignore[attr-defined]

    def _on_stop() -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        return _popup_card("Stop Coprocessor" if is_en else "Остановка сопроцессора", "Stop background AL3X38 Intent Guard daemon?" if is_en else "Остановить фоновый демон AL3X38 Intent Guard?", [("Stop Daemon" if is_en else "Остановить демон", "#742a2a", lambda _v: (ctrl.stop_daemon(), _push_notice("Daemon stopped." if is_en else "Демон остановлен."), _refresh())), ("Cancel" if is_en else "Отмена", "#4a5568", None)])

    bot_bar = tk.Frame(root, bg="#0f172a", highlightthickness=1, highlightbackground="#1e293b")
    bot_bar.pack(side="bottom", fill="x", padx=12, pady=(4, 10))
    for _c in range(6):
        bot_bar.columnconfigure(_c, weight=1, uniform="hud_btn")

    ui_btns: dict[str, tk.Button] = {}
    row1_btns: list[tuple[str, Any, str]] = [
        ("b_mode", lambda: (ctrl.toggle_mode(), _push_notice("Режим защиты переключён." if lang_state[0] == "ru" else "Protection mode toggled."), _refresh()), "#1e3a8a"),
        ("b_kill", _on_kill, "#7f1d1d"),
        ("b_procs", lambda: _open_process_picker("both"), "#1e293b"),
        ("b_lists", _on_lists, "#1e293b"),
        ("b_network", _on_network, "#1e293b"),
        ("b_limits", _on_limits, "#1e293b"),
    ]
    row2_btns: list[tuple[str, Any, str]] = [
        ("b_prompt", _on_prompt, "#1e293b"),
        ("b_driver", _on_driver, "#1e293b"),
        ("b_rollback", lambda: (ctrl.rollback(), _push_notice("Выполнен откат последней транзакции." if lang_state[0] == "ru" else "Last transaction rolled back."), _refresh()), "#1e293b"),
        ("b_clear", _on_clear, "#1e293b"),
        ("b_policy", _on_policy, "#1e293b"),
        ("b_help", _on_help, "#1e293b"),
    ]
    for _col, (k_id, fn, col) in enumerate(row1_btns):
        b = tk.Button(bot_bar, text=_tr(k_id), command=fn, bg=col, fg="#f8fafc", activebackground="#334155", activeforeground="white", font=("Segoe UI", 8, "bold"), relief="flat", highlightbackground="#334155", highlightthickness=1, pady=5, cursor="hand2")
        b.grid(row=0, column=_col, sticky="ew", padx=2, pady=(6, 2))
        ui_btns[k_id] = b
    for _col, (k_id, fn, col) in enumerate(row2_btns):
        b = tk.Button(bot_bar, text=_tr(k_id), command=fn, bg=col, fg="#f8fafc", activebackground="#334155", activeforeground="white", font=("Segoe UI", 8, "bold"), relief="flat", highlightbackground="#334155", highlightthickness=1, pady=5, cursor="hand2")
        b.grid(row=1, column=_col, sticky="ew", padx=2, pady=(2, 6))
        ui_btns[k_id] = b

    def _switch_lang() -> str:
        lang_state[0] = "en" if lang_state[0] == "ru" else "ru"
        lang_file.write_text(lang_state[0], encoding="utf-8")
        root.title(_tr("title"))
        prm_card.configure(text=_tr("prm_frame"))
        left_col.configure(text=_tr("proc_frame"))
        not_card.configure(text=_tr("not_frame"))
        tx_card.configure(text=_tr("tx_frame"))
        copy_prm_btn.configure(text=_tr("copy_prm"))
        audit_open_btn.configure(text="Audit Logs ↗" if lang_state[0] == "en" else "4-канальный аудит ↗")
        _adlg = active_dialogs.get("audit_logs")
        if _adlg is not None and _adlg["win"].winfo_exists() and callable(_adlg.get("retranslate")):
            _adlg["retranslate"]()
        for _k, _btn in ui_btns.items():
            _btn.configure(text=_tr(_k))
        _refresh()
        return lang_state[0]

    lang_btn.configure(command=_switch_lang)

    # 3. Двухколоночная рабочая зона со скроллбарами
    mid_pane = tk.Frame(root, bg="#0b0f17")
    mid_pane.pack(fill="both", expand=True, padx=12, pady=4)
    left_col = tk.LabelFrame(mid_pane, text=_tr("proc_frame"), fg="#fbd38d", bg="#111722", font=("Segoe UI", 8, "bold"), bd=1, relief="groove")
    left_col.pack(side="left", fill="both", expand=True, padx=(0, 6))
    right_col = tk.Frame(mid_pane, bg="#0b0f17")
    right_col.pack(side="right", fill="both", expand=True, padx=(6, 0))

    not_card = tk.LabelFrame(right_col, text=_tr("not_frame"), fg="#81e6d9", bg="#111722", font=("Segoe UI", 8, "bold"), bd=1, relief="groove")
    not_card.pack(fill="both", expand=True, pady=(0, 4))
    def _on_audit() -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        title = "4-Channel Audit Logs (HMAC-BLAKE2b)" if is_en else "4-канальный аудит (HMAC-BLAKE2b)"
        prev = active_dialogs.get("audit_logs")
        if prev is not None and prev["win"].winfo_exists():
            prev["win"].lift()
            prev["win"].focus_force()
            return prev
        win = tk.Toplevel(root)
        win.title(title)
        win.geometry("760x480+85+85")
        win.configure(bg="#0f172a")
        win.transient(root)

        cur_ch = [""]
        status_var = tk.StringVar(value="Channel: ALL | HMAC-BLAKE2b chain ready" if is_en else "Канал: ВСЕ | Цепочка HMAC-BLAKE2b готова")
        audit_status_lbl = tk.Label(win, textvariable=status_var, fg="#38bdf8", bg="#0f172a", font=("Segoe UI", 9, "bold"), anchor="w")
        audit_status_lbl.pack(fill="x", padx=14, pady=(10, 4))

        tab_row = tk.Frame(win, bg="#0f172a")
        tab_row.pack(fill="x", padx=14, pady=(0, 6))
        tab_btns: dict[str, tk.Button] = {}

        frm_t = tk.Frame(win, bg="#0f172a")
        frm_t.pack(fill="both", expand=True, padx=14, pady=4)
        sb_a = tk.Scrollbar(frm_t, orient="vertical")
        txt_a = tk.Text(frm_t, bg="#090d16", fg="#e2e8f0", font=("Consolas", 8), wrap="word", relief="flat", padx=8, pady=6, yscrollcommand=sb_a.set)
        sb_a.config(command=txt_a.yview)
        sb_a.pack(side="right", fill="y")
        txt_a.pack(side="left", fill="both", expand=True)
        _bind_clipboard(txt_a, readonly=True)

        last_sig: list[tuple[Any, ...]] = [()]
        poll_after_id: list[str | None] = [None]

        def _logs_stat_sig(ch_filter: str) -> tuple[Any, ...]:
            logs_d = sdir / "logs"
            if not logs_d.is_dir():
                return (ch_filter, "no_dir")
            items: list[tuple[str, int, int]] = []
            for fn in sorted(os.listdir(logs_d)):
                if not fn.endswith(".jsonl"):
                    continue
                try:
                    st = (logs_d / fn).lstat()
                    items.append((fn, int(getattr(st, "st_mtime_ns", 0)), int(st.st_size)))
                except OSError:
                    pass
            return (ch_filter, tuple(items))

        def _reload_audit(ch_sel: str | None = None, force: bool = True) -> bool:
            if not win.winfo_exists():
                return False
            if ch_sel is not None:
                cur_ch[0] = ch_sel
                force = True
            for k_c, b_c in tab_btns.items():
                b_c.configure(bg="#1e3a8a" if k_c == cur_ch[0] else "#1e293b")
            sig_now = _logs_stat_sig(cur_ch[0])
            if not force and sig_now == last_sig[0]:
                return False
            last_sig[0] = sig_now
            body = ctrl.get_audit_logs(channel=cur_ch[0], limit=500)
            if "No audit records found." in body:
                body = "No audit records in this channel yet (no incidents or errors detected)." if lang_state[0] == "en" else "В этом канале пока нет записей (нарушений и сбоев не зафиксировано)."
            txt_a.configure(state="normal")
            txt_a.delete("1.0", tk.END)
            txt_a.insert("1.0", body)
            txt_a.see(tk.END)
            txt_a.configure(state="disabled")
            return True

        def _poll_audit_tick() -> None:
            if not win.winfo_exists():
                return
            try:
                if win.state() != "iconic":
                    _reload_audit(force=False)
            except Exception:
                pass
            if win.winfo_exists():
                poll_after_id[0] = win.after(5000, _poll_audit_tick)

        def _close_audit_win() -> None:
            if poll_after_id[0] is not None:
                try:
                    win.after_cancel(poll_after_id[0])
                except Exception:
                    pass
                poll_after_id[0] = None
            active_dialogs.pop("audit_logs", None)
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", _close_audit_win)

        tab_specs = (
            ("", "All", "Все"),
            ("security", "Security", "Безопасность"),
            ("network", "Network", "Сеть"),
            ("system", "System", "Система"),
            ("errors", "Errors", "Ошибки"),
        )
        for ch_key, lbl_en, lbl_ru in tab_specs:
            ch_lbl = lbl_en if is_en else lbl_ru
            def _tab_cb(c: str = ch_key) -> None:
                _reload_audit(c)
            tb = tk.Button(tab_row, text=ch_lbl, command=_tab_cb, bg="#1e293b", fg="#f8fafc", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=3, cursor="hand2")
            tb.pack(side="left", padx=2)
            tab_btns[ch_key] = tb

        def _verify_chain_ui() -> None:
            ok_c, issues_c = ctrl.verify_audit_chain()
            if ok_c:
                msg_v = "✔ OK: HMAC-BLAKE2b chain verified (0 tampering)" if is_en else "✔ OK: Цепочка HMAC-BLAKE2b подтверждена (подмен нет)"
                status_var.set(msg_v)
                audit_status_lbl.configure(fg="#10b981")
            else:
                msg_v = f"✖ ALERT: Chain broken ({', '.join(issues_c[:2])})" if is_en else f"✖ ТРЕВОГА: Цепочка нарушена ({', '.join(issues_c[:2])})"
                status_var.set(msg_v)
                audit_status_lbl.configure(fg="#ef4444")
            _push_notice(msg_v)

        def _export_log_file() -> None:
            out_log = sdir / "audit_export.log"
            out_log.write_text(ctrl.get_audit_logs(channel=cur_ch[0], limit=2000), encoding="utf-8")
            status_var.set(f"Saved: {out_log}" if is_en else f"Сохранено: {out_log}")
            _push_notice(f"Audit log exported: {out_log}" if is_en else f"Журнал аудита сохранён: {out_log}")

        btn_b = tk.Frame(win, bg="#0f172a")
        btn_b.pack(fill="x", padx=14, pady=(6, 12))
        btn_ver = tk.Button(btn_b, text="Verify HMAC" if is_en else "Проверить HMAC", command=_verify_chain_ui, bg="#1e3a8a", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4, cursor="hand2")
        btn_ver.pack(side="left", padx=2)
        btn_exp = tk.Button(btn_b, text="Export .log" if is_en else "Сохранить .log", command=_export_log_file, bg="#1e293b", fg="#e2e8f0", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4, cursor="hand2")
        btn_exp.pack(side="left", padx=2)
        def _force_reload_audit() -> None:
            _reload_audit(force=True)

        btn_ref = tk.Button(btn_b, text="Refresh" if is_en else "Обновить", command=_force_reload_audit, bg="#1e293b", fg="#e2e8f0", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4, cursor="hand2")
        btn_ref.pack(side="left", padx=2)
        btn_cls = tk.Button(btn_b, text="Close" if is_en else "Закрыть", command=_close_audit_win, bg="#334155", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4, cursor="hand2")
        btn_cls.pack(side="right", padx=2)

        _reload_audit("")
        def _retranslate_audit() -> None:
            en_now = lang_state[0] == "en"
            win.title("4-Channel Audit Logs (HMAC-BLAKE2b)" if en_now else "4-канальный аудит (HMAC-BLAKE2b)")
            for c_k, l_en, l_ru in tab_specs:
                if c_k in tab_btns:
                    tab_btns[c_k].configure(text=l_en if en_now else l_ru)
            btn_ver.configure(text="Verify HMAC" if en_now else "Проверить HMAC")
            btn_exp.configure(text="Export .log" if en_now else "Сохранить .log")
            btn_ref.configure(text="Refresh" if en_now else "Обновить")
            btn_cls.configure(text="Close" if en_now else "Закрыть")
            _reload_audit()

        poll_after_id[0] = win.after(5000, _poll_audit_tick)
        card: dict[str, Any] = {"title": title, "win": win, "reload": _reload_audit, "verify": _verify_chain_ui, "export": _export_log_file, "retranslate": _retranslate_audit, "close": _close_audit_win, "poll_tick": _poll_audit_tick}
        active_dialogs["audit_logs"] = card
        opened_cards.append(card)
        return card

    tx_card = tk.LabelFrame(right_col, text=_tr("tx_frame"), fg="#cbd5e0", bg="#111722", font=("Segoe UI", 8, "bold"), bd=1, relief="groove")
    tx_card.pack(fill="both", expand=True, pady=(4, 0))
    tx_hdr_bar = tk.Frame(tx_card, bg="#111722")
    tx_hdr_bar.pack(fill="x", padx=6, pady=(2, 0))
    audit_open_btn = tk.Button(tx_hdr_bar, text="Audit Logs ↗" if lang_state[0] == "en" else "4-канальный аудит ↗", command=_on_audit, bg="#1e293b", fg="#38bdf8", font=("Segoe UI", 7, "bold"), relief="flat", padx=8, pady=1, cursor="hand2")
    audit_open_btn.pack(side="right")

    def _make_txt(parent: Any, fg_c: str, bg_c: str, h_r: int) -> tk.Text:
        sb = tk.Scrollbar(parent, orient="vertical")
        tx = tk.Text(parent, bg=bg_c, fg=fg_c, font=("Consolas", 8), height=h_r, wrap="word", relief="flat", padx=6, pady=4, yscrollcommand=sb.set)
        tx.configure(state="disabled")
        sb.config(command=tx.yview)
        sb.pack(side="right", fill="y", padx=(0, 2), pady=4)
        tx.pack(side="left", fill="both", expand=True, padx=(4, 0), pady=4)
        return tx

    _tick_counter = [0]

    def _trim_widget_memory() -> None:
        import gc as _gc
        _gc.collect()
        if os.name == "nt":
            try:
                import ctypes as _ct
                _ct.windll.kernel32.SetProcessWorkingSetSize(_ct.windll.kernel32.GetCurrentProcess(), -1, -1)
            except Exception:
                pass

    def _set_lines(tx: tk.Text, lines: list[str]) -> None:
        body = "\n".join(lines)
        if getattr(tx, "_last_body", None) == body:
            return
        tx._last_body = body  # type: ignore[attr-defined]
        tx.configure(state="normal")
        tx.delete("1.0", tk.END)
        tx.insert("1.0", body)
        tx.configure(state="disabled")

    sb_p = tk.Scrollbar(left_col, orient="vertical")
    proc_box = tk.Text(left_col, undo=False, maxundo=0, bg="#151c28", fg="#fbd38d", font=("Consolas", 8), height=11, wrap="word", relief="flat", padx=6, pady=4, cursor="hand2", yscrollcommand=sb_p.set)
    proc_box.configure(state="disabled")
    proc_box.tag_configure("sel_line", background="#2b6cb0", foreground="white")
    selected_proc_line: list[str] = [""]

    def _on_proc_click(event: Any) -> None:
        idx = proc_box.index(f"@{event.x},{event.y}")
        line_no = idx.split(".")[0]
        proc_box.tag_remove("sel_line", "1.0", tk.END)
        proc_box.tag_add("sel_line", f"{line_no}.0", f"{line_no}.end")
        selected_proc_line[0] = proc_box.get(f"{line_no}.0", f"{line_no}.end").strip()

    proc_box.bind("<Button-1>", _on_proc_click)
    sb_p.config(command=proc_box.yview)
    sb_p.pack(side="right", fill="y", padx=(0, 2), pady=4)
    proc_box.pack(side="left", fill="both", expand=True, padx=(6, 0), pady=4)
    notice_box = _make_txt(not_card, "#81e6d9", "#151c28", 6)
    tx_box = _make_txt(tx_card, "#cbd5e0", "#151c28", 4)

    opened_cards: list[dict[str, Any]] = []
    active_dialogs: dict[str, dict[str, Any]] = {}
    last_alert_sig: list[str] = [""]
    notice_file = sdir / "notices_history.json"
    notices_mem: list[str] = []

    def _save_notices() -> None:
        notice_file.write_text(json.dumps(notices_mem[:60], ensure_ascii=False), encoding="utf-8")

    def _push_notice(msg: str) -> bool:
        notices_mem.insert(0, f"• {msg}")
        del notices_mem[60:]
        _set_lines(notice_box, notices_mem)
        _save_notices()
        return True

    if notice_file.is_file():
        notices_mem.extend([str(x) for x in json.loads(notice_file.read_text(encoding="utf-8"))[:60]])
        _set_lines(notice_box, notices_mem)


    _push_notice("Панель AL3X38 Intent Guard готова. Нажмите Справка (?) для руководства.")
    _refresh()
    if callable(test_hook):
        root.after(120, lambda: test_hook({"kill": _on_kill, "wl": _on_wl, "bl": _on_bl, "prompt": _on_prompt, "driver": _on_driver, "lists": _on_lists, "network": _on_network, "limits": _on_limits, "clear": _on_clear, "help": _on_help, "lang": _switch_lang, "ui_btns": ui_btns, "policy": _on_policy, "stop": _on_stop, "audit": _on_audit, "daemon_btn": daemon_btn, "cards": opened_cards}))
    root.bind("<Configure>", lambda e: (prm_lbl.configure(wraplength=max(360, root.winfo_width() - 190)), exp_lbl.configure(wraplength=max(420, root.winfo_width() - 56)), met_lbl.configure(wraplength=max(260, root.winfo_width() - 280))) if e.widget is root else None)
    if auto_close_ms is not None:
        root.after(int(auto_close_ms), root.destroy)
    root.mainloop()
    for _v in (hdr_var, badge_var, met_var, prm_var, exp_var):
        _v._tk = None  # type: ignore[attr-defined]

def main_hud() -> int:
    from .__main__ import default_state_dir
    launch_widget(default_state_dir())
    return 0
