"""Desktop HUD Widget (tkinter, zero dependencies) with Russian operator explanations and interactive cards."""
from __future__ import annotations

import asyncio
import hashlib
import os
import platform
import subprocess
from pathlib import Path
from typing import Any

from . import __version__
from .ipc_bus import send_ipc_command
from .policy_engine import PolicyWatcher

HELP_TEXT_RU = (
    "AL3X38 INTENT GUARD — АВТОНОМНЫЙ СОПРОЦЕССОР БЕЗОПАСНОСТИ ОС\n\n"
    "1. ВЕКТОР ЗАДАЧИ (ПРОМПТ):\n"
    "   Задаёт смысловую границу разрешённых действий в ОС (до 4000 символов).\n"
    "   Локальная модель (all-MiniLM-L6-v2) точнее всего работает с английскими\n"
    "   промптами; при подключении облачной/мультиязычной модели  на любом языке.\n\n"
    "2. РЕЖИМЫ РАБОТЫ:\n"
    "    • НАБЛЮДЕНИЕ (OBSERVE) — аудит нагрузки, драйверов и процессов с уведомлениями.\n"
    "    • АКТИВНАЯ ЗАЩИТА (ENFORCE) — сдерживание процессов через планировщик ядра ОС\n"
    "     (Job Objects / cgroups v2), блокировка чёрного списка и запрещённых портов.\n\n"
    "3. ДРАЙВЕРЫ (SHA-256), СПИСКИ И ЛИМИТЫ:\n"
    "    • Драйвер SHA-256 — проверка (.sys / .ko) по SHA-256 и занесение в списки.\n"
    "    • Списки (Б/Ч) и Лимиты CPU/RAM — просмотр/удаление и пороги нагрузки.\n\n"
    "4. ГОТОВЫЕ ШАБЛОНЫ ПРОМПТОВ (скопируйте в Задать промпт):\n"
    "   [Строгий карантин / защита ключей и браузера]:\n"
    "   Strict local isolation mode. Allow only read-only document viewing and offline calculations. Block external uploads, clipboard exfiltration, registry edits, and access to SSH keys or browser profiles.\n\n"
    "   [Безопасная разработка / Python & C++]:\n"
    "   Authorized local software development inside project workspace. Allow Python, pytest, C++ compilation, and local git. Block edits to System32, kernel drivers, startup registry, and unauthorized outbound connections.\n\n"
    "   [Игровой / мультимедиа режим без фонового мусора]:\n"
    "   High-performance local multimedia and gaming mode. Prioritize foreground rendering and playback. Throttle heavy background indexers and telemetry collectors while keeping core OS kernel services intact."
)

HELP_TEXT_EN = (
    "AL3X38 INTENT GUARD — AUTONOMOUS OS SECURITY COPROCESSOR\n\n"
    "1. TASK VECTOR (SYSTEM PROMPT):\n"
    "   Defines the semantic boundary of allowed OS actions (up to 4000 chars).\n"
    "   Local MiniLM works best with English prompts; cloud or multilingual\n"
    "   embedders support Russian and English prompts equally.\n\n"
    "2. OPERATION MODES:\n"
    "    • OBSERVE — audits CPU/RAM load, kernel drivers and processes with alerts.\n"
    "    • ENFORCE — contains anomalous processes via OS kernel scheduler\n"
    "     (Job Objects / cgroups v2), enforces blacklists and port blocks.\n\n"
    "3. DRIVERS (SHA-256), LISTS & THRESHOLDS:\n"
    "    • Driver SHA-256 — hashes (.sys / .ko) files and updates whitelist/blacklist.\n"
    "    • Lists (W/B) & CPU/RAM Limits — inspect/remove entries and tune thresholds.\n\n"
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
        "title": "AL3X38 Intent Guard — Автономный сопроцессор безопасности ОС",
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
        "b_lists": "Списки (Б/Ч)",
        "b_limits": "Лимиты CPU/RAM",
        "b_prompt": "Задать промпт",
        "b_driver": "Драйвер SHA-256",
        "b_rollback": "Откатить",
        "b_clear": "Очистить историю",
        "b_policy": "Policy.toml",
        "b_help": "Справка (?)",
    },
    "en": {
        "title": "AL3X38 Intent Guard — Autonomous OS Security Coprocessor",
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
        "b_lists": "Lists (W/B)",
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
        return {"header": "AL3X38 INTENT GUARD [ДЕМОН ОСТАНОВЛЕН]", "metrics": "Статус: Служба остановлена. Нажмите Старт демон для запуска.", "prompt": "", "flagged": [], "recommended_pids": [], "explanations_ru": [], "transactions": []}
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
            flagged.append(f"[{st}] PID {pid} ({name}) доверие={trust:.2f}  {reason}")
            explanations.append(explain_incident_ru(proc))
            if st == "RECOMMEND_KILL":
                rec_pids.append((pid, name))
    tx_lines = [f"{t.get('action')} -> {t.get('target')} ({'ОТКАЧЕНО' if t.get('rolled_back') else 'ВЫПОЛНЕНО'})" for t in payload.get("transactions", [])[-6:]]
    return {"header": f"AL3X38 INTENT GUARD [{mode_ru}] ({alu_tag})", "metrics": f"CPU: {cpu:.1f}% | RAM: {ram:.1f}% | {'Kernel RSS' if is_en else 'Память ядра'}: {rss:.1f} {'MB' if is_en else 'МБ'}{temp_str}", "prompt": str(payload.get("active_system_prompt", "")), "flagged": flagged, "recommended_pids": rec_pids, "explanations_ru": explanations, "transactions": tx_lines, "whitelist": list(payload.get("whitelist", [])), "blacklist": list(payload.get("blacklist", [])), "thresholds": dict(payload.get("thresholds", {"cpu_percent": 85.0, "ram_percent": 90.0, "process_ram_mb": 4096.0}))}


class HUDController:
    def __init__(self, state_dir: str | Path) -> None:
        self.state_dir = Path(state_dir)
        self.cur_mode: str = "observe"
        self.recommended_pids: list[tuple[int, str]] = []
        self.last_explanation_ru: str = ""

    def send(self, cmd: dict[str, Any]) -> dict[str, Any]:
        coro = send_ipc_command(self.state_dir, cmd, timeout=5.0)
        try:
            return asyncio.run(coro)
        except Exception as exc:
            coro.close()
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
        return self.send({"cmd": "set_mode", "mode": "enforce" if self.cur_mode == "observe" else "observe"})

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

    def start_daemon(self) -> bool:
        import sys
        py_exe = sys.executable.replace("python.exe", "pythonw.exe") if platform.system().lower() == "windows" else sys.executable
        if not Path(py_exe).is_file():
            py_exe = sys.executable
        kw: dict[str, Any] = {"creationflags": 0x08000000} if platform.system().lower() == "windows" else {"start_new_session": True}
        subprocess.Popen([py_exe, "-m", "al3x38_intent_guard", "--home", str(self.state_dir), "daemon"], **kw)
        return True

    def stop_daemon(self) -> dict[str, Any]:
        return self.send({"cmd": "shutdown"})


def launch_widget(state_dir: str | Path, auto_close_ms: int | None = None, test_hook: Any = None) -> None:
    import json
    import tkinter as tk

    sdir = Path(state_dir)
    pol = PolicyWatcher(sdir / "policy.toml", create_default=True).current
    ctrl = HUDController(sdir)

    lang_file = sdir / "ui_lang.txt"
    lang_state = [lang_file.read_text("utf-8").strip() if lang_file.is_file() else "ru"]
    if lang_state[0] not in ("ru", "en"):
        lang_state[0] = "ru"
    def _tr(k: str) -> str:
        return I18N[lang_state[0]].get(k, k)
    root = tk.Tk()
    root.title(_tr("title"))
    root.geometry("860x640+50+50")
    root.minsize(680, 500)
    root.configure(bg="#0b0f17")
    root.attributes("-alpha", pol.widget_opacity)
    if pol.widget_always_on_top:
        root.attributes("-topmost", True)

    hdr_var = tk.StringVar(value=f"AL3X38 INTENT GUARD v{__version__}")
    badge_var = tk.StringVar(value="● ПОДКЛЮЧЕНИЕ")
    met_var = tk.StringVar(value="Ожидание телеметрии ядра...")
    prm_var = tk.StringVar(value="Управляющий промпт: загрузка...")
    exp_var = tk.StringVar(value="Статус периметра: инициализация...")

    # 1. Верхняя панель статуса и управления демоном
    top_bar = tk.Frame(root, bg="#131926", highlightthickness=1, highlightbackground="#232d42")
    top_bar.pack(fill="x", padx=12, pady=(10, 6))
    row_top = tk.Frame(top_bar, bg="#131926")
    row_top.pack(fill="x", padx=10, pady=(8, 2))
    daemon_btn_txt = tk.StringVar(value="Стоп демон")
    def _toggle_daemon() -> None:
        if "ОСТАНОВЛЕНО" in badge_var.get() or "STOPPED" in badge_var.get():
            ctrl.start_daemon()
            _push_notice("Запуск фонового сопроцессора..." if lang_state[0] == "ru" else "Starting background coprocessor...")
            root.after(1200, _refresh)
        else:
            _on_stop()
    daemon_btn = tk.Button(row_top, textvariable=daemon_btn_txt, command=_toggle_daemon, bg="#742a2a", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=3)
    daemon_btn.pack(side="right")
    lang_btn_txt = tk.StringVar(value="RU / EN")
    lang_btn = tk.Button(row_top, textvariable=lang_btn_txt, bg="#2d3748", fg="#e2e8f0", font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=3)
    lang_btn.pack(side="right", padx=6)
    tk.Label(row_top, textvariable=hdr_var, fg="#e2e8f0", bg="#131926", font=("Segoe UI", 11, "bold")).pack(side="left")
    badge_lbl = tk.Label(row_top, textvariable=badge_var, fg="#4fd1c5", bg="#131926", font=("Consolas", 9, "bold"))
    badge_lbl.pack(side="left", padx=10)
    tk.Label(top_bar, textvariable=met_var, fg="#94a3b8", bg="#131926", font=("Consolas", 9), anchor="w").pack(fill="x", padx=10, pady=(0, 8))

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
        win.attributes("-topmost", True)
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

    def _refresh() -> None:
        snap = ctrl.fetch_snapshot(lang=lang_state[0])
        stopped = "ОСТАНОВЛЕН" in snap["header"]
        hdr_var.set(f"AL3X38 INTENT GUARD v{__version__}")
        badge_var.set(_tr("stopped_badge") if stopped else f"● {snap['header'].replace('AL3X38 INTENT GUARD ', '')}")
        badge_lbl.configure(fg="#f56565" if stopped else "#4fd1c5")
        daemon_btn_txt.set(_tr("start_daemon") if stopped else _tr("stop_daemon"))
        daemon_btn.configure(bg="#2f855a" if stopped else "#742a2a")
        met_var.set(_tr("stopped_metrics") if stopped else snap["metrics"])
        prm_var.set(f"{_tr('prm_prefix')} {snap['prompt']}" if snap["prompt"] else _tr("prm_unset"))
        exp_var.set(ctrl.last_explanation_ru)
        exp_lbl.configure(fg="#feb2b2" if snap["recommended_pids"] else "#cbd5e1", bg="#2d1a1e" if snap["recommended_pids"] else "#182030")
        sel_prev = proc_box.curselection()
        proc_box.delete(0, tk.END)
        for line in snap["flagged"] or [_tr("no_flagged")]:
            proc_box.insert(tk.END, line)
        if sel_prev and sel_prev[0] < proc_box.size():
            proc_box.selection_set(sel_prev[0])
        _set_lines(tx_box, snap["transactions"] or [_tr("no_tx")])
        if snap["recommended_pids"]:
            pid, name = snap["recommended_pids"][0]
            if f"{pid}:{name}" != last_alert_sig[0]:
                last_alert_sig[0] = f"{pid}:{name}"
                _push_notice(f"ТРЕВОГА: {name} (PID {pid})  нажмите Завершить PID или В белый список!")
        if auto_close_ms is None:
            root.after(pol.widget_refresh_ms, _refresh)


    def _selected_proc() -> tuple[int, str] | None:
        sel = proc_box.curselection()
        if sel:
            txt_line = str(proc_box.get(sel[0]))
            import re as _re
            m = _re.search(r"PID\s+(\d+)\s*\|\s*([^\s|]+)", txt_line)
            if m:
                return int(m.group(1)), m.group(2)
        return ctrl.recommended_pids[0] if ctrl.recommended_pids else None

    def _on_kill() -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        target = _selected_proc()
        if not target:
            _push_notice("No processes awaiting termination." if is_en else "Нет процессов, ожидающих подтверждения.")
            return _popup_card("Terminate Process" if is_en else "Завершение процесса", "No processes currently require termination." if is_en else "Сейчас нет процессов, требующих остановки.", [("Close" if is_en else "Закрыть", "#4a5568", None)])
        pid, name = target
        return _popup_card("Operator Confirmation" if is_en else "Подтверждение оператора", f"{ctrl.last_explanation_ru}\n\n{'Terminate' if is_en else 'Завершить'} {name} (PID {pid})?", [("Confirm & Terminate" if is_en else "Подтвердить и завершить", "#c53030", lambda _v: (ctrl.send({"cmd": "approve_kill", "pid": pid}), _push_notice(f"Terminated {name} (PID {pid})." if is_en else f"Оператор завершил {name} (PID {pid})."), _refresh())), ("Cancel" if is_en else "Отмена", "#4a5568", None)])

    def _on_wl() -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        target_wl = _selected_proc()
        if target_wl:
            pid, name = target_wl
            ctrl.add_whitelist(name, pid)
            _push_notice(f"{name} (PID {pid}) added to WHITELIST." if is_en else f"Процесс {name} (PID {pid}) добавлен в БЕЛЫЙ список.")
            _refresh()
            return {}
        return _popup_card("Add to WHITELIST" if is_en else "Добавить в БЕЛЫЙ список", "Trusted executable name:" if is_en else "Имя доверенной программы:", [("Add Whitelist" if is_en else "В белый список", "#2f855a", lambda v: (ctrl.add_whitelist(v.strip()), _push_notice(f"Whitelisted: {v.strip()}" if is_en else f"В БЕЛЫЙ список: {v.strip()}"), _refresh()) if v.strip() else None), ("Cancel" if is_en else "Отмена", "#4a5568", None)], entry_default="")

    def _on_bl() -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        return _popup_card("Add to BLACKLIST" if is_en else "Добавить в ЧЁРНЫЙ список", "Blocked executable name:" if is_en else "Имя запрещённой программы:", [("Add Blacklist" if is_en else "В чёрный список", "#9b2c2c", lambda v: (ctrl.add_blacklist(v.strip()), _push_notice(f"Blacklisted: {v.strip()}" if is_en else f"В ЧЁРНЫЙ список: {v.strip()}"), _refresh()) if v.strip() else None), ("Cancel" if is_en else "Отмена", "#4a5568", None)], entry_default="")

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
        win.attributes("-topmost", True)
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
        win.attributes("-topmost", True)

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

        entry_var = tk.StringVar(value="")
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
        is_en = lang_state[0] == "en"
        raw = ctrl.send({"cmd": "status"})
        live_pids: dict[str, list[str]] = {}
        for pr in raw.get("processes", []):
            nm = str(pr.get("name", "")).lower()
            live_pids.setdefault(nm, []).append(str(pr.get("pid")))
        if platform.system().lower() == "windows":
            out_tl = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=3.0).stdout
            for line in out_tl.splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 2 and parts[1].isdigit():
                    nm = parts[0].lower()
                    if parts[1] not in live_pids.get(nm, []):
                        live_pids.setdefault(nm, []).append(parts[1])
        else:
            for p_dir in Path("/proc").iterdir():
                if p_dir.name.isdigit() and (p_dir / "comm").is_file():
                    nm = (p_dir / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
                    if p_dir.name not in live_pids.get(nm, []):
                        live_pids.setdefault(nm, []).append(p_dir.name)

        def _fmt_names(names: list[str]) -> str:
            out_n = []
            not_run = "not running" if is_en else "не запущен"
            for n in names:
                pids = live_pids.get(n.lower(), [])
                out_n.append(f"{n} [PID: {', '.join(pids[:6])}]" if pids else f"{n} [{not_run}]")
            return ", ".join(out_n) or ("(empty)" if is_en else "(пусто)")
        wl_str = _fmt_names(list(raw.get("whitelist", [])))
        bl_str = _fmt_names(list(raw.get("blacklist", [])))
        body = (f"WHITELIST (trusted):\n{wl_str}\n\nBLACKLIST (blocked):\n{bl_str}\n\nEnter executable name below to remove from list:" if is_en else f"БЕЛЫЙ СПИСОК (доверенные):\n{wl_str}\n\nЧЁРНЫЙ СПИСОК (запрещённые):\n{bl_str}\n\nВведите имя программы ниже, чтобы удалить из списка:")
        return _popup_card("Whitelist & Blacklist" if is_en else "Белый и Чёрный списки", body, [("Remove Whitelist" if is_en else "Убрать из белого", "#2f855a", lambda v: (ctrl.remove_whitelist(v.strip()), _push_notice(f"Removed from WHITELIST: {v.strip()}" if is_en else f"Удалено из БЕЛОГО списка: {v.strip()}"), _refresh()) if v.strip() else None), ("Remove Blacklist" if is_en else "Убрать из чёрного", "#9b2c2c", lambda v: (ctrl.remove_blacklist(v.strip()), _push_notice(f"Removed from BLACKLIST: {v.strip()}" if is_en else f"Удалено из ЧЁРНОГО списка: {v.strip()}"), _refresh()) if v.strip() else None), ("Close" if is_en else "Закрыть", "#4a5568", None)], entry_default="")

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
        return _popup_card("Help — AL3X38 Intent Guard" if is_en else "Справка — AL3X38 Intent Guard", HELP_TEXT_EN if is_en else HELP_TEXT_RU, btns_h, key="help_dialog")

    def _on_policy() -> None:
        pfile = str(sdir / "policy.toml")
        _push_notice(f"Opened config file: {pfile}" if lang_state[0] == "en" else f"Открыт файл конфигурации: {pfile}")
        os.startfile(pfile) if platform.system().lower() == "windows" else subprocess.Popen(["xdg-open", pfile])  # type: ignore[attr-defined]

    def _on_stop() -> dict[str, Any]:
        is_en = lang_state[0] == "en"
        return _popup_card("Stop Coprocessor" if is_en else "Остановка сопроцессора", "Stop background AL3X38 Intent Guard daemon?" if is_en else "Остановить фоновый демон AL3X38 Intent Guard?", [("Stop Daemon" if is_en else "Остановить демон", "#742a2a", lambda _v: (ctrl.stop_daemon(), _push_notice("Daemon stopped." if is_en else "Демон остановлен."), _refresh())), ("Cancel" if is_en else "Отмена", "#4a5568", None)])

    bot_bar = tk.Frame(root, bg="#131926", highlightthickness=1, highlightbackground="#232d42")
    bot_bar.pack(side="bottom", fill="x", padx=12, pady=(4, 10))
    for _c in range(6):
        bot_bar.columnconfigure(_c, weight=1, uniform="hud_btn")

    ui_btns: dict[str, tk.Button] = {}
    row1_btns = [("b_mode", lambda: (ctrl.toggle_mode(), _push_notice("Режим защиты переключён." if lang_state[0] == "ru" else "Protection mode toggled."), _refresh()), "#2b6cb0"), ("b_kill", _on_kill, "#c53030"), ("b_wl", _on_wl, "#2f855a"), ("b_bl", _on_bl, "#9b2c2c"), ("b_lists", _on_lists, "#38a169"), ("b_limits", _on_limits, "#2b6cb0")]
    row2_btns = [("b_prompt", _on_prompt, "#3182ce"), ("b_driver", _on_driver, "#2c7a7b"), ("b_rollback", lambda: (ctrl.rollback(), _push_notice("Выполнен откат последней транзакции." if lang_state[0] == "ru" else "Last transaction rolled back."), _refresh()), "#b7791f"), ("b_clear", _on_clear, "#4a5568"), ("b_policy", _on_policy, "#4a5568"), ("b_help", _on_help, "#2d3748")]
    for _col, (k_id, fn, col) in enumerate(row1_btns):
        b = tk.Button(bot_bar, text=_tr(k_id), command=fn, bg=col, fg="white", font=("Segoe UI", 8, "bold"), relief="flat", pady=5)
        b.grid(row=0, column=_col, sticky="ew", padx=3, pady=(6, 2))
        ui_btns[k_id] = b
    for _col, (k_id, fn, col) in enumerate(row2_btns):
        b = tk.Button(bot_bar, text=_tr(k_id), command=fn, bg=col, fg="white", font=("Segoe UI", 8, "bold"), relief="flat", pady=5)
        b.grid(row=1, column=_col, sticky="ew", padx=3, pady=(2, 6))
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
    tx_card = tk.LabelFrame(right_col, text=_tr("tx_frame"), fg="#cbd5e0", bg="#111722", font=("Segoe UI", 8, "bold"), bd=1, relief="groove")
    tx_card.pack(fill="both", expand=True, pady=(4, 0))

    def _make_txt(parent: Any, fg_c: str, bg_c: str, h_r: int) -> tk.Text:
        sb = tk.Scrollbar(parent, orient="vertical")
        tx = tk.Text(parent, bg=bg_c, fg=fg_c, font=("Consolas", 8), height=h_r, wrap="word", relief="flat", padx=6, pady=4, yscrollcommand=sb.set)
        tx.configure(state="disabled")
        sb.config(command=tx.yview)
        sb.pack(side="right", fill="y", padx=(0, 2), pady=4)
        tx.pack(side="left", fill="both", expand=True, padx=(4, 0), pady=4)
        return tx

    def _set_lines(tx: tk.Text, lines: list[str]) -> None:
        tx.configure(state="normal")
        tx.delete("1.0", tk.END)
        tx.insert("1.0", "\n".join(lines))
        tx.configure(state="disabled")

    sb_p = tk.Scrollbar(left_col, orient="vertical")
    proc_box = tk.Listbox(left_col, bg="#151c28", fg="#fbd38d", selectbackground="#2b6cb0", selectforeground="white", font=("Consolas", 8), height=11, border=0, highlightthickness=0, yscrollcommand=sb_p.set)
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

    def _push_notice(msg: str) -> None:
        notices_mem.insert(0, f"• {msg}")
        del notices_mem[60:]
        _set_lines(notice_box, notices_mem)
        _save_notices()

    if notice_file.is_file():
        notices_mem.extend([str(x) for x in json.loads(notice_file.read_text(encoding="utf-8"))[:60]])
        _set_lines(notice_box, notices_mem)


    _push_notice("Панель AL3X38 Intent Guard готова. Нажмите Справка (?) для руководства.")
    _refresh()
    if callable(test_hook):
        root.after(120, lambda: test_hook({"kill": _on_kill, "wl": _on_wl, "bl": _on_bl, "prompt": _on_prompt, "driver": _on_driver, "lists": _on_lists, "limits": _on_limits, "clear": _on_clear, "help": _on_help, "lang": _switch_lang, "ui_btns": ui_btns, "policy": _on_policy, "stop": _on_stop, "cards": opened_cards}))
    root.bind("<Configure>", lambda e: (prm_lbl.configure(wraplength=max(360, root.winfo_width() - 190)), exp_lbl.configure(wraplength=max(420, root.winfo_width() - 56))) if e.widget is root else None)
    if auto_close_ms is not None:
        root.after(int(auto_close_ms), root.destroy)
    root.mainloop()
    for _v in (hdr_var, badge_var, met_var, prm_var, exp_var):
        _v._tk = None

def main_hud() -> int:
    from .__main__ import default_state_dir
    launch_widget(default_state_dir())
    return 0
