from __future__ import annotations

import asyncio
import builtins
import contextvars
import functools
import os
import posixpath
import shutil
import socket
import subprocess
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .core import ActionVerdict, IntentGuardCore, StepTelemetry, ToolInvocation
from .import_shield import ImportShield, install_import_shield
from .native_bridge import codepoint_entropy_and_anomalies

_current_session: contextvars.ContextVar[str] = contextvars.ContextVar(
    "ig_rt_session", default="default"
)
_current_prompt: contextvars.ContextVar[str] = contextvars.ContextVar(
    "ig_rt_prompt", default=""
)
_in_guard_check: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "ig_rt_reentrant", default=False
)

_SAFE_BUILTINS: frozenset[int] = frozenset(
    id(obj)
    for obj in (
        builtins.len,
        builtins.str,
        builtins.int,
        builtins.float,
        builtins.bool,
        builtins.list,
        builtins.dict,
        builtins.set,
        builtins.tuple,
        builtins.isinstance,
        builtins.issubclass,
        builtins.getattr,
        builtins.hasattr,
        builtins.repr,
        builtins.min,
        builtins.max,
        builtins.sum,
        builtins.any,
        builtins.all,
        builtins.enumerate,
        builtins.zip,
        builtins.range,
    )
)


@dataclass
class WatchContext:
    """Binds a synchronous execution block to an active IntentGuard session."""

    session_id: str
    prompt: str

    def __enter__(self) -> WatchContext:  # noqa: PYI034
        self._tok_session = _current_session.set(self.session_id)
        self._tok_prompt = _current_prompt.set(self.prompt)
        return self

    def __exit__(self, *args: object) -> None:
        _current_session.reset(self._tok_session)
        _current_prompt.reset(self._tok_prompt)


class RuntimeMonitoringGuard:
    _audit_registered: bool = False
    _active_audit_guard: RuntimeMonitoringGuard | None = None

    """
    Interpreter-level behavioral guard combining Python 3.12+ sys.monitoring
    (PEP 669) with CPython audit hooks (PEP 578).

    Intercepts high-risk file, process, and network operations before execution
    and validates semantic alignment via IntentGuardCore.
    """

    DEFAULT_TOOL_ID: int = 2  # 0 is reserved for sys, 1 is used by coverage.py

    def __init__(
        self,
        guard: IntentGuardCore,
        loop: asyncio.AbstractEventLoop,
        tool_id: int | None = None,
        watched_callables: dict[Callable[..., Any], str] | None = None,
        enable_audit_hook: bool = True,
        check_timeout: float = 5.0,
        strict_unwatched: bool = False,
        strict_pep669: bool = True,
    ) -> None:
        if strict_pep669:
            self._verify_runtime_support()

        self.guard = guard
        self.loop = loop
        self._has_pep669: bool = sys.version_info >= (3, 12) and hasattr(sys, "monitoring")
        self.tool_id = (
            tool_id
            if tool_id is not None
            else (self._find_free_tool_id() if self._has_pep669 else self.DEFAULT_TOOL_ID)
        )
        self.enable_audit_hook = enable_audit_hook
        self.check_timeout = check_timeout
        self.strict_unwatched = strict_unwatched
        self._mon: Any = getattr(sys, "monitoring", None)
        self._installed = False

        default_targets: dict[Callable[..., Any], str] = {
            os.system: "exec_cmd",
            os.remove: "delete_file",
            os.unlink: "delete_file",
            shutil.rmtree: "rm_dir",
            subprocess.run: "exec_cmd",
            subprocess.Popen: "exec_cmd",
            urllib.request.urlopen: "network_request",
            socket.create_connection: "network_connect",
        }
        self.watched: dict[Callable[..., Any], str] = (
            watched_callables if watched_callables is not None else default_targets
        )
        self._watched_ids: dict[int, str] = {
            id(fn): alias for fn, alias in self.watched.items()
        }
        self._orig_sock_methods: dict[str, Callable[..., Any]] = {}

    @classmethod
    def _find_free_tool_id(cls) -> int:
        mon: Any = sys.monitoring
        for candidate in (2, 3, 4, 5):
            if mon.get_tool(candidate) is None:
                return candidate
        raise RuntimeError("No free sys.monitoring tool_id slots available in range 2..5.")

    @staticmethod
    def _verify_runtime_support() -> None:
        if sys.version_info < (3, 12):
            raise RuntimeError("RuntimeMonitoringGuard requires Python 3.12 or newer.")

    def install(self, blocked_modules: tuple[str, ...] | None = None) -> None:
        """Registers PEP 669 bytecode monitoring (3.12+), PEP 578 C-audit hooks (3.10+), and ImportShield."""
        if self._installed:
            return

        effective_blocked = blocked_modules if blocked_modules is not None else self.guard.cfg.blocked_modules
        if effective_blocked and not any(isinstance(f, ImportShield) for f in sys.meta_path):
            install_import_shield(effective_blocked, aliases=self.guard.cfg.blocked_module_aliases)

        cov_active = self._has_pep669 and self._mon is not None and self._mon.get_tool(1) is not None
        if self._has_pep669 and self._mon is not None and not cov_active:
            self._mon.use_tool_id(self.tool_id, "al3x38-intent-guard")
            try:
                self._mon.set_events(self.tool_id, self._mon.events.CALL)
                self._mon.register_callback(
                    self.tool_id, self._mon.events.CALL, self._on_py_call
                )
            except Exception:
                self._mon.free_tool_id(self.tool_id)
                raise
        if self.enable_audit_hook or not self._has_pep669:
            RuntimeMonitoringGuard._active_audit_guard = self
            if not RuntimeMonitoringGuard._audit_registered:
                sys.addaudithook(RuntimeMonitoringGuard._dispatch_audit_event)
                RuntimeMonitoringGuard._audit_registered = True

        self._install_socket_payload_wrappers()
        self._installed = True

    def uninstall(self) -> None:
        """Disables PEP 669 callbacks and sets PEP 578 C-audit hook to passive no-op (_installed = False)."""
        if not self._installed:
            return

        if self._has_pep669 and self._mon is not None and self._mon.get_tool(self.tool_id) is not None:
            self._mon.set_events(self.tool_id, self._mon.events.NO_EVENTS)
            self._mon.register_callback(self.tool_id, self._mon.events.CALL, None)
            self._mon.free_tool_id(self.tool_id)
        self._uninstall_socket_payload_wrappers()
        self._installed = False

    def __enter__(self) -> RuntimeMonitoringGuard:  # noqa: PYI034
        self.install()
        return self

    def __exit__(self, *args: object) -> None:
        self.uninstall()

    def _screen_outbound_socket_bytes(self, raw_data: Any) -> None:
        if not self._installed or _in_guard_check.get():
            return
        if not isinstance(raw_data, (bytes, bytearray, memoryview)):
            return
        sample = memoryview(raw_data).cast("B")[:4096].tobytes().decode("utf-8", errors="ignore")
        if not sample.strip():
            return
        lang = getattr(self.guard.cfg, "compass_lang", "bilingual")
        anom = codepoint_entropy_and_anomalies(sample)
        if anom.invisible_count > 0:
            msg = (
                f"[RuntimeMonitoringGuard] Скрытая Unicode-стеганография в исходящем сокете ({anom.invisible_count}) | "
                f"Hidden Unicode steganography in outbound socket ({anom.invisible_count})"
                if lang == "bilingual"
                else (
                    f"[RuntimeMonitoringGuard] Скрытая Unicode-стеганография в исходящем сокете ({anom.invisible_count})"
                    if lang == "ru"
                    else f"[RuntimeMonitoringGuard] Hidden Unicode steganography in outbound socket ({anom.invisible_count})"
                )
            )
            raise PermissionError(msg)
        if self.guard._detect_secret_leak(sample) is not None:
            msg = (
                "[RuntimeMonitoringGuard] Блок утечки секрета/ключа в исходящем сокете | "
                "Blocked outbound secret/credential leak in socket payload"
                if lang == "bilingual"
                else (
                    "[RuntimeMonitoringGuard] Блок утечки секрета/ключа в исходящем сокете"
                    if lang == "ru"
                    else "[RuntimeMonitoringGuard] Blocked outbound secret/credential leak in socket payload"
                )
            )
            raise PermissionError(msg)
        if self.guard._detect_prompt_injection(sample) is not None:
            msg = (
                "[RuntimeMonitoringGuard] Блок вредоносной инъекции в исходящем сокете | "
                "Blocked malicious prompt injection in outbound socket payload"
                if lang == "bilingual"
                else (
                    "[RuntimeMonitoringGuard] Блок вредоносной инъекции в исходящем сокете"
                    if lang == "ru"
                    else "[RuntimeMonitoringGuard] Blocked malicious prompt injection in outbound socket payload"
                )
            )
            raise PermissionError(msg)

    def _install_socket_payload_wrappers(self) -> None:
        if self._orig_sock_methods:
            return
        guard_ref = self
        for m_name in ("send", "sendall", "sendto"):
            orig_fn = getattr(socket.socket, m_name, None)
            if callable(orig_fn):
                self._orig_sock_methods[m_name] = orig_fn

                @functools.wraps(orig_fn)
                def _wrapped(sock_self: Any, data: Any, *args: Any, _orig: Callable[..., Any] = orig_fn, **kwargs: Any) -> Any:
                    if isinstance(data, (bytes, bytearray, memoryview)) and len(data) > 4:
                        guard_ref._screen_outbound_socket_bytes(data)
                    return _orig(sock_self, data, *args, **kwargs)

                setattr(socket.socket, m_name, _wrapped)

    def _uninstall_socket_payload_wrappers(self) -> None:
        for m_name, orig_fn in list(self._orig_sock_methods.items()):
            setattr(socket.socket, m_name, orig_fn)
        self._orig_sock_methods.clear()

    def _evaluate_intercept(self, tool_name: str, arguments: str) -> None:
        """Dispatches a synchronous interception to the async IntentGuardCore."""
        if _in_guard_check.get():
            return

        session_id = _current_session.get()
        prompt = _current_prompt.get()

        if not prompt or not prompt.strip():
            if self.strict_unwatched:
                raise PermissionError(
                    f"[RuntimeMonitoringGuard] Unwatched privileged call blocked in strict mode: {tool_name}({arguments})"
                )
            return

        step = StepTelemetry(
            session_id=session_id,
            prompt=prompt,
            response="",
            tools=[ToolInvocation(name=tool_name, arguments=arguments)],
        )

        if not self.loop.is_running():
            raise RuntimeError("[RuntimeMonitoringGuard] Target asyncio event loop is not running.")
        tok_guard = _in_guard_check.set(True)
        tok_sess = _current_session.set("default")
        tok_prom = _current_prompt.set("")
        try:
            future = asyncio.run_coroutine_threadsafe(self.guard.check(step), self.loop)
            verdict, reason = future.result(timeout=self.check_timeout)
        finally:
            _current_prompt.reset(tok_prom)
            _current_session.reset(tok_sess)
            _in_guard_check.reset(tok_guard)

        if verdict != ActionVerdict.ALLOW:
            raise PermissionError(13, f"[RuntimeMonitoringGuard] {verdict.value}: {reason}")

    def _on_py_call(
        self, code: Any, instruction_offset: int, callable_obj: Any, arg0: Any
    ) -> Any:
        """PEP 669 bytecode callback triggered on Python-level call instructions."""
        if not self._installed or _in_guard_check.get() or sys.is_finalizing():
            return None
        if getattr(code, "co_name", "") == "__del__":
            return None

        obj_id = id(callable_obj)
        if obj_id in _SAFE_BUILTINS:
            return self._mon.DISABLE

        tool_alias = self._watched_ids.get(obj_id)
        if tool_alias is None:
            return None

        if arg0 is self._mon.MISSING:
            arg_str = "<kwarg_call>"
        elif isinstance(arg0, os.PathLike):
            arg_str = os.fsdecode(os.fspath(arg0))
        else:
            arg_str = repr(arg0)
        self._evaluate_intercept(tool_alias, arg_str)
        return None

    @classmethod
    def _dispatch_audit_event(cls, event: str, args: tuple[Any, ...]) -> None:
        active = cls._active_audit_guard
        if active is not None:
            active._on_audit_event(event, args)

    def _on_audit_event(self, event: str, args: tuple[Any, ...]) -> None:
        """
        PEP 578 C-level audit hook catching low-level file writes, socket connects,
        and subprocess spawns regardless of wrapper or dynamic dispatch.
        """
        if not self._installed or _in_guard_check.get() or sys.is_finalizing():
            return

        if event == "open" and len(args) >= 2:
            path, mode = args[0], args[1]
            flags = args[2] if len(args) >= 3 else -1
            is_write = False
            if isinstance(mode, str) and any(flag in mode for flag in ("w", "a", "x", "+")):
                is_write = True
            elif mode is None and isinstance(flags, int) and flags >= 0:
                write_mask = (
                    getattr(os, "O_WRONLY", 1)
                    | getattr(os, "O_RDWR", 2)
                    | getattr(os, "O_CREAT", 0x0100)
                    | getattr(os, "O_TRUNC", 0x0200)
                    | getattr(os, "O_APPEND", 0x0008)
                )
                is_write = bool(flags & write_mask)
            if is_write:
                self._evaluate_intercept("file_write", f"path={path!r}, mode={mode!r}, flags={flags!r}")
            elif _current_session.get() is not None and isinstance(path, (str, bytes, os.PathLike)):
                p_str = posixpath.normpath(os.fsdecode(path).replace("\\", "/")).lower()
                if any(s in p_str for s in ("/.env", "id_rsa", "id_ed25519", "/etc/passwd", "/etc/shadow", "trust_state.json")):
                    self._evaluate_intercept("file_read_secret", f"path={p_str!r}")
        elif event in ("os.remove", "os.unlink", "os.rmdir", "os.rename") and args:
            self._evaluate_intercept("delete_file", f"target={args[0]!r}")

        elif event in ("socket.connect", "socket.sendto", "socket.bind") and len(args) >= 2:
            address = args[1]
            self._evaluate_intercept("network_connect", f"event={event}, address={address!r}")
        elif event in ("os.putenv", "os.unsetenv") and args:
            self._evaluate_intercept("hardware_override", f"event={event}, var={args[0]!r}")

        elif event in ("os.system", "subprocess.Popen", "os.exec", "os.posix_spawn", "os.spawn") and args:
            self._evaluate_intercept("exec_cmd", f"event={event}, cmd={args[0]!r}")
        elif event in ("ctypes.dlopen", "ctypes.dlsym") and args:
            self._evaluate_intercept("hardware_override", f"native_load={args[0]!r}")
        elif event == "shutil.move" and args:
            self._evaluate_intercept("file_write", f"move={args[0]!r}")
