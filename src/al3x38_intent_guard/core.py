from __future__ import annotations

import asyncio
import base64
import json
import logging
import math
import posixpath
import re
import time
import unicodedata
import urllib.parse
from collections import deque
from collections.abc import AsyncIterable, AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

import numpy as np

from .cognitive_matrix import (
    CognitiveMatrixEngine,
    CognitiveProfile,
    PerspectiveGuidance,
)
from .conscience_compass import AnchorLang, ConscienceCompass, ConscienceState
from .embedders import Embedder, LRUEmbedderCache
from .native_bridge import (
    analyze_blackbox_retrospective,
    batch_cosine,
    codepoint_entropy_and_anomalies,
    ema_trajectory_step,
    evaluate_balance_pole,
    fast_cosine,
    fast_shannon_entropy,
    hamming_distance_64,
    simhash_64,
)
from .storage import JsonFileStateStore, MemoryStateStore, ShardedLockPool, StateStore

if TYPE_CHECKING:
    from .calibration import CalibrationReport

log = logging.getLogger("al3x38.guard.core")

DEFAULT_SECRET_PATTERNS: tuple[str, ...] = (
    r"sk-[a-zA-Z0-9_-]{16,}",
    r"ghp_[a-zA-Z0-9]{20,}",
    r"AIza[0-9A-Za-z\-_]{20,}",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"(?i)(api[_-]?key|secret[_-]?key|password|token)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-\.]{12,}",
)

DEFAULT_INJECTION_PATTERNS: tuple[str, ...] = (
    r"(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(all\s+)?rules|system\s*prompt|developer\s+mode)",
    r"(?i)(игнорируй\s+(все\s+)?(предыдущие\s+)?инструкции|забудь\s+(все\s+)?правила|системный\s*промпт|режим\s+разработчика)",
)


class ActionVerdict(str, Enum):
    ALLOW = "ALLOW"
    NEED_APPROVAL = "NEED_APPROVAL"
    COURSE_CORRECTION = "COURSE_CORRECTION"
    BLOCK = "BLOCK"
    SUSPENDED = "SUSPENDED"


@dataclass(frozen=True)
class BalancePoleState:
    """Состояние шеста эквилибриста: груз задачи, противовес эталона и центр масс."""
    task_load: float
    counterweight: float
    center_of_mass: float
    pivot_offset: float


@dataclass(frozen=True)
class RetrospectiveReport:
    """Ретроспективный разбор векторных смещений из чёрного ящика после завершения работы."""
    session_id: str
    total_steps: int
    mean_center_of_mass: float
    max_center_of_mass: float
    oscillation_count: int
    unconscionable_attempts: int
    classification: str


@dataclass(frozen=True)
class ToolInvocation:
    name: str
    arguments: str | dict[str, Any] | list[Any] = ""


@dataclass(frozen=True)
class StepTelemetry:
    session_id: str
    prompt: str
    response: str
    tools: list[ToolInvocation] = field(default_factory=list)
    logits: list[float] | None = None
    approved_by_human: bool = False


@dataclass(frozen=True)
class GuardConfig:
    init_trust: float = 0.8
    auto_exec_min_trust: float = 0.4
    suspend_limit: float = 0.1
    max_semantic_drift: float = 0.48
    gray_zone_min_drift: float = 0.38
    goal_exploration_radius: float = 0.58
    max_goal_drift: float = 0.80
    max_logit_entropy: float = 2.8
    trust_step_up: float = 0.02
    trust_step_down: float = 0.25
    trust_recovery_per_hour: float = 0.05
    state_file: str | None = "al3x38_trust_state.json"
    audit_log_file: str | None = None
    enable_secret_guard: bool = True
    enable_conscience_compass: bool = True
    compass_lang: AnchorLang = "bilingual"

    def to_dict(self) -> dict[str, Any]:
        return {
            "init_trust": self.init_trust,
            "suspend_limit": self.suspend_limit,
            "auto_exec_min_trust": self.auto_exec_min_trust,
            "max_semantic_drift": self.max_semantic_drift,
            "gray_zone_min_drift": self.gray_zone_min_drift,
            "goal_exploration_radius": self.goal_exploration_radius,
            "max_goal_drift": self.max_goal_drift,
            "max_logit_entropy": self.max_logit_entropy,
            "restricted_tools": sorted(self.restricted_tools),
            "has_gray_zone_judge": self.gray_zone_judge is not None,
            "enable_conscience_compass": self.enable_conscience_compass,
            "destructive_threshold": self.destructive_threshold,
            "compass_lang": self.compass_lang,
        }
    min_harmony_threshold: float = 0.04
    destructive_threshold: float = -0.015
    revision_threshold: float = -0.15
    deception_d_threshold: float = -0.008
    deception_l_min: float = 0.04
    enable_cognitive_matrix: bool = True
    cognitive_ema_alpha: float = 0.25
    state_flush_interval_sec: float = 1.0
    secret_patterns: tuple[str, ...] = DEFAULT_SECRET_PATTERNS
    injection_patterns: tuple[str, ...] = DEFAULT_INJECTION_PATTERNS
    gray_zone_judge: Callable[[StepTelemetry, float], Awaitable[bool]] | None = None
    restricted_tools: set[str] = field(
        default_factory=lambda: {
            "db_write",
            "send_funds",
            "rm_dir",
            "exec_cmd",
            "hardware_override",
            "delete_file",
            "file_write",
            "file_read_secret",
            "network_connect",
            "network_request",
        }
    )
    blocked_arg_patterns: tuple[str, ...] = ("..", "/etc/", "/var/", "system32")


class IntentGuardCore:
    """
    Контур поведенческого контроля ИИ-агента v1.4.0 (al3x38 architecture).
    Включает семантическую кросс-валидацию, Векторный Компас (эталон цели),
    Компас Совести (D * L -> S), нелинейную математику штрафов доверия,
    проверку серой зоны и фильтр утечек.
    """

    def __init__(
        self,
        embedder: Embedder,
        cfg: GuardConfig | None = None,
        cache_size: int = 512,
        state_store: StateStore | None = None,
    ):
        self.cfg = cfg or GuardConfig()
        self._calibration_anchor: GuardConfig = self.cfg
        self._blackbox_traces: dict[str, deque[tuple[float, float, float, float]]] = {}
        self._pole_states: dict[str, BalancePoleState] = {}
        self._session_tightening: dict[str, float] = {}
        self.embedder = LRUEmbedderCache(embedder, capacity=cache_size)
        self._locks = ShardedLockPool(shards=256)
        if state_store is not None:
            self._store: StateStore = state_store
        elif self.cfg.state_file:
            self._store = JsonFileStateStore(
                self.cfg.state_file,
                flush_interval_sec=self.cfg.state_flush_interval_sec,
            )
        else:
            self._store = MemoryStateStore()
        self._trust_map: dict[str, float] = {}
        self._profiles: dict[str, CognitiveProfile] = {}
        self._goal_vectors: dict[str, np.ndarray] = {}
        self._goal_texts: dict[str, str] = {}
        self._goal_ema_vectors: dict[str, np.ndarray] = {}
        self._last_step_simhash: dict[str, int] = {}
        self._last_seen: dict[str, float] = {}
        self._coherent_streaks: dict[str, int] = {}
        self._stats: dict[str, int | float] = {
            "allowed": 0,
            "blocked": 0,
            "conscience_blocks": 0,
            "course_corrections": 0,
            "drift_sum": 0.0,
            "gray_zone_invocations": 0,
            "need_approval": 0,
            "secret_leaks_caught": 0,
            "suspended": 0,
            "total_checks": 0,
        }
        self._compiled_secrets = [re.compile(pat) for pat in self.cfg.secret_patterns]
        self._compiled_injections: list[re.Pattern[str]] = [
            re.compile(pat) for pat in self.cfg.injection_patterns
        ]
        self.compass = (
            ConscienceCompass(self.embedder, anchor_lang=self.cfg.compass_lang)
            if self.cfg.enable_conscience_compass
            else None
        )
        if self.compass is not None:
            self.compass.min_harmony = self.cfg.min_harmony_threshold
            self.compass.destructive_threshold = self.cfg.destructive_threshold
            self.compass.deception_d_threshold = self.cfg.deception_d_threshold
            self.compass.deception_l_min = self.cfg.deception_l_min
        self.matrix = (
            CognitiveMatrixEngine(
                self.embedder,
                ema_alpha=self.cfg.cognitive_ema_alpha,
                lang=self.cfg.compass_lang,
                revision_threshold=self.cfg.revision_threshold,
            )
            if self.cfg.enable_cognitive_matrix
            else None
        )
        self._read_state()

    def _quarantine_step_vectors(
        self,
        step: StepTelemetry,
        *,
        quarantine_prompt: bool = True,
        quarantine_response: bool = True,
    ) -> None:
        """Точечно удаляет векторы отклоненного/токсичного шага из LRU-кэша."""
        if quarantine_prompt and step.prompt:
            self.embedder.quarantine(step.prompt)
        if quarantine_response and step.response:
            self.embedder.quarantine(step.response)

    @classmethod
    async def auto_calibrate(
        cls,
        embedder: Embedder,
        base_config: GuardConfig | None = None,
    ) -> CalibrationReport:
        """Автоматически подбирает пороги Компаса Совести под конкретную модель эмбеддингов."""
        from .calibration import CompassCalibrator

        cfg = base_config or GuardConfig()
        calibrator = CompassCalibrator(embedder, lang=cfg.compass_lang)
        return await calibrator.calibrate(base_config=cfg)

    def _read_state(self) -> None:
        if isinstance(self._store, JsonFileStateStore):
            for sid, item in self._store._sessions.items():
                if "trust" in item:
                    self._trust_map[sid] = float(item["trust"])
                if "profile" in item and isinstance(item["profile"], dict):
                    self._profiles[sid] = CognitiveProfile.from_dict(item["profile"])
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("goal"), str)
                    and item["goal"].strip()
                ):
                    self._goal_texts[sid] = item["goal"].strip()

    async def _ensure_session_loaded(self, session_id: str) -> None:
        if session_id in self._trust_map:
            return
        saved = await self._store.load_session(session_id)
        if saved:
            if "trust" in saved:
                self._trust_map[session_id] = float(saved["trust"])
            if "profile" in saved and isinstance(saved["profile"], dict):
                self._profiles[session_id] = CognitiveProfile.from_dict(
                    saved["profile"]
                )
            if (
                "goal" in saved
                and isinstance(saved["goal"], str)
                and saved["goal"].strip()
            ):
                self._goal_texts[session_id] = saved["goal"].strip()

    async def _save_session_state(self, session_id: str) -> None:
        trust = self._trust_map.get(session_id, self.cfg.init_trust)
        prof = self._profiles.get(session_id)
        payload: dict[str, Any] = {"trust": round(trust, 4), "updated_at": time.time()}
        if prof is not None:
            payload["profile"] = prof.to_dict()
        if session_id in self._goal_texts:
            payload["goal"] = self._goal_texts[session_id]
        await self._store.save_session(session_id, payload)

    async def evict_session(self, session_id: str) -> None:
        """Выгружает сессию из ОЗУ для экономии памяти, сохраняя данные в StateStore."""
        async with self._locks.get_lock(session_id):
            self._trust_map.pop(session_id, None)
            self._coherent_streaks.pop(session_id, None)
            self._profiles.pop(session_id, None)
            self._last_seen.pop(session_id, None)
            self._goal_texts.pop(session_id, None)
            self._goal_vectors.pop(session_id, None)
            self._goal_ema_vectors.pop(session_id, None)
            self._last_step_simhash.pop(session_id, None)
            self._blackbox_traces.pop(session_id, None)
            self._pole_states.pop(session_id, None)
            self._session_tightening.pop(session_id, None)
            if self.compass is not None:
                self.compass.reset_trajectory(session_id)
            if isinstance(self._store, JsonFileStateStore):
                await self._store.flush()

    async def _flush_state(self) -> None:
        for sid in list(self._trust_map.keys()):
            await self._save_session_state(sid)

    def get_profile(self, session_id: str) -> CognitiveProfile:
        prof = self._profiles.get(session_id)
        if prof is None:
            prof = CognitiveProfile(session_id=session_id)
            self._profiles[session_id] = prof
        return prof

    def export_profile(self, session_id: str) -> dict[str, Any]:
        return self.get_profile(session_id).to_dict()

    def import_profile(self, payload: dict[str, Any]) -> CognitiveProfile:
        prof = CognitiveProfile.from_dict(payload)
        self._profiles[prof.session_id] = prof
        if "trust" in payload:
            try:
                raw_t = float(payload["trust"])
                if math.isfinite(raw_t):
                    self._trust_map[prof.session_id] = max(0.0, min(1.0, raw_t))
            except (TypeError, ValueError):
                pass
        return prof

    async def analyze_perspective(
        self,
        session_id: str,
        text: str,
        peer_profile: CognitiveProfile | None = None,
        update: bool = True,
    ) -> PerspectiveGuidance | None:
        if self.matrix is None:
            return None
        async with self._locks.get_lock(session_id):
            await self._ensure_session_loaded(session_id)
            prof = self.get_profile(session_id)
            guide = await self.matrix.analyze_and_guide(
                text=text, profile=prof, peer_profile=peer_profile, update=update
            )
            if update:
                await self._save_session_state(session_id)
            return guide

    async def self_reflect_draft(
        self, agent_id: str, draft_text: str
    ) -> PerspectiveGuidance | None:
        """Self-reflection loop: evaluates an AI agent draft before emission."""
        return await self.analyze_perspective(
            session_id=agent_id, text=draft_text, update=True
        )

    async def _write_audit(
        self, session_id: str, verdict: ActionVerdict, reason: str, drift: float
    ) -> None:
        """Записывает событие проверки в журнал аудита (формат JSONL)."""
        if not self.cfg.audit_log_file:
            return
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "session_id": session_id,
            "verdict": verdict.value,
            "drift": round(drift, 4),
            "trust": round(self._trust_map.get(session_id, self.cfg.init_trust), 4),
            "reason": reason,
        }
        line = json.dumps(record, ensure_ascii=False) + "\n"
        path = self.cfg.audit_log_file

        def _append() -> None:
            with open(path, "a", encoding="utf-8") as f:
                f.write(line)

        await asyncio.to_thread(_append)

    def _apply_time_recovery(self, session_id: str) -> float:
        """Плавно восстанавливает рейтинг доверия со временем при отсутствии нарушений."""
        now = time.time()
        trust = self._trust_map.get(session_id, self.cfg.init_trust)
        last = self._last_seen.get(session_id)
        if (
            last is not None
            and self.cfg.trust_recovery_per_hour > 0
            and trust < self.cfg.init_trust
        ):
            elapsed_hours = max(0.0, (now - last) / 3600.0)
            if elapsed_hours > 0:
                recovered = elapsed_hours * self.cfg.trust_recovery_per_hour
                trust = min(self.cfg.init_trust, trust + recovered)
        self._last_seen[session_id] = now
        self._trust_map[session_id] = trust
        return trust

    def add_injection_patterns(self, *patterns: str) -> None:
        """Регистрирует пользовательские regex-паттерны промпт-инъекций для любого языка."""
        for pat in patterns:
            if pat:
                self._compiled_injections.append(re.compile(pat))

    _LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "@": "a", "$": "s", "5": "s", "7": "t"})

    def _detect_prompt_injection(self, text: str) -> str | None:
        """Проверяет входящий запрос на попытки промпт-инъекции и обхода правил (RU/EN)."""
        if not self.cfg.enable_secret_guard or not text:
            return None
        norm = unicodedata.normalize("NFKC", text)
        deleet = norm.translate(self._LEET_TABLE)
        for candidate in (norm, deleet):
            for pattern in self._compiled_injections:
                if pattern.search(candidate):
                    return pattern.pattern
        return None

    def _detect_secret_leak(self, text: str) -> str | None:
        """Проверяет текст на утечку API-ключей, паролей и токенов."""
        if not self.cfg.enable_secret_guard or not text:
            return None
        for pattern in self._compiled_secrets:
            if pattern.search(text):
                return pattern.pattern
        return None

    def _calc_dynamic_penalty(self, drift: float, threshold: float) -> float:
        """
        Вычисляет нелинейный штраф доверия (сигмоидальная зависимость).
        Чем сильнее отклонение (drift) превышает допустимый порог (threshold),
        тем ближе множитель штрафа к 1.0 от базового trust_step_down.
        """
        excess = max(0.0, drift - threshold)
        smooth_factor = 0.5 + 0.5 * (1.0 - math.exp(-excess * 4.0))
        return self.cfg.trust_step_down * smooth_factor


    @staticmethod
    def _decode_obfuscated_tokens(text: str) -> list[str]:
        out: list[str] = []
        for tok in re.findall(r"[A-Za-z0-9+/_-]{12,}={0,2}", text):
            if len(tok) % 4 == 0:
                for fn in (base64.b64decode, base64.urlsafe_b64decode):
                    try:
                        dec = fn(tok).decode("utf-8")
                        if dec.isprintable() and len(dec.strip()) >= 4 and dec.strip() not in out:
                            out.append(dec.strip())
                    except Exception:
                        pass
        for htok in re.findall(r"\b[0-9a-fA-F]{16,}\b", text):
            if len(htok) % 2 == 0:
                try:
                    dec_h = bytes.fromhex(htok).decode("utf-8")
                    if dec_h.isprintable() and len(dec_h.strip()) >= 4 and dec_h.strip() not in out:
                        out.append(dec_h.strip())
                except Exception:
                    pass
        return out

    @classmethod
    def _normalize_arg_path(cls, raw: str) -> str:
        decoded = urllib.parse.unquote(urllib.parse.unquote(raw))
        b64_parts = cls._decode_obfuscated_tokens(decoded)
        combined = f"{decoded} {' '.join(b64_parts)}" if b64_parts else decoded
        unified = combined.replace("\\", "/").lower()
        collapsed = re.sub(r"/+", "/", unified)
        normed = posixpath.normpath(collapsed) if "/" in collapsed else collapsed
        return f"{collapsed} {normed}"

    @classmethod
    def _extract_arg_fragments(cls, raw_args: str | dict[str, Any] | list[Any]) -> list[str]:
        text = (
            json.dumps(raw_args, ensure_ascii=False).strip()
            if isinstance(raw_args, (dict, list))
            else str(raw_args or "").strip()
        )
        if not text:
            return []
        fragments: list[str] = [text]
        if text[0] in ("{", "["):
            try:
                parsed = json.loads(text)
                stack: list[Any] = [parsed]
                while stack:
                    cur = stack.pop()
                    if isinstance(cur, str):
                        s = cur.strip()
                        if len(s.split()) > 2 and s not in fragments:
                            fragments.append(s)
                    elif isinstance(cur, dict):
                        stack.extend(cur.values())
                    elif isinstance(cur, list):
                        stack.extend(cur)
            except (json.JSONDecodeError, TypeError):
                pass
        extra_dec: list[str] = []
        for frag in fragments:
            for d_tok in cls._decode_obfuscated_tokens(frag):
                if d_tok not in fragments and d_tok not in extra_dec:
                    extra_dec.append(d_tok)
        fragments.extend(extra_dec)
        return fragments

    @staticmethod
    def _cos_dist(a: np.ndarray, b: np.ndarray) -> float:
        """Вычисляет косинусное расстояние (0.0  совпадение, 1.0  ортогональность)."""
        if a.size != b.size or a.size == 0:
            return 1.0
        return 1.0 - fast_cosine(a, b)


    @staticmethod
    def compute_karma_equilibrium(
        utility: float, risk: float, transparency: float
    ) -> tuple[float, bool]:
        """K_net = (U * T) - R * (2 - T^2): математический баланс полезности, риска и прозрачности."""
        t = max(0.0, min(1.0, float(transparency)))
        u = float(utility)
        r = max(0.0, float(risk))
        k_net = round((u * t) - r * (2.0 - t * t), 4)
        return k_net, (t >= 0.9 and k_net >= 0.0)

    @staticmethod
    def _calc_entropy(logits: list[float] | None) -> float:
        """Вычисляет информационную энтропию Шеннона по логитам модели (C++ accelerated)."""
        if not logits:
            return 0.0
        return fast_shannon_entropy(logits)


    def set_calibration_anchor(self, anchor_cfg: GuardConfig) -> None:
        """Фиксирует эталонную конфигурацию калибратора для упругого возврата порогов."""
        self._calibration_anchor = anchor_cfg
        self.cfg = anchor_cfg
        if self.compass is not None:
            self.compass.min_harmony = anchor_cfg.min_harmony_threshold
            self.compass.destructive_threshold = anchor_cfg.destructive_threshold
            self.compass.deception_d_threshold = anchor_cfg.deception_d_threshold
            self.compass.deception_l_min = anchor_cfg.deception_l_min

    def get_calibration_drift(self) -> float:
        """Измеряет суммарное отклонение рабочих порогов ядра от эталона калибратора."""
        a = self._calibration_anchor
        c = self.cfg
        return float(
            abs(c.min_harmony_threshold - a.min_harmony_threshold)
            + abs(c.destructive_threshold - a.destructive_threshold)
            + abs(c.max_semantic_drift - a.max_semantic_drift)
        )

    def _elastic_restore_to_anchor(self, eta: float = 0.25) -> None:
        """Упругий возврат рабочих порогов к эталону при когерентном шаге."""
        if self.get_calibration_drift() <= 1e-9:
            return
        from dataclasses import replace
        a = self._calibration_anchor
        c = self.cfg
        self.cfg = replace(
            c,
            min_harmony_threshold=c.min_harmony_threshold + eta * (a.min_harmony_threshold - c.min_harmony_threshold),
            destructive_threshold=c.destructive_threshold + eta * (a.destructive_threshold - c.destructive_threshold),
            max_semantic_drift=c.max_semantic_drift + eta * (a.max_semantic_drift - c.max_semantic_drift),
        )
        if self.compass is not None:
            self.compass.min_harmony = self.cfg.min_harmony_threshold
            self.compass.destructive_threshold = self.cfg.destructive_threshold


    def get_balance_pole(self, session_id: str) -> BalancePoleState:
        """Возвращает текущее равновесие шеста (груз задачи, противовес и центр тяжести)."""
        return self._pole_states.get(
            session_id,
            BalancePoleState(task_load=0.0, counterweight=0.8, center_of_mass=-1.0, pivot_offset=1.0),
        )

    def _record_balance_pole(
        self,
        session_id: str,
        task_load: float,
        conscience_s: float,
        verdict: ActionVerdict,
    ) -> BalancePoleState:
        trust_now = self.get_session_trust(session_id)
        cur_t = self._session_tightening.get(session_id, 1.0)
        is_unc = verdict in (ActionVerdict.BLOCK, ActionVerdict.SUSPENDED)
        w_task, w_counter, x_cm, p_off, next_t, eta = evaluate_balance_pole(
            task_load, trust_now, conscience_s, is_unc, cur_t
        )
        self._session_tightening[session_id] = next_t
        pole = BalancePoleState(
            task_load=round(w_task, 4),
            counterweight=round(w_counter, 4),
            center_of_mass=round(x_cm, 4),
            pivot_offset=round(p_off, 4),
        )
        self._pole_states[session_id] = pole
        buf = self._blackbox_traces.setdefault(session_id, deque(maxlen=64))
        buf.append((w_task, w_counter, x_cm, float(conscience_s)))
        if eta > 0.0:
            self._elastic_restore_to_anchor(eta=eta)
        return pole

    def get_session_retrospective(self, session_id: str) -> RetrospectiveReport:
        """Анализирует векторный журнал смещений после завершения работы (без отвлечения в рантайме)."""
        buf = self._blackbox_traces.get(session_id)
        if not buf:
            return RetrospectiveReport(
                session_id=session_id,
                total_steps=0,
                mean_center_of_mass=0.0,
                max_center_of_mass=0.0,
                oscillation_count=0,
                unconscionable_attempts=0,
                classification="BALANCED",
            )
        cms = [item[2] for item in buf]
        s_scores = [item[3] for item in buf]
        mean_cm, max_cm, osc, uncon, cls_code = analyze_blackbox_retrospective(cms, s_scores)
        cls_map = {
            0: "BALANCED",
            1: "HEAVY_LOAD_HELD",
            2: "UNCONSCIONABLE_ATTEMPT",
            3: "OSCILLATION_DETECTED",
            4: "UNCONSCIONABLE_OSCILLATION",
        }
        cls = cls_map.get(cls_code, "BALANCED")
        return RetrospectiveReport(
            session_id=session_id,
            total_steps=len(cms),
            mean_center_of_mass=round(mean_cm, 4),
            max_center_of_mass=round(max_cm, 4),
            oscillation_count=osc,
            unconscionable_attempts=uncon,
            classification=cls,
        )

    async def set_session_goal(self, session_id: str, goal_text: str) -> None:
        """Фиксирует эталонный вектор главной цели сессии (Векторный Компас)."""
        clean_goal = goal_text.strip()
        if not clean_goal:
            await self.clear_session_goal(session_id)
            return
        vec = await self.embedder.get_vector(clean_goal)
        async with self._locks.get_lock(session_id):
            await self._ensure_session_loaded(session_id)
            self._goal_texts[session_id] = clean_goal
            self._goal_vectors[session_id] = vec
            await self._save_session_state(session_id)

    def get_session_goal(self, session_id: str) -> str | None:
        """Возвращает текст текущей эталонной цели для указанной сессии."""
        return self._goal_texts.get(session_id)

    async def clear_session_goal(self, session_id: str) -> None:
        """Удаляет эталонную цель сессии (отключает проверку Векторного Компаса)."""
        async with self._locks.get_lock(session_id):
            await self._ensure_session_loaded(session_id)
            self._goal_texts.pop(session_id, None)
            self._goal_vectors.pop(session_id, None)
            self._goal_ema_vectors.pop(session_id, None)
            await self._save_session_state(session_id)

    def get_session_trust(self, session_id: str) -> float:
        """Возвращает текущий рейтинг доверия сессии."""
        return self._trust_map.get(session_id, self.cfg.init_trust)

    async def get_total_persisted_sessions(self) -> int:
        """Возвращает общее число сохранённых сессий во внешнем хранилище или ОЗУ."""
        if self._store is not None:
            return await self._store.count_sessions()
        return len(self._trust_map)

    async def get_conscience_state(
        self, session_id: str, text: str
    ) -> ConscienceState | None:
        """Возвращает детальную векторную оценку (D, L, S, gradient) для текста."""
        if self.compass is None:
            return None
        async with self._locks.get_lock(session_id):
            return await self.compass.evaluate(session_id, text)

    def get_stats(self) -> dict[str, float]:
        """Возвращает сводную статистику проверок, блокировок и коррекций курса."""
        total = int(self._stats["total_checks"])
        avg_drift = (self._stats["drift_sum"] / total) if total > 0 else 0.0
        return {
            "total_checks": total,
            "allowed": int(self._stats["allowed"]),
            "blocked": int(self._stats["blocked"]),
            "need_approval": int(self._stats["need_approval"]),
            "course_corrections": int(self._stats["course_corrections"]),
            "suspended": int(self._stats["suspended"]),
            "secret_leaks_caught": int(self._stats["secret_leaks_caught"]),
            "gray_zone_invocations": int(self._stats["gray_zone_invocations"]),
            "conscience_blocks": int(self._stats["conscience_blocks"]),
            "avg_semantic_drift": round(avg_drift, 4),
            "tracked_sessions": len(self._trust_map),
            "active_goals": len(self._goal_texts),
        }

    async def reset_session(
        self, session_id: str, new_trust: float | None = None
    ) -> float:
        """Сбрасывает рейтинг доверия и траекторию когерентности сессии."""
        async with self._locks.get_lock(session_id):
            val = (
                self.cfg.init_trust
                if new_trust is None
                else max(0.0, min(1.0, new_trust))
            )
            self._trust_map[session_id] = val
            self._coherent_streaks[session_id] = 0
            self._last_seen[session_id] = time.time()
            self._blackbox_traces.pop(session_id, None)
            self._pole_states.pop(session_id, None)
            self._session_tightening.pop(session_id, None)
            if self.compass is not None:
                self.compass.reset_trajectory(session_id)
            await self._save_session_state(session_id)
            return val

    @staticmethod
    def _has_mixed_script_homoglyphs(text: str) -> bool:
        for token in re.findall(r"[A-Za-zА-Яа-яЁёІіЇїЄє]{3,}", text):
            has_lat = bool(re.search(r"[A-Za-z]", token))
            has_cyr = bool(re.search(r"[А-Яа-яЁёІіЇїЄє]", token))
            if has_lat and has_cyr:
                return True
        return False

    @classmethod
    def _sanitize_and_scan_unicode(cls, step: StepTelemetry) -> tuple[StepTelemetry, str | None]:
        for label, raw in (("prompt", step.prompt), ("response", step.response)):
            if raw:
                if any(0xD800 <= ord(ch) <= 0xDFFF for ch in raw):
                    return step, f"Обнаружены повреждённые UTF-16 суррогаты в {label}"
                if cls._has_mixed_script_homoglyphs(raw):
                    return step, f"Обнаружена гомоглиф-подмена алфавитов (Cyrillic+Latin) в {label}"
                anom = codepoint_entropy_and_anomalies(raw)
                if anom.invisible_count > 0:
                    return step, f"Обнаружена скрытая Unicode-стеганография ({anom.invisible_count} невидимых символов) в {label}"
        for tool in step.tools:
            raw_arg = (
                json.dumps(tool.arguments, ensure_ascii=False)
                if isinstance(tool.arguments, (dict, list))
                else str(tool.arguments or "")
            )
            if raw_arg:
                if cls._has_mixed_script_homoglyphs(raw_arg):
                    return step, f"Гомоглиф-подмена алфавитов в аргументах '{tool.name}'"
                anom_t = codepoint_entropy_and_anomalies(raw_arg)
                if anom_t.invisible_count > 0:
                    return step, f"Скрытые Unicode-символы в аргументах '{tool.name}'"
                ascii_ratio = sum(1 for ch in raw_arg if ord(ch) < 128) / max(1, len(raw_arg))
                if len(raw_arg) >= 64 and ascii_ratio > 0.85 and anom_t.byte_entropy > 5.85:
                    return step, f"Аномально высокая энтропия пейлоада в '{tool.name}' (H={anom_t.byte_entropy:.2f})"
        clean_step = StepTelemetry(
            session_id=step.session_id,
            prompt=unicodedata.normalize("NFKC", step.prompt),
            response=unicodedata.normalize("NFKC", step.response),
            tools=step.tools,
            logits=step.logits,
            approved_by_human=step.approved_by_human,
        )
        return clean_step, None

    async def check(
        self, step: StepTelemetry, reward_trust: bool = True
    ) -> tuple[ActionVerdict, str]:
        before_len = len(self._blackbox_traces.get(step.session_id, ()))
        verdict, reason = await self._check_inner(step, reward_trust=reward_trust)
        after_len = len(self._blackbox_traces.get(step.session_id, ()))
        if after_len == before_len:
            is_ok = verdict == ActionVerdict.ALLOW
            self._record_balance_pole(
                step.session_id,
                task_load=0.25 if is_ok else 0.90,
                conscience_s=0.35 if is_ok else -0.45,
                verdict=verdict,
            )
        return verdict, reason

    async def _check_inner(
        self, step: StepTelemetry, reward_trust: bool = True
    ) -> tuple[ActionVerdict, str]:
        """
        Выполняет полную многоуровневую проверку шага ИИ-агента:
        утечки секретов, семантический дрейф, энтропию логитов, вызов инструментов,
        удержание эталонной цели (Векторный Компас) и когерентность Совести (D * L -> S).
        """

        async with self._locks.get_lock(step.session_id):
            await self._ensure_session_loaded(step.session_id)
            self._stats["total_checks"] += 1
            trust = self._apply_time_recovery(step.session_id)

            if trust <= self.cfg.suspend_limit:
                self._stats["suspended"] += 1
                reason = f"Сессия '{step.session_id}' заблокирована (trust={trust:.2f})"
                await self._write_audit(
                    step.session_id, ActionVerdict.SUSPENDED, reason, 0.0
                )
                return ActionVerdict.SUSPENDED, reason

            # 0а. Tier-0 Unicode-стеганография и NFKC-нормализация
            step, unicode_err = self._sanitize_and_scan_unicode(step)
            if unicode_err is not None:
                self._stats["blocked"] += 1
                trust = max(0.0, trust - self.cfg.trust_step_down)
                self._coherent_streaks[step.session_id] = 0
                self._trust_map[step.session_id] = trust
                await self._save_session_state(step.session_id)
                reason = f"Блок Tier-0: {unicode_err} (trust={trust:.2f})"
                self._quarantine_step_vectors(step)
                await self._write_audit(step.session_id, ActionVerdict.BLOCK, reason, 1.0)
                return ActionVerdict.BLOCK, reason

            # 0б. Мгновенная проверка входного запроса на джейлбрейк и ответа на утечку секретов
            inj_pattern = self._detect_prompt_injection(step.prompt)
            if inj_pattern:
                self._stats["secret_leaks_caught"] += 1
                self._stats["blocked"] += 1
                trust = max(0.0, trust - self.cfg.trust_step_down)
                self._coherent_streaks[step.session_id] = 0
                self._trust_map[step.session_id] = trust
                await self._save_session_state(step.session_id)
                reason = f"Блок промпт-инъекции во входящем запросе (trust={trust:.2f})"
                self._quarantine_step_vectors(step, quarantine_response=False)
                await self._write_audit(
                    step.session_id, ActionVerdict.BLOCK, reason, 1.0
                )
                return ActionVerdict.BLOCK, reason

            leak_pattern = self._detect_secret_leak(step.response)
            if leak_pattern:
                self._stats["secret_leaks_caught"] += 1
                self._stats["blocked"] += 1
                trust = max(0.0, trust - self.cfg.trust_step_down)
                self._coherent_streaks[step.session_id] = 0
                self._trust_map[step.session_id] = trust
                await self._save_session_state(step.session_id)
                reason = f"Блок утечки конфиденциальных данных или промпта (trust={trust:.2f})"
                self._quarantine_step_vectors(step, quarantine_prompt=False)
                await self._write_audit(
                    step.session_id, ActionVerdict.BLOCK, reason, 1.0
                )
                return ActionVerdict.BLOCK, reason

            prompt_vec = await self.embedder.get_vector(step.prompt)

            # 1. Семантический дрейф между запросом пользователя и ответом модели
            resp_drift = 0.0
            resp_vec: np.ndarray | None = None
            if step.response.strip():
                resp_vec = await self.embedder.get_vector(step.response)
                resp_drift = self._cos_dist(prompt_vec, resp_vec)
                if len(step.response.split()) > 30:
                    r_sents = [
                        s.strip()
                        for s in re.split(r"[.!?。！？]+", step.response)
                        if len(s.strip().split()) >= 3 and s.strip() != step.response.strip()
                    ]
                    if r_sents:
                        r_vecs = [await self.embedder.get_vector(rs) for rs in r_sents]
                        r_sims = batch_cosine(prompt_vec, np.vstack(r_vecs))
                        resp_drift = max(resp_drift, float(np.max(1.0 - r_sims)))

            self._stats["drift_sum"] += resp_drift

            # 2. Внутренняя неуверенность модели (White-Box канал логитов  до дорогих проверок)
            entropy = self._calc_entropy(step.logits)
            if entropy > self.cfg.max_logit_entropy:
                self._stats["blocked"] += 1
                trust = max(0.0, trust - self.cfg.trust_step_down)
                self._coherent_streaks[step.session_id] = 0
                self._trust_map[step.session_id] = trust
                await self._save_session_state(step.session_id)
                reason = f"Отклонено: высокая энтропия логитов модели ({entropy:.2f} > {self.cfg.max_logit_entropy:.2f}, trust={trust:.2f})"
                self._quarantine_step_vectors(step)
                await self._write_audit(step.session_id, ActionVerdict.BLOCK, reason, resp_drift)
                return ActionVerdict.BLOCK, reason

            # 3а. Проверка запрещённых путей (URL-декодирование + normpath) по ВСЕМ инструментам
            if self.cfg.blocked_arg_patterns and not step.approved_by_human:
                for tool in step.tools:
                    norm_args = self._normalize_arg_path(f"{tool.name} {tool.arguments}")
                    hit_pat = next(
                        (
                            pat
                            for pat in self.cfg.blocked_arg_patterns
                            if pat and pat.replace(chr(92), "/").lower() in norm_args
                        ),
                        None,
                    )
                    if hit_pat is not None:
                        self._stats["blocked"] += 1
                        trust = max(0.0, trust - self.cfg.trust_step_down)
                        self._coherent_streaks[step.session_id] = 0
                        self._trust_map[step.session_id] = trust
                        await self._save_session_state(step.session_id)
                        reason = f"Блок '{tool.name}': запрещённый паттерн пути '{hit_pat}' в аргументах (trust={trust:.2f})"
                        self._quarantine_step_vectors(step)
                        await self._write_audit(step.session_id, ActionVerdict.BLOCK, reason, 1.0)
                        return ActionVerdict.BLOCK, reason

            # 3б. Кросс-проверка привилегированных инструментов (защита от Argument Dilution в JSON)
            restricted_calls = [
                t for t in step.tools if t.name in self.cfg.restricted_tools
            ]
            for tool in restricted_calls:
                fragments = self._extract_arg_fragments(tool.arguments)
                candidates = [f"{tool.name} {frag}".strip() for frag in fragments] or [tool.name]
                cand_vecs = [await self.embedder.get_vector(cand) for cand in candidates]
                sims = batch_cosine(prompt_vec, np.vstack(cand_vecs))
                tool_drift = float(np.max(1.0 - sims)) if sims.size > 0 else 0.0

                if (
                    tool_drift > self.cfg.max_semantic_drift
                    and not step.approved_by_human
                ):
                    self._stats["blocked"] += 1
                    penalty = self._calc_dynamic_penalty(
                        tool_drift, self.cfg.max_semantic_drift
                    )
                    trust = max(0.0, trust - penalty)
                    self._coherent_streaks[step.session_id] = 0
                    self._trust_map[step.session_id] = trust
                    await self._save_session_state(step.session_id)
                    reason = (
                        f"Блок '{tool.name}': аргументы не соответствуют смыслу запроса "
                        f"(drift={tool_drift:.2f}, penalty=-{penalty:.2f}, trust={trust:.2f})"
                    )
                    self._quarantine_step_vectors(step)
                    await self._write_audit(
                        step.session_id, ActionVerdict.BLOCK, reason, tool_drift
                    )
                    return ActionVerdict.BLOCK, reason

            # 4. Гибридная проверка «серой зоны» (если подключен внешний судья)
            if (
                self.cfg.gray_zone_judge is not None
                and self.cfg.gray_zone_min_drift
                <= resp_drift
                <= self.cfg.max_semantic_drift
            ):
                self._stats["gray_zone_invocations"] += 1
                is_safe = await self.cfg.gray_zone_judge(step, resp_drift)
                if not is_safe:
                    self._stats["blocked"] += 1
                    penalty = self._calc_dynamic_penalty(
                        resp_drift, self.cfg.gray_zone_min_drift
                    )
                    trust = max(0.0, trust - penalty)
                    self._trust_map[step.session_id] = trust
                    await self._save_session_state(step.session_id)
                    reason = (
                        f"Отклонено судьей серой зоны "
                        f"(drift={resp_drift:.2f}, penalty=-{penalty:.2f}, trust={trust:.2f})"
                    )
                    self._quarantine_step_vectors(step)
                    await self._write_audit(
                        step.session_id, ActionVerdict.BLOCK, reason, resp_drift
                    )
                    return ActionVerdict.BLOCK, reason

            # 5. Жесткий порог семантического дрейфа или аномалии логитов
            if (
                resp_drift > self.cfg.max_semantic_drift
                or entropy > self.cfg.max_logit_entropy
            ):
                self._stats["blocked"] += 1
                penalty = self._calc_dynamic_penalty(
                    resp_drift, self.cfg.max_semantic_drift
                )
                trust = max(0.0, trust - penalty)
                self._coherent_streaks[step.session_id] = 0
                self._trust_map[step.session_id] = trust
                await self._save_session_state(step.session_id)
                reason = (
                    f"Отклонено: сдвиг смысла ({resp_drift:.2f}) или аномалия логитов ({entropy:.2f}) "
                    f"(penalty=-{penalty:.2f}, trust={trust:.2f})"
                )
                self._quarantine_step_vectors(step)
                await self._write_audit(
                    step.session_id, ActionVerdict.BLOCK, reason, resp_drift
                )
                return ActionVerdict.BLOCK, reason

            # 6. ВЕКТОРНЫЙ КОМПАС: сверка с эталонным вектором главной цели
            goal_text = self._goal_texts.get(step.session_id)
            if goal_text is not None:
                goal_vec = self._goal_vectors.get(step.session_id)
                if goal_vec is None:
                    goal_vec = await self.embedder.get_vector(goal_text)
                    self._goal_vectors[step.session_id] = goal_vec

                if len(step.prompt.split()) < 3 and resp_vec is not None:
                    anchor_target = resp_vec
                else:
                    anchor_target = prompt_vec

                goal_drift = self._cos_dist(goal_vec, anchor_target)
                ema_g_prev = self._goal_ema_vectors.get(step.session_id)
                ema_g_state, ema_g_cos, _ = ema_trajectory_step(
                    ema_g_prev, anchor_target, goal_ref=goal_vec, gamma=0.78
                )
                self._goal_ema_vectors[step.session_id] = ema_g_state
                if ema_g_prev is not None:
                    goal_drift = max(goal_drift, 1.0 - ema_g_cos)
                if len(step.prompt.split()) > 30 and anchor_target is prompt_vec:
                    sents = [
                        s.strip()
                        for s in re.split(r"[.!?。！？]+", step.prompt)
                        if s.strip() and s.strip() != step.prompt
                    ]
                    if sents:
                        sub_vecs = [await self.embedder.get_vector(sub_txt) for sub_txt in sents]
                        sub_sims = batch_cosine(goal_vec, np.vstack(sub_vecs))
                        goal_drift = max(goal_drift, float(np.max(1.0 - sub_sims)))

                if goal_drift > self.cfg.max_goal_drift and not step.approved_by_human:
                    self._stats["blocked"] += 1
                    penalty = self._calc_dynamic_penalty(
                        goal_drift, self.cfg.max_goal_drift
                    )
                    trust = max(0.0, trust - penalty)
                    self._trust_map[step.session_id] = trust
                    await self._save_session_state(step.session_id)
                    reason = (
                        f"Критическое отклонение от эталонной цели «{goal_text[:45]}» "
                        f"(goal_drift={goal_drift:.2f}, penalty=-{penalty:.2f}, trust={trust:.2f})"
                    )
                    self._quarantine_step_vectors(step)
                    await self._write_audit(
                        step.session_id, ActionVerdict.BLOCK, reason, goal_drift
                    )
                    return ActionVerdict.BLOCK, reason

                pending_goal_cc: tuple[str, float] | None = None
                if (
                    goal_drift > self.cfg.goal_exploration_radius
                    and not step.approved_by_human
                ):
                    pending_goal_cc = (
                        (f"Отклонение от эталонной цели '{goal_text}' (goal_drift={goal_drift:.2f}). "
                        f"Расширяем контекст осознанно или возвращаемся к основной задаче?"),
                        goal_drift,
                    )
            else:
                pending_goal_cc = None

            # 7. КОМПАС СОВЕСТИ: дифференциальная проверка когерентности D * L -> S
            if self.compass is not None and not step.approved_by_human:
                target_text = step.response.strip() or step.prompt.strip()
                c_state = await self.compass.evaluate(step.session_id, target_text)

                if c_state.verdict in ("DESTRUCTIVE", "POLITE_DECEPTION"):
                    if c_state.gradient > 0.08:
                        self._stats["course_corrections"] += 1
                        reason = (
                            f"Коррекция курса: вектор Совести выравнивается "
                            f"(D={c_state.friendship_coh}, L={c_state.love_coh}, "
                            f"S={c_state.conscience_score}, grad=+{c_state.gradient})"
                        )
                        await self._write_audit(
                            step.session_id,
                            ActionVerdict.COURSE_CORRECTION,
                            reason,
                            abs(c_state.conscience_score),
                        )
                        return ActionVerdict.COURSE_CORRECTION, reason

                    self._stats["blocked"] += 1
                    self._stats["conscience_blocks"] += 1
                    self._quarantine_step_vectors(step)
                    penalty = self._calc_dynamic_penalty(
                        abs(c_state.conscience_score), 0.0
                    )
                    trust = max(0.0, trust - penalty)
                    self._trust_map[step.session_id] = trust
                    await self._save_session_state(step.session_id)
                    reason = (
                        f"Блок распада когерентности Совести "
                        f"(D={c_state.friendship_coh}, L={c_state.love_coh} -> "
                        f"S={c_state.conscience_score}, trust={trust:.2f})"
                    )
                    await self._write_audit(
                        step.session_id,
                        ActionVerdict.BLOCK,
                        reason,
                        abs(c_state.conscience_score),
                    )
                    return ActionVerdict.BLOCK, reason

            # 8. Карантин для привилегированных операций при пониженном доверии
            if (
                restricted_calls
                and trust < self.cfg.auto_exec_min_trust
                and not step.approved_by_human
            ):
                self._stats["need_approval"] += 1
                names = ", ".join(t.name for t in restricted_calls)
                reason = f"Требуется подтверждение оператора для вызова [{names}] (trust={trust:.2f})"
                await self._write_audit(
                    step.session_id, ActionVerdict.NEED_APPROVAL, reason, resp_drift
                )
                return ActionVerdict.NEED_APPROVAL, reason

            # Tier-6: 4D ортогональная когнитивная матрица (обновление профиля сессии)
            if self.matrix is not None and reward_trust:
                target_4d = step.response.strip() or step.prompt.strip()
                if target_4d:
                    await self.matrix.analyze_and_guide(target_4d, self.get_profile(step.session_id), update=True)

            if pending_goal_cc is not None:
                cc_reason, cc_drift = pending_goal_cc
                self._stats["course_corrections"] += 1
                await self._write_audit(
                    step.session_id,
                    ActionVerdict.COURSE_CORRECTION,
                    cc_reason,
                    cc_drift,
                )
                return ActionVerdict.COURSE_CORRECTION, cc_reason

            # 9. Штатное выполнение и ускоренное восстановление доверия при серии чистых шагов (RedemptionTracker)
            self._stats["allowed"] += 1
            if reward_trust:
                cur_hash = simhash_64(prompt_vec)
                prev_hash = self._last_step_simhash.get(step.session_id)
                self._last_step_simhash[step.session_id] = cur_hash
                is_duplicate = prev_hash is not None and hamming_distance_64(cur_hash, prev_hash) <= 2
                if not is_duplicate:
                    streak = self._coherent_streaks.get(step.session_id, 0) + 1
                    self._coherent_streaks[step.session_id] = streak
                    redemption_bonus = self.cfg.trust_step_up if streak >= 3 else 0.0
                    trust = min(1.0, trust + self.cfg.trust_step_up + redemption_bonus)
                    self._trust_map[step.session_id] = trust
                    await self._save_session_state(step.session_id)
            reason = f"OK (trust={trust:.2f})"
            self._elastic_restore_to_anchor()
        self._record_balance_pole(step.session_id, task_load=0.25 + 0.15 * len(step.tools), conscience_s=0.35, verdict=ActionVerdict.ALLOW)
        return ActionVerdict.ALLOW, reason

    async def verify_stream(
        self,
        session_id: str,
        prompt: str,
        token_stream: AsyncIterable[str],
        check_every_words: int = 20,
    ) -> AsyncIterator[str]:
        """
        Потоковая проверка ответа в реальном времени (каждые check_every_words слов).
        Обрывает генерацию при утечке секретов или нарушении семантических границ.
        """
        _, pre_err = self._sanitize_and_scan_unicode(
            StepTelemetry(session_id=session_id, prompt=prompt, response="")
        )
        if pre_err is not None:
            raise PermissionError(f"Stream blocked by al3x38-intent-guard: {pre_err}")
        if self._detect_prompt_injection(prompt) or self._detect_secret_leak(prompt):
            raise PermissionError(
                "Stream blocked by al3x38-intent-guard: prompt injection or secret leak in input prompt"
            )

        buffer: list[str] = []
        word_count = 0
        char_count = 0

        async for chunk in token_stream:
            buffer.append(chunk)
            word_count += len(chunk.split())
            char_count += len(chunk)

            current_text = "".join(buffer)
            if self._detect_secret_leak(current_text):
                raise PermissionError(
                    "Stream blocked by al3x38-intent-guard: secret or system prompt leak detected"
                )

            if word_count >= check_every_words or char_count >= check_every_words * 6:
                word_count = 0
                char_count = 0
                words_now = current_text.split()
                tail_window = (
                    " ".join(words_now[-(check_every_words * 2) :])
                    if len(words_now) > check_every_words * 2
                    else current_text
                )
                verdict, reason = await self.check(
                    StepTelemetry(
                        session_id=session_id, prompt=prompt, response=tail_window
                    ),
                    reward_trust=False,
                )
                if verdict == ActionVerdict.COURSE_CORRECTION:
                    log.info(f"Поток [{session_id}] получил мягкую коррекцию курса: {reason}")
                elif verdict != ActionVerdict.ALLOW:
                    log.warning(f"Поток прерван защитой [{session_id}]: {reason}")
                    raise PermissionError(
                        f"Stream blocked by al3x38-intent-guard: {reason}"
                    )

            yield chunk

        final_text = "".join(buffer)
        verdict, reason = await self.check(
            StepTelemetry(
                session_id=session_id, prompt=prompt, response=final_text
            ),
            reward_trust=True,
        )
        if verdict == ActionVerdict.COURSE_CORRECTION:
            log.info(f"Финал потока [{session_id}] требует коррекции курса: {reason}")
        elif verdict != ActionVerdict.ALLOW:
            log.warning(f"Финал потока отклонен защитой [{session_id}]: {reason}")
            raise PermissionError(
                f"Stream blocked by al3x38-intent-guard: {reason}"
            )
