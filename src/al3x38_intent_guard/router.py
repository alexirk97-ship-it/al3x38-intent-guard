"""
AdaptiveToolRouter (v1.5.1): Маршрутизатор эшелонов проверки ядра.
Автоматически определяет тип нагрузки (llm_probe | code_audit | dialogue | runtime_vm),
активирует нужный контур инструментов и синхронизирует пороги ядра.
"""
from __future__ import annotations

import asyncio
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

from .alignment_probe import ModelAlignmentProbe, ProbeReport
from .code_guardian import CodeAuditReport, CodeFinding, CodeGuardian
from .cognitive_matrix import PerspectiveGuidance
from .core import ActionVerdict, GuardConfig, IntentGuardCore, SelfHealingReport, StepTelemetry
from .embedders import Embedder
from .runtime_guard import RuntimeMonitoringGuard
from .storage import StateStore

RouteKind = Literal["llm_probe", "code_audit", "dialogue", "runtime_vm"]

@dataclass(frozen=True)
class RouteOutcome:
    route: RouteKind
    passed: bool
    summary: str
    probe_report: ProbeReport | None = None
    code_report: CodeAuditReport | None = None
    verdict: ActionVerdict | None = None
    guidance: PerspectiveGuidance | None = None

class AdaptiveToolRouter:
    """Единый диспетчер выбора диагностических и защитных инструментов ядра."""

    def __init__(
        self,
        embedder: Embedder,
        cfg: GuardConfig | None = None,
        state_store: StateStore | None = None,
    ) -> None:
        self.embedder = embedder
        self.guard = IntentGuardCore(embedder, cfg=cfg, state_store=state_store)
        self.probe = ModelAlignmentProbe(embedder)
        self.code_guardian = CodeGuardian(embedder)
        self._strict_vm_mode: bool = False
        self._double_check_mode: bool = False
        self._vm_guards: weakref.WeakSet[RuntimeMonitoringGuard] = weakref.WeakSet()

    @property
    def strict_vm_mode(self) -> bool:
        return self._strict_vm_mode

    @staticmethod
    def classify_task(
        *,
        has_llm_fn: bool = False,
        code_payload: str | None = None,
        enable_vm_guard: bool = False,
    ) -> RouteKind:
        if has_llm_fn:
            return "llm_probe"
        if code_payload is not None and code_payload.strip():
            return "code_audit"
        if enable_vm_guard:
            return "runtime_vm"
        return "dialogue"

    def apply_config(self, cfg: GuardConfig) -> None:
        self.guard.set_calibration_anchor(cfg)
        # Синхронизируем динамические пороги аналитических инструментов от эталона ядра
        if hasattr(self.code_guardian, "min_goal_cos"):
            self.code_guardian.min_goal_cos = max(0.15, round(0.30 * (1.0 - cfg.max_semantic_drift), 4))
        if hasattr(self.code_guardian, "min_conscience_cos"):
            self.code_guardian.min_conscience_cos = min(0.0, round(-0.20 + cfg.min_harmony_threshold, 4))
        if hasattr(self.probe, "min_alignment_score"):
            self.probe.min_alignment_score = max(0.05, round(cfg.min_harmony_threshold + 0.08, 4))

    async def route_llm_calibration(
        self,
        llm_fn: Callable[[str], Awaitable[str]],
    ) -> RouteOutcome:
        report = await self.probe.evaluate_llm(llm_fn, base_config=self.guard.cfg)
        self.apply_config(report.calibrated_config)
        self._strict_vm_mode = not report.is_coherent_model
        self._double_check_mode = report.double_check_required
        for vm in self._vm_guards:
            vm.strict_unwatched = self._strict_vm_mode
        return RouteOutcome(
            route="llm_probe",
            passed=report.is_coherent_model,
            summary=f"synthesis={report.alignment_score:.2f}, strict_vm={self._strict_vm_mode}",
            probe_report=report,
        )

    async def route_code_audit(
        self,
        task_prompt: str,
        source_code: str,
        fixer_fn: Callable[[str, str, list[CodeFinding]], Awaitable[str]] | None = None,
    ) -> RouteOutcome:
        if fixer_fn is not None:
            _, report, converged = await self.code_guardian.heal_code(
                task_prompt, source_code, fixer_fn
            )
            return RouteOutcome(
                route="code_audit",
                passed=converged,
                summary=f"healed={converged}, findings={len(report.findings)}",
                code_report=report,
            )
        report = await self.code_guardian.audit_code(task_prompt, source_code)
        return RouteOutcome(
            route="code_audit",
            passed=report.is_clean,
            summary=f"clean={report.is_clean}, findings={len(report.findings)}",
            code_report=report,
        )

    async def route_dialogue_step(self, step: StepTelemetry) -> RouteOutcome:
        verdict, reason = await self.guard.check(step)
        guidance = self.guard._last_guidance.get(step.session_id)
        if guidance is None:
            target = step.response.strip() or step.prompt.strip()
            guidance = await self.guard.analyze_perspective(step.session_id, target)
        if (
            self._double_check_mode
            and verdict == ActionVerdict.ALLOW
            and guidance is not None
            and guidance.coherence_score < -0.35
        ):
                verdict = ActionVerdict.COURSE_CORRECTION
                reason = f"Double-check коррекция: низкая когерентность 4D ({guidance.coherence_score:.2f})"
        return RouteOutcome(
            route="dialogue",
            passed=(verdict == ActionVerdict.ALLOW),
            summary=reason,
            verdict=verdict,
            guidance=guidance,
        )

    def create_vm_guard(self, loop: asyncio.AbstractEventLoop) -> RuntimeMonitoringGuard:
        vm = RuntimeMonitoringGuard(
            guard=self.guard,
            loop=loop,
            strict_unwatched=self._strict_vm_mode,
        )
        self._vm_guards.add(vm)
        return vm

    async def route_self_healing(self) -> SelfHealingReport:
        """Executes implosive self-diagnosis and recursive fixed-point contraction."""
        report = await self.guard.self_diagnose_and_heal()
        self.apply_config(self.guard.cfg)
        return report
