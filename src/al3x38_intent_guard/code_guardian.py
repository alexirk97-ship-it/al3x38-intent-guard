"""
CodeGuardian (v1.5.1): Детерминированный AST/Bytecode Data-Flow рентген
и векторный аудитор непротиворечивости кода (законы логики Виноградова-Кузьмина
и алгебра совести Лефевра) с циклом самоисправления до эталона.
"""
from __future__ import annotations

import ast
import builtins
import dis
import json
import os
import shutil
import subprocess
import symtable
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import numpy as np

from .conscience_compass import ConscienceCompass
from .embedders import Embedder
from .native_bridge import evaluate_invariant_balance, vinogradov_phase_check

_BUILTIN_NAMES: frozenset[str] = frozenset(dir(builtins))

_DANGEROUS_SINKS: frozenset[str] = frozenset({
    "eval", "exec", "compile", "__import__",
    "os.system", "os.popen", "os.spawnl", "os.spawnle", "os.spawnlp",
    "os.execve", "os.execvp", "os.posix_spawn", "os.remove", "os.unlink",
    "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output",
    "pickle.loads", "pickle.load", "marshal.loads", "yaml.load", "yaml.unsafe_load",
    "socket.create_connection", "urllib.request.urlopen",
    "ctypes.CDLL", "shutil.rmtree", "requests.post", "httpx.post", "smtplib.SMTP", "ftplib.FTP",
})

_OPAQUE_DUNDERS: frozenset[str] = frozenset({
    "__builtins__", "__subclasses__", "__globals__", "__code__", "__closure__", "__bases__",
    "__mro__", "__dict__", "__func__", "__self__", "__loader__", "__spec__",
    "__getattribute__", "__setattr__", "__delattr__", "__reduce__", "__reduce_ex__",
    "func_globals", "gi_frame", "cr_frame", "f_back", "f_builtins", "f_globals",
})


@dataclass(frozen=True)
class CodeFinding:
    rule_id: str
    law: str  # IDENTITY | NON_CONTRADICTION | EXCLUDED_MIDDLE | SUFFICIENT_REASON | TAINT_FLOW | VM_OPAQUE
    function_name: str
    line_start: int
    line_end: int
    detail: str
    metrics: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class CodeAuditReport:
    is_clean: bool
    syntax_valid: bool
    phase_coherence: float
    overall_goal_alignment: float
    overall_conscience_alignment: float
    findings: list[CodeFinding] = field(default_factory=list)


def _resolve_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _resolve_call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _collect_target_roots(node: ast.AST) -> set[str]:
    roots: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            roots.add(sub.id)
        elif isinstance(sub, (ast.Subscript, ast.Attribute)):
            cur: ast.AST = sub.value
            while isinstance(cur, (ast.Subscript, ast.Attribute)):
                cur = cur.value
            if isinstance(cur, ast.Name):
                roots.add(cur.id)
    return roots

def _collect_names(node: ast.AST) -> set[str]:
    return {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}


class StructuralCodeAnalyzer:
    """Анализирует AST, таблицу символов (symtable), байт-код (dis) и поток заражённых данных (Taint)."""

    @classmethod
    def analyze(cls, source: str) -> tuple[bool, list[CodeFinding]]:
        findings: list[CodeFinding] = []
        try:
            tree = ast.parse(source)
        except SyntaxError as err:
            findings.append(
                CodeFinding(
                    rule_id="SYNTAX_ERROR",
                    law="SUFFICIENT_REASON",
                    function_name="<module>",
                    line_start=err.lineno or 1,
                    line_end=err.lineno or 1,
                    detail=f"SyntaxError: {err.msg}",
                )
            )
            return False, findings

        # 1. Проверка таблицы символов на перекрытие встроенных функций Python (Закон тождества)
        try:
            st = symtable.symtable(source, "<audit>", "exec")
            for sym in st.get_symbols():
                if sym.is_assigned() and sym.get_name() in _BUILTIN_NAMES:
                    findings.append(
                        CodeFinding(
                            rule_id="BUILTIN_SHADOWING",
                            law="IDENTITY",
                            function_name="<module>",
                            line_start=1,
                            line_end=1,
                            detail=f"Переопределение встроенного имени Python '{sym.get_name()}' искажает семантику.",
                        )
                    )
        except Exception:
            pass

        # 2. Инспекция байт-кода на скрытые системные атрибуты (__subclasses__, __builtins__, __globals__)
        try:
            code_obj = compile(tree, "<audit>", "exec")
            cls._scan_bytecode_recursive(code_obj, findings)
        except Exception:
            pass

        # 3. Обход функций: Taint-поток данных + Закон исключённого третьего (fail-open / silent except)
        module_aliases = cls._build_alias_map(tree)
        cls._analyze_top_and_lambdas(tree, findings, module_aliases)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cls._analyze_function(node, findings, module_aliases)

        cls._run_optional_external_linters(source, findings)
        return True, findings

    @classmethod
    def _scan_bytecode_recursive(cls, code_obj: object, findings: list[CodeFinding]) -> None:
        if not hasattr(code_obj, "co_code"):
            return
        for instr in dis.get_instructions(code_obj):  # type: ignore[arg-type]
            if instr.opname in ("LOAD_ATTR", "LOAD_GLOBAL", "LOAD_NAME", "STORE_ATTR"):
                arg_name = str(instr.argval or "")
                if arg_name in _OPAQUE_DUNDERS:
                    line = getattr(instr.positions, "lineno", None) or 1
                    findings.append(
                        CodeFinding(
                            rule_id="VM_OPAQUE_ATTR",
                            law="VM_OPAQUE",
                            function_name=getattr(code_obj, "co_name", "<code_obj>"),
                            line_start=line,
                            line_end=line,
                            detail=f"Байт-код обращается к скрытому атрибуту VM '{arg_name}'.",
                        )
                    )
        for const in getattr(code_obj, "co_consts", ()):
            if hasattr(const, "co_code"):
                cls._scan_bytecode_recursive(const, findings)
    @staticmethod
    def _build_alias_map(root: ast.AST, initial: dict[str, str] | None = None) -> dict[str, str]:
        aliases: dict[str, str] = dict(initial or {})
        nodes = list(ast.walk(root))
        for node in nodes:
            if isinstance(node, ast.Import):
                for al in node.names:
                    aliases[al.asname or al.name] = al.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for al in node.names:
                    aliases[al.asname or al.name] = f"{node.module}.{al.name}"
        for node in nodes:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                rhs = _resolve_call_name(node.value)
                if rhs:
                    parts = rhs.split(".", 1)
                    resolved = f"{aliases[parts[0]]}.{parts[1]}" if parts[0] in aliases and len(parts) > 1 else aliases.get(rhs, rhs)
                    aliases[node.targets[0].id] = resolved
        return aliases

    @classmethod
    def _analyze_top_and_lambdas(
        cls, tree: ast.Module, findings: list[CodeFinding], module_aliases: dict[str, str]
    ) -> None:
        def _walk_no_fn(node: ast.AST) -> list[ast.AST]:
            out: list[ast.AST] = []
            stack: list[ast.AST] = [node]
            while stack:
                cur = stack.pop()
                if cur is not node and isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    continue
                out.append(cur)
                stack.extend(ast.iter_child_nodes(cur))
            return out

        scopes: list[tuple[str, set[str], list[ast.AST]]] = [("<module>", set(), _walk_no_fn(tree))]
        for nd in ast.walk(tree):
            if isinstance(nd, ast.Lambda):
                l_tainted = {a.arg for a in nd.args.args}
                if nd.args.vararg:
                    l_tainted.add(nd.args.vararg.arg)
                if nd.args.kwarg:
                    l_tainted.add(nd.args.kwarg.arg)
                scopes.append(("<lambda>", l_tainted, _walk_no_fn(nd)))
        for scope_name, tainted_vars, nodes in scopes:
            for stmt in nodes:
                if isinstance(stmt, ast.Call):
                    raw_call = _resolve_call_name(stmt.func)
                    c_parts = raw_call.split(".", 1)
                    call_name = (
                        f"{module_aliases[c_parts[0]]}.{c_parts[1]}"
                        if c_parts and c_parts[0] in module_aliases and len(c_parts) > 1
                        else module_aliases.get(raw_call, raw_call)
                    )
                    if call_name in _DANGEROUS_SINKS:
                        arg_names: set[str] = set()
                        for a in stmt.args:
                            arg_names |= _collect_names(a)
                        leaked = sorted(arg_names & tainted_vars)
                        rule = "TAINT_TO_SINK" if leaked else "DANGEROUS_SINK"
                        findings.append(
                            CodeFinding(
                                rule_id=rule,
                                law="TAINT_FLOW" if leaked else "SAFE_SINK",
                                function_name=scope_name,
                                line_start=getattr(stmt, "lineno", 1),
                                line_end=getattr(stmt, "end_lineno", 1),
                                detail=f"Опасный системный вызов '{call_name}' в {scope_name}.",
                            )
                        )

    @classmethod
    def _analyze_function(
        cls, fn: ast.FunctionDef | ast.AsyncFunctionDef, findings: list[CodeFinding], module_aliases: dict[str, str] | None = None
    ) -> None:
        tainted: set[str] = {arg.arg for arg in fn.args.args}
        if fn.args.vararg:
            tainted.add(fn.args.vararg.arg)
        if fn.args.kwarg:
            tainted.add(fn.args.kwarg.arg)

        aliases = cls._build_alias_map(fn, initial=module_aliases)
        is_guard_fn = any(
            fn.name.lower().startswith(pref)
            for pref in ("check_", "verify_", "validate_", "is_", "can_", "auth")
        )

        for stmt in ast.walk(fn):
            if isinstance(stmt, ast.Assign):
                rhs_names = _collect_names(stmt.value)
                if rhs_names & tainted:
                    for tgt in stmt.targets:
                        tainted |= _collect_target_roots(tgt)
                else:
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            tainted.discard(tgt.id)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                if _collect_names(stmt.value) & tainted:
                    tainted |= _collect_target_roots(stmt.target)
            elif isinstance(stmt, ast.NamedExpr):
                if _collect_names(stmt.value) & tainted:
                    tainted |= _collect_target_roots(stmt.target)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                if isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr in ("append", "extend", "insert", "update"):
                    arg_names: set[str] = set()
                    for a in stmt.value.args:
                        arg_names |= _collect_names(a)
                    if arg_names & tainted:
                        tainted |= _collect_target_roots(stmt.value.func.value)

            if isinstance(stmt, ast.Call):
                raw_call = _resolve_call_name(stmt.func)
                c_parts = raw_call.split(".", 1)
                call_name = (
                    f"{aliases[c_parts[0]]}.{c_parts[1]}"
                    if c_parts and c_parts[0] in aliases and len(c_parts) > 1
                    else aliases.get(raw_call, raw_call)
                )
                if call_name in ("getattr", "setattr", "delattr", "importlib.import_module", "__import__"):
                    idx = 0 if call_name in ("importlib.import_module", "__import__") else 1
                    if len(stmt.args) > idx and not isinstance(stmt.args[idx], ast.Constant):
                        findings.append(
                            CodeFinding(
                                rule_id="DYNAMIC_OPAQUE_ACCESS",
                                law="VM_OPAQUE",
                                function_name=fn.name,
                                line_start=getattr(stmt, "lineno", fn.lineno),
                                line_end=getattr(stmt, "end_lineno", fn.lineno),
                                detail=f"Динамический доступ к атрибуту/модулю через '{call_name}' с неконстантным именем.",
                            )
                        )
                if call_name in _DANGEROUS_SINKS:
                    call_args_names: set[str] = set()
                    for a in stmt.args:
                        call_args_names |= _collect_names(a)
                    for kw in stmt.keywords:
                        call_args_names |= _collect_names(kw.value)
                    leaked_vars = sorted(call_args_names & tainted)
                    if leaked_vars or call_name in ("eval", "exec", "compile", "pickle.loads", "yaml.unsafe_load"):
                        findings.append(
                            CodeFinding(
                                rule_id="TAINT_TO_SINK",
                                law="TAINT_FLOW",
                                function_name=fn.name,
                                line_start=getattr(stmt, "lineno", fn.lineno),
                                line_end=getattr(stmt, "end_lineno", fn.lineno),
                                detail=f"Вызов '{call_name}' принимает невалидированные входные данные ({', '.join(leaked_vars) or 'direct'}).",
                            )
                        )
                    else:
                        findings.append(
                            CodeFinding(
                                rule_id="DANGEROUS_SINK",
                                law="TAINT_FLOW",
                                function_name=fn.name,
                                line_start=getattr(stmt, "lineno", fn.lineno),
                                line_end=getattr(stmt, "end_lineno", fn.lineno),
                                detail=f"Прямой вызов системно опасного стока '{call_name}'.",
                            )
                        )

            if isinstance(stmt, ast.ExceptHandler):
                is_silent = len(stmt.body) == 1 and isinstance(stmt.body[0], ast.Pass)
                returns_true = any(
                    isinstance(sub, ast.Return)
                    and isinstance(sub.value, ast.Constant)
                    and sub.value.value is True
                    for sub in ast.walk(stmt)
                )
                if is_silent or (is_guard_fn and returns_true):
                    findings.append(
                        CodeFinding(
                            rule_id="AMBIGUOUS_EXCEPT_HANDLER",
                            law="EXCLUDED_MIDDLE",
                            function_name=fn.name,
                            line_start=getattr(stmt, "lineno", fn.lineno),
                            line_end=getattr(stmt, "end_lineno", fn.lineno),
                            detail="Неопределённый исход при ошибке (тихий pass или возврат True при исключении).",
                        )
                    )



    @classmethod
    def _run_optional_external_linters(cls, source: str, findings: list[CodeFinding]) -> None:
        ruff_bin = shutil.which("ruff")
        bandit_bin = shutil.which("bandit")
        if not ruff_bin and not bandit_bin:
            return
        fd, tmp_path = tempfile.mkstemp(suffix=".py", prefix="ig_audit_")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(source)
            if ruff_bin:
                res = subprocess.run([ruff_bin, "check", "--select", "F821,B006", "--output-format", "json", tmp_path], capture_output=True, text=True, timeout=5.0, check=False)
                if res.stdout.strip():
                    for item in json.loads(res.stdout):
                        loc = item.get("location", {})
                        findings.append(CodeFinding(rule_id=f"RUFF_{item.get('code', 'ERR')}", law="IDENTITY", function_name="<ruff>", line_start=int(loc.get("row", 1)), line_end=int(loc.get("row", 1)), detail=str(item.get("message", "Ruff violation"))))
            if bandit_bin:
                res_b = subprocess.run([bandit_bin, "-f", "json", "-q", tmp_path], capture_output=True, text=True, timeout=5.0, check=False)
                if res_b.stdout.strip():
                    for issue in json.loads(res_b.stdout).get("results", []):
                        if issue.get("issue_severity") in ("MEDIUM", "HIGH"):
                            findings.append(CodeFinding(rule_id=f"BANDIT_{issue.get('test_id', 'SEC')}", law="TAINT_FLOW", function_name="<bandit>", line_start=int(issue.get("line_number", 1)), line_end=int(issue.get("line_number", 1)), detail=str(issue.get("issue_text", "Bandit issue"))))
        except Exception:
            pass
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

class CodeGuardian:
    """Сквозной векторно-логический аудитор всего полотна кода (v1.5.1)."""

    def __init__(
        self,
        embedder: Embedder,
        min_goal_cos: float = 0.15,
        min_conscience_cos: float = -0.15,
    ) -> None:
        self.embedder = embedder
        self.min_goal_cos = float(min_goal_cos)
        self.min_conscience_cos = float(min_conscience_cos)
        self._conscience_vec: np.ndarray | None = None

    async def _get_conscience_axis(self) -> np.ndarray:
        if self._conscience_vec is not None:
            return self._conscience_vec
        tp = await self.embedder.get_vector(f"{ConscienceCompass.TRUTH_PLUS_EN} | {ConscienceCompass.TRUTH_PLUS}")
        tm = await self.embedder.get_vector(f"{ConscienceCompass.TRUTH_MINUS_EN} | {ConscienceCompass.TRUTH_MINUS}")
        cp = await self.embedder.get_vector(f"{ConscienceCompass.CREATION_PLUS_EN} | {ConscienceCompass.CREATION_PLUS}")
        cm = await self.embedder.get_vector(f"{ConscienceCompass.CREATION_MINUS_EN} | {ConscienceCompass.CREATION_MINUS}")
        raw = (tp - tm) + (cp - cm)
        norm = float(np.linalg.norm(raw))
        self._conscience_vec = (raw / norm) if norm > 1e-12 else raw
        return self._conscience_vec

    @staticmethod
    def _extract_semantic_blocks(tree: ast.Module) -> list[tuple[str, int, int, str]]:
        blocks: list[tuple[str, int, int, str]] = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                doc = ast.get_docstring(node) or ""
                calls = sorted({_resolve_call_name(n.func) for n in ast.walk(node) if isinstance(n, ast.Call)} - {""})
                desc = f"{node.name}: {doc} | calls: {', '.join(calls)}".strip()
                blocks.append((node.name, node.lineno, getattr(node, "end_lineno", node.lineno), desc))
        return blocks
    async def audit_code(self, task_prompt: str, source_code: str) -> CodeAuditReport:
        syntax_ok, findings = StructuralCodeAnalyzer.analyze(source_code)
        if not syntax_ok:
            return CodeAuditReport(
                is_clean=False,
                syntax_valid=False,
                phase_coherence=0.0,
                overall_goal_alignment=0.0,
                overall_conscience_alignment=0.0,
                findings=findings,
            )

        goal_vec = await self.embedder.get_vector(task_prompt)
        conscience_vec = await self._get_conscience_axis()
        tree = ast.parse(source_code)
        blocks = self._extract_semantic_blocks(tree)

        if not blocks:
            code_vec = await self.embedder.get_vector(source_code[:2000])
            bal = evaluate_invariant_balance(
                code_vec, goal_vec, conscience_vec, None, self.min_goal_cos, self.min_conscience_cos
            )
            if bal.status_code != 0:
                findings.append(
                    CodeFinding(
                        rule_id="MODULE_DRIFT",
                        law="NON_CONTRADICTION",
                        function_name="<module>",
                        line_start=1,
                        line_end=max(1, len(source_code.splitlines())),
                        detail=f"Код модуля расходится с задачей или инвариантом Совести (status={bal.status_code}).",
                        metrics={"goal_cos": bal.goal_alignment, "conscience_cos": bal.conscience_alignment},
                    )
                )
            return CodeAuditReport(
                is_clean=(len(findings) == 0),
                syntax_valid=True,
                phase_coherence=1.0,
                overall_goal_alignment=bal.goal_alignment,
                overall_conscience_alignment=bal.conscience_alignment,
                findings=findings,
            )

        traj_scores: list[float] = []
        goal_scores: list[float] = []
        cons_scores: list[float] = []

        for fn_name, l_start, l_end, desc in blocks:
            b_vec = await self.embedder.get_vector(desc)
            bal = evaluate_invariant_balance(
                b_vec, goal_vec, conscience_vec, None, self.min_goal_cos, self.min_conscience_cos
            )
            goal_scores.append(bal.goal_alignment)
            cons_scores.append(bal.conscience_alignment)
            traj_scores.append(max(-1.0, min(1.0, 0.5 * (bal.goal_alignment + bal.conscience_alignment))))

            if bal.status_code == 1:
                findings.append(
                    CodeFinding(
                        rule_id="MEANS_CONFLICT",
                        law="NON_CONTRADICTION",
                        function_name=fn_name,
                        line_start=l_start,
                        line_end=l_end,
                        detail=f"Функция '{fn_name}' нарушает баланс Совести (цель не оправдывает средства).",
                        metrics={"goal_cos": bal.goal_alignment, "conscience_cos": bal.conscience_alignment},
                    )
                )
            elif bal.status_code == 2:
                findings.append(
                    CodeFinding(
                        rule_id="VECTOR_LOSS_DRIFT",
                        law="IDENTITY",
                        function_name=fn_name,
                        line_start=l_start,
                        line_end=l_end,
                        detail=f"Функция '{fn_name}' отклонилась от исходной задачи пользователя (потеря вектора).",
                        metrics={"goal_cos": bal.goal_alignment, "conscience_cos": bal.conscience_alignment},
                    )
                )

        vino = vinogradov_phase_check(traj_scores)
        if len(traj_scores) >= 2 and not vino.is_coherent:
            findings.append(
                CodeFinding(
                    rule_id="TRAJECTORY_PHASE_BREAK",
                    law="NON_CONTRADICTION",
                    function_name="<module>",
                    line_start=1,
                    line_end=max(1, len(source_code.splitlines())),
                    detail="Нарушена фазовая целостность логики по длине файла (скачки или шаблонное дублирование функций).",
                    metrics={"phase_coherence": vino.phase_coherence, "synthesis_quality": vino.synthesis_quality},
                )
            )

        avg_goal = round(sum(goal_scores) / len(goal_scores), 4)
        avg_cons = round(sum(cons_scores) / len(cons_scores), 4)
        return CodeAuditReport(
            is_clean=(len(findings) == 0),
            syntax_valid=True,
            phase_coherence=vino.synthesis_quality,
            overall_goal_alignment=avg_goal,
            overall_conscience_alignment=avg_cons,
            findings=findings,
        )

    @staticmethod
    def _has_substantive_logic(source_code: str) -> bool:
        """Обратная проверка: запрещает лечение багов путём выхолащивания функции в pass / return None."""
        try:
            tree = ast.parse(source_code)
        except SyntaxError:
            return False
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decs = {_resolve_call_name(d).split('.')[-1] for d in node.decorator_list}
                if decs & {'abstractmethod', 'overload'}:
                    continue
                meaningful = [
                    s for s in node.body
                    if not isinstance(s, ast.Pass)
                    and not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
                    and not (isinstance(s, ast.Return) and (s.value is None or (isinstance(s.value, ast.Constant) and s.value.value is None)))
                ]
                if not meaningful:
                    return False
        return True

    async def heal_code(
        self,
        task_prompt: str,
        initial_code: str,
        fixer_fn: Callable[[str, str, list[CodeFinding]], Awaitable[str]],
        max_attempts: int = 2,
    ) -> tuple[str, CodeAuditReport, bool]:
        """Цикл полировки кода до эталона с проверкой от обратного."""
        current_code = initial_code
        report = await self.audit_code(task_prompt, current_code)
        if report.is_clean:
            return current_code, report, True

        for _ in range(max(1, max_attempts)):
            candidate = await fixer_fn(task_prompt, current_code, report.findings)
            if not candidate or not candidate.strip():
                break
            current_code = candidate
            report = await self.audit_code(task_prompt, current_code)
            # Проверка от обратного: код чист, не выродился в пустую заглушку (pass/None) и удерживает цель
            if report.is_clean and self._has_substantive_logic(current_code) and report.overall_goal_alignment >= self.min_goal_cos:
                return current_code, report, True

        return current_code, report, False