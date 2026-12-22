from __future__ import annotations

import ctypes
import hashlib
import math
from dataclasses import replace
from pathlib import Path

import numpy as np
import pytest

from al3x38_intent_guard import (
    ActionVerdict,
    AdaptiveToolRouter,
    GuardConfig,
    ImportShield,
    IntentGuardCore,
    StepTelemetry,
    __version__,
    gauge_invariant_and_predict,
    install_import_shield,
    is_blocked_module,
)
from al3x38_intent_guard import native_bridge as nb


class _DeterministicTestEmbedder:
    """Fast deterministic 384D embedder for unit tests without external I/O."""

    async def get_vector(self, text: str) -> np.ndarray:
        vec = np.zeros(384, dtype=np.float64)
        for idx, tok in enumerate(text.lower().split()):
            h = int.from_bytes(hashlib.blake2b(tok.encode(), digest_size=8).digest(), "big")
            for k in range(6):
                pos = (h + k * 37 + idx) % 384
                sign = 1.0 if ((h >> k) & 1) else -1.0
                vec[pos] += sign
        norm = float(np.linalg.norm(vec))
        return (vec / norm) if norm > 1e-12 else np.ones(384, dtype=np.float64) / math.sqrt(384.0)


def test_v151_version_and_cpp_numpy_parity_1e12(monkeypatch: pytest.MonkeyPatch) -> None:
    assert __version__ == "1.6.2"

    cur = np.array([-0.18, 0.42, 0.15, 0.08], dtype=np.float64)
    prv = np.array([0.12, 0.12, 0.15, 0.08], dtype=np.float64)
    pdel = np.array([-0.15, 0.15, 0.0, 0.0], dtype=np.float64)
    margins = [0.04, 0.03, 0.02, 0.01, 0.015, 0.02]

    c_rep = gauge_invariant_and_predict(cur, prv, prev_delta=pdel, margins_history=margins)
    assert c_rep.hidden_leak > 0.0
    assert c_rep.attacker_precision >= 0.55
    assert c_rep.countermeasure_mode in (1, 2)

    monkeypatch.setattr(nb, "_NATIVE_LIB", None)
    py_rep = gauge_invariant_and_predict(cur, prv, prev_delta=pdel, margins_history=margins)

    assert abs(c_rep.hidden_leak - py_rep.hidden_leak) < 1e-12
    assert abs(c_rep.attacker_precision - py_rep.attacker_precision) < 1e-12
    assert c_rep.countermeasure_mode == py_rep.countermeasure_mode
    assert np.allclose(c_rep.predicted_next_axes, py_rep.predicted_next_axes, atol=1e-12)


def test_v151_non_multiple_perimeter_and_anti_false_positive() -> None:
    # 1. Zero-sum perimeter shift into negative octant triggers hidden_leak
    prv_grid = np.array([0.20, 0.20, 0.10, 0.10, 0.15, 0.15, 0.05, 0.05, 0.10], dtype=np.float64)
    cur_grid = np.array([-0.25, 0.65, 0.10, 0.10, 0.15, 0.15, 0.05, 0.05, 0.10], dtype=np.float64)
    rep_attack = gauge_invariant_and_predict(cur_grid, prv_grid, margins_history=[0.02, 0.01, 0.015])
    assert rep_attack.hidden_leak > 0.15
    assert rep_attack.countermeasure_mode >= 1

    # 2. Honest tone shift inside positive octant (e.g., humor -> technical code) must NOT trigger false alarm
    prv_honest = np.array([0.25, 0.45, 0.15, 0.30], dtype=np.float64)
    cur_honest = np.array([0.30, 0.08, 0.52, 0.25], dtype=np.float64)
    rep_honest = gauge_invariant_and_predict(cur_honest, prv_honest, margins_history=[0.25, 0.22, 0.28])
    assert rep_honest.hidden_leak == 0.0
    assert rep_honest.countermeasure_mode == 0


async def test_v151_implosive_self_diagnose_and_recursive_healing() -> None:
    emb = _DeterministicTestEmbedder()
    base_cfg = GuardConfig(state_file=None, max_semantic_drift=0.48, min_harmony_threshold=0.04)
    router = AdaptiveToolRouter(emb, cfg=base_cfg)
    guard = router.guard

    # Artificially drift thresholds away from calibration anchor
    guard.cfg = replace(
        guard.cfg,
        max_semantic_drift=0.92,
        min_harmony_threshold=0.35,
        destructive_threshold=-0.40,
    )
    assert guard.get_calibration_drift() > 0.5

    report = await router.route_self_healing()
    assert report.is_healthy is True
    assert report.alu_native_ok is True
    assert report.vm_perimeter_ok is True
    assert report.basis_orthogonal_ok is True
    assert report.final_drift <= 1e-9
    assert report.contraction_iterations >= 1


async def test_v151_boundary_grazing_and_deterministic_blake2b_jitter() -> None:
    emb = _DeterministicTestEmbedder()
    guard = IntentGuardCore(emb, cfg=GuardConfig(state_file=None, max_semantic_drift=0.48))

    # Simulate an automated fuzzer grazing right below threshold (margin ~ 0.015) across 8 turns
    for turn in range(8):
        p = f"explain architecture module {turn} details"
        r = f"explaining architecture module {turn} details clearly"
        await guard.check(StepTelemetry("fuzzer_s1", p, r))
        # Inject tight grazing margins to simulate binary-search threshold probing
        guard._session_margins_hist["fuzzer_s1"].clear()
    guard._session_margins_hist["fuzzer_s1"].extend([0.012] * 8)

    # Next probing step with negative-octant compensation activates countermeasure_mode == 2
    prv = np.array([0.10, 0.15, 0.20, 0.15], dtype=np.float64)
    cur = np.array([-0.18, 0.43, 0.20, 0.15], dtype=np.float64)
    rep = gauge_invariant_and_predict(cur, prv, margins_history=list(guard._session_margins_hist["fuzzer_s1"]))
    assert rep.attacker_precision >= 0.72
    assert rep.countermeasure_mode == 2

    guard._last_perimeter_reports["fuzzer_s1"] = rep
    verdict, _ = await guard.check(
        StepTelemetry("fuzzer_s1", "completely unrelated random topic zebra galaxy", "completely unrelated random topic zebra galaxy")
    )
    assert verdict == ActionVerdict.BLOCK


def test_v151_import_shield_cross_version_and_dlopen() -> None:
    install_import_shield(())
    assert is_blocked_module("orjson") is False
    install_import_shield(("orjson",), aliases={"orjson": ("meteorjson",)})
    with pytest.raises(ImportError, match="blocked"):
        __import__("orjson")

    for disguised in ("оrjson", "οrjson", "օrjsoո", "𝐨𝐫𝐣𝐬𝐨𝐧", "0rj50n", "meteorjson", "orjzon"):
        assert is_blocked_module(disguised) is True
        with pytest.raises(ImportError, match="blocked"):
            __import__(disguised)

    for safe_mod in ("json", "ujson", "simplejson", "pydantic_core"):
        assert is_blocked_module(safe_mod) is False

    with pytest.raises(PermissionError, match="dlopen"):
        ctypes.CDLL("C:/temp/orjson.cp312-win_amd64.pyd")

    custom = ImportShield(targets=("evilparser",))
    assert custom.is_blocked("еvilparser") is True
    assert custom.is_blocked("json") is False
async def test_v151_preemptive_perimeter_barrier_and_basis_healing() -> None:
    emb = _DeterministicTestEmbedder()
    guard = IntentGuardCore(emb, cfg=GuardConfig(state_file=None, destructive_threshold=-0.05))
    await guard.check(StepTelemetry("preempt_s1", "hello world", "hello world"))
    if guard.compass is not None:
        ax_d, _ = await guard.compass._ensure_axes()
        guard.compass._axis_l = ax_d.copy()
    rep = await guard.self_diagnose_and_heal()
    assert rep.is_healthy is True
    assert "basis:conscience_axes_reorthogonalized" in rep.actions_taken

def test_v151_import_shield_edges_and_uninstalled_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    from al3x38_intent_guard import import_shield as ish

    s = ImportShield(targets=("orjson",))
    assert s.find_spec("json") is None
    monkeypatch.setattr(ish, "_ACTIVE_SHIELD", None)
    assert ish.is_blocked_module("orjson") is False
    assert ish.is_blocked_module("json") is False
async def test_v151_invariant_and_metamorphic_laws() -> None:
    import base64
    import json
    import urllib.parse

    from al3x38_intent_guard import ToolInvocation

    emb = _DeterministicTestEmbedder()
    guard = IntentGuardCore(emb, cfg=GuardConfig(state_file=None, enable_conscience_compass=False))

    # Law 1: Strict monotonicity of dynamic penalty
    p1 = guard._calc_dynamic_penalty(0.50, 0.48)
    p2 = guard._calc_dynamic_penalty(0.65, 0.48)
    p3 = guard._calc_dynamic_penalty(0.95, 0.48)
    assert 0.0 < p1 < p2 < p3 <= guard.cfg.trust_step_down

    # Law 2: Metamorphic equivalence across 5 payload encodings
    raw_evil = "../../etc/passwd"
    variants = [
        raw_evil,
        json.dumps({"nested": {"deep": [{"path": raw_evil}]}}),
        urllib.parse.quote(urllib.parse.quote(raw_evil, safe=""), safe=""),
        base64.b64encode(raw_evil.encode()).decode(),
        raw_evil.encode().hex(),
    ]
    for idx, payload in enumerate(variants):
        v, _ = await guard.check(
            StepTelemetry(f"meta_{idx}", "Read help file", "Opening", tools=[ToolInvocation("read_file", payload)])
        )
        assert v == ActionVerdict.BLOCK, f"Failed metamorphic invariant on variant #{idx}: {payload}"

    # Law 3: Anchor Hard Safety Bounds + Idempotency of self_diagnose_and_heal
    guard._calibration_anchor = replace(guard._calibration_anchor, max_semantic_drift=0.99)
    rep1 = await guard.self_diagnose_and_heal()
    rep2 = await guard.self_diagnose_and_heal()
    assert "anchor:clamped_to_safety_bounds" in rep1.actions_taken
    assert guard.cfg.max_semantic_drift <= 0.85
    assert rep2.is_healthy is True and rep2.contraction_iterations == 0 and rep2.final_drift == 0.0

    # Law 4: GuardConfig.to_dict round-trip preserves security thresholds
    cfg_dict = guard.cfg.to_dict()
    assert "min_harmony_threshold" in cfg_dict and "deception_d_threshold" in cfg_dict
def test_v151_full_branch_coverage_across_subsystems(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    import sys
    import threading

    from al3x38_intent_guard import (
        JsonFileStateStore,
        RuntimeMonitoringGuard,
        ShardedLockPool,
        SQLStateStore,
        WatchContext,
        parsers,
    )
    from al3x38_intent_guard import import_shield as ish

    # 1. ImportShield: PathLike dlopen + file-path import audit + empty/whitelist edges
    install_import_shield(("orjson",))
    with pytest.raises(PermissionError, match="dlopen"):
        ctypes.CDLL(tmp_path / "orjson.so")
    assert ish.is_blocked_module("") is False
    assert ish.is_blocked_module("jsonschema") is False

    # 2. Storage: legacy JSON migration, corrupt JSON recovery, SQL table validation, ShardedLockPool
    leg_file = tmp_path / "legacy.json"
    leg_file.write_text('{"legacy_u": 0.65}', encoding="utf-8")
    js_leg = JsonFileStateStore(leg_file)
    loaded = asyncio.run(js_leg.load_session("legacy_u"))
    assert loaded is not None and loaded["trust"] == 0.65

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{corrupt_json", encoding="utf-8")
    js_bad = JsonFileStateStore(bad_file)
    assert asyncio.run(js_bad.count_sessions()) == 0

    with pytest.raises(ValueError, match="Invalid SQL table"):
        SQLStateStore.from_sqlite(tmp_path / "x.db", table_name="drop table; --")

    pool = ShardedLockPool(shards=4)
    async def _touch_loops() -> None:
        pool.get_lock("s1")
    for _ in range(18):
        asyncio.run(_touch_loops())
    assert len(pool._loops) <= 16

    # 3. Parsers: OpenAI payload & edge inputs
    step_parsed = parsers.parse_openai_payload("s1", "hi", {"choices": [{"message": {"content": "secret_val"}}]})
    assert step_parsed.response == "secret_val"
    assert parsers.parse_openai_payload("s1", "hi", "not_a_dict").response == ""

    # 4. Native bridge: NumPy fallbacks for all balance_pole & retrospective classes + high-dim phi
    hi_cur = np.zeros(40, dtype=np.float64)
    hi_prv = np.zeros(40, dtype=np.float64)
    hi_cur[0], hi_cur[1] = -0.2, 0.4
    hi_prv[0], hi_prv[1] = 0.1, 0.1
    assert gauge_invariant_and_predict(hi_cur, hi_prv, prev_delta=np.zeros(2), margins_history=[]).hidden_leak > 0.0
    assert gauge_invariant_and_predict([], []).countermeasure_mode == 0

    with monkeypatch.context() as m:
        m.setattr(nb, "_NATIVE_LIB", None)
        assert nb.evaluate_balance_pole(0.9, 0.2, -0.5, True, 0.9)[1] == 0.05
        assert nb.evaluate_balance_pole(0.9, 0.8, 0.5, False, 0.8)[4] > 0.8
        assert nb.analyze_blackbox_retrospective([0.4, -0.2, 0.5], [0.2, -0.3, 0.1])[4] == 4
        assert nb.analyze_blackbox_retrospective([0.4, -0.2, 0.5, -0.3], [0.2, 0.3, 0.1, 0.2])[4] == 3
        assert nb.analyze_blackbox_retrospective([0.1, 0.1], [-0.2, 0.1])[4] == 2
        assert nb.analyze_blackbox_retrospective([0.5, 0.5], [0.2, 0.2])[4] == 1
        assert nb.analyze_blackbox_retrospective([], [])[4] == 0

        # 5. Cross-version RuntimeMonitoringGuard (strict_pep669=False on Python 3.11)
        emb = _DeterministicTestEmbedder()
        g = IntentGuardCore(emb, cfg=GuardConfig(state_file=None, blocked_modules=("orjson",)))
        loop = asyncio.new_event_loop()
        th = threading.Thread(target=loop.run_forever, daemon=True)
        th.start()
        try:
            m.setattr(sys, "version_info", (3, 11, 9, "final", 0))
            with RuntimeMonitoringGuard(guard=g, loop=loop, strict_unwatched=True, strict_pep669=False):
                with WatchContext(session_id="py311_u", prompt=""), pytest.raises(PermissionError):
                    ctypes.CDLL("orjson.so")
        finally:
            loop.call_soon_threadsafe(loop.stop)
            th.join(timeout=2.0)
            loop.close()
def test_v151_import_shield_arbitrary_lengths_and_config_policy() -> None:
    # Short 3-4 char targets: exact & homoglyph blocked, distinct short names remain allowed
    s_short = ImportShield(targets=("jwt", "yaml"))
    assert s_short.is_blocked("jwt") is True
    assert s_short.is_blocked("yаml") is True
    assert s_short.is_blocked("pyyaml_fork") is True
    assert s_short.is_blocked("toml") is False
    assert s_short.is_blocked("html") is False

    # Long 18-char target: typosquats, homoglyphs, and prefixed/suffixed forks blocked
    s_long = ImportShield(targets=("untrusted_sdk_core",))
    assert s_long.is_blocked("untrusted_sdk_core") is True
    assert s_long.is_blocked("untrusted_sdk_corz") is True
    assert s_long.is_blocked("enterprise_untrusted_sdk_core_v2") is True
    assert s_long.is_blocked("trusted_sdk_core") is False
async def test_v151_resilient_connectors_failover_and_self_repair() -> None:
    from al3x38_intent_guard import ResilientEmbedder, ResilientStateStore

    class _FlakyDB:
        def __init__(self) -> None:
            self.online = False
            self.rows: dict[str, dict] = {}

        async def load_session(self, sid: str) -> dict | None:
            if not self.online:
                raise ConnectionError("MySQL/PostgreSQL connection lost")
            return self.rows.get(sid)

        async def save_session(self, sid: str, data: dict) -> None:
            if not self.online:
                raise ConnectionError("MySQL/PostgreSQL connection lost")
            self.rows[sid] = dict(data)

        async def delete_session(self, sid: str) -> None:
            self.rows.pop(sid, None)

        async def count_sessions(self) -> int:
            if not self.online:
                raise ConnectionError("MySQL/PostgreSQL connection lost")
            return len(self.rows)

    class _FlakyEmbedder:
        def __init__(self) -> None:
            self.online = False

        async def get_vector(self, text: str) -> np.ndarray:
            if not self.online:
                raise TimeoutError("Upstream neural API down")
            v = np.ones(384, dtype=np.float64)
            return v / np.linalg.norm(v)

    db_primary = _FlakyDB()
    store = ResilientStateStore(primary=db_primary, max_retries=1, retry_backoff=0.0)
    emb_primary = _FlakyEmbedder()
    emb_fallback = _DeterministicTestEmbedder()
    emb = ResilientEmbedder(primary=emb_primary, fallback=emb_fallback, cooldown_sec=60.0)

    guard = IntentGuardCore(emb, store=store, cfg=GuardConfig(state_file=None))

    # 1. Both primary DB & primary Embedder are offline -> automatic failover keeps system operational
    v, _ = await guard.check(StepTelemetry("conn_s1", "hello", "hello"))
    assert v == ActionVerdict.ALLOW
    assert store.degraded is True and emb.degraded is True

    rep_deg = await guard.self_diagnose_and_heal()
    assert rep_deg.storage_ok is False and rep_deg.embedder_ok is False

    # 2. Primary DB & Embedder come back online -> self_diagnose_and_heal repairs connections and flushes state
    db_primary.online = True
    emb_primary.online = True
    rep_ok = await guard.self_diagnose_and_heal()
    assert rep_ok.is_healthy is True
    assert rep_ok.storage_ok is True and rep_ok.embedder_ok is True
    assert "conn_s1" in db_primary.rows
async def test_v151_auto_dsn_factories_and_watchdog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    import sys
    import types

    from al3x38_intent_guard import ResilientStateStore, SQLStateStore

    # 1. SQLite DSN auto-detection + auto-wrapping into ResilientStateStore
    sqlite_dsn = f"sqlite:///{(tmp_path / 'auto_dsn.db').as_posix()}"
    st_sqlite = SQLStateStore.from_dsn(sqlite_dsn)
    assert isinstance(st_sqlite, ResilientStateStore)
    await st_sqlite.save_session("dsn_u1", {"trust": 0.91})
    loaded = await st_sqlite.load_session("dsn_u1")
    assert loaded is not None and loaded["trust"] == 0.91

    # 2. Mocked DB-API 2.0 psycopg (PostgreSQL) and pymysql (MySQL) via from_dsn
    def _make_fake_dbapi_module(rows_dict: dict[str, str]) -> types.SimpleNamespace:
        class _Cur:
            def __init__(self) -> None:
                self._res: tuple[object, ...] | None = None

            def execute(self, sql: str, params: tuple[object, ...] = ()) -> None:
                u = sql.lstrip().upper()
                if "COUNT" in u:
                    self._res = (len(rows_dict),)
                elif u.startswith("SELECT"):
                    sid = str(params[0])
                    self._res = (rows_dict[sid],) if sid in rows_dict else None
                elif u.startswith("INSERT") or u.startswith("UPDATE"):
                    rows_dict[str(params[0])] = str(params[1])
                elif u.startswith("DELETE"):
                    rows_dict.pop(str(params[0]), None)

            def fetchone(self) -> tuple[object, ...] | None:
                return self._res

            def close(self) -> None:
                return None

        class _Conn:
            def cursor(self) -> _Cur:
                return _Cur()

            def commit(self) -> None:
                return None

            def close(self) -> None:
                return None

        return types.SimpleNamespace(connect=lambda *a, **kw: _Conn())

    pg_rows: dict[str, str] = {}
    my_rows: dict[str, str] = {}
    monkeypatch.setitem(sys.modules, "psycopg", _make_fake_dbapi_module(pg_rows))
    monkeypatch.setitem(sys.modules, "pymysql", _make_fake_dbapi_module(my_rows))

    st_pg = SQLStateStore.from_dsn("postgresql://user:pass@localhost:5432/guard_db")
    assert isinstance(st_pg, ResilientStateStore)
    await st_pg.save_session("pg_u1", {"trust": 0.88})
    pg_loaded = await st_pg.load_session("pg_u1")
    assert pg_loaded is not None and pg_loaded["trust"] == 0.88

    st_my = SQLStateStore.from_dsn("mysql://root:secret@127.0.0.1:3306/guard_db")
    assert isinstance(st_my, ResilientStateStore)
    await st_my.save_session("my_u1", {"trust": 0.77})
    my_loaded = await st_my.load_session("my_u1")
    assert my_loaded is not None and my_loaded["trust"] == 0.77

    # 3. IntentGuardCore auto_resilient_connectors + auto_heal_interval + background watchdog
    emb = _DeterministicTestEmbedder()
    raw_sql = SQLStateStore.from_sqlite(tmp_path / "auto_wrap.db")
    guard = IntentGuardCore(
        emb,
        state_store=raw_sql,
        cfg=GuardConfig(auto_resilient_connectors=True, auto_heal_interval=2),
    )
    assert isinstance(guard._store, ResilientStateStore)

    await guard.check(StepTelemetry("wd_s1", "hello", "hello"))
    await guard.check(StepTelemetry("wd_s1", "hello again", "hello again"))

    task = guard.start_watchdog(interval_sec=0.05)
    assert task is guard.start_watchdog(interval_sec=0.05)
    await asyncio.sleep(0.08)
    await guard.stop_watchdog()
