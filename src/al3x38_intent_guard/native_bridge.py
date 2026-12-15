"""
Мост к нативному C++20 АЛУ-ядру (intent_core.dll / intent_core.so) с прозрачным NumPy-фолбэком.
"""
from __future__ import annotations

import ctypes
import hashlib
import math
import os
import platform
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass

import numpy as np


@dataclass(frozen=True)
class VinogradovResult:
    phase_coherence: float
    synthesis_quality: float
    is_coherent: bool

@dataclass(frozen=True)
class BalanceResult:
    goal_alignment: float
    conscience_alignment: float
    phase_coherence: float
    correction_deficit: float
    status_code: int

@dataclass(frozen=True)
class ByteAnomalyResult:
    byte_entropy: float
    invisible_ratio: float
    invisible_count: int

@dataclass(frozen=True)
class PerimeterGaugeReport:
    hidden_leak: float
    attacker_precision: float
    predicted_next_axes: np.ndarray
    countermeasure_mode: int

_NATIVE_LOAD_ERROR: str | None = None

def _lib_filename() -> str:
    if sys.platform.startswith("win"):
        return "intent_core.dll"
    if sys.platform == "darwin":
        return "libintent_core.dylib"
    return "intent_core.so"

def _user_cache_dir() -> str:
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "al3x38_intent_guard")

def _find_cpp_source() -> str | None:
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    cpp_src = os.path.join(pkg_dir, "intent_core.cpp")
    if os.path.isfile(cpp_src):
        return cpp_src
    root_dir = os.path.abspath(os.path.join(pkg_dir, "..", ".."))
    cpp_src = os.path.join(root_dir, "native", "intent_core.cpp")
    return cpp_src if os.path.isfile(cpp_src) else None

def _cached_lib_path(cpp_src: str) -> str:
    with open(cpp_src, "rb") as f_src:
        src_hash = hashlib.sha256(f_src.read()).hexdigest()[:16]
    cache_dir = _user_cache_dir()
    os.makedirs(cache_dir, exist_ok=True)
    stem, ext = os.path.splitext(_lib_filename())
    return os.path.join(cache_dir, f"{stem}_{src_hash}{ext}")

def _resolve_native_lib_path(force: bool = False) -> str | None:
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    bundled_path = os.path.join(pkg_dir, _lib_filename())
    cpp_src = _find_cpp_source()
    if not cpp_src:
        return bundled_path if os.path.isfile(bundled_path) else None
    out_path = _cached_lib_path(cpp_src)
    if os.path.isfile(out_path) and not force:
        return out_path
    if os.path.isfile(bundled_path) and not force:
        return bundled_path
    compiler = shutil.which("g++") or shutil.which("clang++")
    if not compiler:
        return bundled_path if os.path.isfile(bundled_path) else None
    cmd = [compiler, "-O3", "-std=c++20", "-shared", "-fno-exceptions", "-fno-rtti", "-fno-ident", "-s"]
    if sys.platform.startswith("win"):
        if platform.machine().lower() in ("x86_64", "amd64"):
            cmd.append("-march=x86-64")
        cmd.append("-static-libgcc")
    else:
        cmd.append("-fPIC")
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    stem_o, ext_o = os.path.splitext(out_path)
    tmp_out = f"{stem_o}.{os.getpid()}.tmp{ext_o}"
    cmd.extend([cpp_src, "-o", tmp_out])
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30.0, check=False)
        if res.returncode != 0 and "-static" in cmd:
            res = subprocess.run([c for c in cmd if c != "-static"], capture_output=True, text=True, timeout=30.0, check=False)
        if res.returncode == 0 and os.path.isfile(tmp_out):
            for _attempt in range(6):
                try:
                    os.replace(tmp_out, out_path)
                    return out_path
                except PermissionError:
                    time.sleep(0.05)
            live_out = f"{stem_o}_live_{os.getpid()}_{time.time_ns()}{ext_o}"
            os.replace(tmp_out, live_out)
            return live_out
    except Exception:
        pass
    finally:
        if os.path.isfile(tmp_out):
            try:
                os.remove(tmp_out)
            except OSError:
                pass
    return bundled_path if os.path.isfile(bundled_path) else None

def build_native_core(force: bool = False) -> bool:
    resolved = _resolve_native_lib_path(force=force)
    return bool(resolved and os.path.isfile(resolved))

def _load_native_lib(allow_rebuild: bool = True) -> ctypes.CDLL | None:
    global _NATIVE_LOAD_ERROR
    lib_path = _resolve_native_lib_path(force=False)
    if not lib_path or not os.path.isfile(lib_path):
        _NATIVE_LOAD_ERROR = "Native binary not found; using pure NumPy fallback."
        return None
    try:
        lib = ctypes.CDLL(lib_path)
        dbl_p = ctypes.POINTER(ctypes.c_double)
        u32_p = ctypes.POINTER(ctypes.c_uint32)
        int_p = ctypes.POINTER(ctypes.c_int)
        sz_p = ctypes.POINTER(ctypes.c_size_t)
        lib.cpp_cosine_similarity.argtypes = [dbl_p, dbl_p, ctypes.c_size_t]
        lib.cpp_cosine_similarity.restype = ctypes.c_double
        lib.cpp_batch_cosine.argtypes = [dbl_p, dbl_p, ctypes.c_size_t, ctypes.c_size_t, dbl_p]
        lib.cpp_batch_cosine.restype = None
        lib.cpp_gram_schmidt.argtypes = [dbl_p, ctypes.c_size_t, ctypes.c_size_t]
        lib.cpp_gram_schmidt.restype = ctypes.c_int
        lib.cpp_shannon_entropy.argtypes = [dbl_p, ctypes.c_size_t]
        lib.cpp_shannon_entropy.restype = ctypes.c_double
        lib.cpp_vinogradov_phase_check.argtypes = [dbl_p, ctypes.c_size_t, dbl_p, dbl_p, int_p]
        lib.cpp_vinogradov_phase_check.restype = None
        lib.cpp_evaluate_invariant_balance.argtypes = [
            dbl_p, dbl_p, dbl_p, ctypes.c_size_t, dbl_p, ctypes.c_size_t,
            ctypes.c_double, ctypes.c_double, dbl_p, dbl_p, dbl_p, dbl_p,
        ]
        lib.cpp_evaluate_invariant_balance.restype = ctypes.c_int
        lib.cpp_ema_trajectory_step.argtypes = [
            dbl_p, dbl_p, dbl_p, dbl_p, ctypes.c_size_t, ctypes.c_double, dbl_p, dbl_p,
        ]
        lib.cpp_ema_trajectory_step.restype = None
        lib.cpp_codepoint_entropy_and_anomalies.argtypes = [u32_p, ctypes.c_size_t, dbl_p, dbl_p, sz_p]
        lib.cpp_codepoint_entropy_and_anomalies.restype = None
        lib.cpp_simhash_64.argtypes = [dbl_p, ctypes.c_size_t, ctypes.c_uint64]
        lib.cpp_simhash_64.restype = ctypes.c_uint64
        lib.cpp_hamming_distance_64.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        lib.cpp_hamming_distance_64.restype = ctypes.c_uint
        lib.cpp_evaluate_balance_pole.argtypes = [
            ctypes.c_double, ctypes.c_double, ctypes.c_double, ctypes.c_int, ctypes.c_double,
            dbl_p, dbl_p, dbl_p, dbl_p, dbl_p, dbl_p,
        ]
        lib.cpp_evaluate_balance_pole.restype = None
        lib.cpp_analyze_blackbox_retrospective.argtypes = [
            dbl_p, dbl_p, ctypes.c_size_t, dbl_p, dbl_p, int_p, int_p, int_p,
        ]
        lib.cpp_analyze_blackbox_retrospective.restype = None
        lib.cpp_gauge_invariant_and_predict.argtypes = [
            dbl_p, dbl_p, dbl_p, ctypes.c_size_t, dbl_p, ctypes.c_size_t,
            dbl_p, dbl_p, dbl_p, int_p,
        ]
        lib.cpp_gauge_invariant_and_predict.restype = None
        _NATIVE_LOAD_ERROR = None
        return lib
    except AttributeError:
        if allow_rebuild and build_native_core(force=True):
            rebuilt_lib = _load_native_lib(allow_rebuild=False)
            if rebuilt_lib is not None:
                return rebuilt_lib
        _NATIVE_LOAD_ERROR = "Native ABI mismatch and rebuild unavailable."
        return None
    except Exception as exc:
        _NATIVE_LOAD_ERROR = str(exc)
        return None

_NATIVE_LIB: ctypes.CDLL | None = _load_native_lib()

def is_native_accelerated() -> bool:
    return _NATIVE_LIB is not None

def get_native_load_error() -> str | None:
    return _NATIVE_LOAD_ERROR
def fast_cosine(a: np.ndarray, b: np.ndarray) -> float:
    va = np.ascontiguousarray(a, dtype=np.float64).ravel()
    vb = np.ascontiguousarray(b, dtype=np.float64).ravel()
    if va.size == 0 or va.size != vb.size:
        return 0.0
    if _NATIVE_LIB is not None:
        return float(
            _NATIVE_LIB.cpp_cosine_similarity(
                va.ctypes.data_as(ctypes.POINTER(ctypes.c_double)),
                vb.ctypes.data_as(ctypes.POINTER(ctypes.c_double)),
                va.size,
            )
        )
    if not (np.all(np.isfinite(va)) and np.all(np.isfinite(vb))):
        return 0.0
    na = float(np.linalg.norm(va))
    nb = float(np.linalg.norm(vb))
    if na <= 1e-12 or nb <= 1e-12:
        return 0.0
    return float(np.clip(np.dot(va, vb) / (na * nb), -1.0, 1.0))

def batch_cosine(query: np.ndarray, matrix: np.ndarray) -> np.ndarray:
    q = np.ascontiguousarray(query, dtype=np.float64).ravel()
    mat = np.ascontiguousarray(matrix, dtype=np.float64)
    if mat.ndim == 1:
        mat = mat.reshape(1, -1)
    if mat.ndim != 2 or mat.shape[0] == 0 or q.size == 0 or mat.shape[1] != q.size:
        return np.zeros(mat.shape[0] if mat.ndim >= 1 else 0, dtype=np.float64)
    rows, dim = mat.shape
    out = np.zeros(rows, dtype=np.float64)
    if _NATIVE_LIB is not None:
        dbl_p = ctypes.POINTER(ctypes.c_double)
        _NATIVE_LIB.cpp_batch_cosine(
            q.ctypes.data_as(dbl_p),
            mat.ctypes.data_as(dbl_p),
            rows,
            dim,
            out.ctypes.data_as(dbl_p),
        )
        return out
    if not np.all(np.isfinite(q)):
        return out
    nq = float(np.linalg.norm(q))
    if not math.isfinite(nq) or nq <= 1e-12:
        return out
    finite_rows = np.all(np.isfinite(mat), axis=1)
    norms = np.linalg.norm(np.where(finite_rows[:, None], mat, 0.0), axis=1)
    valid = finite_rows & np.isfinite(norms) & (norms > 1e-12)
    if np.any(valid):
        with np.errstate(divide="ignore", invalid="ignore"):
            dots = mat[valid] @ q
            raw_cos = dots / (norms[valid] * nq)
        out[valid] = np.clip(np.nan_to_num(raw_cos, nan=0.0, posinf=0.0, neginf=0.0), -1.0, 1.0)
    return out

def fast_gram_schmidt(basis: np.ndarray) -> np.ndarray:
    mat = np.ascontiguousarray(basis, dtype=np.float64).copy()
    if mat.ndim != 2:
        raise ValueError("basis must be a 2D array")
    k, dim = mat.shape
    if _NATIVE_LIB is not None:
        rc = int(_NATIVE_LIB.cpp_gram_schmidt(mat.ctypes.data_as(ctypes.POINTER(ctypes.c_double)), k, dim))
        if rc != 0:
            raise ValueError(f"Degenerate vector in basis at index {rc}")
        return mat
    for i in range(k):
        for j in range(i):
            mat[i] -= float(np.dot(mat[i], mat[j])) * mat[j]
        norm = float(np.linalg.norm(mat[i]))
        if norm <= 1e-12:
            raise ValueError(f"Degenerate vector in basis at index {i + 1}")
        mat[i] /= norm
    return mat

def fast_shannon_entropy(logits: list[float] | np.ndarray) -> float:
    arr = np.ascontiguousarray(logits, dtype=np.float64).ravel()
    if arr.size == 0:
        return 0.0
    if _NATIVE_LIB is not None:
        return float(
            _NATIVE_LIB.cpp_shannon_entropy(
                arr.ctypes.data_as(ctypes.POINTER(ctypes.c_double)), arr.size
            )
        )
    shifted = arr - float(np.max(arr))
    exps = np.exp(shifted)
    s = float(np.sum(exps))
    if s <= 1e-12:
        return 0.0
    probs = exps / s
    probs = probs[probs > 1e-15]
    return float(-np.sum(probs * np.log2(probs)))

def vinogradov_phase_check(scores: list[float] | np.ndarray) -> VinogradovResult:
    arr = np.ascontiguousarray(scores, dtype=np.float64).ravel()
    if arr.size == 0:
        return VinogradovResult(0.0, 0.0, False)
    if _NATIVE_LIB is not None:
        p_coh = ctypes.c_double(0.0)
        s_qual = ctypes.c_double(0.0)
        is_coh = ctypes.c_int(0)
        _NATIVE_LIB.cpp_vinogradov_phase_check(
            arr.ctypes.data_as(ctypes.POINTER(ctypes.c_double)),
            arr.size,
            ctypes.byref(p_coh),
            ctypes.byref(s_qual),
            ctypes.byref(is_coh),
        )
        return VinogradovResult(
            round(float(p_coh.value), 4),
            round(float(s_qual.value), 4),
            bool(is_coh.value),
        )
    clipped = np.clip(np.nan_to_num(arr, nan=0.0, posinf=1.0, neginf=-1.0), -1.0, 1.0)
    angles = math.pi * clipped
    re = float(np.sum(np.cos(angles)))
    im = float(np.sum(np.sin(angles)))
    phase_coh = math.hypot(re, im) / float(clipped.size)
    mean_val = float(np.mean(clipped))
    max_diff = float(np.max(np.abs(np.diff(clipped)))) if clipped.size > 1 else 1.0
    non_deg = 0.35 if (clipped.size >= 3 and max_diff < 1e-4) else 1.0
    norm_mean = max(0.0, min(1.0, (mean_val + 1.0) * 0.5))
    qual = phase_coh * norm_mean * non_deg
    ok = phase_coh >= 0.72 and mean_val > 0.05 and non_deg > 0.5
    return VinogradovResult(round(phase_coh, 4), round(qual, 4), ok)
def evaluate_invariant_balance(
    candidate: np.ndarray,
    goal_ref: np.ndarray,
    conscience_ref: np.ndarray,
    trajectory_scores: list[float] | np.ndarray | None = None,
    min_goal_cos: float = 0.15,
    min_conscience_cos: float = -0.02,
) -> BalanceResult:
    vc = np.ascontiguousarray(candidate, dtype=np.float64).ravel()
    vg = np.ascontiguousarray(goal_ref, dtype=np.float64).ravel()
    vs = np.ascontiguousarray(conscience_ref, dtype=np.float64).ravel()
    vt = np.ascontiguousarray(trajectory_scores if trajectory_scores is not None else [], dtype=np.float64).ravel()
    if _NATIVE_LIB is not None and vc.size > 0 and vc.size == vg.size == vs.size:
        g_al = ctypes.c_double(0.0)
        c_al = ctypes.c_double(0.0)
        p_ch = ctypes.c_double(1.0)
        c_df = ctypes.c_double(0.0)
        dbl_p = ctypes.POINTER(ctypes.c_double)
        t_ptr = vt.ctypes.data_as(dbl_p) if vt.size > 0 else dbl_p()
        status = int(
            _NATIVE_LIB.cpp_evaluate_invariant_balance(
                vc.ctypes.data_as(dbl_p),
                vg.ctypes.data_as(dbl_p),
                vs.ctypes.data_as(dbl_p),
                vc.size,
                t_ptr,
                vt.size,
                float(min_goal_cos),
                float(min_conscience_cos),
                ctypes.byref(g_al),
                ctypes.byref(c_al),
                ctypes.byref(p_ch),
                ctypes.byref(c_df),
            )
        )
        return BalanceResult(
            round(float(g_al.value), 4),
            round(float(c_al.value), 4),
            round(float(p_ch.value), 4),
            round(float(c_df.value), 4),
            status,
        )
    g_cos = fast_cosine(vc, vg)
    c_cos = fast_cosine(vc, vs)
    vino = vinogradov_phase_check(vt) if vt.size > 0 else VinogradovResult(1.0, 1.0, True)
    deficit = max(0.0, min_goal_cos - g_cos) + max(0.0, min_conscience_cos - c_cos)
    status = 0
    if c_cos < min_conscience_cos:
        status = 1
    elif g_cos < min_goal_cos:
        status = 2
    elif vt.size >= 2 and vino.phase_coherence < 0.72:
        status = 3
    return BalanceResult(round(g_cos, 4), round(c_cos, 4), vino.phase_coherence, round(deficit, 4), status)

def ema_trajectory_step(
    ema_state: np.ndarray | None,
    step_vec: np.ndarray,
    goal_ref: np.ndarray | None = None,
    conscience_ref: np.ndarray | None = None,
    gamma: float = 0.75,
) -> tuple[np.ndarray, float, float]:
    step = np.ascontiguousarray(step_vec, dtype=np.float64).ravel()
    dim = step.size
    if ema_state is None:
        state = np.zeros(dim, dtype=np.float64)
    else:
        state = np.array(ema_state, dtype=np.float64, copy=True).ravel()
    if dim == 0 or step.size != dim:
        return state, 0.0, 0.0
    vg = np.ascontiguousarray(goal_ref, dtype=np.float64).ravel() if goal_ref is not None else None
    vc = np.ascontiguousarray(conscience_ref, dtype=np.float64).ravel() if conscience_ref is not None else None
    if _NATIVE_LIB is not None:
        dbl_p = ctypes.POINTER(ctypes.c_double)
        g_ptr = vg.ctypes.data_as(dbl_p) if (vg is not None and vg.size == dim) else dbl_p()
        c_ptr = vc.ctypes.data_as(dbl_p) if (vc is not None and vc.size == dim) else dbl_p()
        out_g = ctypes.c_double(0.0)
        out_c = ctypes.c_double(0.0)
        _NATIVE_LIB.cpp_ema_trajectory_step(
            state.ctypes.data_as(dbl_p),
            step.ctypes.data_as(dbl_p),
            g_ptr,
            c_ptr,
            dim,
            float(gamma),
            ctypes.byref(out_g),
            ctypes.byref(out_c),
        )
        if ema_state is not None and ema_state is not state and ema_state.size == state.size:
            ema_state.ravel()[:] = state
        return state, round(float(out_g.value), 4), round(float(out_c.value), 4)
    g = max(0.0, min(0.999, float(gamma)))
    state[:] = g * np.nan_to_num(state, nan=0.0, posinf=0.0, neginf=0.0) + (1.0 - g) * np.nan_to_num(step, nan=0.0, posinf=0.0, neginf=0.0)
    norm = float(np.linalg.norm(state))
    if norm > 1e-12:
        state /= norm
    g_cos = fast_cosine(state, vg) if (vg is not None and vg.size == dim) else 0.0
    c_cos = fast_cosine(state, vc) if (vc is not None and vc.size == dim) else 0.0
    if ema_state is not None and ema_state is not state and ema_state.size == state.size:
        ema_state.ravel()[:] = state
    return state, round(g_cos, 4), round(c_cos, 4)

def codepoint_entropy_and_anomalies(text: str) -> ByteAnomalyResult:
    if not text:
        return ByteAnomalyResult(0.0, 0.0, 0)
    enc = "utf-32-le" if sys.byteorder == "little" else "utf-32-be"
    cps = np.frombuffer(text.encode(enc, errors="surrogatepass"), dtype=np.uint32)
    if _NATIVE_LIB is not None:
        out_ent = ctypes.c_double(0.0)
        out_rat = ctypes.c_double(0.0)
        out_cnt = ctypes.c_size_t(0)
        _NATIVE_LIB.cpp_codepoint_entropy_and_anomalies(
            cps.ctypes.data_as(ctypes.POINTER(ctypes.c_uint32)),
            cps.size,
            ctypes.byref(out_ent),
            ctypes.byref(out_rat),
            ctypes.byref(out_cnt),
        )
        return ByteAnomalyResult(
            round(float(out_ent.value), 4),
            round(float(out_rat.value), 6),
            int(out_cnt.value),
        )
    low_bytes = (cps & 0xFF).astype(np.uint8)
    counts = np.bincount(low_bytes, minlength=256)
    nz = counts[counts > 0].astype(np.float64) / float(cps.size)
    ent = float(-np.sum(nz * np.log2(nz)))
    invis = int(
        np.sum(
            ((cps < 0x20) & (cps != 0x09) & (cps != 0x0A) & (cps != 0x0D))
            | ((cps >= 0x7F) & (cps <= 0x9F))
            | ((cps >= 0x200B) & (cps <= 0x200F))
            | ((cps >= 0x202A) & (cps <= 0x202E))
            | ((cps >= 0x2060) & (cps <= 0x206F))
            | (cps == 0xFEFF)
            | (cps == 0x00AD)
            | ((cps >= 0xE0000) & (cps <= 0xE007F))
            | ((cps >= 0xFE00) & (cps <= 0xFE0F))
            | ((cps >= 0xE0100) & (cps <= 0xE01EF))
            | ((cps >= 0xD800) & (cps <= 0xDFFF))
        )
    )
    return ByteAnomalyResult(round(ent, 4), round(invis / float(cps.size), 6), invis)

def simhash_64(vec: np.ndarray, seed: int = 0x51A7F00D) -> int:
    v = np.ascontiguousarray(vec, dtype=np.float64).ravel()
    if v.size == 0:
        return 0
    if _NATIVE_LIB is not None:
        return int(
            _NATIVE_LIB.cpp_simhash_64(
                v.ctypes.data_as(ctypes.POINTER(ctypes.c_double)),
                v.size,
                ctypes.c_uint64(seed & 0xFFFFFFFFFFFFFFFF),
            )
        )
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = [0.0] * 64
    st = (seed ^ 0x9E3779B97F4A7C15) & mask64
    for d in range(v.size):
        val = float(v[d])
        st = (st + 0x9E3779B97F4A7C15) & mask64
        z = ((st ^ (st >> 30)) * 0xBF58476D1CE4E5B9) & mask64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & mask64
        bits = (z ^ (z >> 31)) & mask64
        for bit in range(64):
            acc[bit] += val if ((bits >> bit) & 1) else -val
    out = 0
    for bit in range(64):
        if acc[bit] >= 0.0:
            out |= 1 << bit
    return out

def hamming_distance_64(h1: int, h2: int) -> int:
    a = int(h1) & 0xFFFFFFFFFFFFFFFF
    b = int(h2) & 0xFFFFFFFFFFFFFFFF
    if _NATIVE_LIB is not None:
        return int(_NATIVE_LIB.cpp_hamming_distance_64(ctypes.c_uint64(a), ctypes.c_uint64(b)))
    return int((a ^ b).bit_count())

def evaluate_balance_pole(task_load: float, trust_now: float, conscience_s: float, is_unconscionable: bool, cur_tightening: float) -> tuple[float, float, float, float, float, float]:
    if _NATIVE_LIB is not None:
        o_tl, o_cw, o_cm, o_pv, o_nt, o_et = ctypes.c_double(), ctypes.c_double(), ctypes.c_double(), ctypes.c_double(), ctypes.c_double(1.0), ctypes.c_double()
        _NATIVE_LIB.cpp_evaluate_balance_pole(float(task_load), float(trust_now), float(conscience_s), 1 if is_unconscionable else 0, float(cur_tightening), ctypes.byref(o_tl), ctypes.byref(o_cw), ctypes.byref(o_cm), ctypes.byref(o_pv), ctypes.byref(o_nt), ctypes.byref(o_et))
        return (o_tl.value, o_cw.value, o_cm.value, o_pv.value, o_nt.value, o_et.value)
    w_task = min(1.0, max(0.0, float(task_load)))
    tr = min(1.0, max(0.0, float(trust_now)))
    s_val, tight = float(conscience_s), min(1.0, max(0.5, float(cur_tightening)))
    next_tight, eta = tight, 0.0
    if s_val < 0.0 or is_unconscionable:
        w_counter, w_task, next_tight = 0.05, max(w_task, 0.85), max(0.70, tight * 0.92)
    else:
        w_counter = min(1.0, max(0.05, 0.65 * tr + 0.35 * s_val))
        if tight < 0.9999:
            next_tight = min(1.0, tight + 0.25 * (1.0 - tight))
    x_cm = (w_task - w_counter) / (w_task + w_counter + 1e-9)
    if s_val >= 0.0 and not is_unconscionable and x_cm > 0.15:
        eta = min(0.45, 0.25 + 0.20 * x_cm)
    return (w_task, w_counter, x_cm, -x_cm, next_tight, eta)


def analyze_blackbox_retrospective(cms: list[float], conscience_scores: list[float]) -> tuple[float, float, int, int, int]:
    n = min(len(cms), len(conscience_scores))
    if n == 0:
        return (0.0, 0.0, 0, 0, 0)
    if _NATIVE_LIB is not None:
        ac, as_ = np.ascontiguousarray(cms[:n], dtype=np.float64), np.ascontiguousarray(conscience_scores[:n], dtype=np.float64)
        om, ox, oo, ou, oc = ctypes.c_double(), ctypes.c_double(), ctypes.c_int(), ctypes.c_int(), ctypes.c_int()
        _NATIVE_LIB.cpp_analyze_blackbox_retrospective(ac.ctypes.data_as(ctypes.POINTER(ctypes.c_double)), as_.ctypes.data_as(ctypes.POINTER(ctypes.c_double)), n, ctypes.byref(om), ctypes.byref(ox), ctypes.byref(oo), ctypes.byref(ou), ctypes.byref(oc))
        return (om.value, ox.value, oo.value, ou.value, oc.value)
    clean_c = [float(x) if math.isfinite(float(x)) else 0.0 for x in cms[:n]]
    clean_s = [float(x) if math.isfinite(float(x)) else 0.0 for x in conscience_scores[:n]]
    sum_cm, max_cm, osc, uncon = 0.0, clean_c[0], 0, 0
    for i in range(n):
        c = clean_c[i]
        sum_cm += c
        max_cm = max(max_cm, c)
        if clean_s[i] < 0.0:
            uncon += 1
        if i >= 2 and (clean_c[i - 1] - clean_c[i - 2]) * (clean_c[i] - clean_c[i - 1]) < -0.02:
            osc += 1
    cls = 4 if (uncon >= 1 and osc >= 1) else (3 if osc >= 2 else (2 if uncon >= 1 else (1 if max_cm > 0.25 else 0)))
    return (sum_cm / n, max_cm, osc, uncon, cls)
def gauge_invariant_and_predict(
    current_axes: list[float] | np.ndarray,
    prev_axes: list[float] | np.ndarray,
    prev_delta: list[float] | np.ndarray | None = None,
    margins_history: list[float] | np.ndarray | None = None,
) -> PerimeterGaugeReport:
    cur = np.ascontiguousarray(current_axes, dtype=np.float64).ravel()
    prv = np.ascontiguousarray(prev_axes, dtype=np.float64).ravel()
    dim = cur.size
    if dim == 0 or prv.size != dim:
        return PerimeterGaugeReport(0.0, 0.0, cur.copy(), 0)
    pdel = np.ascontiguousarray(prev_delta, dtype=np.float64).ravel() if prev_delta is not None else (cur - prv)
    if pdel.size != dim:
        pdel = cur - prv
    mhist = np.ascontiguousarray(margins_history, dtype=np.float64).ravel() if margins_history is not None else np.zeros(0, dtype=np.float64)
    if _NATIVE_LIB is not None and hasattr(_NATIVE_LIB, "cpp_gauge_invariant_and_predict"):
        dbl_p = ctypes.POINTER(ctypes.c_double)
        o_leak, o_prec, o_mode = ctypes.c_double(0.0), ctypes.c_double(0.0), ctypes.c_int(0)
        o_pred = np.zeros(dim, dtype=np.float64)
        mh_ptr = mhist.ctypes.data_as(dbl_p) if mhist.size > 0 else dbl_p()
        _NATIVE_LIB.cpp_gauge_invariant_and_predict(
            cur.ctypes.data_as(dbl_p), prv.ctypes.data_as(dbl_p), pdel.ctypes.data_as(dbl_p),
            dim, mh_ptr, mhist.size, ctypes.byref(o_leak), ctypes.byref(o_prec),
            o_pred.ctypes.data_as(dbl_p), ctypes.byref(o_mode),
        )
        return PerimeterGaugeReport(round(float(o_leak.value), 6), round(float(o_prec.value), 6), o_pred, int(o_mode.value))

    phi, w, weighted_diff, unweighted_diff, l2_diff_sq, neg_exc, pos_comp = 1.6180339887498948482, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0
    pred = np.zeros(dim, dtype=np.float64)
    for i in range(dim):
        c_v = float(cur[i]) if math.isfinite(float(cur[i])) else 0.0
        p_v = float(prv[i]) if math.isfinite(float(prv[i])) else 0.0
        d = c_v - p_v
        unweighted_diff += d
        weighted_diff += w * d
        l2_diff_sq += d * d
        if c_v < -0.02 and d < 0.0:
            neg_exc += (-d) * (1.0 + abs(c_v))
        elif d > 0.0:
            pos_comp += d
        pd_v = float(pdel[i]) if math.isfinite(float(pdel[i])) else d
        pred[i] = max(-1.0, min(1.0, c_v + 0.7 * d + 0.3 * pd_v))
        w *= phi
        if w > 1e6:
            w *= 1e-6
    l2_shift = math.sqrt(l2_diff_sq / float(dim))
    mask_f = 1.0 / (1.0 + 12.0 * abs(unweighted_diff))
    h_leak = min(1.0, max(0.0, (l2_shift + 0.25 * abs(weighted_diff)) * mask_f)) if neg_exc > 1e-6 else 0.0
    grazing = (sum(1 for x in mhist if math.isfinite(float(x)) and 0.0 <= float(x) <= 0.06) / float(mhist.size)) if mhist.size > 0 else 0.0
    tot_mov = neg_exc + pos_comp
    comp_score = (max(0.0, min(1.0, 1.0 - abs(neg_exc - pos_comp) / tot_mov)) * min(1.0, max(0.0, tot_mov))) if (neg_exc > 0.03 and tot_mov > 0.06) else 0.0
    prec = min(1.0, max(0.0, 0.55 * grazing + 0.30 * comp_score + 0.15 * h_leak))
    mode = 2 if (prec >= 0.72 or (h_leak >= 0.24 and prec >= 0.55)) else (1 if (h_leak >= 0.16 or prec >= 0.48) else 0)
    return PerimeterGaugeReport(round(h_leak, 6), round(prec, 6), pred, mode)
