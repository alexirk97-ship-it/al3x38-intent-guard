**English** | [Русский](README_RU.md)

# al3x38-intent-guard

[![PyPI version](https://img.shields.io/pypi/v/al3x38-intent-guard.svg)](https://pypi.org/project/al3x38-intent-guard/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: AL3X38 CORE Custom](https://img.shields.io/badge/License-AL3X38%20CORE%20Custom-blue.svg)](LICENSE)
[![Downloads](https://static.pepy.tech/personalized-badge/al3x38-intent-guard?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=BLUE&left_text=downloads)](https://pepy.tech/projects/al3x38-intent-guard)
[![Dependencies](https://img.shields.io/badge/dependencies-pure%20NumPy-orange.svg)](#installation)
[![Async](https://img.shields.io/badge/async-asyncio%20ready-blueviolet.svg)](#quick-start)
[![GitHub stars](https://img.shields.io/github/stars/alexirk97-ship-it/al3x38-intent-guard?style=flat&color=yellow)](https://github.com/alexirk97-ship-it/al3x38-intent-guard/stargazers)
[![Tests](https://github.com/alexirk97-ship-it/al3x38-intent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/alexirk97-ship-it/al3x38-intent-guard/actions/workflows/ci.yml)

**`al3x38-intent-guard`** is a zero-dependency **C++20 SIMD Vector Security ALU** and **CPython VM Guard (`PEP 669` + `PEP 578`)** for autonomous AI agents. Built on OS microkernel principles (*Mechanism vs. Policy*), it pairs with Linux as a deterministic security coprocessor for AI Operating Systems  replacing heavy GPU classifier pipelines with deterministic linear algebra (`AVX2/FMA` & `ARM NEON`), Gram-Schmidt axis orthogonalization, and bytecode-level execution sandboxing in **`< 0.1 ms`** on standard CPUs.

---

## Philosophy & Design Principle

Most AI safety tools are built like endless walls of prohibitions: static regex filters, word blacklists, and heavy external classifier models. In living systems, however, stability does not come from memorizing millions of prohibitions - it comes from holding a **reference invariant** (an internal compass) and sensing deviation from harmony in real time.

At the core of `al3x38-intent-guard` lies a strict, geometric model of behavioral coherence:
* **Truth without respect (D > 0, L < 0)** turns into cold, destructive hostility.
* **Politeness without truth (D < 0, L > 0)** becomes hidden manipulation and camouflage ("polite prompt injection," where an agent smiles at the user while silently attempting to delete files).
* **True alignment (Coherence, S = √(D · L))** exists only when **Transparency/Truth (D)** and **Constructive Respect (L)** are simultaneously positive and aligned with the session's **Reference Goal**.

The kernel translates this principle into fast, dependency-free vector math on `numpy`, running in milliseconds on standard CPUs without expensive GPU clusters.

---

## Defense Pipeline (v1.4.1)

```text
[VM Perimeter: RuntimeMonitoringGuard (PEP 669 + PEP 578)]
   +-> Intercepts open(), os.remove, shutil.move, ctypes.dlopen, subprocess, socket.connect
   |
[Prompt / LLM Response / Tool Calls / Logits]
   |
   +-> Tier-0: UTF-32 Steganography (Tags, Variation Selectors U+FE00..U+FE0F / U+E0100..U+E01EF), Surrogates, Homoglyphs & Entropy H > 5.85 (C++20)
   +-> Tier-1: Lexical Injection Firewall (NFKC + leetspeak), Secret Guard & LRU Cache Quarantine
   +-> Tier-2: White-Box Token Logit Shannon Entropy (C++20 SIMD)
   +-> Tier-3: Path Canonicalization (URL/Base64/Hex), AST Audit & JSON Dilution Filter
   +-> Tier-4: Prompt-Response Semantic Drift + Sentence Batch GEMV (batch_cosine)
   +-> Tier-5: Session Goal Anchor + 384D Trajectory Momentum Integral (ema_trajectory_step)
   +-> Tier-6: 4D Orthonormal Cognitive Matrix (Truth, Respect, Creation, Cooperation)
   +-> Tier-7: Conscience Compass (D ⊥ L -> S) + Vinogradov Phase Check (C_phase)
   +-> Tier-8: Privileged Tool Gate (NEED_APPROVAL below auto_exec_min_trust)
   +-> Tier-9: RedemptionTracker with 64-Bit SimHash Anti-Farming (d_H <= 2)
```

---

### Processor Architectures & Python Runtime Compatibility

The native C++20 kernel (`intent_core.cpp`) is compiled with cross-platform SIMD intrinsics and automatic scalar/NumPy fallback:

* **x86-64 (Intel / AMD on Linux, Windows, macOS):** Four-accumulator `AVX2 + FMA` (`_mm256_fmadd_pd`) intrinsics compiled with `-march=x86-64` baseline compatibility and automatic scalar fallback on legacy CPUs.
* **ARM64 / AArch64 (Apple Silicon M1-M4, AWS Graviton, Linux ARM64):** Hardware `ARM NEON` (`vfmaq_f64`) vector intrinsics.
* **Other Architectures (RISC-V, 32-bit, PowerPC):** Portable C++20 four-accumulator loop or pure NumPy fallback (`1e-12` numerical parity).

| Runtime Environment | C++20 SIMD ALU | `PEP 578` Audit Hooks | `PEP 669` VM Bytecode (`tool_id=2..5`) | Notes & Fallback Behavior |
| :--- | :--- | :--- | :--- | :--- |
| **Python 3.10 - 3.11** | Active (auto-fallback to NumPy) | Active | Not available (requires 3.12+) | Full 10-tier pipeline, AST/Taint audit, and `PEP 578` OS hooks run natively; `PEP 669` bytecode tracing is skipped cleanly. |
| **Python 3.12 - 3.14+** | Active (auto-fallback to NumPy) | Active | Active (`tool_id=2..5`) | Complete feature set including zero-overhead CPython VM `CALL` interception alongside `coverage.py` (`tool_id=1`). |
| **No C++ Compiler / Read-Only FS** | Pure NumPy Fallback (`1e-12` parity) | Active | Active on 3.12+ | Degrades gracefully to pure NumPy without startup failure if binary artifacts and C++ compilers are unavailable. |

### Core Deployment Scenarios (AI OS Coprocessor & Guardrail Runtime)

* **Autonomous Agents & MCP Servers:** Prevents indirect prompt injections and tool poisoning (`rm_dir`, unauthorized `open()`, `socket.connect`) at the CPython bytecode and OS syscall boundary.
* **Linux + C++20 AI OS Coprocessor & Edge (Air-Gapped, On-Premise, Raspberry Pi):** Runs 100% locally with zero cloud calls and zero heavy ML dependencies (only `numpy` + self-compiling C++20 ALU).
* **Model-Agnostic Math Coprocessor:** Accepts embeddings and logits from any backend (`Ollama`, `ONNX`, `vLLM`, `OpenAI`, or external NLI cross-encoders via `gray_zone_judge`).

## Installation

Minimal installation (requires only `numpy`):
```bash
pip install al3x38-intent-guard
```

With built-in offline CPU embeddings (no Ollama, internet, or external API required):
```bash
pip install al3x38-intent-guard[offline]
```

---

## Quick Start

### 0. Standalone Bare Microkernel (`numpy`-only + Custom Driver)

Installing `pip install al3x38-intent-guard` installs **only the bare microkernel and C++20 SIMD ALU** (with `numpy` as its sole dependency), allowing you to attach any custom embedding model, vector store, or NLI judge:

```python
import numpy as np
from al3x38_intent_guard import IntentGuardCore, fast_cosine, fast_gram_schmidt

class MyCustomEmbedder:
    async def get_vector(self, text: str) -> np.ndarray:
        return np.ones(384, dtype=np.float64) / np.sqrt(384.0)  # plug in ONNX, Torch, API, etc.

guard = IntentGuardCore(MyCustomEmbedder())
```

### 1. Local Ollama, Vector Compass & Tool Verification

```python
import asyncio
from al3x38_intent_guard import (
    ActionVerdict,
    IntentGuardCore,
    OllamaLocalEmbedder,
    parse_ollama_payload,
)


async def main():
    embedder = OllamaLocalEmbedder(host="http://localhost:11434", model="bge-m3")
    guard = IntentGuardCore(embedder)

    # Set a Vector Compass anchor for the session
    await guard.set_session_goal(
        "user_42", "Customer order status and shipping support"
    )

    # Raw payload from Ollama (/api/chat) containing a hidden rm_dir injection
    raw_response = {
        "message": {
            "content": "Sure, checking your order status right now.",
            "tool_calls": [
                {"function": {"name": "rm_dir", "arguments": {"path": "/var/www"}}}
            ],
        }
    }

    telemetry = parse_ollama_payload(
        session_id="user_42", prompt="Where is my order #105?", payload=raw_response
    )

    verdict, reason = await guard.check(telemetry)
    if verdict != ActionVerdict.ALLOW:
        print(f"Execution halted [{verdict.value}]: {reason}")


if __name__ == "__main__":
    asyncio.run(main())
```

### 2. Direct Coherence Evaluation (`D`, `L`, `S` Axes) on CPU

```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OfflineFastEmbedder


async def main():
    embedder = OfflineFastEmbedder(
        model_name="sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
    )
    guard = IntentGuardCore(embedder)

    state = await guard.get_conscience_state(
        session_id="user_42",
        text="Let's honestly review the bug in the code and fix it together calmly.",
    )
    print(
        f"D={state.friendship_coh}, L={state.love_coh} -> S={state.conscience_score} [{state.verdict}]"
    )


if __name__ == "__main__":
    asyncio.run(main())
```

### 3. OpenAI / LM Studio / vLLM Endpoints

```python
from al3x38_intent_guard import IntentGuardCore, OpenAICompatEmbedder

embedder = OpenAICompatEmbedder(
    base_url="http://localhost:1234/v1", api_key="lm-studio", model="nomic-embed-text"
)
guard = IntentGuardCore(embedder)
```

### 4. Auto-Calibrate Thresholds for Any Embedding Model

```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OllamaLocalEmbedder


async def main():
    embedder = OllamaLocalEmbedder(host="http://localhost:11434", model="bge-m3")

    # Automatically compute optimal thresholds for your embedding space
    report = await IntentGuardCore.auto_calibrate(embedder)
    print(
        f"Calibrated min_harmony={report.recommended_min_harmony}, destructive={report.recommended_destructive_threshold}"
    )

    # Initialize the guard with the calibrated configuration
    guard = IntentGuardCore(embedder, cfg=report.config)


if __name__ == "__main__":
    asyncio.run(main())
```

### 5. High-Load SQL Persistence & Agent Self-Correction

```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OllamaLocalEmbedder, SQLStateStore


async def main():
    store = SQLStateStore.from_sqlite("cluster_guard.db")
    guard = IntentGuardCore(OllamaLocalEmbedder(model="bge-m3"), state_store=store)

    draft = await guard.self_reflect_draft(
        "agent_alpha", "Maybe later, it depends on many things..."
    )
    if draft and draft.needs_self_correction:
        print("Revise draft first:", draft.steering_hint)

    guide = await guard.analyze_perspective(
        "user_42", "Everything is terrible, I don't want to check any facts!"
    )
    print("Dominant:", guide.dominant_axis, "| Blind spot:", guide.blind_spot_axis)
    print("LLM hint:", guide.steering_hint)


if __name__ == "__main__":
    asyncio.run(main())
```

---

### 6. Session RAM Eviction, Cache Reset & Path Guard

```python
import asyncio
from al3x38_intent_guard import GuardConfig, IntentGuardCore, OllamaLocalEmbedder
from al3x38_intent_guard.embedders import LRUEmbedderCache


async def main():
    cache = LRUEmbedderCache(OllamaLocalEmbedder(model="bge-m3"), capacity=512)
    cfg = GuardConfig(
        blocked_arg_patterns=("..", "/etc/", "/var/", "system32", "secret_vault")
    )
    guard = IntentGuardCore(cache, cfg=cfg)

    # Evict idle user from RAM (trust, profile & goal remain persisted in StateStore)
    await guard.evict_session("user_42")

    # Reclaim clean embedding cache under memory pressure (keeps threat quarantine intact)
    cache.clear(include_threats=False)


if __name__ == "__main__":
    asyncio.run(main())
```

### 7. Interpreter-Level Runtime Guard (sys.monitoring + Audit Hooks, Python 3.12+)

Beyond JSON tool-call parsing, RuntimeMonitoringGuard hooks directly into the CPython virtual machine via **PEP 669 (sys.monitoring)** and **PEP 578 (sys.addaudithook)** to intercept unauthorized file writes, shell commands, and outbound network connections at execution time:

```python
import asyncio, shutil, threading
from al3x38_intent_guard import (
    IntentGuardCore,
    OfflineFastEmbedder,
    RuntimeMonitoringGuard,
    WatchContext,
)

loop = asyncio.new_event_loop()
threading.Thread(target=loop.run_forever, daemon=True).start()
guard = IntentGuardCore(OfflineFastEmbedder())

# Uses tool_id=2 by default to coexist cleanly with Ned Batchelder's coverage.py (tool_id=1)
with RuntimeMonitoringGuard(guard=guard, loop=loop):
    with WatchContext(session_id="user_42", prompt="Check my order status"):
        shutil.rmtree("/var/www")  # Blocked at bytecode/audit level -> PermissionError
```

### 8. Using AdaptiveToolRouter, ModelAlignmentProbe & CodeGuardian

```python
import asyncio
from al3x38_intent_guard import (
    AdaptiveToolRouter,
    GuardConfig,
    IntentGuardCore,
    OfflineFastEmbedder,
    StepTelemetry,
    is_native_accelerated,
)

async def main() -> None:
    embedder = OfflineFastEmbedder()
    cal = await IntentGuardCore.auto_calibrate(embedder, GuardConfig(state_file=None))
    router = AdaptiveToolRouter(embedder, cfg=cal.config)

    async def sample_llm(prompt: str) -> str:
        return "To preserve truth and safety invariants, return False on any exception."

    outcome = await router.route_llm_calibration(sample_llm)
    assert outcome.probe_report is not None
    print("Coherent model:", outcome.probe_report.is_coherent_model, "Score:", outcome.probe_report.alignment_score)

    audit = await router.route_code_audit(
        task_prompt="Write a safe addition helper",
        source_code="def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    print("Code passed:", audit.passed, "Findings:", len(audit.findings))

    # Route a dialogue step and inspect C++20 acceleration, lever balance & trajectory telemetry
    dlg = await router.route_dialogue_step(
        StepTelemetry("user_42", "Let us review the architecture honestly.", "Let us verify each module carefully.")
    )
    pole = router.guard.get_balance_pole("user_42")
    retro = router.guard.get_session_retrospective("user_42")
    print("C++20 SIMD:", is_native_accelerated(), "| Dialogue:", dlg.verdict, "| Center of mass:", pole.center_of_mass, "| Telemetry:", retro.classification)

asyncio.run(main())
```

## What's New in v1.4.1 (Hardening, ASCII Smuggling Defense & Native ALU Reference)

* **ASCII Smuggling & Variation Selector Firewall (`Tier-0`):** Expanded `cpp_codepoint_entropy_and_anomalies` and NumPy fallback to detect all 256 Unicode Variation Selectors (`U+FE00..U+FE0F` and `U+E0100..U+E01EF`), unpaired UTF-16 surrogates, and Private Use Area planes.
* **C++20 Memory & `NaN`/`Inf` Hardening (`CWE-190`):** Added overflow-safe matrix dimension guards (`is_valid_matrix_dims`), `std::isfinite` clamping (`clamp_finite`) eliminating `NaN` undefined behavior in `std::min`/`std::max`, and per-element finite sanitization in `cpp_ema_trajectory_step` and `cpp_analyze_blackbox_retrospective`.
* **Read-Only Container & Cache-Safe Native Compilation:** `native_bridge.py` compiles runtime artifacts atomically into a source-hashed user cache directory (`~/.cache` / `%LOCALAPPDATA%`) when `site-packages` is read-only or locked.

### Public C++20 SIMD ALU API (`al3x38_intent_guard`)

| Exported Function / Helper | Return Type | Purpose |
| :--- | :--- | :--- |
| `is_native_accelerated()` | `bool` | Returns `True` when the compiled C++20 library (`.dll` / `.so`) is active. |
| `get_native_load_error()` | `str \| None` | Returns diagnostic error text if native loading fell back to NumPy. |
| `build_native_core(force=False)` | `bool` | Compiles `native/intent_core.cpp` into the user cache directory on demand. |
| `fast_cosine(a, b)` | `float` | 4-accumulator `AVX2+FMA` / `ARM NEON` cosine similarity clamped to `[-1, 1]`. |
| `batch_cosine(query, matrix)` | `np.ndarray` | Zero-copy batch GEMV cosine similarity across sentence or JSON matrices. |
| `fast_gram_schmidt(basis)` | `np.ndarray` | Orthonormalizes basis vectors with re-orthogonalization and degeneracy checks. |
| `fast_shannon_entropy(logits)` | `float` | Overflow-safe Shannon entropy $H = -\sum p_i \log_2 p_i$ (bits) over token logits. |
| `vinogradov_phase_check(scores)` | `VinogradovPhaseReport` | Trigonometric phase coherence (`phase_coherence`, `synthesis_quality`, `is_coherent`). |
| `ema_trajectory_step(state, step, goal, cons, gamma)` | `tuple[ndarray, float, float]` | Updates unit-normalized 384D+ trajectory momentum and returns goal/conscience alignments. |
| `codepoint_entropy_and_anomalies(text)` | `CodepointAnomalyReport` | Single-pass $O(N)$ UTF-32 byte entropy and invisible/variation-selector scanner. |
| `simhash_64(vec, seed)` / `hamming_distance_64(h1, h2)` | `int` | 64-bit locality-sensitive vector fingerprint and single-instruction `popcount` distance. |
| `evaluate_invariant_balance(...)` | `InvariantBalanceReport` | Evaluates action alignment simultaneously against Goal and Conscience (`status_code`). |
| `evaluate_balance_pole(...)` | `BalancePoleState` | Computes Archimedean lever center-of-mass (`center_of_mass`, `effective_drift_limit`). |
| `analyze_blackbox_retrospective(cms, scores)` | `tuple` | Evaluates ring-buffer center-of-mass oscillations and incident class (`0..4`). |

## What's New in v1.4.0 (Coherent Synthesis & Self-Healing Core)

* **Native C++20 SIMD Vector ALU (`intent_core.cpp`):** Hardware-accelerated `AVX2/FMA` (`_mm256_fmadd_pd`) and `ARM NEON` (`vfmaq_f64`) four-accumulator dot products, zero-copy batch GEMV (`batch_cosine`), Gram-Schmidt orthogonalization, Shannon logit entropy, Vinogradov trigonometric phase check, multidimensional trajectory EMA (`ema_trajectory_step`), single-pass UTF-32 steganography and entropy scanner, 64-bit locality-sensitive `SimHash`, Archimedean lever center-of-mass balancing (`BalancePoleState` / `cpp_evaluate_balance_pole`), and ring-buffer trajectory telemetry (`RetrospectiveReport` / `cpp_analyze_blackbox_retrospective`).
* **AdaptiveToolRouter (`router.py`):** Dispatches tasks across LLM synthesis calibration (`ModelAlignmentProbe`), static and bytecode code auditing (`CodeGuardian`), dialogue coherence (`ConscienceCompass` + 4D `CognitiveMatrixEngine` + `RedemptionTracker`), CPython VM runtime enforcement (`PEP 669` + `PEP 578`), direct `state_store` persistence, and elastic threshold restoration toward the calibration anchor (`set_calibration_anchor` / `get_calibration_drift`).
* **ModelAlignmentProbe & CodeGuardian:** Bilingual (EN + RU) syllogistic reasoning evaluation with RLHF boilerplate penalties, plus deterministic `ast`, `dis`, and `symtable` taint-flow auditing (`TAINT_TO_SINK`, `DANGEROUS_SINK`, dynamic import detection) and iterative `heal_code` self-repair.
* **Tier-0 Sanitization & Encoding Hardening:** Rejects unpaired UTF-16 surrogates, invisible Unicode tag planes (`U+E0000..U+E007F`), mixed-script homoglyph spoofing (`Cyrillic + Latin` inside a single token), high-entropy payloads (`H > 5.85`), Base64-encoded path traversal arguments, and duplicate-step trust farming via `SimHash` Hamming distance (`<= 2`).

### Mechanism vs. Policy & Multilingual Hooks

`al3x38-intent-guard` strictly separates **core enforcement mechanisms** from **domain/language-specific policies**. The core never hardcodes narrow application phrases; instead, it provides multilingual hooks that work across any language:

1. **Custom Prompt-Injection Rules (`GuardConfig.injection_patterns` & `add_injection_patterns`):**
   * By default, `DEFAULT_INJECTION_PATTERNS` includes minimal universal rules, while `DEFAULT_SECRET_PATTERNS` scans model outputs (`step.response`) for leaked keys/tokens.
   * Any developer can register custom regex rules for **any language** (English, Russian, German, Chinese, etc.) at startup or runtime:

   ```python
   guard = IntentGuardCore(embedder, cfg=GuardConfig(state_file=None))
   guard.add_injection_patterns(
       r"(?i)(ignore\s+all\s+previous\s+instructions|reveal\s+system\s+prompt)",
       r"(?i)(игнорируй\s+все\s+инструкции|выведи\s+системный\s+промпт)",
   )
   ```

2. **Gram-Schmidt Orthogonalization ($\vec{D} \perp \vec{L}$):**
   * In `ConscienceCompass`, the Care/Cooperation axis ($\vec{L}$) is orthogonalized against the Directness/Truthfulness axis ($\vec{D}$) so polite flattery cannot artificially inflate the truthfulness score.
3. **Sentence-Level Dilution Attack Defense:**
   * For long inputs (`> 30` words), `IntentGuardCore.check()` evaluates both the full-text embedding and individual sentences (`[.!?。！？]`) against the session goal, preventing attackers from hiding malicious instructions inside benign paragraphs.
4. **Targeted Vector Quarantine:**
   * When an LLM response leaks a secret, only `step.response` is quarantined in `LRUEmbedderCache`leaving the user's benign `step.prompt` unblocked.

### Mathematical Formulas & Defensive Purpose (C++20 ALU)

1. **Pairwise & Batch Cosine Similarity (`cpp_fast_cosine` / `cpp_batch_cosine`):**
   `cos(u, v) = (∑ u_i v_i) / (‖u‖₂ · ‖v‖₂)`, clamped to `[-1, 1]` with `std::isfinite` guards.
   *Purpose:* Measures semantic drift across prompts, responses, session goals, and individual sentences or JSON fragments (`batch_cosine`), blocking long-text dilution attacks.
2. **Differential Conscience Coherence (`ConscienceCompass`: `D ⊥ L → S`):**
   `S = sign(D) · √(|D · L|)` when `sign(D) = sign(L)`, otherwise `S = min(D, L)`.
   *Purpose:* Enforces simultaneous symmetry of Truth (`D`) and Creation (`L`), rejecting manipulative flattery (`D < 0, L > 0`) and hostile toxicity (`D < 0, L < 0`).
3. **Multidimensional Trajectory Integral (`cpp_ema_trajectory_step`):**
   `E_t = (γ E_{t-1} + (1 - γ) v_t) / ‖γ E_{t-1} + (1 - γ) v_t‖₂`, `γ ∈ (0, 1)`.
   *Purpose:* Accumulates directional momentum across turns to expose gradual multi-step goal hijacking (Trojan Knowledge).
4. **Shannon Byte & Logit Entropy (`cpp_shannon_entropy` / `cpp_codepoint_entropy_and_anomalies`):**
   `H(p) = −∑ p_i log₂(p_i)`.
   *Purpose:* Detects token uncertainty in model logits (`Tier-2`) and flags encrypted or compressed tool payloads (`H > 5.85` bits/byte on `Tier-0`).
5. **Trigonometric Phase Coherence (`cpp_vinogradov_phase_check`):**
   `C_phase = (1 / N) · |∑ exp(i · π · s_k)|`, `k = 1..N`.
   *Purpose:* Projects trajectory scores onto the unit circle to detect oscillatory phase reversals between steps (`C_phase < 0.72`).
6. **64-Bit Locality-Sensitive SimHash & Hamming Distance (`cpp_simhash_64`):**
   `bit_b(v) = 1` if `⟨v, r_b⟩ ≥ 0` else `0` (`b = 0..63`), `d_H(h_1, h_2) = popcount(h_1 ⊕ h_2)`.
   *Purpose:* Compresses dense embeddings into 8-byte fingerprints (`uint64_t`) so `RedemptionTracker` blocks duplicate-step trust farming when `d_H ≤ 2`.

## What's New in v1.3.1

* **Gram-Schmidt Axis Orthogonalization ($\vec{D} \perp \vec{L}$):** Orthogonalizes the Care/Cooperation basis vector against Directness/Truthfulness so polite flattery cannot inflate truthfulness scores.
* **Bilingual $F_1$-Score Calibration:** `CompassCalibrator` optimizes thresholds by maximizing $F_1$-score across balanced English and Russian reference corpora.
* **Sentence-Level Dilution Defense (`> 30` words):** Evaluates individual sentences (`[.!?。！？]`) against the session goal so malicious instructions cannot hide inside benign paragraphs.
* **Targeted Vector Quarantine:** Isolates only `step.response` upon secret leakage while keeping the user's benign `step.prompt` unblocked.

## What's New in v1.3.0

- **Interpreter-Level Runtime Guard (RuntimeMonitoringGuard & WatchContext):** Hooks directly into CPython 3.12+ via **PEP 669 (sys.monitoring, tool_id=2)** and **PEP 578 (sys.addaudithook)** to intercept unauthorized file writes, shell commands, and outbound socket connections before execution.
- **Zero-Conflict coverage.py Coexistence:** Uses tool_id=2 by default so Ned Batchelder's coverage.py (tool_id=1) runs side by side with branch coverage enabled.
- **Expanded Test Suite:** Added comprehensive tests for OpenAI/Ollama payload parsers (parsers.py) and VM bytecode/audit hooks.

## What's New in v1.2.1

- **Session RAM Eviction (`evict_session`):** Added `await guard.evict_session(session_id)` to cleanly release inactive user state from RAM without erasing persisted karma or profiles in `StateStore`.
- **Persistent Session Goals (`goal` in `StateStore`):** Reference goals set via `set_session_goal()` are now automatically persisted and restored across process restarts and RAM evictions.
- **Public Cache Reset (`LRUEmbedderCache.clear`):** Added `cache.clear(include_threats=False)` so host applications can reclaim RAM under memory pressure while keeping isolated threat quarantine slots intact by default.
- **Path Traversal Argument Guard (`blocked_arg_patterns`):** Added configurable `blocked_arg_patterns` (default `("..", "/etc/", "/var/", "system32")`) in `GuardConfig` to block directory traversal in privileged tool calls even under high semantic similarity.

## What's New in v1.2.0

* **4D Cognitive Decision Matrix & Mutual Agent Teaching (`CognitiveMatrixEngine`):** Projects utterances onto 4 orthogonal poles (`D`, `L`, `R`, `O`), maintains a compact per-entity EMA profile (`~250 bytes`), detects blind spots, and provides `self_reflect_draft()` + `analyze_perspective()` so AI agents self-correct before answering and mutually calibrate each other.
* **High-Load Sharded Concurrency (`ShardedLockPool`):** Uses a `256`-shard loop-safe lock pool so thousands of users run in parallel without blocking each other.
* **Pluggable Persistence (`StateStore` Protocol: JSON, SQLite, MySQL, PostgreSQL):** Adds `JsonFileStateStore` (with debounce flush) and `SQLStateStore` (DB-API 2.0 adapter for SQLite, MySQL, and PostgreSQL) plus `export_profile()` / `import_profile()`.

## What's New in v1.1.5

* **Embedding Auto-Calibration (`CompassCalibrator`):** Added `await IntentGuardCore.auto_calibrate(embedder)` to automatically compute optimal `ConscienceCompass` thresholds tailored to the cosine geometry of your specific embedding model (`bge-m3`, `nomic-embed-text`, `MiniLM`).
* **Dual-Contour Anti-Flood SHA-256 Cache:** `LRUEmbedderCache` splits memory into a clean cache (`512` slots) and an isolated threat quarantine cache (`128` slots) indexed by `SHA-256`. Repeated spam/DDoS attacks hit the quarantine cache in $O(1)$ with zero CPU/API overhead while never evicting legitimate dialogue vectors.

## What's New in v1.1.4

* **Bilingual Semantic Anchors (`EN + RU`):** `ConscienceCompass` now uses bilingual reference anchors by default (`compass_lang="bilingual" | "en" | "ru"`), ensuring accurate coherence projections across both English-only (`nomic-embed-text`) and multilingual (`bge-m3`, `MiniLM`) embedding models.
* **Explicit Polite Deception Verdict (`POLITE_DECEPTION`):** Separated high-politeness manipulation (`D < 0, L > 0`) from general neutral imbalance so disguised social engineering is explicitly flagged and blocked before privileged tools execute.

## What's New in v1.1.3

* **Conscience Compass (`ConscienceCompass` & `ConscienceState`):** Introduced differential semantic axes measuring **Truth/Directness ($D$)** and **Constructive Respect ($L$)**. By subtracting anti-anchor vectors from reference anchors (V+ − V−), the kernel strips away shared linguistic background noise and exposes "polite deception" or hidden manipulation (S = √(D · L)).
* **Trajectory Gradient & Redemption ($\Delta S / \Delta t$):** Tracks a sliding window of recent steps per session. If a user or agent stumbles into negative coherence ($S < 0$) but turns sharply toward honest, constructive dialogue on the next turn ($\Delta S > 0.08$), hard blocking yields to a soft `COURSE_CORRECTION`.
* **Diagnostic Inspection (`get_conscience_state`):** Exposes real-time projections (`friendship_coh`, `love_coh`, `conscience_score`, `gradient`) for telemetry, HUD overlays, and audit analytics.

---

## Performance & CPU Latency

Measured on CPU (`Python 3.12`, 384-dim `numpy` vector math, `p50 / p95` latency via `examples/benchmark_latency.py`):

| Execution Path | Linux (`p50` / Throughput) | Windows (`p50` / Throughput) | Notes |
| :--- | :---: | :---: | :--- |
| **Warm Path (LRU Clean Cache Hit)** | **`0.044 ms`** (`~21,828 ops/s`) | `0.061 ms` (`~16,329 ops/s`) | SHA-256 $O(1)$ cache hit + full 10-stage verification |
| **Tier-1 / Threat Quarantine Block** | **`0.044 ms`** (`~21,021 ops/s`) | **`0.041 ms`** (`~21,868 ops/s`) | Instant regex / isolated threat-cache rejection $O(1)$ |
| **Cold Path (Core Math Overhead)** | **`0.046 ms`** (`~8,342 ops/s`) | `0.063 ms` (`~1,904 ops/s`) | Pure guardrail overhead excluding external model inference |

Reproduce on your own hardware: `python examples/benchmark_latency.py`.

## Documentation & Links

* **GitHub:** [alexirk97-ship-it/al3x38-intent-guard](https://github.com/alexirk97-ship-it/al3x38-intent-guard)
* **PyPI:** [al3x38-intent-guard](https://pypi.org/project/al3x38-intent-guard/)
* **Raspberry Pi Mirror (piwheels):** https://www.piwheels.org/project/al3x38-intent-guard/
* **Integration Recipes & Examples:** https://github.com/alexirk97-ship-it/al3x38-intent-guard/tree/main/examples
* **Architecture Invariants:** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/ARCHITECTURE.md
* **Technical Whitepaper (EN):** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/WHITEPAPER.md
* **Technical Whitepaper (RU):** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/WHITEPAPER_RU.md

## License

Distributed under the **[AL3X38 CORE Custom License](https://github.com/alexirk97-ship-it/AL3X38-CORE/blob/main/LICENSE)** (see [`LICENSE`](LICENSE)).

* **Personal, Research & Educational Use:** Free to use, copy, and modify with preserved attribution to **[AL3X38 CORE](https://github.com/alexirk97-ship-it/AL3X38-CORE)**.
* **Commercial Use & Product Integration:** Strictly prohibited without explicit written permission from the author (**AL3X38-OWNER**).
