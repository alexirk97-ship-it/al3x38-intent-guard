# Integration Recipes, Adapters & Latency Benchmarks (`al3x38-intent-guard` v1.5.2)

This directory contains runnable integration recipes, framework adapters, and CPU latency benchmarks.

## Python Compatibility Matrix

* **Python 3.10 - 3.11:** Full support for `IntentGuardCore`, `ConscienceCompass`, `CognitiveMatrixEngine`, `CodeGuardian`, `ModelAlignmentProbe`, `CompassCalibrator`, `SQLStateStore`, and the C++20 native math engine (`intent_core.dll` / `.so` with automatic NumPy fallback).
* **Python 3.12+:** Full support including `RuntimeMonitoringGuard` (`PEP 669` `sys.monitoring` + `PEP 578` `sys.addaudithook`).
* **Python 3.9 (EOL):** Not supported in `v1.5.1` due to `PEP 604` union types (`X | Y`); upgrade to Python `3.10+`.

## Files

1. **`benchmark_latency.py`** - Measures real CPU latency (`p50`, `p95`, `p99`) and throughput (`ops/s`) across Cold Path, LRU Clean Cache Hit (O(1)), and Tier-1 / Quarantine Block (O(1)).
2. **`framework_adapters.py`** - Zero-dependency decorators and adapters (`@guard_tool_call`, `LangChainGuardCallback`) for OpenAI Agents SDK, PydanticAI, and LangChain.
3. **`test_local_agent.py`** - End-to-end integration with a local Ollama endpoint (`/api/chat`) and Function Calling protection.
4. **`test_conscience_compass.py`** - Differential semantic axes (D, L, S), polite manipulation detection, and redemption gradient.
5. **`test_cognitive_matrix_and_sql.py`** - 4D Cognitive Decision Matrix (`D`, `L`, `R`, `O`), self-reflection before answering, and SQLite persistence.

## Sample CPU Latency Benchmark

| Metric / Execution Path | `v1.4.0` (C++20 + NumPy) | `v1.5.2` Linux (C++20 `.so`) | `v1.5.2` Windows (C++20 `.dll`) | Notes |

| :--- | :---: | :---: | :---: | :--- |
| **Warm Path (LRU Clean Cache Hit, p50)** | `0.090 ms` (`13,800 ops/s`) | **`0.076 ms` (`1,380.5 ops/s`)** | **`0.044 ms` (`2,707.1 ops/s`)** | SHA-256 O(1) cache hit + full 10-stage verification |
| **Tier-1 / Threat Quarantine Block (p50)** | `0.044 ms` (`21,646 ops/s`) | **`0.045 ms` (`13,384.6 ops/s`)** | **`0.084 ms` (`11,986.5 ops/s`)** | Instant regex / isolated threat-cache rejection O(1) |
| **Cold Path (Core Math Overhead, p50)** | `0.093 ms` (`2,491 ops/s`) | **`0.080 ms` (`6,718.0 ops/s`)** | **`0.045 ms` (`2,649.1 ops/s`)** | Pure guardrail overhead excluding external model inference |
 (v1.5.1 - Linux vs. Windows)

Run `python examples/benchmark_latency.py` on your hardware to reproduce:

| Metric / Execution Path | `v1.3.1` (Python/NumPy) | `v1.4.0` (C++20 + NumPy) | `v1.5.1` Linux (C++20 `.so`) | `v1.5.1` Windows (C++20 `.dll`) |
| :--- | :---: | :---: | :---: | :---: |
| **Warm Path (LRU Cache Hit, p50)** | `0.021 ms` (`46,180 ops/s`) | `0.090 ms` (`13,800 ops/s`) | **`0.090 ms` (`6,577 ops/s`)** | **`0.046 ms` (`4,263 ops/s`)** |
| **Tier-1 / Threat Quarantine Block (p50)** | `0.029 ms` (`34,480 ops/s`) | `0.044 ms` (`21,646 ops/s`) | **`0.062 ms` (`15,084 ops/s`)** | **`0.046 ms` (`17,596 ops/s`)** |
| **Cold Path (Core Math Overhead, p50)** | `0.023 ms` | `0.093 ms` (`2,491 ops/s`) | **`0.122 ms` (`6,184 ops/s`)** | **`0.101 ms` (`5,543 ops/s`)** |
| **4D Gram-Schmidt Basis (`384-dim`)** | Not available (2D only) | `0.037 ms` (`26,900 ops/s`) | **`0.037 ms` (`26,900 ops/s`)** | Machine-precision orthogonality (`~1e-17`) |
| **Vinogradov Phase Coherence** | Not available | `0.027 ms` (`37,100 ops/s`) | **`0.027 ms` (`37,100 ops/s`)** | Detects erratic drift & repetitive stubs |
| **Supported Python Runtimes** | Listed `3.9+` | `3.10+` / `3.12+` (`PEP 669`) | **`3.10+` (core), `3.12+` (PEP 669 VM)** | `PEP 604` union types (`X \| Y`) |
