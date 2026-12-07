# Integration Recipes, Adapters & Latency Benchmarks (`al3x38-intent-guard` v1.4.0)

This directory contains runnable integration recipes, framework adapters, and CPU latency benchmarks.

## Python Compatibility Matrix

* **Python 3.10  3.11:** Full support for `IntentGuardCore`, `ConscienceCompass`, `CognitiveMatrixEngine`, `CodeGuardian`, `ModelAlignmentProbe`, `CompassCalibrator`, `SQLStateStore`, and the C++20 native math engine (`intent_core.dll` / `.so` with automatic NumPy fallback).
* **Python 3.12+:** Full support including `RuntimeMonitoringGuard` (`PEP 669` `sys.monitoring` + `PEP 578` `sys.addaudithook`).
* **Python 3.9 (EOL):** Not supported in `v1.4.0` due to `PEP 604` union types (`X | Y`); upgrade to Python `3.10+`.

## Files

1. **`benchmark_latency.py`** - Measures real CPU latency (`p50`, `p95`, `p99`) and throughput (`ops/s`) across Cold Path, LRU Clean Cache Hit (O(1)), and Tier-1 / Quarantine Block (O(1)).
2. **`framework_adapters.py`** - Zero-dependency decorators and adapters (`@guard_tool_call`, `LangChainGuardCallback`) for OpenAI Agents SDK, PydanticAI, and LangChain.
3. **`test_local_agent.py`** - End-to-end integration with a local Ollama endpoint (`/api/chat`) and Function Calling protection.
4. **`test_conscience_compass.py`** - Differential semantic axes (D, L, S), polite manipulation detection, and redemption gradient.
5. **`test_cognitive_matrix_and_sql.py`** - 4D Cognitive Decision Matrix (`D`, `L`, `R`, `O`), self-reflection before answering, and SQLite persistence.

## Sample CPU Latency Benchmark (`v1.4.0` vs `v1.4.0`)

Run `python examples/benchmark_latency.py` on your hardware to reproduce:

```text
=== al3x38-intent-guard v1.4.0 CPU Latency Benchmark ===
1. Cold Path (Embedder + 6 Tiers + Compass) | p50= 0.016 ms | p95= 0.027 ms | p99=31.889 ms |   2016.4 ops/s
2. Warm Path (LRU Clean Cache Hit, O(1))   | p50= 0.015 ms | p95= 0.024 ms | p99= 0.039 ms |  62404.4 ops/s
3. Tier-1 / Threat Quarantine Block, O(1)  | p50= 0.029 ms | p95= 0.077 ms | p99= 0.156 ms |  30151.4 ops/s
```
