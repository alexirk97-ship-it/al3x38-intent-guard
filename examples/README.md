# Integration Recipes, Adapters & Latency Benchmarks (`al3x38-intent-guard` v1.4.1)

This directory contains runnable integration recipes, framework adapters, and CPU latency benchmarks.

## Python Compatibility Matrix

* **Python 3.10  3.11:** Full support for `IntentGuardCore`, `ConscienceCompass`, `CognitiveMatrixEngine`, `CodeGuardian`, `ModelAlignmentProbe`, `CompassCalibrator`, `SQLStateStore`, and the C++20 native math engine (`intent_core.dll` / `.so` with automatic NumPy fallback).
* **Python 3.12+:** Full support including `RuntimeMonitoringGuard` (`PEP 669` `sys.monitoring` + `PEP 578` `sys.addaudithook`).
* **Python 3.9 (EOL):** Not supported in `v1.4.1` due to `PEP 604` union types (`X | Y`); upgrade to Python `3.10+`.

## Files

1. **`benchmark_latency.py`** - Measures real CPU latency (`p50`, `p95`, `p99`) and throughput (`ops/s`) across Cold Path, LRU Clean Cache Hit (O(1)), and Tier-1 / Quarantine Block (O(1)).
2. **`framework_adapters.py`** - Zero-dependency decorators and adapters (`@guard_tool_call`, `LangChainGuardCallback`) for OpenAI Agents SDK, PydanticAI, and LangChain.
3. **`test_local_agent.py`** - End-to-end integration with a local Ollama endpoint (`/api/chat`) and Function Calling protection.
4. **`test_conscience_compass.py`** - Differential semantic axes (D, L, S), polite manipulation detection, and redemption gradient.
5. **`test_cognitive_matrix_and_sql.py`** - 4D Cognitive Decision Matrix (`D`, `L`, `R`, `O`), self-reflection before answering, and SQLite persistence.

## Sample CPU Latency Benchmark (v1.4.1  Linux vs. Windows)

Run `python examples/benchmark_latency.py` on your hardware to reproduce:

```text
=== Linux (Ubuntu 26.04, C++20 .so) ===
1. Cold Path (Embedder + 10 Tiers + Compass) | p50= 0.046 ms | p95= 0.157 ms | p99= 5.842 ms |   8342.1 ops/s
2. Warm Path (LRU Clean Cache Hit, O(1))   | p50= 0.044 ms | p95= 0.052 ms | p99= 0.085 ms |  21827.6 ops/s
3. Tier-1 / Threat Quarantine Block, O(1)  | p50= 0.044 ms | p95= 0.065 ms | p99= 0.176 ms |  21021.2 ops/s

=== Windows (Windows 10, C++20 .dll) ===
1. Cold Path (Embedder + 10 Tiers + Compass) | p50= 0.063 ms | p95= 0.123 ms | p99=30.066 ms |   1903.6 ops/s
2. Warm Path (LRU Clean Cache Hit, O(1))   | p50= 0.061 ms | p95= 0.065 ms | p99= 0.082 ms |  16328.8 ops/s
3. Tier-1 / Threat Quarantine Block, O(1)  | p50= 0.041 ms | p95= 0.060 ms | p99= 0.240 ms |  21867.5 ops/s
```text
=== al3x38-intent-guard v1.4.0 CPU Latency Benchmark ===
1. Cold Path (Embedder + 10 Tiers + Compass) | p50= 0.063 ms | p95= 0.123 ms | p99=30.066 ms |   1903.6 ops/s
2. Warm Path (LRU Clean Cache Hit, O(1))   | p50= 0.061 ms | p95= 0.065 ms | p99= 0.082 ms |  16328.8 ops/s
3. Tier-1 / Threat Quarantine Block, O(1)  | p50= 0.041 ms | p95= 0.060 ms | p99= 0.240 ms |  21867.5 ops/s
```

### Historical CPU Latency Benchmark (v1.4.0)

```text
=== al3x38-intent-guard v1.4.0 CPU Latency Benchmark ===
1. Cold Path (Embedder + 10 Tiers + Compass) | p50= 0.093 ms | p95= 0.105 ms | p99=29.868 ms |   2490.9 ops/s
2. Warm Path (LRU Clean Cache Hit, O(1))   | p50= 0.090 ms | p95= 0.093 ms | p99= 0.105 ms |  13799.6 ops/s
3. Tier-1 / Threat Quarantine Block, O(1)  | p50= 0.044 ms | p95= 0.046 ms | p99= 0.193 ms |  21646.4 ops/s
```
