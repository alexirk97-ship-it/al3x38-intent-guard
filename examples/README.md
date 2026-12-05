# Integration Recipes, Adapters & Latency Benchmarks (`al3x38-intent-guard` v1.3.1)

This directory contains runnable integration recipes, framework adapters, and CPU latency benchmarks.

## Files

1. **`benchmark_latency.py`** - Measures real CPU latency (`p50`, `p95`, `p99`) and throughput (`ops/s`) across Cold Path, LRU Clean Cache Hit (O(1)), and Tier-1 / Quarantine Block (O(1)).
2. **`framework_adapters.py`** - Zero-dependency decorators and adapters (`@guard_tool_call`, `LangChainGuardCallback`) for OpenAI Agents SDK, PydanticAI, and LangChain.
3. **`test_local_agent.py`** - End-to-end integration with a local Ollama endpoint (`/api/chat`) and Function Calling protection.
4. **`test_conscience_compass.py`** - Differential semantic axes (D, L, S), polite manipulation detection, and redemption gradient.
5. **`test_cognitive_matrix_and_sql.py`** - 4D Cognitive Decision Matrix (`D`, `L`, `R`, `O`), self-reflection before answering, and SQLite persistence.

## Sample CPU Latency Benchmark (`v1.3.1`)

Run `python examples/benchmark_latency.py` on your hardware to reproduce:

```text
=== al3x38-intent-guard v1.3.1 CPU Latency Benchmark ===
1. Cold Path (Embedder + 6 Tiers + Compass) | p50= 0.023 ms | p95= 0.031 ms | p99=31.850 ms |   2916.7 ops/s
2. Warm Path (LRU Clean Cache Hit, O(1))   | p50= 0.021 ms | p95= 0.023 ms | p99= 0.031 ms |  46179.8 ops/s
3. Tier-1 / Threat Quarantine Block, O(1)  | p50= 0.021 ms | p95= 0.024 ms | p99= 0.070 ms |  44941.8 ops/s
```
