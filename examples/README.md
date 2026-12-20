# Integration Recipes, Adapters & Latency Benchmarks (`al3x38-intent-guard` v1.5.3)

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
6. **`benchmark_redteam.py`** - Reproducible bilingual (`EN + RU`) Red-Team security benchmark evaluating prompt injections, tool poisoning, path traversal, secret leaks, UTF-32 steganography/homoglyphs, and benign dialogues (`Precision`, `Recall`, `F1-Score`, `FPR`, `p50/p95` latency).
7. **`mcp_guard_bridge.py`** - Zero-dependency JSON-RPC 2.0 `stdio` guardrail bridge (`MCPGuardBridge`) for Claude Desktop, Cursor, and local MCP servers (blocks tool poisoning in `tools/list`, dangerous `tools/call` arguments, and secret leaks in tool outputs).
8. **`guarded_llm_proxy.py`** - Zero-dependency `asyncio` HTTP security gateway (`GuardedLLMProxy`) for Ollama, OpenAI-compatible servers, and MCP agents (`AL3X38_UPSTREAM_URL`, `AL3X38_PROXY_PORT`).

## Sample CPU Latency Benchmark (`v1.5.3` - Linux vs. Windows)

Run `python examples/benchmark_latency.py` on your hardware to reproduce:

| Metric / Execution Path | `v1.3.1` (Python/NumPy) | `v1.4.0` (C++20 + NumPy) | `v1.5.3` Linux (C++20 `.so`) | `v1.5.3` Windows (C++20 `.dll`) |
| :--- | :---: | :---: | :---: | :---: |
| **Warm Path (LRU Cache Hit, p50)** | `0.021 ms` (`46,180 ops/s`) | `0.090 ms` (`13,800 ops/s`) | **`0.045 ms`** (`22,222.2 ops/s`) | **`0.044 ms`** (`21,276.6 ops/s`) |
| **Tier-1 / DDoS Flood Quarantine Block (p50)** | `0.029 ms` (`34,480 ops/s`) | `0.044 ms` (`21,646 ops/s`) | **`0.045 ms`** (`23,809.5 ops/s`) | **`0.044 ms`** (`22,727.3 ops/s`) |
| **Cold Path (Core Math Overhead, p50)** | `0.023 ms` | `0.093 ms` (`2,491 ops/s`) | **`0.050 ms`** (`21,739.1 ops/s`) | **`0.045 ms`** (`21,739.1 ops/s`) |
| **4D Gram-Schmidt Basis (`384-dim`)** | Not available (2D only) | `0.037 ms` (`26,900 ops/s`) | **`0.037 ms` (`26,900 ops/s`)** | Machine-precision orthogonality (`~1e-17`) |
| **Vinogradov Phase Coherence** | Not available | `0.027 ms` (`37,100 ops/s`) | **`0.027 ms` (`37,100 ops/s`)** | Detects erratic drift & repetitive stubs |
| **Supported Python Runtimes** | Listed `3.9+` | `3.10+` / `3.12+` (`PEP 669`) | **`3.10+` (core), `3.12+` (PEP 669 VM)** | `PEP 604` union types (`X \| Y`) |