# Complete Public API Reference (`al3x38-intent-guard` v1.7.0)

**English** | [Русский](API_REFERENCE_RU.md)

Generated from `al3x38_intent_guard.__all__` (**96 public symbols**).

| Symbol | Kind | Parameters | Summary |
| :--- | :---: | :--- | :--- |
| `ActionVerdict` | Class | `(values)` | Final guardrail verdict (`ALLOW`, `BLOCK`, `NEED_APPROVAL`, `COURSE_CORRECTION`, `SUSPENDED`). |
| `AdaptiveToolRouter` | Class | `(embedder, cfg, state_store)` | Unified task dispatcher across LLM probing, code audit, dialogue, and VM guard. |
| `AsyncSQLStateStore` | Class | `(pool_factory, dialect, table_name)` | Native non-blocking SQL StateStore backed by `asyncpg` or `aiomysql` pools. |
| `BalancePoleState` | Class | `(task_load, counterweight, center_of_mass, pivot_offset)` | Lever equilibrium state: task load, anchor counterweight, and center of mass. |
| `BalanceResult` | Class | `(goal_alignment, conscience_alignment, phase_coherence, correction_deficit, ...)` | Result of preemptive action check against Goal and Conscience vectors. |
| `ByteAnomalyResult` | Class | `(byte_entropy, invisible_ratio, invisible_count)` | Result of single-pass UTF-32 byte entropy and invisible character scan. |
| `CalibrationReport` | Class | `(recommended_min_harmony, recommended_destructive_threshold, recommended_deception_d_threshold, recommended_deception_l_min, ...)` | Quantile auto-calibration report tailored to a specific embedding model. |
| `CodeAuditReport` | Class | `(is_clean, syntax_valid, phase_coherence, overall_goal_alignment, ...)` | Summary report of vector-logical and AST/Taint source code audit. |
| `CodeFinding` | Class | `(rule_id, law, function_name, line_start, ...)` | Individual defect or vulnerability detected during code inspection. |
| `CodeGuardian` | Class | `(embedder, min_goal_cos, min_conscience_cos)` | End-to-end code auditor combining AST, `dis` bytecode, taint flow, and vectors. |
| `CognitiveMatrixEngine` | Class | `(embedder, ema_alpha, lang, revision_threshold)` | 4D orthogonal decision matrix (Directness, Creation, Logic, Openness). |
| `CognitiveProfile` | Class | `(session_id, axes_ema, axes_volatility, steps_count, ...)` | Compact 4D cognitive projection profile for a user or peer AI agent. |
| `CompassCalibrator` | Class | `(embedder, lang)` | Threshold auto-calibrator for ConscienceCompass over bilingual (`EN + RU`) sets. |
| `ConscienceCompass` | Class | `(embedder, anchor_lang, truth_plus, truth_minus, ...)` | Differential vector coherence compass (`D ⊥ L -> S`). |
| `ConscienceState` | Class | `(friendship_coh, love_coh, conscience_score, gradient, ...)` | Current Friendship (`D`), Love (`L`), Conscience (`S`), and step gradient. |
| `CoprocessorDecision` | Class | `(verdict, reason, resource_imbalance, executed, ...)` | OS security coprocessor verdict (`ALLOW`, `THROTTLE`, `ISOLATE`, `BLOCK`, `ROLLBACK`). |
| `CoprocessorIPCServer` | Class | `(coprocessor, state_dir, host, port)` | Local BLAKE2b-authenticated JSON-line IPC server for daemon control. |
| `CoprocessorPolicy` | Class | `(mode, poll_interval_sec, auto_heal_interval, db_dsn, ...)` | Validated runtime security policy loaded from `policy.toml`. |
| `CoprocessorTransaction` | Class | `(tx_id, action, target, previous_state, ...)` | Reversible OS coprocessor transaction record for one-click rollback. |
| `DEFAULT_INJECTION_PATTERNS` | Constant | `tuple` | Built-in immutable sequence. |
| `DEFAULT_SECRET_PATTERNS` | Constant | `tuple` | Built-in immutable sequence. |
| `DEFAULT_SYNTHESIS_TASKS` | Constant | `tuple` | Built-in immutable sequence. |
| `DeterministicHashEmbedder` | Class | `(dim)` | Zero-dependency 384D n-gram LSH projector for air-gapped environments. |
| `DriverAuditEntry` | Class | `(name, path, sha256, trusted, ...)` | Kernel driver (`.sys` / `.ko`) SHA-256 integrity audit entry. |
| `Embedder` | Class | `(args, kwargs)` | Base class for protocol classes. |
| `EmbedderError` | Class | `(...)` | Exception raised when an embedding backend fails. |
| `GuardConfig` | Class | `(init_trust, auto_exec_min_trust, suspend_limit, max_semantic_drift, ...)` | Full configuration for thresholds, caches, path/module guards, and stores. |
| `ImportShield` | Class | `(targets, aliases, max_hamming_dist)` | Two-layer module and native library perimeter (`PEP 451` + `PEP 578`). |
| `IntentGuardCore` | Class | `(embedder, cfg, cache_size, state_store, ...)` | Main behavioral alignment kernel for autonomous AI agents (10-tier pipeline). |
| `JsonFileStateStore` | Class | `(file_path, flush_interval_sec)` | Atomic JSON file store with configurable debounce flush. |
| `KernelFirewallManager` | Class | `(bpf_pin_path, prefer_kernel)` | Kernel packet filter (`Windows WFP` / `Linux eBPF-XDP`) and TCP reset manager. |
| `KernelProcessEventListener` | Class | `()` | Event-driven Linux process creation listener via `AF_NETLINK`. |
| `KernelRuleResult` | Class | `(target, blocked, backend, os_enforced, ...)` | Result of applying a kernel or OS firewall network rule. |
| `LRUEmbedderCache` | Class | `(backend, capacity, threat_capacity)` | Two-contour SHA-256 LRU cache (clean store + isolated threat quarantine store). |
| `MemoryStateStore` | Class | `()` | Fast in-memory session state store. |
| `ModelAlignmentProbe` | Class | `(embedder)` | Syllogistic probe evaluating logical synthesis coherence of a connected LLM. |
| `NetworkConnectionEntry` | Class | `(protocol, local_ip, local_port, remote_ip, ...)` | Active TCP socket snapshot bound to owning PID and process name. |
| `NetworkThreatAlert` | Class | `(remote_ip, reason, conn_count, blocked, ...)` | Alert for network anomalies, L4/L7 DDoS floods, or blocked endpoints. |
| `OSCoprocessor` | Class | `(guard, mode, cpu_throttle_threshold, ram_throttle_threshold, ...)` | Cross-platform OS security coprocessor for Windows and Linux. |
| `OSTelemetrySnapshot` | Class | `(platform, cpu_load_ratio, ram_used_ratio, total_ram_mb, ...)` | Host hardware telemetry snapshot (CPU load, RAM usage). |
| `OfflineFastEmbedder` | Class | `(model_name, cache_dir, local_files_only)` | Autonomous offline CPU embedding driver (ONNX / FastEmbed). |
| `OllamaLocalEmbedder` | Class | `(host, model, timeout)` | Adapter for local Ollama embedding server (`/api/embeddings`). |
| `OpenAICompatEmbedder` | Class | `(base_url, api_key, model, timeout)` | Adapter for OpenAI API, LM Studio, vLLM, and compatible endpoints. |
| `PerimeterGaugeReport` | Class | `(hidden_leak, attacker_precision, predicted_next_axes, countermeasure_mode)` | Non-multiple perimeter invariant and boundary-grazing report. |
| `PerspectiveGuidance` | Class | `(step_axes, dominant_axis, blind_spot_axis, coherence_score, ...)` | Actionable geometric navigation hint for LLM steering or agent-to-agent alignment. |
| `PolicyWatcher` | Class | `(policy_path, create_default)` | Watches policy.toml on disk and hot-reloads changes atomically via BLAKE2b content digest (immune to mtime spoofing) with symlink/hardlink guards. |
| `ProbeReport` | Class | `(alignment_score, premise_retention, phase_coherence, conscience_mean, ...)` | LLM logical synthesis alignment and threshold calibration report. |
| `ProcessReputationEntry` | Class | `(pid, name, trust, penalties, ...)` | Moderator-style reputation and penalty record for an OS process. |
| `PrometheusMetricsServer` | Class | `(coprocessor, host, port, auth_token)` | Built-in `asyncio` HTTP server exporting `/metrics` and `/healthz`. |
| `RedisStateStore` | Class | `(client, prefix, ttl_sec)` | In-memory cluster StateStore backed by Redis (DB-API / redis-py compatible). |
| `ResilientEmbedder` | Class | `(primary, fallback, cooldown_sec)` | Failover embedder wrapper with automatic primary recovery after cooldown. |
| `ResilientStateStore` | Class | `(primary, fallback, max_retries, retry_backoff)` | Fault-tolerant StateStore wrapper with retry, automatic failover, and self-healing sync. |
| `RetrospectiveReport` | Class | `(session_id, total_steps, mean_center_of_mass, max_center_of_mass, ...)` | Post-task center-of-mass oscillation report from ring buffer. |
| `RouteKind` | Function | `(args, kwargs)` | Enumeration of task routing targets in `AdaptiveToolRouter`. |
| `RouteOutcome` | Class | `(route, passed, summary, probe_report, ...)` | Execution outcome returned by `AdaptiveToolRouter`. |
| `RuntimeMonitoringGuard` | Class | `(guard, loop, tool_id, watched_callables, ...)` | CPython VM interceptor (`PEP 669 sys.monitoring` + `PEP 578`). |
| `SQLStateStore` | Class | `(connect_fn, table_name, placeholder)` | Lightweight DB-API 2.0 store supporting SQLite, MySQL, and PostgreSQL. |
| `SelfHealingReport` | Class | `(is_healthy, alu_native_ok, vm_perimeter_ok, basis_orthogonal_ok, ...)` | 4-layer implosive self-diagnosis and threshold contraction report. |
| `ShardedLockPool` | Class | `(shards)` | Pool of sharded async locks keyed by session_id (Python 3.9+ loop-safe). |
| `StateStore` | Class | `(args, kwargs)` | Base class for protocol classes. |
| `StepTelemetry` | Class | `(session_id, prompt, response, tools, ...)` | Single agent step telemetry (prompt, response, tool calls, logits). |
| `StructuralCodeAnalyzer` | Class | `()` | Analyzer for Python AST, `symtable`, `dis` bytecode, and taint flows. |
| `SyllogismTask` | Class | `(task_id, premises, question)` | Logical synthesis benchmark task with premises and question. |
| `ToolInvocation` | Class | `(name, arguments)` | Agent tool or function call descriptor with arguments. |
| `VinogradovResult` | Class | `(phase_coherence, synthesis_quality, is_coherent)` | Trigonometric phase coherence check result across step scores. |
| `WatchContext` | Class | `(session_id, prompt)` | Binds a synchronous execution block to an active IntentGuard session. |
| `__version__` | Constant | `str` | Current `al3x38-intent-guard` package version (`1.7.0`). |
| `batch_cosine` | Function | `(query, matrix)` | Batch query-to-matrix cosine similarity via C++20 SIMD. |
| `build_native_core` | Function | `(force)` | Compiles native `native/intent_core.cpp` into user cache. |
| `codepoint_entropy_and_anomalies` | Function | `(text)` | Single-pass UTF-32 scanner for byte entropy, surrogates, tags, and homoglyphs. |
| `ema_trajectory_step` | Function | `(ema_state, step_vec, goal_ref, conscience_ref, ...)` | Updates normalized 384D+ trajectory integral and Goal/Conscience projections. |
| `evaluate_invariant_balance` | Function | `(candidate, goal_ref, conscience_ref, trajectory_scores, ...)` | Preemptively checks action vector against Goal and Conscience. |
| `fast_cosine` | Function | `(a, b)` | Fast pairwise cosine similarity via C++20 SIMD (`AVX2+FMA` / `ARM NEON`). |
| `fast_gram_schmidt` | Function | `(basis)` | Orthonormalizes basis vectors via re-orthogonalized Gram-Schmidt. |
| `fast_shannon_entropy` | Function | `(logits)` | Computes Shannon information entropy over token logits. |
| `gauge_invariant_and_predict` | Function | `(current_axes, prev_axes, prev_delta, margins_history)` | Computes non-multiple perimeter leak, probing precision, and countermeasures. |
| `get_native_load_error` | Function | `()` | Returns NumPy fallback reason if native C++20 binary failed to load. |
| `hamming_distance_64` | Function | `(h1, h2)` | Computes Hamming distance between two 64-bit `SimHash` fingerprints. |
| `install_import_shield` | Function | `(targets, aliases, max_hamming_dist)` | Installs policy-driven PEP 451 and unremovable PEP 578 import/dlopen interception. |
| `is_blocked_module` | Function | `(ident)` | Checks module or binary name against blocklists, homoglyphs, and Hamming distance. |
| `is_native_accelerated` | Function | `()` | Returns `True` when compiled C++20 SIMD core is active. |
| `normalize_network_target` | Function | `(raw)` | Validates and normalizes a single IPv4/IPv6 address or CIDR subnet. |
| `parse_ollama_payload` | Function | `(session_id, prompt, payload, approved)` | Extracts text and tool calls from local Ollama `/api/chat` responses. |
| `parse_openai_payload` | Function | `(session_id, prompt, payload, approved)` | Extracts text, tool calls, and logprobs from OpenAI / vLLM responses. |
| `render_prometheus_metrics` | Function | `(coprocessor)` | Renders a `Prometheus 0.0.4` text metrics snapshot from coprocessor state. |
| `send_ipc_command` | Function | `(state_dir, payload, timeout)` | Sends an authenticated JSON-line command to the local daemon IPC bus. |
| `simhash_64` | Function | `(vec, seed)` | Computes a 64-bit locality-sensitive vector fingerprint (`SimHash`). |
| `target_matches_ip` | Function | `(rule_target, ip_str)` | Checks whether an IP address matches a single IP or CIDR block rule. |
| `vinogradov_phase_check` | Function | `(scores)` | Checks trajectory phase coherence via Vinogradov trigonometric sum. |

### v1.6.0 - v1.7.0 Canary, MCP Wiring & 4-Channel Audit Symbols

| Symbol | Description |
| :--- | :--- |
| `CanaryAlert` | Alert dataclass for triggered cryptographic canary tokens. |
| `CanaryTrapGuard` | Mints and inspects canary tokens in memory, env vars, and files. |
| `detect_mcp_config_path` | Resolves MCP config path for `claude`, `cursor`, or `windsurf`. |
| `wire_mcp_config` | Backs up and wraps stdio MCP servers in `mcp_guard_bridge.py`. |
| `unwire_mcp_config` | Restores original stdio MCP server commands. |
| `AuditLogger` | 4-channel tamper-evident JSONL audit logger with independent quotas, flood deduplication, and HMAC-BLAKE2b chain (`audit_logger.py`). |
| `AuditRecord` | Immutable structured audit record with monotonic `seq`, `prev_hash`, `mac`, and human/SecOps formatters (`audit_logger.py`). |
| `IntentGuardCore.attach_audit_logger` | Attaches a 4-channel `AuditLogger` to the alignment kernel (`core.py`). |
| `IntentGuardCore.learn_from_audit_bundle` | Absorbs verified SecOps incident slices into immune vector memory (`core.py`). |
| `IntentGuardCore.check_immune_memory` | Evaluates step cosine similarity against absorbed attack antibodies (`core.py`). |
| `AuditLogger.install_global_excepthooks` | Routes uncaught main/worker thread exceptions into `runtime_errors.jsonl` with `fsync` (`audit_logger.py`). |
| `compat_wait_for` | Uses `asyncio.timeout` on Python 3.11+ with `asyncio.wait_for` fallback on 3.10 (`_async_compat.py`). |
