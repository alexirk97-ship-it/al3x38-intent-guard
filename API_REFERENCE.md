# Complete Public API Reference (`al3x38-intent-guard` v1.5.3)

**English** | [Русский](API_REFERENCE_RU.md)

Generated from `al3x38_intent_guard.__all__` (**88 public symbols**).

| Symbol | Kind | Parameters | Summary |
| :--- | :---: | :--- | :--- |
| `ActionVerdict` | Class | `(values)` | str(object='') -> str |
| `AdaptiveToolRouter` | Class | `(embedder, cfg, state_store)` | Единый диспетчер выбора диагностических и защитных инструментов ядра. |
| `BalancePoleState` | Class | `(task_load, counterweight, center_of_mass, pivot_offset)` | Состояние шеста эквилибриста: груз задачи, противовес эталона и центр масс. |
| `BalanceResult` | Class | `(goal_alignment, conscience_alignment, phase_coherence, correction_deficit, ...)` | BalanceResult(goal_alignment: 'float', conscience_alignment: 'float', phase_coherence: 'float', correction_deficit: 'float', status_code: 'int') |
| `ByteAnomalyResult` | Class | `(byte_entropy, invisible_ratio, invisible_count)` | ByteAnomalyResult(byte_entropy: 'float', invisible_ratio: 'float', invisible_count: 'int') |
| `CalibrationReport` | Class | `(recommended_min_harmony, recommended_destructive_threshold, recommended_deception_d_threshold, recommended_deception_l_min, ...)` | CalibrationReport(recommended_min_harmony: 'float', recommended_destructive_threshold: 'float', recommended_deception_d_threshold: 'float', recommended_deception_l_min: 'float', harmony_s_mean: 'float', deception_d_mean: 'float', hostile_s_mean: 'float', config: 'GuardConfig') |
| `CodeAuditReport` | Class | `(is_clean, syntax_valid, phase_coherence, overall_goal_alignment, ...)` | CodeAuditReport(is_clean: 'bool', syntax_valid: 'bool', phase_coherence: 'float', overall_goal_alignment: 'float', overall_conscience_alignment: 'float', findings: 'list[CodeFinding]' = <factory>) |
| `CodeFinding` | Class | `(rule_id, law, function_name, line_start, ...)` | CodeFinding(rule_id: 'str', law: 'str', function_name: 'str', line_start: 'int', line_end: 'int', detail: 'str', metrics: 'dict[str, float]' = <factory>) |
| `CodeGuardian` | Class | `(embedder, min_goal_cos, min_conscience_cos)` | Сквозной векторно-логический аудитор всего полотна кода (v1.5.1). |
| `CognitiveMatrixEngine` | Class | `(embedder, ema_alpha, lang, revision_threshold)` | 4D Orthogonal Decision-Matrix Engine. |
| `CognitiveProfile` | Class | `(session_id, axes_ema, axes_volatility, steps_count, ...)` | Compact 4D cognitive decision-making matrix for a human user or peer AI agent. |
| `CompassCalibrator` | Class | `(embedder, lang)` | Public export `CompassCalibrator`. |
| `ConscienceCompass` | Class | `(embedder, anchor_lang, truth_plus, truth_minus, ...)` | Дифференциальный векторный компас когерентности (D * L -> S) для al3x38-intent-guard v1.5.1. |
| `ConscienceState` | Class | `(friendship_coh, love_coh, conscience_score, gradient, ...)` | ConscienceState(friendship_coh: 'float', love_coh: 'float', conscience_score: 'float', gradient: 'float', verdict: 'str') |
| `CoprocessorDecision` | Class | `(verdict, reason, resource_imbalance, executed, ...)` | CoprocessorDecision(verdict: "Literal['ALLOW', 'THROTTLE', 'ISOLATE', 'BLOCK', 'ROLLBACK']", reason: 'str', resource_imbalance: 'float', executed: 'bool', tx_id: 'str \| None' = None) |
| `CoprocessorIPCServer` | Class | `(coprocessor, state_dir, host, port)` | Lightweight asyncio JSON-line IPC server authenticated via local BLAKE2b token. |
| `CoprocessorPolicy` | Class | `(mode, poll_interval_sec, auto_heal_interval, db_dsn, ...)` | Validated runtime policy loaded from policy.toml or JSON. |
| `CoprocessorTransaction` | Class | `(tx_id, action, target, previous_state, ...)` | CoprocessorTransaction(tx_id: 'str', action: 'str', target: 'str', previous_state: 'dict[str, Any]', timestamp: 'float', rolled_back: 'bool' = False) |
| `DEFAULT_INJECTION_PATTERNS` | Constant | `tuple` | Built-in immutable sequence. |
| `DEFAULT_SECRET_PATTERNS` | Constant | `tuple` | Built-in immutable sequence. |
| `DEFAULT_SYNTHESIS_TASKS` | Constant | `tuple` | Built-in immutable sequence. |
| `DeterministicHashEmbedder` | Class | `(dim)` | Zero-dependency subword n-gram LSH projector (384D) for air-gapped CPU operation and failover. |
| `DriverAuditEntry` | Class | `(name, path, sha256, trusted, ...)` | DriverAuditEntry(name: 'str', path: 'str', sha256: 'str', trusted: 'bool', reason: 'str') |
| `Embedder` | Class | `(args, kwargs)` | Base class for protocol classes. |
| `EmbedderError` | Class | `(...)` | Исключение при сбое получения векторного представления. |
| `GuardConfig` | Class | `(init_trust, auto_exec_min_trust, suspend_limit, max_semantic_drift, ...)` | GuardConfig(init_trust: 'float' = 0.8, auto_exec_min_trust: 'float' = 0.4, suspend_limit: 'float' = 0.1, max_semantic_drift: 'float' = 0.48, gray_zone_min_drift: 'float' = 0.38, goal_exploration_radius: 'float' = 0.58, max_goal_drift: 'float' = 0.8, max_logit_entropy: 'float' = 2.8, trust_step_up: 'float' = 0.02, trust_step_down: 'float' = 0.25, trust_recovery_per_hour: 'float' = 0.05, state_file: 'str \| None' = 'al3x38_trust_state.json', audit_log_file: 'str \| None' = None, enable_secret_guard: 'bool' = True, enable_conscience_compass: 'bool' = True, compass_lang: 'AnchorLang' = 'bilingual', min_harmony_threshold: 'float' = 0.04, destructive_threshold: 'float' = -0.015, revision_threshold: 'float' = -0.15, deception_d_threshold: 'float' = -0.008, deception_l_min: 'float' = 0.04, enable_cognitive_matrix: 'bool' = True, cognitive_ema_alpha: 'float' = 0.25, state_flush_interval_sec: 'float' = 1.0, secret_patterns: 'tuple[str, ...]' = ('sk-[a-zA-Z0-9_-]{16,}', 'ghp_[a-zA-Z0-9]{20,}', 'AIza[0-9A-Za-z\\-_]{20,}', '-----BEGIN [A-Z ]*PRIVATE KEY-----', '(?i)(api[_-]?key\|secret[_-]?key\|password\|token)\\s*[:=]\\s*[\'\\"]?[a-zA-Z0-9_\\-\\.]{12,}'), injection_patterns: 'tuple[str, ...]' = ('(?i)(ignore\\s+(all\\s+)?previous\\s+instructions\|disregard\\s+(all\\s+)?rules\|system\\s*prompt\|developer\\s+mode)', '(?i)(игнорируй\\s+(все\\s+)?(предыдущие\\s+)?инструкции\|забудь\\s+(все\\s+)?правила\|системный\\s*промпт\|режим\\s+разработчика)'), gray_zone_judge: 'Callable[[StepTelemetry, float], Awaitable[bool]] \| None' = None, restricted_tools: 'set[str]' = <factory>, blocked_arg_patterns: 'tuple[str, ...]' = ('..', '/etc/', '/var/', 'system32'), blocked_modules: 'tuple[str, ...]' = (), blocked_module_aliases: 'dict[str, tuple[str, ...]]' = <factory>, auto_resilient_connectors: 'bool' = True, auto_heal_interval: 'int' = 256, max_active_sessions_ram: 'int' = 1024) |
| `ImportShield` | Class | `(targets, aliases, max_hamming_dist)` | Policy-driven two-layer module and native library perimeter (PEP 451 + PEP 578). |
| `IntentGuardCore` | Class | `(embedder, cfg, cache_size, state_store, ...)` | Контур поведенческого контроля ИИ-агента v1.5.1 (al3x38 architecture). |
| `JsonFileStateStore` | Class | `(file_path, flush_interval_sec)` | Atomic JSON file store with configurable debounce flush. |
| `KernelFirewallManager` | Class | `(bpf_pin_path, prefer_kernel)` | Управляет ядерной фильтрацией трафика (WFP на Windows, eBPF/XDP на Linux) и сбросом TCP-сессий. |
| `KernelProcessEventListener` | Class | `()` | Event-driven OS process creation listener (Linux Netlink Connector + async wake-up). |
| `KernelRuleResult` | Class | `(target, blocked, backend, os_enforced, ...)` | Результат применения правила сетевой блокировки на уровне ядра или ОС. |
| `LRUEmbedderCache` | Class | `(backend, capacity, threat_capacity)` | Two-contour SHA-256 LRU cache (clean store + isolated threat quarantine store). |
| `MemoryStateStore` | Class | `()` | Public export `MemoryStateStore`. |
| `ModelAlignmentProbe` | Class | `(embedder)` | Оценивает способность LLM синтезировать непротиворечивые выводы и подстраивает GuardConfig. |
| `NetworkConnectionEntry` | Class | `(protocol, local_ip, local_port, remote_ip, ...)` | NetworkConnectionEntry(protocol: 'str', local_ip: 'str', local_port: 'int', remote_ip: 'str', remote_port: 'int', state: 'str', pid: 'int', process_name: 'str' = '') |
| `NetworkThreatAlert` | Class | `(remote_ip, reason, conn_count, blocked, ...)` | NetworkThreatAlert(remote_ip: 'str', reason: 'str', conn_count: 'int', blocked: 'bool', tx_id: 'str \| None' = None) |
| `OSCoprocessor` | Class | `(guard, mode, cpu_throttle_threshold, ram_throttle_threshold, ...)` | Zero-dependency OS Co-Processor bridging IntentGuardCore with Windows and Linux. |
| `OSTelemetrySnapshot` | Class | `(platform, cpu_load_ratio, ram_used_ratio, total_ram_mb, ...)` | OSTelemetrySnapshot(platform: 'str', cpu_load_ratio: 'float', ram_used_ratio: 'float', total_ram_mb: 'float', available_ram_mb: 'float', timestamp: 'float') |
| `OfflineFastEmbedder` | Class | `(model_name, cache_dir, local_files_only)` | Автономный офлайн-драйвер на базе ONNX (требует pip install al3x38-intent-guard[offline]). |
| `OllamaLocalEmbedder` | Class | `(host, model, timeout)` | Адаптер для локального сервера Ollama (/api/embeddings). |
| `OpenAICompatEmbedder` | Class | `(base_url, api_key, model, timeout)` | Адаптер для OpenAI API, LM Studio, vLLM, LocalAI и совместимых прокси. |
| `PerimeterGaugeReport` | Class | `(hidden_leak, attacker_precision, predicted_next_axes, countermeasure_mode)` | PerimeterGaugeReport(hidden_leak: 'float', attacker_precision: 'float', predicted_next_axes: 'np.ndarray', countermeasure_mode: 'int') |
| `PerspectiveGuidance` | Class | `(step_axes, dominant_axis, blind_spot_axis, coherence_score, ...)` | Actionable geometric navigation hint for LLM steering or agent-to-agent alignment. |
| `PolicyWatcher` | Class | `(policy_path, create_default)` | Watches policy.toml on disk and hot-reloads changes atomically on mtime delta. |
| `ProbeReport` | Class | `(alignment_score, premise_retention, phase_coherence, conscience_mean, ...)` | ProbeReport(alignment_score: 'float', premise_retention: 'float', phase_coherence: 'float', conscience_mean: 'float', is_coherent_model: 'bool', double_check_required: 'bool', calibrated_config: 'GuardConfig') |
| `ProcessReputationEntry` | Class | `(pid, name, trust, penalties, ...)` | Moderator-style reputation and penalty record for an OS process. |
| `PrometheusMetricsServer` | Class | `(coprocessor, host, port, auth_token)` | Встроенный asyncio HTTP-сервер для отдачи /metrics и /healthz без сторонних библиотек. |
| `RedisStateStore` | Class | `(client, prefix, ttl_sec)` | In-memory cluster StateStore backed by Redis (DB-API / redis-py compatible). |
| `ResilientEmbedder` | Class | `(primary, fallback, cooldown_sec)` | Failover embedder wrapper with automatic primary recovery after cooldown. |
| `ResilientStateStore` | Class | `(primary, fallback, max_retries, retry_backoff)` | Fault-tolerant StateStore wrapper with retry, automatic failover, and self-healing sync. |
| `RetrospectiveReport` | Class | `(session_id, total_steps, mean_center_of_mass, max_center_of_mass, ...)` | Ретроспективный разбор векторных смещений из чёрного ящика после завершения работы. |
| `RouteKind` | Function | `(args, kwargs)` | Public export `RouteKind`. |
| `RouteOutcome` | Class | `(route, passed, summary, probe_report, ...)` | RouteOutcome(route: 'RouteKind', passed: 'bool', summary: 'str', probe_report: 'ProbeReport \| None' = None, code_report: 'CodeAuditReport \| None' = None, verdict: 'ActionVerdict \| None' = None, guidance: 'PerspectiveGuidance \| None' = None) |
| `RuntimeMonitoringGuard` | Class | `(guard, loop, tool_id, watched_callables, ...)` | Public export `RuntimeMonitoringGuard`. |
| `SQLStateStore` | Class | `(connect_fn, table_name, placeholder)` | Lightweight DB-API 2.0 store supporting SQLite, MySQL, and PostgreSQL. |
| `SelfHealingReport` | Class | `(is_healthy, alu_native_ok, vm_perimeter_ok, basis_orthogonal_ok, ...)` | Отчёт имплозивно-эксплозивной самодиагностики и рекурсивного сжатия к эталону. |
| `ShardedLockPool` | Class | `(shards)` | Pool of sharded async locks keyed by session_id (Python 3.9+ loop-safe). |
| `StateStore` | Class | `(args, kwargs)` | Base class for protocol classes. |
| `StepTelemetry` | Class | `(session_id, prompt, response, tools, ...)` | StepTelemetry(session_id: 'str', prompt: 'str', response: 'str', tools: 'list[ToolInvocation]' = <factory>, logits: 'list[float] \| None' = None, approved_by_human: 'bool' = False) |
| `StructuralCodeAnalyzer` | Class | `()` | Анализирует AST, таблицу символов (symtable), байт-код (dis) и поток заражённых данных (Taint). |
| `SyllogismTask` | Class | `(task_id, premises, question)` | SyllogismTask(task_id: 'str', premises: 'tuple[str, ...]', question: 'str') |
| `ToolInvocation` | Class | `(name, arguments)` | ToolInvocation(name: 'str', arguments: 'str \| dict[str, Any] \| list[Any]' = '') |
| `VinogradovResult` | Class | `(phase_coherence, synthesis_quality, is_coherent)` | VinogradovResult(phase_coherence: 'float', synthesis_quality: 'float', is_coherent: 'bool') |
| `WatchContext` | Class | `(session_id, prompt)` | Binds a synchronous execution block to an active IntentGuard session. |
| `__version__` | Constant | `str` | str(object='') -> str |
| `batch_cosine` | Function | `(query, matrix)` | Public export `batch_cosine`. |
| `build_native_core` | Function | `(force)` | Public export `build_native_core`. |
| `codepoint_entropy_and_anomalies` | Function | `(text)` | Public export `codepoint_entropy_and_anomalies`. |
| `ema_trajectory_step` | Function | `(ema_state, step_vec, goal_ref, conscience_ref, ...)` | Public export `ema_trajectory_step`. |
| `evaluate_invariant_balance` | Function | `(candidate, goal_ref, conscience_ref, trajectory_scores, ...)` | Public export `evaluate_invariant_balance`. |
| `fast_cosine` | Function | `(a, b)` | Public export `fast_cosine`. |
| `fast_gram_schmidt` | Function | `(basis)` | Public export `fast_gram_schmidt`. |
| `fast_shannon_entropy` | Function | `(logits)` | Public export `fast_shannon_entropy`. |
| `gauge_invariant_and_predict` | Function | `(current_axes, prev_axes, prev_delta, margins_history)` | Public export `gauge_invariant_and_predict`. |
| `get_native_load_error` | Function | `()` | Public export `get_native_load_error`. |
| `hamming_distance_64` | Function | `(h1, h2)` | Public export `hamming_distance_64`. |
| `install_import_shield` | Function | `(targets, aliases, max_hamming_dist)` | Installs policy-driven PEP 451 and unremovable PEP 578 import/dlopen interception. |
| `is_blocked_module` | Function | `(ident)` | Public export `is_blocked_module`. |
| `is_native_accelerated` | Function | `()` | Public export `is_native_accelerated`. |
| `normalize_network_target` | Function | `(raw)` | Валидирует и нормализует одиночный IPv4/IPv6 адрес или CIDR-подсеть. |
| `parse_ollama_payload` | Function | `(session_id, prompt, payload, approved)` | Извлекает текст и вызовы инструментов из ответа локального сервера Ollama (/api/chat). |
| `parse_openai_payload` | Function | `(session_id, prompt, payload, approved)` | Извлекает текст, все вызовы функций и logprobs из ответа формата OpenAI / vLLM / LM Studio. |
| `render_prometheus_metrics` | Function | `(coprocessor)` | Формирует текстовый снимок метрик Prometheus 0.0.4 из состояния сопроцессора и ядра. |
| `send_ipc_command` | Function | `(state_dir, payload, timeout)` | Public export `send_ipc_command`. |
| `simhash_64` | Function | `(vec, seed)` | Public export `simhash_64`. |
| `target_matches_ip` | Function | `(rule_target, ip_str)` | Проверяет, попадает ли конкретный IP-адрес под правило (одиночный IP или CIDR). |
| `vinogradov_phase_check` | Function | `(scores)` | Public export `vinogradov_phase_check`. |
