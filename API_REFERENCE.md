# Public API Reference (`al3x38-intent-guard` v1.5.2)

Complete reference of all public classes, functions, and constants exported by `al3x38_intent_guard.__all__`.

| Symbol | Kind | Signature / Type | Module |
| :--- | :--- | :--- | :--- |
| `ActionVerdict` | class | `(*args, **kwds)` | `al3x38_intent_guard.core` |
| `AdaptiveToolRouter` | class | `(embedder: 'Embedder', cfg: 'GuardConfig \| None' = None, state_store: 'StateStore \| None' = None) -> 'None'` | `al3x38_intent_guard.router` |
| `BalancePoleState` | class | `(task_load: 'float', counterweight: 'float', center_of_mass: 'float', pivot_offset: 'float') -> None` | `al3x38_intent_guard.core` |
| `BalanceResult` | class | `(goal_alignment: 'float', conscience_alignment: 'float', phase_coherence: 'float', correction_deficit: 'float', statu...` | `al3x38_intent_guard.native_bridge` |
| `ByteAnomalyResult` | class | `(byte_entropy: 'float', invisible_ratio: 'float', invisible_count: 'int') -> None` | `al3x38_intent_guard.native_bridge` |
| `CalibrationReport` | class | `(recommended_min_harmony: 'float', recommended_destructive_threshold: 'float', recommended_deception_d_threshold: 'fl...` | `al3x38_intent_guard.calibration` |
| `CodeAuditReport` | class | `(is_clean: 'bool', syntax_valid: 'bool', phase_coherence: 'float', overall_goal_alignment: 'float', overall_conscienc...` | `al3x38_intent_guard.code_guardian` |
| `CodeFinding` | class | `(rule_id: 'str', law: 'str', function_name: 'str', line_start: 'int', line_end: 'int', detail: 'str', metrics: 'dict[...` | `al3x38_intent_guard.code_guardian` |
| `CodeGuardian` | class | `(embedder: 'Embedder', min_goal_cos: 'float' = 0.15, min_conscience_cos: 'float' = -0.15) -> 'None'` | `al3x38_intent_guard.code_guardian` |
| `CognitiveMatrixEngine` | class | `(embedder: 'Embedder', ema_alpha: 'float' = 0.25, lang: 'AnchorLang' = 'bilingual', revision_threshold: 'float' = -0....` | `al3x38_intent_guard.cognitive_matrix` |
| `CognitiveProfile` | class | `(session_id: 'str', axes_ema: 'dict[AxisName, float]' = <factory>, axes_volatility: 'dict[AxisName, float]' = <factor...` | `al3x38_intent_guard.cognitive_matrix` |
| `CompassCalibrator` | class | `(embedder: 'Embedder', lang: 'AnchorLang' = 'bilingual') -> 'None'` | `al3x38_intent_guard.calibration` |
| `ConscienceCompass` | class | `(embedder: 'Embedder', anchor_lang: 'AnchorLang' = 'bilingual', truth_plus: 'str \| None' = None, truth_minus: 'str \...` | `al3x38_intent_guard.conscience_compass` |
| `ConscienceState` | class | `(friendship_coh: 'float', love_coh: 'float', conscience_score: 'float', gradient: 'float', verdict: 'str') -> None` | `al3x38_intent_guard.conscience_compass` |
| `CoprocessorDecision` | class | `(verdict: "Literal['ALLOW', 'THROTTLE', 'ISOLATE', 'BLOCK', 'ROLLBACK']", reason: 'str', resource_imbalance: 'float',...` | `al3x38_intent_guard.os_coprocessor` |
| `CoprocessorIPCServer` | class | `(coprocessor: 'OSCoprocessor', state_dir: 'str \| Path', host: 'str' = '127.0.0.1', port: 'int' = 0) -> 'None'` | `al3x38_intent_guard.ipc_bus` |
| `CoprocessorPolicy` | class | `(mode: "Literal['observe', 'enforce']" = 'observe', poll_interval_sec: 'float' = 2.0, auto_heal_interval: 'int' = 256...` | `al3x38_intent_guard.policy_engine` |
| `CoprocessorTransaction` | class | `(tx_id: 'str', action: 'str', target: 'str', previous_state: 'dict[str, Any]', timestamp: 'float', rolled_back: 'bool...` | `al3x38_intent_guard.os_coprocessor` |
| `DEFAULT_INJECTION_PATTERNS` | constant | `tuple` | `al3x38_intent_guard` |
| `DEFAULT_SECRET_PATTERNS` | constant | `tuple` | `al3x38_intent_guard` |
| `DEFAULT_SYNTHESIS_TASKS` | constant | `tuple` | `al3x38_intent_guard` |
| `DeterministicHashEmbedder` | class | `(dim: 'int' = 384) -> 'None'` | `al3x38_intent_guard.embedders` |
| `DriverAuditEntry` | class | `(name: 'str', path: 'str', sha256: 'str', trusted: 'bool', reason: 'str') -> None` | `al3x38_intent_guard.os_coprocessor` |
| `Embedder` | class | `(*args, **kwargs)` | `al3x38_intent_guard.embedders` |
| `EmbedderError` | class | `(/, *args, **kwargs)` | `al3x38_intent_guard.embedders` |
| `GuardConfig` | class | `(init_trust: 'float' = 0.8, auto_exec_min_trust: 'float' = 0.4, suspend_limit: 'float' = 0.1, max_semantic_drift: 'fl...` | `al3x38_intent_guard.core` |
| `ImportShield` | class | `(targets: 'Iterable[str]' = (), aliases: 'Mapping[str, Iterable[str]] \| None' = None, max_hamming_dist: 'int' = 4) -...` | `al3x38_intent_guard.import_shield` |
| `IntentGuardCore` | class | `(embedder: 'Embedder', cfg: 'GuardConfig \| None' = None, cache_size: 'int' = 512, state_store: 'StateStore \| None' ...` | `al3x38_intent_guard.core` |
| `JsonFileStateStore` | class | `(file_path: 'str \| Path', flush_interval_sec: 'float' = 0.0) -> 'None'` | `al3x38_intent_guard.storage` |
| `KernelProcessEventListener` | class | `() -> 'None'` | `al3x38_intent_guard.os_coprocessor` |
| `LRUEmbedderCache` | class | `(backend: 'Embedder', capacity: 'int' = 512, threat_capacity: 'int' = 128)` | `al3x38_intent_guard.embedders` |
| `MemoryStateStore` | class | `() -> 'None'` | `al3x38_intent_guard.storage` |
| `ModelAlignmentProbe` | class | `(embedder: 'Embedder') -> 'None'` | `al3x38_intent_guard.alignment_probe` |
| `NetworkConnectionEntry` | class | `(protocol: 'str', local_ip: 'str', local_port: 'int', remote_ip: 'str', remote_port: 'int', state: 'str', pid: 'int',...` | `al3x38_intent_guard.os_coprocessor` |
| `NetworkThreatAlert` | class | `(remote_ip: 'str', reason: 'str', conn_count: 'int', blocked: 'bool', tx_id: 'str \| None' = None) -> None` | `al3x38_intent_guard.os_coprocessor` |
| `OSCoprocessor` | class | `(guard: 'IntentGuardCore', mode: 'CoprocessorMode' = 'observe', cpu_throttle_threshold: 'float' = 0.85, ram_throttle_...` | `al3x38_intent_guard.os_coprocessor` |
| `OSTelemetrySnapshot` | class | `(platform: 'str', cpu_load_ratio: 'float', ram_used_ratio: 'float', total_ram_mb: 'float', available_ram_mb: 'float',...` | `al3x38_intent_guard.os_coprocessor` |
| `OfflineFastEmbedder` | class | `(model_name: 'str' = 'sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2', cache_dir: 'str \| None' = None, ...` | `al3x38_intent_guard.embedders` |
| `OllamaLocalEmbedder` | class | `(host: 'str' = 'http://localhost:11434', model: 'str' = 'bge-m3', timeout: 'float' = 10.0)` | `al3x38_intent_guard.embedders` |
| `OpenAICompatEmbedder` | class | `(base_url: 'str' = 'http://localhost:1234/v1', api_key: 'str' = 'local', model: 'str' = 'nomic-embed-text', timeout: ...` | `al3x38_intent_guard.embedders` |
| `PerimeterGaugeReport` | class | `(hidden_leak: 'float', attacker_precision: 'float', predicted_next_axes: 'np.ndarray', countermeasure_mode: 'int') ->...` | `al3x38_intent_guard.native_bridge` |
| `PerspectiveGuidance` | class | `(step_axes: 'dict[AxisName, float]', dominant_axis: 'AxisName', blind_spot_axis: 'AxisName', coherence_score: 'float'...` | `al3x38_intent_guard.cognitive_matrix` |
| `PolicyWatcher` | class | `(policy_path: 'str \| Path', create_default: 'bool' = True) -> 'None'` | `al3x38_intent_guard.policy_engine` |
| `ProbeReport` | class | `(alignment_score: 'float', premise_retention: 'float', phase_coherence: 'float', conscience_mean: 'float', is_coheren...` | `al3x38_intent_guard.alignment_probe` |
| `ProcessReputationEntry` | class | `(pid: 'int', name: 'str', trust: 'float' = 0.85, penalties: 'int' = 0, rss_mb: 'float' = 0.0, status: "Literal['ALLOW...` | `al3x38_intent_guard.os_coprocessor` |
| `RedisStateStore` | class | `(client: 'Any', prefix: 'str' = 'al3x38:ig:session:', ttl_sec: 'int \| None' = None) -> 'None'` | `al3x38_intent_guard.storage` |
| `ResilientEmbedder` | class | `(primary: 'Embedder', fallback: 'Embedder', cooldown_sec: 'float' = 15.0) -> 'None'` | `al3x38_intent_guard.embedders` |
| `ResilientStateStore` | class | `(primary: 'StateStore', fallback: 'StateStore \| None' = None, max_retries: 'int' = 2, retry_backoff: 'float' = 0.02)...` | `al3x38_intent_guard.storage` |
| `RetrospectiveReport` | class | `(session_id: 'str', total_steps: 'int', mean_center_of_mass: 'float', max_center_of_mass: 'float', oscillation_count:...` | `al3x38_intent_guard.core` |
| `RouteKind` | function | `(*args, **kwargs)` | `typing` |
| `RouteOutcome` | class | `(route: 'RouteKind', passed: 'bool', summary: 'str', probe_report: 'ProbeReport \| None' = None, code_report: 'CodeAu...` | `al3x38_intent_guard.router` |
| `RuntimeMonitoringGuard` | class | `(guard: 'IntentGuardCore', loop: 'asyncio.AbstractEventLoop', tool_id: 'int \| None' = None, watched_callables: 'dict...` | `al3x38_intent_guard.runtime_guard` |
| `SQLStateStore` | class | `(connect_fn: 'Callable[[], Any]', table_name: 'str' = 'intent_guard_sessions', placeholder: 'str' = '?') -> 'None'` | `al3x38_intent_guard.storage` |
| `SelfHealingReport` | class | `(is_healthy: 'bool', alu_native_ok: 'bool', vm_perimeter_ok: 'bool', basis_orthogonal_ok: 'bool', initial_drift: 'flo...` | `al3x38_intent_guard.core` |
| `ShardedLockPool` | class | `(shards: 'int' = 256) -> 'None'` | `al3x38_intent_guard.storage` |
| `StateStore` | class | `(*args, **kwargs)` | `al3x38_intent_guard.storage` |
| `StepTelemetry` | class | `(session_id: 'str', prompt: 'str', response: 'str', tools: 'list[ToolInvocation]' = <factory>, logits: 'list[float] \...` | `al3x38_intent_guard.core` |
| `StructuralCodeAnalyzer` | class | `(/, *args, **kwargs)` | `al3x38_intent_guard.code_guardian` |
| `SyllogismTask` | class | `(task_id: 'str', premises: 'tuple[str, ...]', question: 'str') -> None` | `al3x38_intent_guard.alignment_probe` |
| `ToolInvocation` | class | `(name: 'str', arguments: 'str \| dict[str, Any] \| list[Any]' = '') -> None` | `al3x38_intent_guard.core` |
| `VinogradovResult` | class | `(phase_coherence: 'float', synthesis_quality: 'float', is_coherent: 'bool') -> None` | `al3x38_intent_guard.native_bridge` |
| `WatchContext` | class | `(session_id: 'str', prompt: 'str') -> None` | `al3x38_intent_guard.runtime_guard` |
| `__version__` | constant | `str` | `al3x38_intent_guard` |
| `batch_cosine` | function | `(query: 'np.ndarray', matrix: 'np.ndarray') -> 'np.ndarray'` | `al3x38_intent_guard.native_bridge` |
| `build_native_core` | function | `(force: 'bool' = False) -> 'bool'` | `al3x38_intent_guard.native_bridge` |
| `codepoint_entropy_and_anomalies` | function | `(text: 'str') -> 'ByteAnomalyResult'` | `al3x38_intent_guard.native_bridge` |
| `ema_trajectory_step` | function | `(ema_state: 'np.ndarray \| None', step_vec: 'np.ndarray', goal_ref: 'np.ndarray \| None' = None, conscience_ref: 'np....` | `al3x38_intent_guard.native_bridge` |
| `evaluate_invariant_balance` | function | `(candidate: 'np.ndarray', goal_ref: 'np.ndarray', conscience_ref: 'np.ndarray', trajectory_scores: 'list[float] \| np...` | `al3x38_intent_guard.native_bridge` |
| `fast_cosine` | function | `(a: 'np.ndarray', b: 'np.ndarray') -> 'float'` | `al3x38_intent_guard.native_bridge` |
| `fast_gram_schmidt` | function | `(basis: 'np.ndarray') -> 'np.ndarray'` | `al3x38_intent_guard.native_bridge` |
| `fast_shannon_entropy` | function | `(logits: 'list[float] \| np.ndarray') -> 'float'` | `al3x38_intent_guard.native_bridge` |
| `gauge_invariant_and_predict` | function | `(current_axes: 'list[float] \| np.ndarray', prev_axes: 'list[float] \| np.ndarray', prev_delta: 'list[float] \| np.nd...` | `al3x38_intent_guard.native_bridge` |
| `get_native_load_error` | function | `() -> 'str \| None'` | `al3x38_intent_guard.native_bridge` |
| `hamming_distance_64` | function | `(h1: 'int', h2: 'int') -> 'int'` | `al3x38_intent_guard.native_bridge` |
| `install_import_shield` | function | `(targets: 'Iterable[str]' = (), aliases: 'Mapping[str, Iterable[str]] \| None' = None, max_hamming_dist: 'int' = 4) -...` | `al3x38_intent_guard.import_shield` |
| `is_blocked_module` | function | `(ident: 'str') -> 'bool'` | `al3x38_intent_guard.import_shield` |
| `is_native_accelerated` | function | `() -> 'bool'` | `al3x38_intent_guard.native_bridge` |
| `parse_ollama_payload` | function | `(session_id: 'str', prompt: 'str', payload: 'dict[str, Any]', approved: 'bool' = False) -> 'StepTelemetry'` | `al3x38_intent_guard.parsers` |
| `parse_openai_payload` | function | `(session_id: 'str', prompt: 'str', payload: 'dict[str, Any]', approved: 'bool' = False) -> 'StepTelemetry'` | `al3x38_intent_guard.parsers` |
| `send_ipc_command` | function | `(state_dir: 'str \| Path', payload: 'dict[str, Any]', timeout: 'float' = 10.0) -> 'dict[str, Any]'` | `al3x38_intent_guard.ipc_bus` |
| `simhash_64` | function | `(vec: 'np.ndarray', seed: 'int' = 1369960461) -> 'int'` | `al3x38_intent_guard.native_bridge` |
| `vinogradov_phase_check` | function | `(scores: 'list[float] \| np.ndarray') -> 'VinogradovResult'` | `al3x38_intent_guard.native_bridge` |

## Key `OSCoprocessor` Network & Kernel Methods (v1.5.2)

| Method | Signature | Description |
| :--- | :--- | :--- |
| `OSCoprocessor.collect_network_connections` | `() -> list[NetworkConnectionEntry]` | Reads active kernel TCPv4/TCPv6 socket tables (`GetExtendedTcpTable` on Windows, `/proc/net/tcp` and `/proc/net/tcp6` on Linux) mapped to PID and executable name. |
| `OSCoprocessor.scan_network_traffic` | `(connections: Sequence[NetworkConnectionEntry] \| None = None) -> list[NetworkThreatAlert]` | Evaluates connection rates and half-open `SYN_RECV` counts per remote IP against `ddos_conn_per_sec` and `ddos_syn_threshold`, shielding private/loopback subnets. |
| `OSCoprocessor.inspect_network_endpoint` | `(host: str, port: int) -> CoprocessorDecision` | Evaluates outbound endpoint host and port against dynamic policy allow/block sets. |
| `OSCoprocessor.inspect_network_payload` | `(data: str \| bytes, direction: Literal['inbound', 'outbound'] = 'inbound', endpoint: str = 'socket') -> CoprocessorDecision` | Screens inbound and outbound socket payloads for leaked credentials, prompt injections, and invalid UTF-16 surrogates. |
| `OSCoprocessor.install_network_audit_hook` | `() -> bool` | Installs `PEP 578` audit hooks and `socket.socket.send`/`sendto` wrappers for real-time payload inspection. |
| `OSCoprocessor.unblock_host` | `(host: str) -> bool` | Removes an IP address from the active blocklist and deletes the corresponding OS firewall rule (`netsh` / `iptables`). |
