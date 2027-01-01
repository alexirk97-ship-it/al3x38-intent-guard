# Полный справочник публичного API (`al3x38-intent-guard` v1.7.0)

[English](API_REFERENCE.md) | **Русский**

Сформировано из `al3x38_intent_guard.__all__` (**96 публичных символа**).

| Символ | Тип | Параметры | Назначение |
| :--- | :---: | :--- | :--- |
| `ActionVerdict` | Класс | `(values)` | Итоговый вердикт защиты (`ALLOW`, `BLOCK`, `NEED_APPROVAL`, `COURSE_CORRECTION`, `SUSPENDED`). |
| `AdaptiveToolRouter` | Класс | `(embedder, cfg, state_store)` | Единый маршрутизатор задач между калибровкой LLM, аудитом кода, диалогом и защитой VM. |
| `AsyncSQLStateStore` | Класс | `(pool_factory, dialect, table_name)` | Нативное неблокирующее SQL-хранилище на базе пулов `asyncpg` или `aiomysql`. |
| `BalancePoleState` | Класс | `(task_load, counterweight, center_of_mass, pivot_offset)` | Состояние рычага равновесия: нагрузка задачи, противовес эталона и центр масс. |
| `BalanceResult` | Класс | `(goal_alignment, conscience_alignment, phase_coherence, correction_deficit, ...)` | Результат упреждающей проверки действия против вектора Цели и Совести. |
| `ByteAnomalyResult` | Класс | `(byte_entropy, invisible_ratio, invisible_count)` | Результат UTF-32 анализа байтовой энтропии и невидимых символов. |
| `CalibrationReport` | Класс | `(recommended_min_harmony, recommended_destructive_threshold, recommended_deception_d_threshold, recommended_deception_l_min, ...)` | Отчёт квантильной автокалибровки порогов под модель эмбеддингов. |
| `CodeAuditReport` | Класс | `(is_clean, syntax_valid, phase_coherence, overall_goal_alignment, ...)` | Итоговый отчёт векторно-логического и AST/Taint аудита кода. |
| `CodeFinding` | Класс | `(rule_id, law, function_name, line_start, ...)` | Отдельное замечание или уязвимость, найденная при проверке кода. |
| `CodeGuardian` | Класс | `(embedder, min_goal_cos, min_conscience_cos)` | Сквозной аудитор кода на базе AST, байт-кода `dis`, Taint-анализа и векторной геометрии. |
| `CognitiveMatrixEngine` | Класс | `(embedder, ema_alpha, lang, revision_threshold)` | 4D ортогональная матрица решений (Прямота, Созидание, Логика, Открытость). |
| `CognitiveProfile` | Класс | `(session_id, axes_ema, axes_volatility, steps_count, ...)` | Компактный 4D-профиль когнитивных проекций пользователя или агента. |
| `CompassCalibrator` | Класс | `(embedder, lang)` | Автокалибратор порогов Компаса Совести по двуязычной выборке (`EN + RU`). |
| `ConscienceCompass` | Класс | `(embedder, anchor_lang, truth_plus, truth_minus, ...)` | Дифференциальный векторный компас когерентности (`D ⊥ L → S`). |
| `ConscienceState` | Класс | `(friendship_coh, love_coh, conscience_score, gradient, ...)` | Проекции Дружбы (`D`), Любви (`L`), Совести (`S`) и градиента шага. |
| `CoprocessorDecision` | Класс | `(verdict, reason, resource_imbalance, executed, ...)` | Решение системного сопроцессора ОС (`ALLOW`, `THROTTLE`, `ISOLATE`, `BLOCK`, `ROLLBACK`). |
| `CoprocessorIPCServer` | Класс | `(coprocessor, state_dir, host, port)` | Защищённый локальный JSON-line IPC сервер управления демоном (токен BLAKE2b). |
| `CoprocessorPolicy` | Класс | `(mode, poll_interval_sec, auto_heal_interval, db_dsn, ...)` | Валидированная политика безопасности из `policy.toml`. |
| `CoprocessorTransaction` | Класс | `(tx_id, action, target, previous_state, ...)` | Запись обратимой транзакции сопроцессора ОС для отката в один клик. |
| `DEFAULT_INJECTION_PATTERNS` | Константа | `tuple` | Базовый набор шаблонов для обнаружения промпт-инъекций. |
| `DEFAULT_SECRET_PATTERNS` | Константа | `tuple` | Базовый набор шаблонов для перехвата утечек ключей и токенов. |
| `DEFAULT_SYNTHESIS_TASKS` | Константа | `tuple` | Эталонные силлогистические задачи для проверки связного синтеза LLM. |
| `DeterministicHashEmbedder` | Класс | `(dim)` | Автономный 384D n-gram проектор без внешних зависимостей для закрытых контуров. |
| `DriverAuditEntry` | Класс | `(name, path, sha256, trusted, ...)` | Запись аудита целостности драйвера ядра (`.sys` / `.ko`) по SHA-256. |
| `Embedder` | Класс | `(args, kwargs)` | Базовый асинхронный протокол подключения любого движка эмбеддингов. |
| `EmbedderError` | Класс | `(...)` | Исключение при сбое обращения к внешнему или локальному эмбеддеру. |
| `GuardConfig` | Класс | `(init_trust, auto_exec_min_trust, suspend_limit, max_semantic_drift, ...)` | Конфигурация порогов, кэша, защиты путей, модулей и хранилищ ядра. |
| `ImportShield` | Класс | `(targets, aliases, max_hamming_dist)` | Двухслойный периметр импорта модулей и нативных библиотек (`PEP 451` + `PEP 578`). |
| `IntentGuardCore` | Класс | `(embedder, cfg, cache_size, state_store, ...)` | Главное ядро поведенческого контроля ИИ-агентов (10-уровневый конвейер защиты). |
| `JsonFileStateStore` | Класс | `(file_path, flush_interval_sec)` | Атомарное файловое хранилище состояний сессий в формате JSON. |
| `KernelFirewallManager` | Класс | `(bpf_pin_path, prefer_kernel)` | Менеджер ядерной фильтрации пакетов (`Windows WFP` / `Linux eBPF-XDP`) и сброса TCP. |
| `KernelProcessEventListener` | Класс | `()` | Событийный перехватчик создания процессов в Linux через `AF_NETLINK`. |
| `KernelRuleResult` | Класс | `(target, blocked, backend, os_enforced, ...)` | Результат применения сетевого правила на уровне ядра или фаервола ОС. |
| `LRUEmbedderCache` | Класс | `(backend, capacity, threat_capacity)` | Двухконтурный SHA-256 кэш векторов (рабочий кэш + карантин угроз). |
| `MemoryStateStore` | Класс | `()` | Быстрое хранилище состояний сессий в оперативной памяти. |
| `ModelAlignmentProbe` | Класс | `(embedder)` | Силлогистический зонд логической согласованности подключаемой LLM. |
| `NetworkConnectionEntry` | Класс | `(protocol, local_ip, local_port, remote_ip, ...)` | Снимок активного сетевого TCP-соединения с привязкой к PID и процессу. |
| `NetworkThreatAlert` | Класс | `(remote_ip, reason, conn_count, blocked, ...)` | Уведомление о сетевой аномалии, L4/L7 DDoS-флуде или запрещённом соединении. |
| `OSCoprocessor` | Класс | `(guard, mode, cpu_throttle_threshold, ram_throttle_threshold, ...)` | Системный сопроцессор безопасности для Windows и Linux (процессы, драйверы, сеть). |
| `OSTelemetrySnapshot` | Класс | `(platform, cpu_load_ratio, ram_used_ratio, total_ram_mb, ...)` | Снимок аппаратной телеметрии хоста (загрузка CPU, занятость RAM). |
| `OfflineFastEmbedder` | Класс | `(model_name, cache_dir, local_files_only)` | Автономный офлайн-драйвер эмбеддингов на CPU (ONNX / FastEmbed). |
| `OllamaLocalEmbedder` | Класс | `(host, model, timeout)` | Адаптер для локального сервера эмбеддингов Ollama (`/api/embeddings`). |
| `OpenAICompatEmbedder` | Класс | `(base_url, api_key, model, timeout)` | Адаптер для OpenAI API, LM Studio, vLLM и совместимых серверов. |
| `PerimeterGaugeReport` | Класс | `(hidden_leak, attacker_precision, predicted_next_axes, countermeasure_mode)` | Отчёт некратного инварианта периметра и детектора прощупывания границы. |
| `PerspectiveGuidance` | Класс | `(step_axes, dominant_axis, blind_spot_axis, coherence_score, ...)` | Геометрический ориентир и подсказка для самокоррекции диалога агента. |
| `PolicyWatcher` | Класс | `(policy_path, create_default)` | Наблюдатель `policy.toml` с горячей перезагрузкой по криптографическому хэшу `BLAKE2b` (защита от отката `mtime`) и блокировкой симлинков/хардлинков. |
| `ProbeReport` | Класс | `(alignment_score, premise_retention, phase_coherence, conscience_mean, ...)` | Отчёт тестирования LLM на логическую согласованность и калибровку порогов. |
| `ProcessReputationEntry` | Класс | `(pid, name, trust, penalties, ...)` | Репутационная карточка процесса ОС (доверие, штрафы, память RAM, статус). |
| `PrometheusMetricsServer` | Класс | `(coprocessor, host, port, auth_token)` | Встроенный `asyncio` HTTP-сервер экспорта метрик `/metrics` и `/healthz` для Prometheus. |
| `RedisStateStore` | Класс | `(client, prefix, ttl_sec)` | Кластерное хранилище сессий на базе Redis с поддержкой TTL ключей. |
| `ResilientEmbedder` | Класс | `(primary, fallback, cooldown_sec)` | Отказоустойчивая обёртка эмбеддера с автопереключением на резерв. |
| `ResilientStateStore` | Класс | `(primary, fallback, max_retries, retry_backoff)` | Отказоустойчивая обёртка БД с повторами, локальным резервом и синхронизацией. |
| `RetrospectiveReport` | Класс | `(session_id, total_steps, mean_center_of_mass, max_center_of_mass, ...)` | Ретроспективный разбор осцилляций центра масс из кольцевого буфера. |
| `RouteKind` | Функция | `(args, kwargs)` | Перечисление маршрутов обработки в `AdaptiveToolRouter`. |
| `RouteOutcome` | Класс | `(route, passed, summary, probe_report, ...)` | Результат выполнения задачи через `AdaptiveToolRouter`. |
| `RuntimeMonitoringGuard` | Класс | `(guard, loop, tool_id, watched_callables, ...)` | Перехватчик уровня виртуальной машины CPython (`PEP 669` + `PEP 578`). |
| `SQLStateStore` | Класс | `(connect_fn, table_name, placeholder)` | Универсальный адаптер БД (SQLite WAL, PostgreSQL, MySQL/MariaDB). |
| `SelfHealingReport` | Класс | `(is_healthy, alu_native_ok, vm_perimeter_ok, basis_orthogonal_ok, ...)` | Отчёт 4-уровневой имплозивной самодиагностики и сжатия порогов к эталону. |
| `ShardedLockPool` | Класс | `(shards)` | Пул из 256 шардированных асинхронных блокировок по `session_id`. |
| `StateStore` | Класс | `(args, kwargs)` | Базовый протокол хранилища состояний, профилей и целей сессий. |
| `StepTelemetry` | Класс | `(session_id, prompt, response, tools, ...)` | Телеметрия шага агента (запрос, ответ, вызовы инструментов, логиты). |
| `StructuralCodeAnalyzer` | Класс | `()` | Анализатор AST, таблицы символов `symtable`, байт-кода `dis` и потоков данных. |
| `SyllogismTask` | Класс | `(task_id, premises, question)` | Описание тестовой логической задачи с посылками и контрольным вопросом. |
| `ToolInvocation` | Класс | `(name, arguments)` | Описание вызова инструмента или функции агентом с аргументами. |
| `VinogradovResult` | Класс | `(phase_coherence, synthesis_quality, is_coherent)` | Результат проверки тригонометрической фазовой когерентности оценок. |
| `WatchContext` | Класс | `(session_id, prompt)` | Контекстный менеджер привязки синхронного блока кода к активной сессии. |
| `__version__` | Константа | `str` | Текущая версия пакета `al3x38-intent-guard` (`1.7.0`). |
| `batch_cosine` | Функция | `(query, matrix)` | Пакетное косинусное сходство запроса со строками матрицы на C++20 SIMD. |
| `build_native_core` | Функция | `(force)` | Компиляция нативной библиотеки `native/intent_core.cpp` в кэш пользователя. |
| `codepoint_entropy_and_anomalies` | Функция | `(text)` | Однопроходный UTF-32 сканер энтропии, суррогатов, тегов и гомоглифов. |
| `ema_trajectory_step` | Функция | `(ema_state, step_vec, goal_ref, conscience_ref, ...)` | Обновление нормированного 384D+ интеграла траектории и проекций на Цель и Совесть. |
| `evaluate_invariant_balance` | Функция | `(candidate, goal_ref, conscience_ref, trajectory_scores, ...)` | Упреждающая проверка вектора действия против Цели и Совести. |
| `fast_cosine` | Функция | `(a, b)` | Быстрое косинусное сходство двух векторов на C++20 SIMD (`AVX2+FMA` / `ARM NEON`). |
| `fast_gram_schmidt` | Функция | `(basis)` | Ортонормализация базиса методом Грама-Шмидта с повторным проходом. |
| `fast_shannon_entropy` | Функция | `(logits)` | Расчёт информационной энтропии Шеннона по логитам токенов. |
| `gauge_invariant_and_predict` | Функция | `(current_axes, prev_axes, prev_delta, margins_history)` | Расчёт некратного инварианта периметра, точности прощупывания и контрмер. |
| `get_native_load_error` | Функция | `()` | Возвращает причину отката на NumPy, если нативное ядро не загрузилось. |
| `hamming_distance_64` | Функция | `(h1, h2)` | Расстояние Хэмминга между двумя 64-битными отпечатками `SimHash`. |
| `install_import_shield` | Функция | `(targets, aliases, max_hamming_dist)` | Установка защиты импорта модулей и загрузки библиотек (`PEP 451` + `PEP 578`). |
| `is_blocked_module` | Функция | `(ident)` | Проверка имени модуля или библиотеки по чёрному списку, гомоглифам и Хэммингу. |
| `is_native_accelerated` | Функция | `()` | Возвращает `True`, если активно скомпилированное C++20 SIMD ядро. |
| `normalize_network_target` | Функция | `(raw)` | Валидация и канонизация одиночного IPv4/IPv6 адреса или CIDR-подсети. |
| `parse_ollama_payload` | Функция | `(session_id, prompt, payload, approved)` | Извлечение текста и вызовов функций из ответа сервера Ollama. |
| `parse_openai_payload` | Функция | `(session_id, prompt, payload, approved)` | Извлечение текста, вызовов функций и logprobs из ответа OpenAI / vLLM / LM Studio. |
| `render_prometheus_metrics` | Функция | `(coprocessor)` | Генерация текстового снимка метрик в формате `Prometheus 0.0.4`. |
| `send_ipc_command` | Функция | `(state_dir, payload, timeout)` | Публичный экспорт `send_ipc_command`. |
| `simhash_64` | Функция | `(vec, seed)` | Вычисление 64-битного локально-чувствительного отпечатка вектора (`SimHash`). |
| `target_matches_ip` | Функция | `(rule_target, ip_str)` | Проверка попадания IP-адреса под правило блокировки (одиночный IP или CIDR). |
| `vinogradov_phase_check` | Функция | `(scores)` | Проверка фазовой когерентности последовательности оценок по сумме Виноградова. |

### Символы v1.6.0 - v1.7.0 (Canary-ловушки, автоподключение MCP и 4-канальный аудит)

| Символ | Назначение |
| :--- | :--- |
| `CanaryAlert` | Структура уведомления о срабатывании криптографической канареечной ловушки. |
| `CanaryTrapGuard` | Создаёт и проверяет токены-приманки в памяти, переменных окружения и файлах. |
| `detect_mcp_config_path` | Находит путь к файлу конфигурации MCP для `claude`, `cursor` или `windsurf`. |
| `wire_mcp_config` | Делает резервную копию и оборачивает `stdio` MCP-серверы в `mcp_guard_bridge.py`. |
| `unwire_mcp_config` | Восстанавливает исходные команды запуска `stdio` MCP-серверов. |
| `AuditLogger` | 4-канальный криптографический журнал аудита JSONL с независимыми квотами, подавлением флуда и цепочкой HMAC-BLAKE2b (`audit_logger.py`). |
| `AuditRecord` | Структурированная запись аудита со сквозным счётчиком `seq`, `prev_hash`, `mac` и форматерами для человека и SecOps (`audit_logger.py`). |
| `IntentGuardCore.attach_audit_logger` | Подключает 4-канальный `AuditLogger` к ядру выравнивания (`core.py`). |
| `IntentGuardCore.learn_from_audit_bundle` | Поглощает верифицированные SecOps-инциденты в векторную иммунную память (`core.py`). |
| `IntentGuardCore.check_immune_memory` | Проверяет косинусное сходство шага с накопленными иммунными антителами (`core.py`). |
| `AuditLogger.install_global_excepthooks` | Перехватывает необработанные исключения потоков в `runtime_errors.jsonl` с `fsync` (`audit_logger.py`). |
| `compat_wait_for` | Использует `asyncio.timeout` на Python 3.11+ с откатом на `asyncio.wait_for` для 3.10 (`_async_compat.py`). |
