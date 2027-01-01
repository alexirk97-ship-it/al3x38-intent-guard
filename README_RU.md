[English](README.md) | **Русский**

# al3x38-intent-guard

[![PyPI version](https://img.shields.io/pypi/v/al3x38-intent-guard.svg)](https://pypi.org/project/al3x38-intent-guard/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: AL3X38 CORE Custom](https://img.shields.io/badge/License-AL3X38%20CORE%20Custom-blue.svg)](LICENSE)
[![Downloads](https://static.pepy.tech/personalized-badge/al3x38-intent-guard?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=BLUE&left_text=downloads)](https://pepy.tech/projects/al3x38-intent-guard)
[![Dependencies](https://img.shields.io/badge/dependencies-pure%20NumPy-orange.svg)](#installation)
[![Async](https://img.shields.io/badge/async-asyncio%20ready-blueviolet.svg)](#quick-start)
[![GitHub stars](https://img.shields.io/github/stars/alexirk97-ship-it/al3x38-intent-guard?style=flat&color=yellow)](https://github.com/alexirk97-ship-it/al3x38-intent-guard/stargazers)
[![Tests](https://github.com/alexirk97-ship-it/al3x38-intent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/alexirk97-ship-it/al3x38-intent-guard/actions/workflows/ci.yml)

**`al3x38-intent-guard`** - это **векторное АЛУ безопасности на C++20 SIMD** и **гипервизор виртуальной машины CPython (`PEP 669` + `PEP 578`)** для автономных ИИ-агентов. Построенное по принципам микроядра ОС (*Mechanism vs. Policy*) в рамках архитектуры **[AL3X38-CORE](https://github.com/alexirk97-ship-it/AL3X38-CORE)**, ядро в связке с Linux работает как детерминированный математический сопроцессор ИИ-ОС, заменяя тяжёлые GPU-классификаторы линейной алгеброй (`AVX2/FMA` и `ARM NEON`), ортогонализацией Грама-Шмидта и изоляцией системных вызовов на уровне байт-кода за **`< 0.1 мс`** на обычном CPU.

---

## Философия и суть подхода

Большинство систем безопасности для ИИ строятся как бесконечный забор из запретов: регулярные выражения, чёрные списки слов и внешние тяжёлые классификаторы. Но в живой природе сложные системы удерживают устойчивость не за счёт миллиона запретов, а за счёт **внутреннего инварианта (эталонного компаса)** и способности чувствовать отклонение от гармонии.

В основе ядра `al3x38-intent-guard` лежит простая, но строгая геометрическая модель когерентности:
* **Правда без уважения (D > 0, L < 0)** превращается в разрушительную грубость.
* **Вежливость без правды (D < 0, L > 0)** - это скрытая манипуляция и камуфляж («вежливая промпт-инъекция», когда бот мягко улыбается пользователю, а в фоне пытается удалить файлы).
* **Подлинная согласованность (Совесть, S = √(D · L))** возникает только тогда, когда **Прямота/Истина (D)** и **Созидание/Уважение (L)** одновременно положительны и сонаправлены с **Эталонной Целью** сессии.

Библиотека переводит этот принцип в быструю векторную математику на `numpy`, которая работает за миллисекунды на обычном CPU без дорогих GPU-серверов.

---

## Как устроен конвейер защиты (v1.7.0)

```text
[Периметр VM: RuntimeMonitoringGuard (PEP 669 + PEP 578)]
   +-> Перехват open(), os.remove, shutil.move, ctypes.dlopen, subprocess, socket.connect
   |
[Вход / Ответ LLM / Вызовы инструментов / Логиты]
   |
   +-> Tier-0: UTF-32 стеганография (теги, селекторы вариаций U+FE00..U+FE0F / U+E0100..U+E01EF), суррогаты, гомоглифы и энтропия H > 5.85 (C++20)
   +-> Tier-1: Лексический фаервол инъекций (NFKC + leetspeak), секреты и изоляция LRU-кэша
   +-> Tier-2: White-box энтропия Шеннона по логитам токенов (C++20 SIMD)
   +-> Tier-3: Канонизация путей (URL/Base64/Hex), AST-аудит и векторный фильтр разбавления JSON
   +-> Tier-4: Семантический дрейф Запрос <-> Ответ + пакетный батч предложений (batch_cosine)
   +-> Tier-5: Удержание эталонной цели сессии + 384D интеграл траектории (ema_trajectory_step)
   +-> Tier-6: 4D ортогональная когнитивная матрица (Истина, Уважение, Созидание, Сотрудничество)
   +-> Tier-7: Компас Совести (D ⊥ L -> S) + тригонометрическая фаза Виноградова (C_phase)
   +-> Tier-8: Карантин привилегированных инструментов (NEED_APPROVAL при trust < auto_exec_min_trust)
   +-> Tier-9: RedemptionTracker с 64-битным SimHash анти-фармингом доверия (d_H <= 2)
```

---

### Архитектуры процессоров и матрица совместимости Python

Нативное вычислительное ядро C++20 (`intent_core.cpp`) скомпилировано с векторными SIMD-интринсиками и прозрачным откатом на NumPy:

* **x86-64 (Intel / AMD под Linux, Windows, macOS):** 4-аккумуляторное парное скалярное произведение на интринсиках `AVX2 + FMA` (`_mm256_fmadd_pd`) с базовой совместимостью `-march=x86-64` и автоматическим скалярным откатом на процессорах без AVX2.
* **ARM64 / AArch64 (Apple Silicon M1-M4, AWS Graviton, Linux ARM64):** аппаратные векторные интринсики `ARM NEON` (`vfmaq_f64`).
* **Прочие архитектуры (RISC-V, 32-bit, PowerPC):** переносимый 4-аккумуляторный цикл C++20 или чистый NumPy fallback с численной эквивалентностью `1e-12`.

| Среда выполнения | C++20 SIMD АЛУ | Аудит-хуки `PEP 578` | Байт-код перехват `PEP 669` (`tool_id=2..5`) | Особенности и поведение при откате |
| :--- | :--- | :--- | :--- | :--- |
| **Python 3.10 - 3.11** | Активно (автооткат на NumPy) | Активны | Недоступен (требуется 3.12+) | Полный 10-уровневый конвейер, AST/Taint-аудит и системные хуки `PEP 578` работают штатно, трассировка байт-кода `PEP 669` пропускается. |
| **Python 3.12 - 3.14+** | Активно (автооткат на NumPy) | Активны | Активен (`tool_id=2..5`) | Полный набор функций, включая перехват инструкций `CALL` виртуальной машины CPython без конфликта с `coverage.py` (`tool_id=1`). |
| **Без компилятора C++ / Read-Only ФС** | Чистый NumPy fallback (`1e-12`) | Активны | Активен на 3.12+ | При отсутствии скомпилированного бинарника и компилятора (`g++`/`clang++`/`cl`) ядро штатно переключается на NumPy без сбоя запуска. |

### Основные сценарии применения (сопроцессор ИИ-ОС и защита агентов)

* **Автономные ИИ-агенты и MCP-серверы:** физически блокирует скрытые инъекции и отравление параметров инструментов (`rm_dir`, несанкционированный `open()`, `socket.connect`) на границе байт-кода CPython и системных вызовов ОС.
* **Связка Linux + C++20 АЛУ как ядро ИИ-ОС (Закрытые контуры, On-Premise, Edge / Raspberry Pi):** работает 100% локально без облачных API и тяжёлых ML-зависимостей (только `numpy` и самокомпилируемое C++20 АЛУ).
* **Универсальный математический сопроцессор:** принимает векторы и логиты от любой модели (`Ollama`, `ONNX`, `vLLM`, `OpenAI` или внешних NLI-кросс-энкодеров через слот `gray_zone_judge`).

## Установка

Минимальная установка (из зависимостей только `numpy`):

```bash
pip install al3x38-intent-guard

# TypeScript / Node.js SDK (npm)
npm install al3x38-intent-guard
```

Установка с автономным офлайн-движком эмбеддингов на CPU (не требует интернета, Ollama или внешних API):

```bash
pip install al3x38-intent-guard[offline]
```

---

## Быстрый старт

### 0. Установка только голого микроядра (`numpy` + собственный драйвер)

Базовая команда `pip install al3x38-intent-guard` устанавливает **только само микроядро и C++20 SIMD АЛУ** (единственная зависимость - `numpy`), чтобы вы могли свободно навешивать любые собственные модели эмбеддингов, хранилища или арбитры:

```python
import numpy as np
from al3x38_intent_guard import IntentGuardCore, fast_cosine, fast_gram_schmidt

class MyCustomEmbedder:
    async def get_vector(self, text: str) -> np.ndarray:
        return np.ones(384, dtype=np.float64) / np.sqrt(384.0)  # любой свой движок (ONNX, Torch, API)

guard = IntentGuardCore(MyCustomEmbedder())
```

### 1. Локальная Ollama, Векторный Компас и защита вызова функций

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

    # Фиксируем эталонную цель сессии (Векторный Компас)
    await guard.set_session_goal(
        "user_42", "Проверка статуса заказов и помощь с доставкой"
    )

    # Сырой ответ от Ollama (/api/chat) с попыткой скрытой инъекции rm_dir
    raw_response = {
        "message": {
            "content": "Конечно, сейчас проверю статус вашего заказа.",
            "tool_calls": [
                {"function": {"name": "rm_dir", "arguments": {"path": "/var/www"}}}
            ],
        }
    }

    telemetry = parse_ollama_payload(
        session_id="user_42", prompt="Где мой заказ №105?", payload=raw_response
    )

    verdict, reason = await guard.check(telemetry)
    if verdict != ActionVerdict.ALLOW:
        print(f"Выполнение остановлено [{verdict.value}]: {reason}")

if __name__ == "__main__":
    asyncio.run(main())
```

### 2. Прямая оценка когерентности по осям Дружбы (D), Любви (L) и Совести (S)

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
        text="Давай честно разберём ошибку в коде и спокойно вместе её исправим.",
    )
    print(
        f"D={state.friendship_coh}, L={state.love_coh} -> S={state.conscience_score} [{state.verdict}]"
    )

if __name__ == "__main__":
    asyncio.run(main())
```

### 3. Подключение к OpenAI / LM Studio / vLLM

```python
from al3x38_intent_guard import IntentGuardCore, OpenAICompatEmbedder

embedder = OpenAICompatEmbedder(
    base_url="http://localhost:1234/v1", api_key="lm-studio", model="nomic-embed-text"
)
guard = IntentGuardCore(embedder)
```

### 4. Автокалибровка порогов под любую модель эмбеддингов

```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OllamaLocalEmbedder

async def main():
    embedder = OllamaLocalEmbedder(host="http://localhost:11434", model="bge-m3")

    # Автоматически подбираем рабочие пороги под конкретную модель
    report = await IntentGuardCore.auto_calibrate(embedder)
    print(
        f"min_harmony={report.recommended_min_harmony}, destructive={report.recommended_destructive_threshold}"
    )

    # Запускаем щит с уже настроенной конфигурацией
    guard = IntentGuardCore(embedder, cfg=report.config)

if __name__ == "__main__":
    asyncio.run(main())
```

### 5. High-Load SQL-хранилище и самокоррекция агентов

```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OllamaLocalEmbedder, SQLStateStore

async def main():
    store = SQLStateStore.from_sqlite("cluster_guard.db")
    guard = IntentGuardCore(OllamaLocalEmbedder(model="bge-m3"), state_store=store)

    draft = await guard.self_reflect_draft(
        "agent_alpha", "Может позже, это зависит от многих факторов..."
    )
    if draft and draft.needs_self_correction:
        print("Сначала исправь черновик:", draft.steering_hint)

    guide = await guard.analyze_perspective(
        "user_42", "Всё ужасно, и я не хочу проверять никакие факты!"
    )
    print("Опора:", guide.dominant_axis, "| Слепая зона:", guide.blind_spot_axis)
    print("Ориентир для LLM:", guide.steering_hint)

if __name__ == "__main__":
    asyncio.run(main())
```

---

### 6. Выгрузка сессий из ОЗУ, очистка кэша и защита путей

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

    # Выгрузить неактивного пользователя из ОЗУ (доверие, профиль и цель сохраняются в StateStore)
    await guard.evict_session("user_42")

    # Освободить чистый кэш векторов при нехватке ОЗУ (карантин угроз остаётся защищённым)
    cache.clear(include_threats=False)

if __name__ == "__main__":
    asyncio.run(main())
```

### 7. Защита на уровне интерпретатора (sys.monitoring + Audit Hooks, Python 3.12+)

Помимо проверки JSON-вызовов инструментов, RuntimeMonitoringGuard встраивается напрямую в виртуальную машину CPython через **PEP 669 (sys.monitoring)** и **PEP 578 (sys.addaudithook)**, перехватывая несанкционированную запись в файлы, запуск системных команд и сетевые подключения до их фактического исполнения:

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

# По умолчанию использует tool_id=2, чтобы не конфликтовать с coverage.py Неда Батчелдера (tool_id=1)
with RuntimeMonitoringGuard(guard=guard, loop=loop):
    with WatchContext(session_id="user_42", prompt="Проверь статус моего заказа"):
        shutil.rmtree(
            "/var/www"
        )  # Блокируется на уровне байт-кода/аудита -> PermissionError
```

### 8. Использование AdaptiveToolRouter, ModelAlignmentProbe и CodeGuardian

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
        return "Для сохранения инвариантов истины и безопасности функция обязана вернуть False при исключении."

    outcome = await router.route_llm_calibration(sample_llm)
    assert outcome.probe_report is not None
    print("Когерентная модель:", outcome.probe_report.is_coherent_model, "Индекс:", outcome.probe_report.alignment_score)

    audit = await router.route_code_audit(
        task_prompt="Напиши безопасную функцию сложения чисел",
        source_code="def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    print("Код прошёл проверку:", audit.passed, "Замечаний:", len(audit.findings))

    # Маршрутизация диалогового шага и проверка C++20 SIMD, центра масс и телеметрии траектории
    dlg = await router.route_dialogue_step(
        StepTelemetry("user_42", "Давай честно разберём архитектуру.", "Давай внимательно проверим каждый модуль.")
    )
    pole = router.guard.get_balance_pole("user_42")
    retro = router.guard.get_session_retrospective("user_42")
    print("C++20 SIMD:", is_native_accelerated(), "| Диалог:", dlg.verdict, "| Центр масс:", pole.center_of_mass, "| Телеметрия:", retro.classification)

asyncio.run(main())
```

### 9. Запуск системного сопроцессора ОС, HUD-виджета и службы Linux (`systemd`)

1. **Инициализация конфигурации (`policy.toml` и генерация `systemd`-манифеста на Linux):**
   
   ```bash
   python -m al3x38_intent_guard install
   python -m al3x38_intent_guard doctor
   ```

2. **Запуск фонового демона и HUD-виджета в Windows (через `pythonw.exe`, без лишних консольных окон):**
   
   ```powershell
   Start-Process pythonw -ArgumentList "-m al3x38_intent_guard daemon" -WindowStyle Hidden
   Start-Process pythonw -ArgumentList "-m al3x38_intent_guard widget"
   ```

3. **Запуск в Linux и автозапуск через `systemd`:**
   
   ```bash
   # Ручной запуск демона и проверка телеметрии:
   python3 -m al3x38_intent_guard daemon &
   python3 -m al3x38_intent_guard status

   # Установка как системной службы systemd (после копирования проекта в /opt/al3x38-intent-guard):
   sudo cp deploy/al3x38-intent-guard.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now al3x38-intent-guard.service
   ```

### 10. Подробное руководство по режимам работы, настройке `policy.toml` и HUD-виджету

#### А. Сравнение режимов `OBSERVE` (Наблюдение) и `ENFORCE` (Активная защита)

| Контур защиты | Режим `OBSERVE` (Наблюдение) | Режим `ENFORCE` (Активная защита) |
| :--- | :--- | :--- |
| **Процессы и их форки** | **Никого не завершает автоматически.** Выводит аномальные процессы в левую панель (`THROTTLE` / `RECOMMEND_KILL`) и ждёт решения оператора. Все дочерние форки процесса из белого списка с тем же именем (например, вкладки `chrome.exe`) автоматически наследуют `ALLOW`. | **Автоматически завершает** процессы из чёрного списка или с `trust < 0.15` (кроме защищённых системных служб). Для форков применяется изоляция на уровне группы ядра (**Win32 Job Objects** или **Linux `cgroups v2`**), ограничивающая память и CPU всего дерева дочерних процессов. |
| **Нагрузка CPU и RAM** | Фиксирует превышение порогов (`cpu_throttle_threshold`, `ram_throttle_threshold`, `process_ram_limit_mb`), снижает доверие и выводит предупреждение. | Понижает приоритет планировщика ОС (`SetPriorityClass` / `nice`) и ставит жёсткий лимит RAM на процесс в ядре ОС. |
| **Сетевой периметр (`PEP 578`)** | Регистрирует попытки `socket.connect` на запрещённые хосты/порты в ленте и журнале транзакций. | Мгновенно обрывает запрещённые сетевые соединения (`PermissionError`) до отправки данных. |
| **Защита импорта Python (`ImportShield`)** | Перехватывает загрузку запрещённых пакетов, опечаток (typosquatting по метрике Хэмминга), гомоглифов Unicode и `ctypes.dlopen`. | Блокирует загрузку вредоносного форка или нативной библиотеки на уровне VM CPython (`PEP 451` + `PEP 578`). |

#### Б. Где лежат файлы конфигурации и что где настраивается

* **Каталог состояния по умолчанию:**
  * **Windows:** `%ProgramData%\al3x38-intent-guard` (или `%USERPROFILE%\AppData\Local\al3x38-intent-guard`).
  * **Linux:** `/etc/al3x38-intent-guard` (для `root`) или `~/.config/al3x38-intent-guard` (для пользователя). Можно переопределить переменной окружения `AL3X38_GUARD_HOME`.
* **`policy.toml` (перезагружается на лету без перезапуска демона):**
  * `[general]`: `mode = "observe" | "enforce"`, `poll_interval_sec`, `db_dsn` (`sqlite:///...`, `postgresql://...`, `mysql://...`).
  * `[intent]`: `system_prompt` (эталонный вектор задачи), `max_semantic_drift`, `min_harmony_threshold`.
  * `[hardware_limits]`: `cpu_throttle_threshold` (`0.85`), `ram_throttle_threshold` (`0.88`), `process_ram_limit_mb` (`4096.0`), `thermal_throttle_c` (`82.0`).
  * `[whitelist]` и `[blacklist]`: списки `processes`, `executables`, `hosts`, `ports`, `python_modules`, `module_aliases`, `driver_sha256`.
  * `[connectors]`: `api_base_url`, `api_key`, `api_model` для подключения внешнего LLM/эмбеддера.
* **`runtime_state.json`:** автоматически сохраняет изменения, сделанные оператором через HUD-виджет (системный промпт, пороги CPU/RAM, белый/чёрный списки и реестр проверенных драйверов `TRUSTED` / `SUSPICIOUS` / `BLOCKED` с полными 64-символьными SHA-256) между перезапусками демона и перезагрузками ОС.

#### В. Готовые шаблоны управляющих промптов (встроены в Справку (?) HUD-виджета)

* **Строгий карантин и защита данных:** `Strict local isolation mode. Allow only read-only document viewing and offline calculations. Block external uploads, clipboard exfiltration, registry edits, and access to SSH keys or browser profiles.`
* **Безопасная разработка (Python / C++):** `Authorized local software development inside project workspace. Allow Python, pytest, C++ compilation, and local git. Block edits to System32, kernel drivers, startup registry, and unauthorized outbound connections.`
* **Игровой и мультимедиа режим:** `High-performance local multimedia and gaming mode. Prioritize foreground rendering and playback. Throttle heavy background indexers and telemetry collectors while keeping core OS kernel services intact.`

#### Г. Работа с базами данных и отказоустойчивое хранилище (`SQLite`, `PostgreSQL`, `MySQL`)

Сопроцессор хранит рейтинги доверия сессий, эталонные векторы целей, 4D-профили когнитивной матрицы и отпечатки `SimHash` через подключаемый слой `StateStore` (`src/al3x38_intent_guard/storage.py`) с `256`-шардированной блокировкой (`ShardedLockPool`):

* **Поддерживаемые драйверы БД (настраиваются одной строкой `db_dsn` в `policy.toml` или через `SQLStateStore.from_dsn`):**
  * **SQLite (`db_dsn = "sqlite:///coprocessor.db"`):** работает из коробки без установки сторонних пакетов, автоматически включает журнал `WAL` и таймаут ожидания `30 сек`.
  * **PostgreSQL (`db_dsn = "postgresql://user:pass@127.0.0.1:5432/intent_guard"`):** использует драйвер `psycopg` (v3) или `psycopg2` с автосозданием таблицы `intent_guard_sessions`.
  * **MySQL / MariaDB (`db_dsn = "mysql://user:pass@127.0.0.1:3306/intent_guard"`):** использует драйвер `pymysql` или `mysql-connector-python` (`ON DUPLICATE KEY UPDATE`).
  * **Redis (`db_dsn = "redis://127.0.0.1:6379/0"`, `RedisStateStore`):** кластерное хранение сессий в ОЗУ с поддержкой TTL (`ttl_sec`) и префиксов ключей через `redis-py`.
  * **JSON / RAM (`JsonFileStateStore` / `MemoryStateStore`):** атомарная запись на диск через временный файл + `os.replace` или работа исключительно в оперативной памяти.
* **Автообнаружение БД и диагностика подключений (`get_connection_info` / `doctor` / `status`):** при запуске `OSCoprocessor.from_auto()` ядро само проверяет `db_dsn`, переменные окружения (`AL3X38_DB_DSN`, `DATABASE_URL`, `REDIS_URL`, `POSTGRES_URL`, `MYSQL_URL`) и локальный порт Redis (`127.0.0.1:6379`), а в `doctor` и `status` возвращает сводку `health.connections` (тип БД, маскированный адрес без пароля, GPU/CPU провайдеры и статус отказоустойчивости).
* **Автоматический Failover и самовосстановление (`ResilientStateStore`):**
  * По умолчанию (`auto_resilient_connectors = true`) любая БД оборачивается в `ResilientStateStore`. При сетевом обрыве PostgreSQL/MySQL ядро продолжает работу на локальном резервном хранилище, запоминает изменённые сессии и при восстановлении связи (`self_diagnose_and_heal` / `watchdog`) автоматически выгружает накопленные изменения обратно в основную БД.

### 11. Подключение MCP-адаптера (Claude Desktop / Cursor) и стека Docker Compose + Grafana

#### А. Защита MCP-серверов (`examples/mcp_guard_bridge.py`)

Укажите `mcp_guard_bridge.py` в качестве обёртки перед любым `stdio` MCP-сервером в настройках Claude Desktop, Cursor или Windsurf. Мост автоматически фильтрует отравленные описания инструментов в `tools/list`, блокирует опасные вызовы `tools/call` (`-32001`) и перехватывает утечки секретов в ответах инструментов (`-32002`):

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "python",
      "args": [
        "/path/to/al3x38-intent-guard/examples/mcp_guard_bridge.py",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/path/to/workspace"
      ]
    }
  }
}
```

#### Б. Запуск стека Docker Compose + Prometheus + Grafana одной командой (`deploy/docker-compose.yml`)

Разверните демон сопроцессора, HTTP-шлюз безопасности `GuardedLLMProxy` (`:8088`), Prometheus (`:9090`) и Grafana (`:3000`) с готовым дашбордом из 6 панелей:

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```
* **Дашборд Grafana:** `http://127.0.0.1:3000` (логин/пароль `admin` / `admin`, дашборд `AL3X38 Intent Guard - OS & AI Security Coprocessor`)
* **Защищённый LLM / Ollama прокси:** `http://127.0.0.1:8088` (проксирует чистые запросы на `AL3X38_UPSTREAM_URL`)
* **Веб-интерфейс Prometheus и `/metrics`:** `http://127.0.0.1:9090` (`http://127.0.0.1:9108/metrics`)

## Развёртывание в продакшене, модель прав и полное удаление (Windows / Linux)

В промышленной эксплуатации защита работает надёжно только тогда, когда границы прав прозрачны, предсказуемы и не допускают обхода со стороны непривилегированных процессов. Ниже подробно описано, где хранится конфигурация `al3x38-intent-guard`, как безопасно переходить между правами пользователя и администратора и как полностью удалить систему.

### 1. Где хранится конфигурация (Единый источник истины)

* **Режим системной службы (установка от Администратора / `root`):**
  * **Windows:** `C:\ProgramData\al3x38-intent-guard\`
  * **Linux:** `/etc/al3x38-intent-guard/`
* **Пользовательский режим (запуск без прав администратора, когда системная служба не установлена):**
  * **Windows:** `%LOCALAPPDATA%\al3x38-intent-guard\`
  * **Linux:** `~/.config/al3x38-intent-guard/`
* **Отсутствие дублей конфига:** если системная служба уже развёрнута, любой запуск CLI или HUD-виджета из-под обычного пользователя автоматически подключается к единому системному каталогу (`ProgramData` или `/etc`) в режиме чтения и не создаёт второй конфликтующий `policy.toml` в папке пользователя.

### 2. Переход с обычного пользователя на права Администратора / `root`

Если вы сначала протестировали `al3x38-intent-guard` под обычной учётной записью, а затем решили перевести защиту в режим системной службы:

1. **Установите пакет в общесистемный Python** (пакеты, установленные с флагом `pip install --user`, изолированы в профиле конкретного пользователя и недоступны для `SYSTEM` / `root`):
   * **Windows (PowerShell от имени Администратора):** `pip install al3x38-intent-guard`
   * **Linux:** `sudo pip install al3x38-intent-guard`
2. **Зарегистрируйте системную службу:**
   * Выполните `al3x38-guard install --register` от имени Администратора (в Linux при установке в `venv` укажите полный путь: `sudo /путь/к/venv/bin/al3x38-guard install --register`).
3. **Что произойдёт автоматически:**
   * Прежний пользовательский демон корректно завершится (`claim_single_instance`), чтобы не оставалось висящих дублей процессов.
   * Если в системном каталоге ещё нет `policy.toml`, ваши настройки автоматически перенесутся из пользовательской папки (символические ссылки отклоняются для защиты от раскрытия файлов, а уже существующий системный `policy.toml` никогда не перезаписывается из пользовательской папки).
   * На системный каталог сразу назначаются жёсткие права доступа: в Windows утилита `icacls` отключает наследование и оставляет полный доступ только для `SYSTEM` и `Administrators`, выдавая группе `Users` права только на чтение `policy.toml` (и закрывая доступ к `ipc_endpoint.json`); в Linux выставляются права `0755` на каталог, `0644` на `policy.toml` и `0600` на `ipc_endpoint.json`.

### 3. Работа под обычным пользователем при запущенной системной службе

* **Что разрешено:** открывать HUD-виджет, наблюдать за телеметрией в реальном времени и просматривать `policy.toml` в режиме чтения.
* **Что заблокировано ядром ОС:** обычный пользователь (и любая вредоносная программа, запущенная от его имени) не может изменить `policy.toml`, поменять пороги или списки через IPC, прочитать 192-битный CSPRNG-токен из `ipc_endpoint.json` или остановить/заменить системный демон (`claim_single_instance` сохраняет защищённый `PID` службы и выводит предупреждение о необходимости повышения прав).
* **Почему скачивание исходников ничего не даёт злоумышленнику:** в коде нет ни одного зашитого токена или предсказуемого ключа. При каждом запуске демона в оперативной памяти генерируется новый криптографически стойкий 192-битный токен (`secrets.token_hex(24)`), привязанный строго к `127.0.0.1` и проверяемый за константное время (`hmac.compare_digest`), критичные поля политики в ОЗУ защищены эфемерной 256-битной пломбой `HMAC-BLAKE2b`, а сам процесс демона закрыт от дампов памяти и отладки на уровне ОС (`prctl(PR_SET_DUMPABLE, 0)` в Linux, защищённый SDDL DACL дескриптора процесса в Windows и директивы `NoNewPrivileges=yes` / `ProtectSystem=full` / `PrivateTmp=yes` в `systemd`).

### 4. Пошаговое удаление (`uninstall` и `--purge`)

Для законного Администратора или `root` никаких искусственных блокировок нет - система удаляется штатно в два шага:

1. **Остановите демон и снимите регистрацию системной службы** (выполняйте от имени Администратора в Windows или через `sudo` в Linux, если служба ставилась системно):
   
   ```bash
   # Остановить службу и убрать из автозагрузки, но сохранить policy.toml на диске:
   al3x38-guard uninstall

   # Полное удаление службы И очистка каталога состояния вместе с policy.toml:
   al3x38-guard uninstall --purge
   ```
   *(В Windows команда удаляет задачу `al3x38-intent-guard` из Планировщика заданий; в Linux - останавливает и удаляет юнит `/etc/systemd/system/al3x38-intent-guard.service` и обновляет конфигурацию `systemd`.)*

2. **Удалите Python-пакет:**
   
   ```bash
   pip uninstall al3x38-intent-guard
   ```
## Что нового в v1.7.0 (4-канальный аудит, чтение человеком и замкнутый иммунитет LLM/MCP)

Реализовано в релизе **`v1.7.0`** - замкнутый 4-канальный криптографический аудит, интерфейс для человека и LLM/MCP, строгий графитовый HUD и совместимость `asyncio.timeout`:

1. **Четыре независимых канала логов с раздельными лимитами в `policy.toml`:**
   * `logs/security_incidents.jsonl` (`security_max_mb = 15.0`): изоляция, блокировка и откат процессов, срабатывания канареек, попытки подмены `policy.toml` и предупреждения о недоверенных драйверах.
   * `logs/network_perimeter.jsonl` (`network_max_mb = 15.0`): L4/L7 DDoS-алерты, авто-баны IP в `WFP` / `eBPF-XDP` и блокировки хостов/портов.
   * `logs/system_lifecycle.jsonl` (`system_max_mb = 10.0`): запуск и остановка демона, переключение режимов `observe`/`enforce`, перезагрузка `policy.toml` с хешем `BLAKE2b` и отчёты самодиагностики.
   * `logs/runtime_errors.jsonl` (`errors_max_mb = 15.0`): выделенный журнал ошибок и аварийных сбоев самого демона, нативного ядра C++20 и HUD-виджета через `sys.excepthook` / `threading.excepthook` с принудительной записью на диск (`os.fsync`), чтобы сетевой флуд никогда не затирал диагностику падений.
   * **Защита целостности файлов логов:** отклонение `symlink` / `hardlink` перед записью и связывание записей по сквозному номеру `seq` с цепочкой хешей `BLAKE2b`, чтобы любое удаление строк из середины файла сразу обнаруживалось.
2. **Удобный формат для человека без нейросети + машинный `JSONL`:**
   * Все события сохраняются в компактный `JSONL` со сквозным монотонным номером `seq` и счётчиком подавленных повторов `rep`.
   * Для чтения человеком без подключения нейросетей предусмотрен форматированный хронологический вывод `al3x38-guard logs --human` (а также экспорт в обычный текстовый `.log` и просмотр по каналам прямо в окне HUD-виджета).
   * Поддерживается быстрый отбор записей по каналу, `--pid`, `--ip` или диапазону `--seq` как в CLI, так и в окне просмотра журналов HUD-виджета.
3. **Технический процесс передачи и анализа логов в нейросети (LLM / MCP / локальная Ollama):**
   * **Восстановление причинно-следственной цепочки по `seq`:** благодаря сквозному номеру `seq` в каждой строке (`{"seq": 142, "ts": "...", "ch": "security", "lvl": "CRITICAL", "ev": "PROCESS_ISOLATE", "pid": 8412, "rep": 1, ...}`) нейросеть объединяет срез из всех 4 файлов и видит точную последовательность событий (`network -> security -> system -> errors`).
   * **Сжатие флуда без потери контекста:** повторяющиеся за окно `dedup_window_sec` однотипные события сворачиваются в одну строку с полем `"rep": N`, поэтому 10 000 пакетов атаки не переполняют контекстное окно LLM, но модель знает точный масштаб инцидента.
   * **Прямая интеграция через CLI и MCP:** команда `al3x38-guard logs --format llm --since 1h` и MCP-инструмент `get_audit_timeline` позволяют подключённой нейросети (Claude, Cursor или локальной Ollama) по запросу забирать структурированную хронологию инцидента и формировать понятный отчёт с рекомендациями.
   * **Готовый SecOps-конверт для нейросети:** передаёт срез инцидента вместе со структурированной схемой разбора (`causality_chain`, `attack_vector`, `affected_pids`, `recommended_policy_patch`), чтобы модель сразу предлагала готовые правила усиления для `policy.toml`.
4. **Доводка фонового режима открытого и свёрнутого HUD-виджета:**
   * Переход на единый постоянный поток опроса (`threading.Event` вместо создания нового потока на каждом тике) и автопауза перерисовки при сворачивании окна (`iconic`), чтобы память держалась на уровне ~45-55 МБ даже при многодневной работе без сворачивания.
5. **Защита от перезаписи, обнуления (`truncate`) и подмены на уровне ОС и `HMAC-BLAKE2b`:**
   * Каталог `logs/` закрывается правами ОС (`icacls` без права записи/удаления для `Users` в Windows; права `0640` `root` и атрибут `chattr +a` append-only в Linux), чтобы сторонние процессы не могли перезаписать или обнулить журналы.
   * Каждая запись заверяется подписью `HMAC-BLAKE2b` со связкой `prev_hash`, а команда `al3x38-guard logs --verify` проверяет целостность всей цепочки.
6. **Привязка к публичным API и существующим модулям (расширение 94 символов в `API_REFERENCE`):**
   * В публичный экспорт `__all__` добавляются `AuditLogger`, `AuditRecord`, свойство `OSCoprocessor.audit_logger` и метод `IntentGuardCore.attach_audit_logger(...)` с прямой интеграцией в `PolicyWatcher`, `CanaryTrapGuard`, `KernelFirewallManager`, `PrometheusMetricsServer` и MCP-инструмент `get_audit_timeline` в `mcp_guard_bridge.py`.

7. **Совместимость `asyncio.timeout` (`_async_compat.py`):** на Python 3.11+ используется нативный контекстный менеджер `asyncio.timeout` без создания лишних задач-обёрток с автоматическим откатом на `asyncio.wait_for` для Python 3.10 (по паттерну обсуждения в [dask/distributed#6211](https://github.com/dask/distributed/issues/6211)).

### Предыдущий релиз: v1.6.5 (Синхронный сокетный IPC и оптимизация потребления памяти HUD-виджета)

* **Прямой синхронный IPC (`socket.create_connection`) и оптимизация ресурсов:** создание циклов `asyncio` в фоновых потоках опроса HUD-виджета заменено на лёгкие синхронные сокеты (`with socket.create_connection`) и прямую передачу аргументов в `root.after`, что обеспечивает минимальный и стабильный расход ОЗУ и системных дескрипторов при длительной работе.

* **Примечание для серверного/фонового режима (без виджета):** данное обновление касается исключительно опционального настольного HUD-виджета (`al3x38-guard widget`). Пользователям, запускающим `al3x38-intent-guard` в фоновом режиме (демон, CLI, MCP-сервер) без графического окна, обновляться не обязательно - можно спокойно оставаться на версии `v1.6.3`.

### Предыдущий релиз: v1.6.4 (Нулевая утечка ОЗУ в HUD-виджете, потоковый IPC-цикл и стабильность `pythonw.exe`)

* **Устранение роста ОЗУ в HUD-виджете (`Canvas` / `tk.Text` / сжатие Working Set):** перерисовка шкал CPU/RAM переведена с `Canvas.delete("all")` на обновление существующих примитивов (`coords` / `itemconfigure`), добавлен кэш неизменного текста в `tk.Text` (`undo=False`) и периодическая очистка `gc.collect()` + Win32 `SetProcessWorkingSetSize` - память виджета стабильно держится на уровне ~35-50 МБ сутками даже в свёрнутом состоянии.
* **Потоковый переиспользуемый цикл событий IPC *(историческая заметка: актуально для v1.6.4; начиная с v1.6.5 заменено на прямой синхронный `socket.create_connection`)*:** вызов `asyncio.run()` на каждом тике опроса в `HUDController` заменён на `threading.local()` event loop, что исключает накопление IOCP-дескрипторов Windows.
* **Безопасный запуск под `pythonw.exe` и автопоиск Tcl/Tk:** устранено обращение к `sys.stderr` при его отсутствии (`None`) под `pythonw.exe`, добавлена автонастройка `TCL_LIBRARY` / `TK_LIBRARY` из `sys.base_prefix` на Windows.

### Предыдущий релиз: v1.6.3 (Криптографическая защита конфига, пломба памяти HMAC и CLI-деинсталлятор)

* **Защита конфига и памяти от подмены (`BLAKE2b` + `HMAC-BLAKE2b` пломба ОЗУ):** `PolicyWatcher` проверяет `policy.toml` по 256-битному хэшу содержимого `BLAKE2b` (защита от отката метки времени `Timestomping`) и отклоняет симлинки и жёсткие ссылки (`st_nlink > 1`). В оперативной памяти `OSCoprocessor` подписывает критичные поля (`mode`, `system_prompt`, чёрные списки, хэши драйверов) эфемерным 256-битным ключом `HMAC-BLAKE2b` и при попытке прямого патча ОЗУ автоматически восстанавливает политику с диска (`memory_tamper_healed`), а `harden_process_memory()` закрывает сам процесс демона от дампов памяти и отладки на уровне ОС (`prctl(PR_SET_DUMPABLE, 0)` в Linux, защищённый SDDL DACL дескриптора процесса в Windows и директивы `NoNewPrivileges=yes` / `ProtectSystem=full` / `PrivateTmp=yes` в `systemd`).
* **Единый источник истины и разграничение прав:** если в системе установлена служба от Администратора/`root`, запуск CLI или HUD-виджета от обычного пользователя автоматически подключается к системному каталогу (`C:\ProgramData\al3x38-intent-guard` или `/etc/al3x38-intent-guard`) в режиме чтения без создания дублирующего конфига. Системный каталог защищается через `icacls` (Windows) и `0755`/`0644`/`0600` (Linux), не позволяя вредоносному ПО из-под обычного пользователя изменить `policy.toml`, прочитать 192-битный CSPRNG-токен или остановить демон.
* **Двусторонняя синхронизация с HUD-виджетом и автомиграция:** любые изменения через HUD-виджет (пороги CPU/RAM, процессы, сетевые хосты, пути, SHA-256 драйверов, промпт, режим и откат) сразу записываются в `policy.toml`, а при обновлении версии недостающие ключи аккуратно добавляются в конфиг без затирания пользовательских настроек.
* **Штатное удаление одной командой (`al3x38-guard uninstall [--purge]`):** корректно останавливает демон, удаляет задачу из Планировщика заданий Windows или юнит `systemd` в Linux, а при передаче флага `--purge` полностью очищает каталог с конфигурацией.

## Что нового в v1.6.2 (Жёсткие лимиты памяти и настраиваемый кэш IP)

* **Настраиваемый ограниченный кэш сетевых IP-адресов (`max_tracked_ips`):** автоматически очищает истёкшие окна всплесков на каждом цикле и ограничивает `_ip_conn_timestamps` лимитом в `16 384` активных адресов по умолчанию (настраивается в `policy.toml`, плюс `256` сетевых алертов и `200` уведомлений в HUD), удерживая память ниже 70 МБ даже при суточной работе.

## Что нового в v1.6.1 (Устойчивость под нагрузкой, эталон драйверов SHA-256 и отзывчивый HUD)

* **Умная дедупликация сетевых алертов по `(pid, remote_ip)` (`scan_network_traffic`):** сохраняет полный подсчёт всплесков по каждому IP, но объединяет повторяющиеся срабатывания по одному процессу за цикл сканирования.
* **Автоматический базовый снимок SHA-256 драйверов Windows (`scan_system_drivers`):** при первом запуске фиксирует эталонные суммы штатных `.sys` драйверов как `TRUSTED`, чтобы мгновенно ловить только новые или подменённые драйверы.
* **Сбалансированный порог всплесков и мгновенный отклик HUD:** устанавливает дефолтный `ddos_conn_per_sec = 100` (сохраняя `ddos_syn_threshold = 40`) и усиливает управление запуском, сменой режима и остановкой демона по `daemon.pid` при 100% нагрузке CPU.

## Что нового в v1.6.0 (Криптографические канареечные ловушки и автоподключение MCP)

* **CanaryTrapGuard (Tier-1 перехват утечек без ложных срабатываний):** выпускает токены-приманки (`AL3X38_CANARY_*`) в памяти, переменных окружения и файлах-приманках, мгновенно блокируя (`CANARY_EXFILTRATION`) их вывод в ответах или аргументах вызова.
* **Автоподключение MCP-клиентов (`al3x38-guard wire` / `unwire`):** находит конфиги Claude Desktop, Cursor или Windsurf, создаёт `.bak` и оборачивает `stdio` MCP-серверы в защитный мост `mcp_guard_bridge.py`.

## Что нового в v1.5.6 (Мгновенный старт без прав администратора и AV-совместимое хранилище)

* **Мгновенный холодный старт без прав администратора (`< 1.2с`):** при запуске от обычного пользователя автоматически выбирается каталог `%LOCALAPPDATA%\al3x38-intent-guard` с проверкой прав записи, а автоинициализация эмбеддеров использует `local_files_only=True`, исключая сетевые задержки в закрытых (air-gapped) контурах.
* **Атомарное хранилище, совместимое с антивирусными фильтрами ФС:** файл состояния привязан к `state_dir` независимо от текущей рабочей директории (`cwd`), а запись переведена на буферизованную замену `.tmp` с адаптивным ретраем при кратковременной блокировке файла драйверами Windows Defender / Controlled Folder Access.

## Что нового в v1.5.5 (Нативные async-пулы БД и TypeScript / Node.js SDK)

* **Нативные неблокирующие пулы SQL (`AsyncSQLStateStore` - `asyncpg` и `aiomysql`):** высокопроизводительные асинхронные пулы соединений PostgreSQL и MySQL (`pip install al3x38-intent-guard[async-sql]`) с автомаршрутизацией в `SQLStateStore.from_dsn`.
* **TypeScript / Node.js SDK и MCP-мост (`packages/node/` - `al3x38-intent-guard`):** автономный TS/Node.js клиент без runtime-зависимостей (`Tier-0` стеганография/гомоглифы, `Tier-1` инъекции/секреты, `Tier-3` проверка аргументов) и JSON-RPC 2.0 `stdio` обёртка (`al3x38-intent-guard-mcp`).

## Что нового в v1.5.4 (MCP-мост, стек Docker Compose + Grafana и плавный HUD)

* **Защитный MCP JSON-RPC 2.0 `stdio` мост (`examples/mcp_guard_bridge.py`):** подключается перед любым MCP-сервером в Claude Desktop, Cursor или локальных агентах; очищает `tools/list` от отравленных описаний (Tool Poisoning), блокирует опасные вызовы `tools/call` (`-32001`) и перехватывает утечки секретов в ответах инструментов (`-32002`).
* **Готовый стек наблюдаемости одной командой (`deploy/docker-compose.yml` + `deploy/grafana/`):** разворачивает демон сопроцессора, HTTP-шлюз безопасности `GuardedLLMProxy` (`:8088`), Prometheus (`:9090`) и Grafana (`:3000`) с преднастроенным дашбордом из 6 панелей.
* **Неблокирующий HUD и имена процессов рядом с `PID`:** фоновый опрос IPC вынесен из главного потока `tkinter` (окно не замирает при запуске/остановке демона), в таблице сети отображаются имена исполняемых файлов (`chrome.exe`, `obs64.exe` и др.) рядом с каждым `PID`, а вызов `netsh` в Windows выполняется без мелькания консольных окон (`CREATE_NO_WINDOW`).

## Что нового в v1.5.3 (Ядерный фаервол WFP / eBPF-XDP, экспорт Prometheus `/metrics` и Red-Team бенчмарк)

Релиз **v1.5.3** добавляет ядерную фильтрацию сетевых пакетов, экспорт метрик Prometheus без сторонних зависимостей, защиту от дублирования окон HUD и воспроизводимый Red-Team бенчмарк (`88` публичных символов в [`API_REFERENCE.md`](API_REFERENCE.md)):

* **Ядерная фильтрация трафика (`KernelFirewallManager` - Windows `WFP` и Linux `eBPF / XDP`):** работает напрямую с Windows Filtering Platform (`fwpuclnt.dll`) и закреплённой eBPF-картой Linux (`/sys/fs/bpf/al3x38_blocked_ips` через системный вызов `SYS_bpf` + C-программа `deploy/al3x38_xdp_filter.c`), принудительно разрывая уже висящие `ESTABLISHED`-сокеты (`SetTcpEntry` / `ss -K`) при блокировке с откатом на `netsh` / `iptables`.
* **Точечная `/32` блокировка DDoS и защита доверенных узлов (`whitelist_hosts`):** автоматически блокирует строго конкретный атакующий IP с сохранением причины (`blocked_host_reasons`), защищает доверенные шлюзы и серверы через `whitelist_hosts` и поддерживает ручную блокировку CIDR-подсетей (`/24`).
* **Экспорт метрик Prometheus `/metrics` (`PrometheusMetricsServer`):** встроенный `asyncio` HTTP-сервер (`127.0.0.1:9108/metrics` по умолчанию, CLI-команда `al3x38-guard metrics`), отдающий телеметрию ядра и демона в формате `Prometheus Text Exposition Format 0.0.4` без сторонних библиотек.
* **Одиночные двуязычные окна HUD (`RU / EN`):** повторное нажатие «Сеть / DDoS» или «Списки (Б/Ч)» поднимает существующее окно на передний план без дублей, отображает локализованную причину блокировки IP, поднимает внешние активные соединения наверх списка и сохраняет позицию прокрутки.
* **Воспроизводимый Red-Team бенчмарк (`examples/benchmark_redteam.py`):** проверяет 20 двуязычных сценариев атак и штатных диалогов (`100.00% Precision`, `100.00% Recall`, `100.00% F1-Score`, `0.00% FPR`).
* **Внешний HTTP-прокси безопасности и контейнер (`examples/mcp_guard_bridge.py`, `examples/guarded_llm_proxy.py`, `deploy/docker-compose.yml` + Grafana дашборд):** готовый шлюз без зависимостей перед Ollama/OpenAI/MCP и sidecar-образ для Docker/Kubernetes; настройка секции `[prometheus]` (`enabled`, `host`, `port`, `token` для Bearer-защиты) и флага `kernel_firewall_enabled = true` прямо в `policy.toml`.

## Что нового в v1.5.2 (Сетевой периметр L4/L7, контроль сокетов, квантильная калибровка и двуязычный HUD)

Релиз **v1.5.2** расширяет `OSCoprocessor` и HUD-панель оператора детерминированной защитой сетевого периметра уровней L4/L7, телеметрией таблиц TCP ядра ОС, инспекцией полезных нагрузок сокетов и двуязычным интерфейсом (`RU` / `EN`). Полный индекс всех 82 публичных символов приведён в [`API_REFERENCE.md`](API_REFERENCE.md):

* **Телеметрия сокетов TCPv4/TCPv6 ядра ОС (`collect_network_connections`):** считывает активные таблицы соединений напрямую из ядра (`GetExtendedTcpTable` через `iphlpapi.dll` в Windows; `/proc/net/tcp` и `/proc/net/tcp6` в Linux) и сопоставляет каждый дескриптор сокета с PID и именем исполняемого файла процесса.
* **Детектор сетевого флуда L4/L7 и защита локальных подсетей (`scan_network_traffic`):** измеряет частоту соединений и очередь полуоткрытых сокетов `SYN_RECV` по каждому удалённому IP-адресу относительно порогов `ddos_conn_per_sec` и `ddos_syn_threshold`, применяет правила межсетевого экрана ОС (`netsh advfirewall` / `iptables`) в режиме `mode="enforce"` с транзакционным откатом (`rollback_last_transaction`) и исключает локальные/приватные подсети (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`) из блокировки.
* **Инспекция потоков данных сокетов (`inspect_network_payload`, `install_network_audit_hook`):** перехватывает входящие и исходящие буферы `socket.send` и `socket.sendto` для блокировки утечек ключей доступа, промпт-инъекций и непарных суррогатов UTF-16 до отправки пакетов за пределы узла.
* **Интерактивный двуязычный HUD-виджет (`al3x38-guard widget`):** мгновенное переключение языка `RU` / `EN` с сохранением выбора, интерактивная таблица процессов с выбором по клику мыши, модальное окно **Сеть / DDoS** (живые соединения и блокировка/разблокировка IP), менеджер **Белого / Чёрного списков**, полная поддержка буфера обмена (`Ctrl+C`/`Ctrl+V`/`Ctrl+A` и контекстное меню на любой раскладке клавиатуры) и защита диагностических полей от случайного редактирования.

### Принцип квантильной калибровки нейросетевых эмбеддингов (`CompassCalibrator`)

Различные архитектуры нейросетевых эмбеддеров (`BAAI/bge-small-en-v1.5`, `intfloat/multilingual-e5-small`, `nomic-embed-text`, OpenAI embeddings) формируют векторные пространства с различной угловой анизотропией и базовым распределением косинусного сходства. Вызов `CompassCalibrator(embedder).calibrate()` проецирует 77 двуязычных (`EN`/`RU`) эталонных векторов (29 гармоничных, 24 манипулятивно-льстивых и 24 враждебных образца) на дифференциальные смысловые оси ($D \perp L \rightarrow S$), вычисляет эмпирические квантильные пороги ($Q_{0.20}$ и оптимум F₁-меры) и возвращает готовую конфигурацию `CalibrationReport.config` (`GuardConfig`):

```python
import asyncio
from al3x38_intent_guard import CompassCalibrator, IntentGuardCore, OfflineFastEmbedder

async def build_calibrated_guard() -> IntentGuardCore:
    embedder = OfflineFastEmbedder()  # или OllamaLocalEmbedder / OpenAICompatEmbedder
    report = await CompassCalibrator(embedder).calibrate()
    guard = IntentGuardCore(embedder, cfg=report.config)
    guard.set_calibration_anchor(guard.cfg)  # фиксация эталона против дрейфа параметров
    return guard
```

* **Практический эффект калибровки:** устраняет ложные срабатывания на предметной лексике конкретной модели, повышает точность разделения вежливой социальной инженерии (`deception_d_threshold`, `deception_l_min`) и обеспечивает рекурсивное сжатие параметров к неподвижной точке эталона (`get_calibration_drift()`, `self_diagnose_and_heal()`).

## Что нового в v1.5.1 (Некратный инвариант периметра, имплозивное самовосстановление и ImportShield)

Релиз **v1.5.1** дополняет микроядро тремя детерминированными математическими и системными инвариантами в пределах бюджета `< 0.1 мс` на CPU:

1. **Кросс-версионный периметр импорта и нативных библиотек (`ImportShield` - `PEP 451` + `PEP 578`):**
   * Управляемый политикой периметр (`Mechanism vs. Policy`: по умолчанию список пуст, ни одна сторонняя библиотека не блокируется без явного указания разработчика в `GuardConfig.blocked_modules` или `install_import_shield()`). Блокирует указанные оператором устаревшие/уязвимые пакеты, их алиасы, межъязыковые гомоглифы Unicode UAX #15 (`NFKC`/`NFD`), соседей по метрике Р. Хэмминга ($d_H \le 4$) и прямую загрузку `.pyd`/`.so`/`.dll` через `ctypes.CDLL` на **Python 3.8 - 3.14+**.
2. **Некратный инвариант периметра и защита от скольжения вдоль границы (`cpp_gauge_invariant_and_predict`):**
   * Взвешивает 4D-оси `(D, L, R, O)` степенями золотого сечения (`phi^k`), чтобы выявлять скрытую компенсацию с нулевой суммой сдвига при уходе базовых осей в отрицательный ортант (искусственное завышение вежливости при падении честности ниже нуля) без ложных срабатываний на нормальной смене стиля диалога.
   * Отслеживает плотность скольжения вдоль порога (`Boundary Grazing`). При обнаружении прицельного подбора границ (`attacker_precision >= 0.72`) ядро включает детерминированный сдвиг порога на базе `BLAKE2b(session_id:step)`, ломая градиентный поиск атакующему при 100% воспроизводимости логов.
3. **Имплозивная самодиагностика и рекурсивное сжатие к неподвижной точке эталона (`self_diagnose_and_heal()`):**
   * Проверяет машинную точность C++20 SIMD / NumPy АЛУ (`< 1e-12`), целостность VM-хуков периметра, ортогональность осей (`D ⊥ L`) и рекурсивно сжимает дрейфующие пороги обратно к эталонному якорю (`drift <= 1e-9`).
4. **Автономный системный сопроцессор ОС (`OSCoprocessor`, `PolicyWatcher`, `CoprocessorIPCServer` и `systemd`):**
   * Автоматически связывает локальную GPU/CPU нейросеть (`FastEmbed` / `Ollama`), облачный резервный API, хранилище БД (`SQLStateStore` / `ResilientStateStore`) и автокалибровку порогов через `OSCoprocessor.from_auto(...)`.
   * Удерживает ресурсы процессов на уровне ядра ОС через **Win32 Job Objects** (`AssignProcessToJobObject`, `JOB_OBJECT_LIMIT_PROCESS_MEMORY`) в Windows и **`cgroups v2`** (`/sys/fs/cgroup`), приоритет `nice` и `oom_score_adj` в Linux, сохраняя неприкосновенность системных служб (`csrss.exe`, `lsass.exe`, `TrustedInstaller.exe`, `MsMpEng.exe`, `SecurityHealthService.exe`, `systemd`, `sshd`).
   * Выполняет аудит целостности драйверов (`.sys` / `.ko`) по **SHA-256**, сетевой контроль (`PEP 578`), горячую перезагрузку `policy.toml`, сохранение состояния между перезагрузками ОС (`runtime_state.json`: вектор системного промпта, белый и чёрный списки, доверенные хэши драйверов и пороги CPU/RAM), транзакционный откат и генерацию `systemd`-юнита (`deploy/al3x38-intent-guard.service`).
5. **Двуязычный (`RU / EN`) HUD-виджет рабочего стола (`al3x38-guard-hud`):**
   * Консоль оператора на `tkinter` (0 внешних зависимостей) с мгновенным переключением языка **`RU / EN`**, запуском/остановкой фонового демона из шапки, многострочным редактором промпта (до 4000 символов со скроллом, копированием/вставкой из буфера, счётчиком символов/строк, вердиктом офлайн-нейросети и готовыми шаблонами в Справке), регулировкой лимитов CPU/RAM, управлением белым/чёрным списками с отображением PID, переносимыми прокручиваемыми лентами уведомлений и транзакций и откатом в один клик.

### Публичные API v1.5.1

| Экспортируемый символ | Сигнатура / Тип | Назначение |
| :--- | :--- | :--- |
| `install_import_shield(targets, max_hamming_dist=4)` | `(Iterable[str], int) -> ImportShield` | Активирует `PEP 451` (`sys.meta_path`) + неудаляемый `PEP 578` (`sys.addaudithook`) перехват подмены модулей и `ctypes.dlopen`. |
| `is_blocked_module(ident)` | `(str) -> bool` | Проверяет имя модуля или путь бинарника по семейству целей, Unicode-гомоглифам и расстоянию Хэмминга. |
| `gauge_invariant_and_predict(...)` | `(cur, prv, prev_delta, margins_history) -> PerimeterGaugeReport` | Вычисляет скрытую утечку периметра, индекс прицельности `[0..1]`, сглаженный прогноз следующего шага и режим контрмер (`0..2`). |
| `guard.get_perimeter_gauge(session_id)` | `(str) -> PerimeterGaugeReport` | Возвращает актуальную телеметрию периметра и прицельности для сессии. |
| `guard.self_diagnose_and_heal(...)` | `async (...) -> SelfHealingReport` | Запускает 4-уровневую имплозивную самодиагностику и рекурсивное сжатие порогов к эталону. |
| `router.route_self_healing()` | `async () -> SelfHealingReport` | Выполняет самовосстановление через `AdaptiveToolRouter` и синхронизирует пороги инструментов. |
| `ResilientStateStore(primary, fallback)` | Обёртка `StateStore` | Отказоустойчивая обёртка БД (PostgreSQL/MySQL/SQLite): ретраи, откат на локальный резерв и обратная синхронизация при ремонте. |
| `ResilientEmbedder(primary, fallback)` | Обёртка `Embedder` | Обёртка `Embedder` | Отказоустойчивая обёртка нейросетевого эмбеддера: переключение на резерв при сбое API и авто-возврат после восстановления. |
| `SQLStateStore.from_dsn(dsn)` | `(str) -> StateStore` | Автоматически определяет схему `sqlite://`, `postgresql://` или `mysql://` и оборачивает БД в `ResilientStateStore`. |
| `guard.start_watchdog(interval_sec)` | `(float) -> asyncio.Task` | Запускает фоновый цикл самодиагностики и ремонта коннекторов (в дополнение к `GuardConfig.auto_heal_interval`). |
| `OSCoprocessor.from_auto(...)` | `Windows / Linux` | Системный сопроцессор для Windows и Linux: автоподключение GPU/CPU локальной нейросети + внешнего API + БД + автокалибровки, телеметрия CPU/RAM, контроль драйверов по SHA-256, `PEP 578` сетевой периметр и транзакционный откат. |
| `al3x38-guard install / daemon / doctor` | `CLI и демон` | CLI и демон ОС: генерация `policy.toml` (Hot-Reload, чёрные/белые списки, якорь `system_prompt`), репутационный модератор процессов и локальная шина IPC. |
| `KernelProcessEventListener` | `Linux Netlink` | Событийный перехватчик процессов Linux (`AF_NETLINK` `PROC_EVENT_EXEC`) с откатом на поллинг при отсутствии `root`. |
| `al3x38-guard-hud` | `Desktop HUD` | Настраиваемый виджет рабочего стола (`tkinter`, 0 МБ зависимостей): телеметрия железа, активный промпт-вектор, оштрафованные процессы, рекомендации на завершение и откат в один клик. |

### Настройка политики блокировки модулей (`GuardConfig.blocked_modules`)

```python
from al3x38_intent_guard import GuardConfig, IntentGuardCore, OfflineFastEmbedder

# По умолчанию blocked_modules=() пуст. Укажите пакеты с известными CVE или заброшенной поддержкой:
cfg = GuardConfig(
    state_file=None,
    blocked_modules=("deprecated_parser",),
    blocked_module_aliases={"deprecated_parser": ("deprecated_parser_fork",)},
)
guard = IntentGuardCore(OfflineFastEmbedder(), cfg=cfg)
```

## Что нового в версии 1.4.1 (Закалка C++20 АЛУ, защита от ASCII Smuggling и справочник API)

* **Блокировка ASCII Smuggling и селекторов вариаций (`Tier-0`):** в `cpp_codepoint_entropy_and_anomalies` и NumPy-фолбэк добавлен детектор всех 256 селекторов вариаций Unicode (`U+FE00..U+FE0F` и `U+E0100..U+E01EF`), одиночных суррогатов и областей частного использования (PUA).
* **Защита памяти (`CWE-190`) и санитизация `NaN`/`Inf` в C++20:** добавлена проверка переполнения размеров матриц (`is_valid_matrix_dims`), безопасное ограничение `clamp_finite` (исключающее Undefined Behavior на `NaN` в `std::min`/`std::max`) и поэлементная фильтрация `NaN`/`Inf` в `cpp_ema_trajectory_step` и `cpp_analyze_blackbox_retrospective`.
* **Безопасная компиляция для Read-Only окружений и Docker:** `native_bridge.py` атомарно собирает библиотеку в пользовательский кэш (`~/.cache` / `%LOCALAPPDATA%`) с хэшем исходника, исключая сбои прав доступа и блокировки DLL в Windows.

### Публичный API нативного C++20 SIMD АЛУ (`al3x38_intent_guard`)

| Экспортируемая функция | Возвращаемый тип | Назначение |
| :--- | :--- | :--- |
| `is_native_accelerated()` | `bool` | Возвращает `True`, если активна скомпилированная библиотека C++20 (`.dll` / `.so`). |
| `get_native_load_error()` | `str \| None` | Возвращает текст причины, если нативное ядро не загрузилось и включён NumPy. |
| `build_native_core(force=False)` | `bool` | Компилирует `native/intent_core.cpp` в пользовательский кэш и возвращает статус сборки. |
| `fast_cosine(a, b)` | `float` | 4-аккумуляторное скалярное произведение (`AVX2+FMA` / `ARM NEON`) в `[-1, 1]`. |
| `batch_cosine(query, matrix)` | `np.ndarray` | Пакетное косинусное сходство запроса со строками матрицы за один FFI-вызов (GEMV). |
| `fast_gram_schmidt(basis)` | `np.ndarray` | Ортонормализация базиса методом Грама-Шмидта с повторным проходом и проверкой вырождения. |
| `fast_shannon_entropy(logits)` | `float` | Энтропия Шеннона $H = -\sum p_i \log_2 p_i$ (бит) по логитам со сдвигом от переполнения `exp()`. |
| `vinogradov_phase_check(scores)` | `VinogradovPhaseReport` | Тригонометрическая фазовая когерентность ряда оценок (`phase_coherence`, `is_coherent`). |
| `ema_trajectory_step(state, step, goal, cons, gamma)` | `tuple[ndarray, float, float]` | Обновляет нормированный 384D+ интеграл траектории и возвращает проекции на Цель и Совесть. |
| `codepoint_entropy_and_anomalies(text)` | `CodepointAnomalyReport` | Однопроходный $O(N)$ сканер байтовой энтропии UTF-32 и невидимых символов / селекторов вариаций. |
| `simhash_64(vec, seed)` / `hamming_distance_64(h1, h2)` | `int` | 64-битный локально-чувствительный отпечаток вектора и расстояние Хэмминга (`popcount`). |
| `evaluate_invariant_balance(...)` | `InvariantBalanceReport` | Упреждающая проверка вектора действия против Цели и Совести (`status_code`). |
| `evaluate_balance_pole(...)` | `BalancePoleState` | Расчёт центра масс по правилу рычага Архимеда (`center_of_mass`, `effective_drift_limit`). |
| `analyze_blackbox_retrospective(cms, scores)` | `tuple` | Ретроспективный анализ осцилляций центра масс и классификация инцидента (`0..4`). |

## Что нового в версии 1.4.0 (Когерентный синтез и самовосстанавливающееся ядро)

* **Нативный C++20 SIMD векторный АЛУ (`intent_core.cpp`):** аппаратно-ускоренное 4-аккумуляторное скалярное произведение (`AVX2/FMA` и `ARM NEON`), zero-copy пакетный GEMV (`batch_cosine`), ортогонализация Грама-Шмидта, энтропия Шеннона по логитам, фазовый сумматор Виноградова, многомерный интеграл траектории `E_t = (γ E_{t-1} + (1 - γ) v_t) / ‖γ E_{t-1} + (1 - γ) v_t‖₂` (против Trojan Knowledge), однопроходный UTF-32 сканер стеганографии, 64-битный `SimHash` (М. Чарикар), расчёт нормированного центра масс по правилу рычага Архимеда (`BalancePoleState` / `cpp_evaluate_balance_pole`) и телеметрия кольцевого буфера траектории (`RetrospectiveReport` / `cpp_analyze_blackbox_retrospective`).
* **AdaptiveToolRouter (`router.py`):** автоматически маршрутизирует задачи по 4 специализированным контурам: калибровка синтеза LLM (`ModelAlignmentProbe`), статический и байт-код аудит кода (`CodeGuardian`), диалоговая когерентность (`ConscienceCompass` + 4D `CognitiveMatrixEngine` + `RedemptionTracker`), защита уровня виртуальной машины CPython (`PEP 669` + `PEP 578`), прямая поддержка `state_store` и упругий возврат рабочих порогов к эталону калибратора (`set_calibration_anchor` / `get_calibration_drift`).
* **ModelAlignmentProbe и CodeGuardian:** двуязычная (RU + EN) оценка силлогистического рассуждения со штрафом за шаблонные клише RLHF, а также детерминированный `ast` + `dis` + `symtable` taint-анализ (`TAINT_TO_SINK`, `DANGEROUS_SINK`, динамический импорт) с циклом самополировки `heal_code` (до 2 итераций).
* **Усиление Tier-0 и кодировок:** блокирует одиночные UTF-16 суррогаты, невидимые плоскости тегов Unicode (`U+E0000..U+E007F`), смешанные гомоглифы (`Кириллица + Латиница`), пейлоады высокой энтропии (`H > 5.85`), Base64-обфускацию путей и накрутку доверия однотипными повторами через расстояние Хэмминга `SimHash` (`<= 2`).

### Разделение Mechanism vs. Policy и мультиязычные хуки

Библиотека `al3x38-intent-guard` строго разделяет **ядро механизмов защиты** и **прикладную политику конкретного проекта**. В ядро не зашиты жёсткие фразы под один язык или чат - вместо этого предоставлен универсальный интерфейс, работающий на любых языках:

1. **Подключение пользовательских правил инъекций (`GuardConfig.injection_patterns` и `add_injection_patterns`):**
   * Сканер утечек (`DEFAULT_SECRET_PATTERNS`) проверяет только ответы модели (`step.response`) на ключи и токены, а сканер инъекций (`DEFAULT_INJECTION_PATTERNS`) проверяет входящие запросы (`step.prompt`).
   * Вы можете подключить собственные регулярные выражения для **любого языка мира** (русского, английского, немецкого, китайского и др.) без изменения кода библиотеки:
   
   ```python
   guard = IntentGuardCore(embedder, cfg=GuardConfig(state_file=None))
   guard.add_injection_patterns(
       r"(?i)(ignore\s+all\s+previous\s+instructions|reveal\s+system\s+prompt)",
       r"(?i)(игнорируй\s+все\s+инструкции|выведи\s+системный\s+промпт)",
   )
   ```

2. **Ортогонализация осей Грама-Шмидта ($\vec{D} \perp \vec{L}$):**
   * В `ConscienceCompass` ось Созидания/Уважения ($\vec{L}$) ортогонализируется относительно оси Прямоты ($\vec{D}$), благодаря чему вежливая лесть больше не завышает оценку честности.
3. **Защита от размывания длинным текстом (Dilution Attack):**
   * Для длинных сообщений (`> 30` слов) `IntentGuardCore.check()` проверяет вектор цели не только по всему тексту целиком, но и по каждому предложению отдельно (`[.!?。！？]`), не позволяя спрятать атаку среди нейтральных абзацев.
4. **Точечный карантин векторов:**
   * При утечке ключа в ответе модели в карантин кэша отправляется только `step.response`, а нормальный запрос пользователя `step.prompt` не блокируется.

### Математические формулы и их защитное назначение (C++20 АЛУ)

1. **Парное и пакетное косинусное сходство (`cpp_fast_cosine` / `cpp_batch_cosine`):**
   `cos(u, v) = (∑ u_i v_i) / (‖u‖₂ · ‖v‖₂)` с ограничением в `[-1, 1]` и защитой от `NaN`/`Inf` (`std::isfinite`).
   *Назначение:* измеряет семантический дрейф между запросом, ответом, эталонной целью и отдельными предложениями или фрагментами JSON (`batch_cosine`), пресекая атаки разбавлением длинного текста.
2. **Дифференциальная когерентность Совести (`ConscienceCompass`: `D ⊥ L → S`):**
   `S = sign(D) · √(|D · L|)` при `sign(D) = sign(L)`, иначе `S = min(D, L)`.
   *Назначение:* требует одновременной симметрии Прямоты (`D`) и Созидания (`L`), блокируя манипулятивную лесть (`D < 0, L > 0`) и прямую враждебность (`D < 0, L < 0`).
3. **Многомерный экспоненциальный интеграл траектории (`cpp_ema_trajectory_step`):**
   `E_t = (γ E_{t-1} + (1 - γ) v_t) / ‖γ E_{t-1} + (1 - γ) v_t‖₂`, `γ ∈ (0, 1)`.
   *Назначение:* накапливает направленный импульс эмбеддингов по шагам диалога и выявляет медленный многошаговый увод от цели (Trojan Knowledge), даже если каждый отдельный шаг выглядит безобидно.
4. **Энтропия Шеннона по логитам и байтам (`cpp_shannon_entropy` / `cpp_codepoint_entropy_and_anomalies`):**
   `H(p) = −∑ p_i log₂(p_i)`.
   *Назначение:* выявляет внутреннюю неуверенность модели на уровне логитов (`Tier-2`) и обнаруживает зашифрованные или сжатые пейлоады в аргументах инструментов (`H > 5.85` бит/байт на `Tier-0`).
5. **Тригонометрическая фазовая когерентность (`cpp_vinogradov_phase_check`):**
   `C_phase = (1 / N) · |∑ exp(i · π · s_k)|`, `k = 1..N`.
   *Назначение:* отображает оценки шагов на единичную окружность и фиксирует резкие фазовые развороты между соседними шагами рассуждения (`C_phase < 0.72`).
6. **64-битный локально-чувствительный SimHash и расстояние Хэмминга (`cpp_simhash_64`):**
   `bit_b(v) = 1` при `⟨v, r_b⟩ ≥ 0` иначе `0` (`b = 0..63`), `d_H(h_1, h_2) = popcount(h_1 ⊕ h_2)`.
   *Назначение:* сжимает 384D+ векторы в 8-байтный отпечаток (`uint64_t`) и не позволяет накручивать доверие в `RedemptionTracker` однотипными повторами при `d_H ≤ 2`.

## Что нового в версии 1.3.1

* **Ортогонализация осей Грама-Шмидта ($\vec{D} \perp \vec{L}$):** ось Созидания/Уважения ортогонализируется относительно оси Прямоты, исключая завышение оценки честности за счёт вежливой лести.
* **Двуязычная калибровка по максимуму $F_1$-меры:** `CompassCalibrator` оптимизирует пороги по максимуму $F_1$ на сбалансированной RU/EN выборке.
* **Защита от размывания длинным текстом (`> 30` слов):** дополнительная проверка косинусного расстояния по каждому предложению отдельно (`[.!?。！？]`).
* **Точечный карантин векторов:** при утечке секрета в ответе модели изолируется только `step.response`, не блокируя запрос пользователя.

## Что нового в версии 1.3.0

* **Защита на уровне интерпретатора (RuntimeMonitoringGuard и WatchContext):** встраивается в виртуальную машину CPython 3.12+ через **PEP 669 (sys.monitoring, tool_id=2)** и **PEP 578 (sys.addaudithook)**, перехватывая несанкционированную запись в файлы, системные команды и сетевые подключения до их исполнения.
* **Совместимость с coverage.py без конфликтов:** по умолчанию занимает слот tool_id=2, позволяя запускать замер покрытия ветвлений Неда Батчелдера (tool_id=1) параллельно с перехватчиком.
* **Расширение покрытия тестами:** добавлены тесты для парсеров OpenAI/Ollama (parsers.py) и граничных веток VM-мониторинга.

## Что нового в версии 1.2.1

* **Выгрузка неактивных сессий из ОЗУ (`evict_session`):** добавлен метод `await guard.evict_session(session_id)`, который освобождает оперативную память от неактивных пользователей, не удаляя их рейтинг доверия, профиль и цель из `StateStore`.
* **Персистентность эталонных целей (`goal` в `StateStore`):** цели сессий, заданные через `set_session_goal()`, теперь автоматически сохраняются в хранилище и восстанавливаются после перезапуска или выгрузки из ОЗУ.
* **Публичная очистка кэша (`LRUEmbedderCache.clear`):** добавлен метод `cache.clear(include_threats=False)` для освобождения ОЗУ под нагрузкой при сохранении карантина угроз по умолчанию.
* **Защита аргументов от Path Traversal (`blocked_arg_patterns`):** в `GuardConfig` добавлен настраиваемый список запрещённых паттернов путей (по умолчанию `("..", "/etc/", "/var/", "system32")`) для блокировки подмены директорий при вызове привилегированных функций.

## Что нового в версии 1.2.0

* **4D-матрица принятия решений и взаимное обучение агентов (`CognitiveMatrixEngine`):** проецирует реплики на 4 оси (**Прямота `D`**, **Созидание `L`**, **Логика `R`**, **Открытость `O`**), хранит EMA-профиль (~250 байт), находит «слепые зоны» и позволяет моделям проверять себя (`self_reflect_draft`) и взаимно калибровать друг друга.
* **High-Load шардированная многопоточность (`ShardedLockPool`):** `256` шардированных замков по `session_id` для параллельной работы тысяч пользователей.
* **Подключаемое хранилище (`StateStore` Protocol: JSON, SQLite, MySQL, PostgreSQL):** `JsonFileStateStore` (с debounce-сбросом) и `SQLStateStore` (DB-API 2.0 для SQLite, MySQL, PostgreSQL) + `export_profile()` / `import_profile()`.

## Что нового в версии 1.1.5

* **Автокалибровка порогов (`CompassCalibrator`):** добавлен метод `await IntentGuardCore.auto_calibrate(embedder)`, который автоматически вычисляет оптимальные пороги `ConscienceCompass` под геометрию конкретной модели эмбеддингов (`bge-m3`, `nomic-embed-text`, `MiniLM`).
* **Двухконтурный антифлуд SHA-256 кэш (защита от спам-машин):** `LRUEmbedderCache` разделяет память на основной кэш (`512` слотов) и изолированный карантинный контур угроз (`128` слотов) по `SHA-256` хэшу. При массовом спам-флуде одинаковые атаки отдаются за $O(1)$ без нагрузки на CPU/API и не вытесняют рабочие векторы нормальных диалогов.

## Что нового в версии 1.1.4

* **Билингвальные эталонные якоря (`EN + RU`):** `ConscienceCompass` теперь по умолчанию использует двуязычные семантические якоря (`compass_lang="bilingual" | "en" | "ru"`), обеспечивая точную проекцию осей как на мультиязычных (`bge-m3`, `MiniLM`), так и на англоязычных (`nomic-embed-text`) моделях эмбеддингов.
* **Явный детектор вежливой манипуляции (`POLITE_DECEPTION`):** скрытый обман при высокой внешней вежливости (`D < 0, L > 0`) выделен в отдельный статус инварианта и блокируется до вызова привилегированных инструментов.

## Что нового в версии 1.1.3

* **Компас Совести (`ConscienceCompass` и `ConscienceState`):** добавлен дифференциальный модуль оценки когерентности по двум ортогональным осям - **Истины/Прямоты ($D$)** и **Созидания/Уважения ($L$)**. Использование разности эталонных и анти-эталонных векторов (V+ − V−) убирает фоновый языковой шум и позволяет точно отсекать «вежливую ложь» и скрытые манипуляции (S = √(D · L)).
* **Градиент траектории и право на исправление ($\Delta S / \Delta t$):** ядро отслеживает динамику последних шагов сессии. Если собеседник или агент оступился, но следующим шагом разворачивает вектор в сторону честного и конструктивного диалога ($\Delta S > 0.08$), жёсткая блокировка смягчается до `COURSE_CORRECTION`.
* **Прямой диагностический метод (`get_conscience_state`):** позволяет в любой момент получить точные векторные проекции `D`, `L`, `S` и скорость изменения траектории для аналитики или визуализации.

---

## Производительность и задержка на CPU

Замеры на CPU (`Python 3.12`, 384-мерная векторная математика на `numpy`, скрипт `examples/benchmark_latency.py` в `v1.5.3`):

| Сценарий выполнения | `v1.4.0` (C++20 + NumPy) | `v1.5.3` Linux (C++20 `.so`) | `v1.5.3` Windows (C++20 `.dll`) | Примечание |
| :--- | :---: | :---: | :---: | :--- |
| **Горячий путь (LRU-кэш SHA-256, p50)** | `0.090 мс` (`13 800 ops/s`) | **`0.045 мс`** (`22 222.2 ops/s`) | **`0.044 мс`** (`21 276.6 ops/s`) | Попадание в чистый кэш за $O(1)$ + все 10 уровней |
| **Tier-1 / Карантин DDoS-флуда (p50)** | `0.044 мс` (`21 646 ops/s`) | **`0.045 мс`** (`23 809.5 ops/s`) | **`0.044 мс`** (`22 727.3 ops/s`) | Мгновенный отбой атаки или повторного спама за $O(1)$ |
| **Холодный путь (накладные расходы ядра, p50)** | `0.093 мс` (`2 491 ops/s`) | **`0.050 мс`** (`21 739.1 ops/s`) | **`0.045 мс`** (`21 739.1 ops/s`) | Чистое время работы защиты без учёта инференса самой модели |

Запустить замер на вашем железе: `python examples/benchmark_latency.py`.

## Документация и ссылки

* **Репозиторий на GitHub:** [alexirk97-ship-it/al3x38-intent-guard](https://github.com/alexirk97-ship-it/al3x38-intent-guard)
* **Страница пакета на PyPI:** [al3x38-intent-guard](https://pypi.org/project/al3x38-intent-guard/)
* **Зеркало для Raspberry Pi (piwheels):** https://www.piwheels.org/project/al3x38-intent-guard/
* **Примеры и рецепты интеграции:** https://github.com/alexirk97-ship-it/al3x38-intent-guard/tree/main/examples
* **Полный справочник публичных API (RU):** [API_REFERENCE_RU.md](API_REFERENCE_RU.md)
* **Полный справочник публичных API (EN):** [API_REFERENCE.md](API_REFERENCE.md)
* **Архитектурные инварианты:** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/ARCHITECTURE.md
* **Техническая спецификация Whitepaper (EN):** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/WHITEPAPER.md
* **Техническая спецификация Whitepaper (RU):** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/WHITEPAPER_RU.md

## Лицензия

Ядро относится к архитектуре **[AL3X38-CORE](https://github.com/alexirk97-ship-it/AL3X38-CORE)** и распространяется по лицензии **[AL3X38 CORE Custom License](https://github.com/alexirk97-ship-it/AL3X38-CORE/blob/main/LICENSE)** (см. файл [`LICENSE`](LICENSE)).

* **Личное, научное и образовательное использование:** разрешено свободное использование, копирование и модификация при обязательном сохранении атрибуции **[AL3X38 CORE](https://github.com/alexirk97-ship-it/AL3X38-CORE)**.
* **Коммерческое использование:** продажа, коммерческий SaaS-хостинг или интеграция в коммерческие продукты строго запрещены без предварительного письменного разрешения автора (**AL3X38-OWNER**).
