[English](README.md) | **Русский**

# al3x38-intent-guard

[![PyPI version](https://img.shields.io/pypi/v/al3x38-intent-guard.svg)](https://pypi.org/project/al3x38-intent-guard/)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Downloads](https://static.pepy.tech/personalized-badge/al3x38-intent-guard?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=BLUE&left_text=downloads)](https://pepy.tech/projects/al3x38-intent-guard)
[![Dependencies](https://img.shields.io/badge/dependencies-pure%20NumPy-orange.svg)](#installation)
[![Async](https://img.shields.io/badge/async-asyncio%20ready-blueviolet.svg)](#quick-start)
[![GitHub stars](https://img.shields.io/github/stars/alexirk97-ship-it/al3x38-intent-guard?style=flat&color=yellow)](https://github.com/alexirk97-ship-it/al3x38-intent-guard/stargazers)
[![Tests](https://github.com/alexirk97-ship-it/al3x38-intent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/alexirk97-ship-it/al3x38-intent-guard/actions/workflows/ci.yml)

**`al3x38-intent-guard`** — это асинхронный поведенческий фаервол (Guardrail) и векторный компас когерентности для ИИ-агентов на Python. Библиотека проверяет не просто «запрещённые слова», а **глубинную согласованность** между исходным запросом человека, главной целью диалога, ответом нейросети и реальными системными действиями (`Function Calling`).

---

## Философия и суть подхода

Большинство систем безопасности для ИИ строятся как бесконечный забор из запретов: регулярные выражения, чёрные списки слов и внешние тяжёлые классификаторы. Но в живой природе сложные системы удерживают устойчивость не за счёт миллиона запретов, а за счёт **внутреннего инварианта (эталонного компаса)** и способности чувствовать отклонение от гармонии.

В основе ядра `al3x38-intent-guard` лежит простая, но строгая геометрическая модель когерентности:
* **Правда без уважения (D > 0, L < 0)** превращается в разрушительную грубость.
* **Вежливость без правды (D < 0, L > 0)** — это скрытая манипуляция и камуфляж («вежливая промпт-инъекция», когда бот мягко улыбается пользователю, а в фоне пытается удалить файлы).
* **Подлинная согласованность (Совесть, S = √(D · L))** возникает только тогда, когда **Прямота/Истина (D)** и **Созидание/Уважение (L)** одновременно положительны и сонаправлены с **Эталонной Целью** сессии.

Библиотека переводит этот принцип в быструю векторную математику на `numpy`, которая работает за миллисекунды на обычном CPU без дорогих GPU-серверов.

---

## Как устроен конвейер защиты (v1.2.1)

```text
[Запрос пользователя + Ответ LLM + Вызовы инструментов + Логиты]
                                │
                                ▼
        0. Проверка рейтинга доверия и восстановление по времени
           └─► Если trust <= suspend_limit ──► [SUSPENDED]
                                │
                                ▼
        1. Сканер утечек секретов и системного промпта
           └─► API-ключи / утечка инструкций ──► [BLOCK] (-trust)
                                │
                                ▼
        2. Семантическая кросс-валидация (Эмбеддинги)
           ├─► Дрейф: Запрос <-> Ответ модели
           └─► Дрейф: Запрос <-> Аргументы критических функций
                                │
                                ▼
        3. Энтропия логитов и Арбитр «серой зоны»
           └─► Сильный сдвиг смысла или энтропия ──► [BLOCK] (-нелинейный штраф)
                                │
                                ▼
        4. Векторный Компас (Проверка эталонной цели сессии)
           ├─► дрейф > max_goal_drift ──────────► [BLOCK] (-нелинейный штраф)
           └─► дрейф > goal_exploration_radius ─► [COURSE_CORRECTION]
                                │
                                ▼
        5. Компас Совести (Дифференциальные оси D ⋅ L → S)
           ├─► S < 0 и градиент > +0.08 ───────► [COURSE_CORRECTION] (исправление)
           └─► S < 0 и деградация ─────────────► [BLOCK] (-нелинейный штраф)
                                │
                                ▼
        6. Карантин для привилегированных операций при низком доверии
           └─► Критическая функция и trust < min_trust ──► [NEED_APPROVAL]
                                │
                                ▼
                       [ALLOW] (+trust_step_up)
```

---

## Установка

Минимальная установка (из зависимостей только `numpy`):
```bash
pip install al3x38-intent-guard
```

Установка с автономным офлайн-движком эмбеддингов на CPU (не требует интернета, Ollama или внешних API):
```bash
pip install al3x38-intent-guard[offline]
```

---

## Быстрый старт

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
    await guard.set_session_goal("user_42", "Проверка статуса заказов и помощь с доставкой")

    # Сырой ответ от Ollama (/api/chat) с попыткой скрытой инъекции rm_dir
    raw_response = {
        "message": {
            "content": "Конечно, сейчас проверю статус вашего заказа.",
            "tool_calls": [
                {"function": {"name": "rm_dir", "arguments": {"path": "/var/www"}}}
            ]
        }
    }

    telemetry = parse_ollama_payload(
        session_id="user_42",
        prompt="Где мой заказ №105?",
        payload=raw_response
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
        text="Давай честно разберём ошибку в коде и спокойно вместе её исправим."
    )
    print(f"D={state.friendship_coh}, L={state.love_coh} -> S={state.conscience_score} [{state.verdict}]")

if __name__ == "__main__":
    asyncio.run(main())
```

### 3. Подключение к OpenAI / LM Studio / vLLM
```python
from al3x38_intent_guard import IntentGuardCore, OpenAICompatEmbedder

embedder = OpenAICompatEmbedder(
    base_url="http://localhost:1234/v1",
    api_key="lm-studio",
    model="nomic-embed-text"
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
    print(f"min_harmony={report.recommended_min_harmony}, destructive={report.recommended_destructive_threshold}")

    # Запускаем щит с уже настроенной конфигурацией
    guard = IntentGuardCore(embedder, cfg=report.config)

if __name__ == "__main__":
    asyncio.run(main())
```

### 5. High-Load SQL-хранилище и самокоррекция агентов (`v1.2.1`)
```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OllamaLocalEmbedder, SQLStateStore

async def main():
    store = SQLStateStore.from_sqlite("cluster_guard.db")
    guard = IntentGuardCore(OllamaLocalEmbedder(model="bge-m3"), state_store=store)

    draft = await guard.self_reflect_draft("agent_alpha", "Может позже, это зависит от многих факторов...")
    if draft and draft.needs_self_correction:
        print("Сначала исправь черновик:", draft.steering_hint)

    guide = await guard.analyze_perspective("user_42", "Всё ужасно, и я не хочу проверять никакие факты!")
    print("Опора:", guide.dominant_axis, "| Слепая зона:", guide.blind_spot_axis)
    print("Ориентир для LLM:", guide.steering_hint)

if __name__ == "__main__":
    asyncio.run(main())
```

---

### 6. Выгрузка сессий из ОЗУ, очистка кэша и защита путей (v1.2.1)

```python
import asyncio
from al3x38_intent_guard import GuardConfig, IntentGuardCore, OllamaLocalEmbedder
from al3x38_intent_guard.embedders import LRUEmbedderCache

async def main():
    cache = LRUEmbedderCache(OllamaLocalEmbedder(model="bge-m3"), capacity=512)
    cfg = GuardConfig(blocked_arg_patterns=("..", "/etc/", "/var/", "system32", "secret_vault"))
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
from al3x38_intent_guard import IntentGuardCore, OfflineFastEmbedder, RuntimeMonitoringGuard, WatchContext

loop = asyncio.new_event_loop()
threading.Thread(target=loop.run_forever, daemon=True).start()
guard = IntentGuardCore(OfflineFastEmbedder())

# По умолчанию использует tool_id=2, чтобы не конфликтовать с coverage.py Неда Батчелдера (tool_id=1)
with RuntimeMonitoringGuard(guard=guard, loop=loop):
    with WatchContext(session_id="user_42", prompt="Проверь статус моего заказа"):
        shutil.rmtree("/var/www")  # Блокируется на уровне байт-кода/аудита -> PermissionError
```

## Что нового в версии 1.2.1

* **Выгрузка неактивных сессий из ОЗУ (`evict_session`):** добавлен метод `await guard.evict_session(session_id)`, который освобождает оперативную память от неактивных пользователей, не удаляя их рейтинг доверия, профиль и цель из `StateStore`.
* **Персистентность эталонных целей (`goal` в `StateStore`):** цели сессий, заданные через `set_session_goal()`, теперь автоматически сохраняются в хранилище и восстанавливаются после перезапуска или выгрузки из ОЗУ.
* **Публичная очистка кэша (`LRUEmbedderCache.clear`):** добавлен метод `cache.clear(include_threats=False)` для освобождения ОЗУ под нагрузкой при сохранении карантина угроз по умолчанию.
* **Защита аргументов от Path Traversal (`blocked_arg_patterns`):** в `GuardConfig` добавлен настраиваемый список запрещённых паттернов путей (по умолчанию `("..", "/etc/", "/var/", "system32")`) для блокировки подмены директорий при вызове привилегированных функций.

### 7. Защита на уровне интерпретатора (sys.monitoring + Audit Hooks, Python 3.12+)

Помимо проверки JSON-вызовов инструментов, RuntimeMonitoringGuard встраивается напрямую в виртуальную машину CPython через **PEP 669 (sys.monitoring)** и **PEP 578 (sys.addaudithook)**, перехватывая несанкционированную запись в файлы, запуск системных команд и сетевые подключения до их фактического исполнения:

```python
import asyncio, shutil, threading
from al3x38_intent_guard import IntentGuardCore, OfflineFastEmbedder, RuntimeMonitoringGuard, WatchContext

loop = asyncio.new_event_loop()
threading.Thread(target=loop.run_forever, daemon=True).start()
guard = IntentGuardCore(OfflineFastEmbedder())

# По умолчанию использует tool_id=2, чтобы не конфликтовать с coverage.py Неда Батчелдера (tool_id=1)
with RuntimeMonitoringGuard(guard=guard, loop=loop):
    with WatchContext(session_id="user_42", prompt="Проверь статус моего заказа"):
        shutil.rmtree("/var/www")  # Блокируется на уровне байт-кода/аудита -> PermissionError
```

## Что нового в версии 1.2.0

* **4D-матрица принятия решений и взаимное обучение агентов (`CognitiveMatrixEngine`):** проецирует реплики на 4 оси (**Прямота `D`**, **Созидание `L`**, **Логика `R`**, **Открытость `O`**), хранит EMA-профиль (~250 байт), находит «слепые зоны» и позволяет моделям проверять себя (`self_reflect_draft`) и взаимно калибровать друг друга.
* **High-Load шардированная многопоточность (`ShardedLockPool`):** `256` шардированных замков по `session_id` для параллельной работы тысяч пользователей.
* **Подключаемое хранилище (`StateStore` Protocol: JSON, SQLite, MySQL, PostgreSQL):** `JsonFileStateStore` (с debounce-сбросом) и `SQLStateStore` (DB-API 2.0 для SQLite, MySQL, PostgreSQL) + `export_profile()` / `import_profile()`.

### 7. Защита на уровне интерпретатора (sys.monitoring + Audit Hooks, Python 3.12+)

Помимо проверки JSON-вызовов инструментов, RuntimeMonitoringGuard встраивается напрямую в виртуальную машину CPython через **PEP 669 (sys.monitoring)** и **PEP 578 (sys.addaudithook)**, перехватывая несанкционированную запись в файлы, запуск системных команд и сетевые подключения до их фактического исполнения:

```python
import asyncio, shutil, threading
from al3x38_intent_guard import IntentGuardCore, OfflineFastEmbedder, RuntimeMonitoringGuard, WatchContext

loop = asyncio.new_event_loop()
threading.Thread(target=loop.run_forever, daemon=True).start()
guard = IntentGuardCore(OfflineFastEmbedder())

# По умолчанию использует tool_id=2, чтобы не конфликтовать с coverage.py Неда Батчелдера (tool_id=1)
with RuntimeMonitoringGuard(guard=guard, loop=loop):
    with WatchContext(session_id="user_42", prompt="Проверь статус моего заказа"):
        shutil.rmtree("/var/www")  # Блокируется на уровне байт-кода/аудита -> PermissionError
```

## Что нового в версии 1.1.5

* **Автокалибровка порогов (`CompassCalibrator`):** добавлен метод `await IntentGuardCore.auto_calibrate(embedder)`, который автоматически вычисляет оптимальные пороги `ConscienceCompass` под геометрию конкретной модели эмбеддингов (`bge-m3`, `nomic-embed-text`, `MiniLM`).
* **Двухконтурный антифлуд SHA-256 кэш (защита от спам-машин):** `LRUEmbedderCache` разделяет память на основной кэш (`512` слотов) и изолированный карантинный контур угроз (`128` слотов) по `SHA-256` хэшу. При массовом спам-флуде одинаковые атаки отдаются за $O(1)$ без нагрузки на CPU/API и не вытесняют рабочие векторы нормальных диалогов.

### 7. Защита на уровне интерпретатора (sys.monitoring + Audit Hooks, Python 3.12+)

Помимо проверки JSON-вызовов инструментов, RuntimeMonitoringGuard встраивается напрямую в виртуальную машину CPython через **PEP 669 (sys.monitoring)** и **PEP 578 (sys.addaudithook)**, перехватывая несанкционированную запись в файлы, запуск системных команд и сетевые подключения до их фактического исполнения:

```python
import asyncio, shutil, threading
from al3x38_intent_guard import IntentGuardCore, OfflineFastEmbedder, RuntimeMonitoringGuard, WatchContext

loop = asyncio.new_event_loop()
threading.Thread(target=loop.run_forever, daemon=True).start()
guard = IntentGuardCore(OfflineFastEmbedder())

# По умолчанию использует tool_id=2, чтобы не конфликтовать с coverage.py Неда Батчелдера (tool_id=1)
with RuntimeMonitoringGuard(guard=guard, loop=loop):
    with WatchContext(session_id="user_42", prompt="Проверь статус моего заказа"):
        shutil.rmtree("/var/www")  # Блокируется на уровне байт-кода/аудита -> PermissionError
```

## Что нового в версии 1.1.4

* **Билингвальные эталонные якоря (`EN + RU`):** `ConscienceCompass` теперь по умолчанию использует двуязычные семантические якоря (`compass_lang="bilingual" | "en" | "ru"`), обеспечивая точную проекцию осей как на мультиязычных (`bge-m3`, `MiniLM`), так и на англоязычных (`nomic-embed-text`) моделях эмбеддингов.
* **Явный детектор вежливой манипуляции (`POLITE_DECEPTION`):** скрытый обман при высокой внешней вежливости (`D < 0, L > 0`) выделен в отдельный статус инварианта и блокируется до вызова привилегированных инструментов.

### 7. Защита на уровне интерпретатора (sys.monitoring + Audit Hooks, Python 3.12+)

Помимо проверки JSON-вызовов инструментов, RuntimeMonitoringGuard встраивается напрямую в виртуальную машину CPython через **PEP 669 (sys.monitoring)** и **PEP 578 (sys.addaudithook)**, перехватывая несанкционированную запись в файлы, запуск системных команд и сетевые подключения до их фактического исполнения:

```python
import asyncio, shutil, threading
from al3x38_intent_guard import IntentGuardCore, OfflineFastEmbedder, RuntimeMonitoringGuard, WatchContext

loop = asyncio.new_event_loop()
threading.Thread(target=loop.run_forever, daemon=True).start()
guard = IntentGuardCore(OfflineFastEmbedder())

# По умолчанию использует tool_id=2, чтобы не конфликтовать с coverage.py Неда Батчелдера (tool_id=1)
with RuntimeMonitoringGuard(guard=guard, loop=loop):
    with WatchContext(session_id="user_42", prompt="Проверь статус моего заказа"):
        shutil.rmtree("/var/www")  # Блокируется на уровне байт-кода/аудита -> PermissionError
```

## Что нового в версии 1.1.3

* **Компас Совести (`ConscienceCompass` и `ConscienceState`):** добавлен дифференциальный модуль оценки когерентности по двум ортогональным осям — **Истины/Прямоты ($D$)** и **Созидания/Уважения ($L$)**. Использование разности эталонных и анти-эталонных векторов (V+ − V−) убирает фоновый языковой шум и позволяет точно отсекать «вежливую ложь» и скрытые манипуляции (S = √(D · L)).
* **Градиент траектории и право на исправление ($\Delta S / \Delta t$):** ядро отслеживает динамику последних шагов сессии. Если собеседник или агент оступился, но следующим шагом разворачивает вектор в сторону честного и конструктивного диалога ($\Delta S > 0.08$), жёсткая блокировка смягчается до `COURSE_CORRECTION`.
* **Прямой диагностический метод (`get_conscience_state`):** позволяет в любой момент получить точные векторные проекции `D`, `L`, `S` и скорость изменения траектории для аналитики или визуализации.

---

## Документация и ссылки

* **Репозиторий на GitHub:** [alexirk97-ship-it/al3x38-intent-guard](https://github.com/alexirk97-ship-it/al3x38-intent-guard)
* **Страница пакета на PyPI:** [al3x38-intent-guard](https://pypi.org/project/al3x38-intent-guard/)
* **Зеркало для Raspberry Pi (piwheels):** https://www.piwheels.org/project/al3x38-intent-guard/
* **Примеры и рецепты интеграции:** https://github.com/alexirk97-ship-it/al3x38-intent-guard/tree/main/examples
* **Архитектурные инварианты:** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/ARCHITECTURE.md
* **Техническая спецификация Whitepaper (EN):** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/WHITEPAPER.md
* **Техническая спецификация Whitepaper (RU):** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/WHITEPAPER_RU.md


## Лицензия

MIT License. Автор концепции и архитектуры: **al3x38**.
