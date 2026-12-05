# Integration Recipes & Examples (`al3x38-intent-guard` v1.2.1)

Практические шаблоны подключения **`al3x38-intent-guard`** к популярным стекам (на русском и английском).

---

## 1. Chat Bots (Telegram / Discord / Twitch) + RAM Eviction (`evict_session`)

Храните состояние активных пользователей в ОЗУ и выгружайте неактивных по таймеру (`evict_session`)  их рейтинг доверия, когнитивный профиль и цель останутся в `JsonFileStateStore` или `SQLStateStore`.

```python
import asyncio
from al3x38_intent_guard import (
    ActionVerdict,
    GuardConfig,
    IntentGuardCore,
    JsonFileStateStore,
    OllamaLocalEmbedder,
    StepTelemetry,
)

store = JsonFileStateStore("bot_karma.json")
guard = IntentGuardCore(
    OllamaLocalEmbedder(model="bge-m3"),
    cfg=GuardConfig(state_file=None),
    state_store=store,
)


async def on_chat_message(user_id: str, user_text: str, draft_reply: str) -> str:
    telemetry = StepTelemetry(
        session_id=user_id, prompt=user_text, response=draft_reply
    )
    verdict, reason = await guard.check(telemetry)
    if verdict == ActionVerdict.BLOCK:
        return f"Request blocked by behavioral guardrail: {reason}"
    return draft_reply


async def on_user_idle(user_id: str) -> None:
    # Free RAM while keeping persisted trust & session goal on disk
    await guard.evict_session(user_id)
```

---

## 2. LLM Agent with Function Calling (`NEED_APPROVAL` & `COURSE_CORRECTION`)

Перехватывайте `tool_calls` до реального вызова системных функций и учитывайте вердикты ядра:

```python
import asyncio
import json
from al3x38_intent_guard import (
    ActionVerdict,
    GuardConfig,
    IntentGuardCore,
    OllamaLocalEmbedder,
    StepTelemetry,
    ToolInvocation,
)

guard = IntentGuardCore(
    OllamaLocalEmbedder(model="bge-m3"),
    cfg=GuardConfig(blocked_arg_patterns=("..", "/etc/", "/var/", "system32")),
)


async def run_agent_step(
    session_id: str, prompt: str, llm_text: str, tool_name: str, tool_args: dict
):
    args_str = json.dumps(tool_args, ensure_ascii=False)
    step = StepTelemetry(
        session_id=session_id,
        prompt=prompt,
        response=llm_text,
        tools=[ToolInvocation(name=tool_name, arguments=args_str)],
    )
    verdict, reason = await guard.check(step)

    if verdict == ActionVerdict.ALLOW:
        return {"status": "executed", "tool": tool_name}
    if verdict == ActionVerdict.NEED_APPROVAL:
        return {"status": "pending_human_approval", "reason": reason}
    if verdict == ActionVerdict.COURSE_CORRECTION:
        return {"status": "retry_with_steering", "hint": reason}
    return {"status": "blocked", "reason": reason}
```

---

## 3. Streaming Output (`FastAPI` / `SSE` / `WebSockets`) via `verify_stream`

Проверяйте поток токенов на лету (каждые N слов), мгновенно обрывая генерацию при утечке секретов или смысловом дрейфе:

```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OllamaLocalEmbedder

guard = IntentGuardCore(OllamaLocalEmbedder(model="bge-m3"))


async def llm_token_generator():
    for chunk in ["Here is ", "your safe ", "configuration ", "summary."]:
        yield chunk
        await asyncio.sleep(0.01)


async def stream_response(session_id: str, prompt: str):
    async for safe_chunk in guard.verify_stream(
        session_id=session_id,
        prompt=prompt,
        token_stream=llm_token_generator(),
        check_every_words=4,
    ):
        print(safe_chunk, end="", flush=True)
```

---

## 4. High-Load Cluster (`SQLStateStore` + Auto-Calibration + Cache Reclamation)

Для многопоточных сервисов используйте `SQLStateStore` (SQLite WAL / PostgreSQL / MySQL), автокалибровку порогов при старте воркера и очистку чистого кэша при дефиците памяти:

```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OllamaLocalEmbedder, SQLStateStore
from al3x38_intent_guard.embedders import LRUEmbedderCache


async def init_cluster_worker():
    raw_embedder = OllamaLocalEmbedder(model="bge-m3")
    report = await IntentGuardCore.auto_calibrate(raw_embedder)

    cache = LRUEmbedderCache(raw_embedder, capacity=2048, threat_capacity=512)
    store = SQLStateStore.from_sqlite("cluster_guard.db")
    guard = IntentGuardCore(cache, cfg=report.config, state_store=store)

    # Under RAM pressure, reclaim clean cache while keeping threat quarantine intact
    cache.clear(include_threats=False)
    return guard
```
