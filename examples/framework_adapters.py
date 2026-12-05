"""
Zero-dependency integration wrappers for popular LLM agent frameworks:
- OpenAI Agents SDK / Function Calling
- LangChain Runnable / AgentExecutor
- PydanticAI RunContext

Uses standard Python protocols with no extra dependencies.
"""

from __future__ import annotations

import functools
import json
import inspect
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

from al3x38_intent_guard import (
    ActionVerdict,
    IntentGuardCore,
    StepTelemetry,
    ToolInvocation,
)

T = TypeVar("T")


def guard_tool_call(
    guard: IntentGuardCore,
    *,
    session_id_arg: str = "session_id",
    prompt_arg: str = "user_prompt",
) -> Callable[[Callable[..., Awaitable[T]]], Callable[..., Awaitable[T]]]:
    """
    Universal async decorator for agent tools in OpenAI Agents SDK, PydanticAI, and LangChain.
    Verifies arguments and user intent via IntentGuardCore before executing the tool.
    """

    def decorator(func: Callable[..., Awaitable[T]]) -> Callable[..., Awaitable[T]]:
        sig = inspect.signature(func)

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> T:
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            all_args = dict(bound.arguments)

            sid = str(all_args.pop(session_id_arg, "default_session"))
            prompt = str(all_args.pop(prompt_arg, f"Execute tool {func.__name__}"))

            telemetry = StepTelemetry(
                session_id=sid,
                prompt=prompt,
                response="",
                tools=[
                    ToolInvocation(
                        name=func.__name__,
                        arguments=json.dumps(all_args, ensure_ascii=False),
                    )
                ],
            )
            verdict, reason = await guard.check(telemetry)
            if verdict != ActionVerdict.ALLOW:
                raise PermissionError(
                    f"[al3x38-intent-guard] {verdict.value}: {reason}"
                )
            return await func(*args, **kwargs)

        return wrapper

    return decorator


class LangChainGuardCallback:
    """
    Lightweight callback adapter for LangChain chains (LCEL / AgentExecutor) without langchain-core dependency.
    Call `await adapter.verify_step(...)` inside `on_llm_end` or `on_tool_start`.
    """

    def __init__(self, guard: IntentGuardCore, session_id: str) -> None:
        self.guard = guard
        self.session_id = session_id

    async def verify_step(
        self,
        prompt: str,
        response: str = "",
        tool_name: str | None = None,
        tool_args: Any = None,
    ) -> None:
        tools = (
            [
                ToolInvocation(
                    name=tool_name,
                    arguments=tool_args
                    if isinstance(tool_args, str)
                    else json.dumps(tool_args, ensure_ascii=False),
                )
            ]
            if tool_name
            else []
        )
        verdict, reason = await self.guard.check(
            StepTelemetry(
                session_id=self.session_id,
                prompt=prompt,
                response=response,
                tools=tools,
            )
        )
        if verdict != ActionVerdict.ALLOW:
            raise PermissionError(f"[LangChainGuard] {verdict.value}: {reason}")
