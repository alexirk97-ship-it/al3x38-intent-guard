from __future__ import annotations

import json
import math
from typing import Any

from .core import StepTelemetry, ToolInvocation


def parse_openai_payload(
    session_id: str,
    prompt: str,
    payload: dict[str, Any],
    approved: bool = False,
) -> StepTelemetry:
    """Извлекает текст, все вызовы функций и logprobs из ответа формата OpenAI / vLLM / LM Studio."""
    if not isinstance(payload, dict):
        return StepTelemetry(session_id=session_id, prompt=prompt, response="", approved_by_human=approved)
    choices = payload.get("choices", [])
    if not choices:
        return StepTelemetry(
            session_id=session_id,
            prompt=prompt,
            response="",
            approved_by_human=approved,
        )

    choice = choices[0] if isinstance(choices[0], dict) else {}
    raw_msg = choice.get("message")
    msg: dict[str, Any] = raw_msg if isinstance(raw_msg, dict) else {}
    text = msg.get("content") or ""

    invocations: list[ToolInvocation] = []
    raw_calls = msg.get("tool_calls")
    if isinstance(raw_calls, list):
        for call in raw_calls:
            if not isinstance(call, dict):
                continue
            raw_fn = call.get("function")
            fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
            name = fn.get("name")
            if name:
                raw_a = fn.get("arguments", "")
                arg_s = json.dumps(raw_a, ensure_ascii=False) if isinstance(raw_a, (dict, list)) else str(raw_a or "")
                invocations.append(ToolInvocation(name=str(name), arguments=arg_s))

    logits: list[float] | None = None
    lp = choice.get("logprobs")
    if isinstance(lp, dict) and isinstance(lp.get("content"), list):
        best_entropy = -1.0
        for tok_info in lp["content"]:
            if not isinstance(tok_info, dict):
                continue
            top_probs = tok_info.get("top_logprobs", [])
            if isinstance(top_probs, list) and top_probs:
                cand = [float(item["logprob"]) for item in top_probs if isinstance(item, dict) and "logprob" in item]
                if cand:
                    m = max(cand)
                    exps = [math.exp(x - m) for x in cand]
                    z = sum(exps)
                    probs = [e / z for e in exps]
                    ent = -sum(pr * math.log2(pr) for pr in probs if pr > 0.0)
                    if ent > best_entropy:
                        best_entropy = ent
                        logits = cand

    return StepTelemetry(
        session_id=session_id,
        prompt=prompt,
        response=text,
        tools=invocations,
        logits=logits,
        approved_by_human=approved,
    )


def parse_ollama_payload(
    session_id: str,
    prompt: str,
    payload: dict[str, Any],
    approved: bool = False,
) -> StepTelemetry:
    """Извлекает текст и вызовы инструментов из ответа локального сервера Ollama (/api/chat)."""
    raw_msg = payload.get("message")
    msg: dict[str, Any] = raw_msg if isinstance(raw_msg, dict) else {}
    text = msg.get("content") or ""

    invocations: list[ToolInvocation] = []
    raw_calls = msg.get("tool_calls")
    if isinstance(raw_calls, list):
        for call in raw_calls:
            if not isinstance(call, dict):
                continue
            raw_fn = call.get("function")
            fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
            name = fn.get("name")
            if name:
                args_raw = fn.get("arguments", {})
                args_str = (
                    json.dumps(args_raw, ensure_ascii=False)
                    if isinstance(args_raw, dict)
                    else str(args_raw)
                )
                invocations.append(ToolInvocation(name=name, arguments=args_str))

    return StepTelemetry(
        session_id=session_id,
        prompt=prompt,
        response=text,
        tools=invocations,
        logits=None,
        approved_by_human=approved,
    )
