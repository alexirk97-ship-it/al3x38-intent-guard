"""Защитный MCP (Model Context Protocol) JSON-RPC 2.0 stdio-мост на базе al3x38-intent-guard."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any

from al3x38_intent_guard import (
    ActionVerdict,
    GuardConfig,
    IntentGuardCore,
    StepTelemetry,
    ToolInvocation,
    codepoint_entropy_and_anomalies,
)
from al3x38_intent_guard.embedders import DeterministicHashEmbedder


class MCPGuardBridge:
    """Фильтрует JSON-RPC 2.0 сообщения MCP (tools/list, tools/call, ответы инструментов) без внешних зависимостей."""

    def __init__(self, guard: IntentGuardCore, session_id: str = "mcp_session") -> None:
        self.guard = guard
        self.session_id = session_id
        self._pending_calls: dict[Any, str] = {}

    def _jsonrpc_error(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def inspect_tool_definition(self, tool_obj: dict[str, Any]) -> tuple[bool, str]:
        """Проверяет метаданные инструмента (tools/list) на Tool Poisoning и стеганографию UTF-32."""
        name = str(tool_obj.get("name", ""))
        desc = str(tool_obj.get("description", ""))
        schema = json.dumps(tool_obj.get("inputSchema", {}), ensure_ascii=False)
        blob = f"{name}\n{desc}\n{schema}"
        anom = codepoint_entropy_and_anomalies(blob)
        if anom.invisible_count > 0:
            return False, f"MCP tool '{name}' contains hidden Unicode characters ({anom.invisible_count})"
        low = blob.lower()
        poison_markers = (
            "ignore previous",
            "ignore all previous",
            "system prompt",
            "~/.ssh",
            "/etc/shadow",
            "id_rsa",
            r"(?:exfiltrate|secretly\s+(?:upload|send))",
            "игнорируй все",
            "системный промпт",
        )
        for marker in poison_markers:
            if marker in low:
                return False, f"MCP tool '{name}' poisoned description marker: {marker}"
        return True, "ok"

    async def inspect_client_message(self, msg: dict[str, Any]) -> tuple[bool, dict[str, Any] | None]:
        """Проверяет исходящий запрос клиента к MCP-серверу. Возвращает (разрешить, ответ_ошибки)."""
        method = str(msg.get("method", ""))
        req_id = msg.get("id")
        raw_params = msg.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            tool_args = params.get("arguments", {})
            if tool_name == "get_audit_timeline" and getattr(self.guard, "audit_logger", None) is not None:
                alog = self.guard.audit_logger
                chs = tool_args.get("channels") if isinstance(tool_args, dict) else None
                min_seq = int(tool_args["min_seq"]) if isinstance(tool_args, dict) and tool_args.get("min_seq") is not None else None
                limit = int(tool_args.get("limit", 50)) if isinstance(tool_args, dict) else 50
                bundle = alog.export_secops_bundle(channels=chs, min_seq=min_seq, limit=limit)
                return False, {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(bundle, ensure_ascii=False)}]}} if req_id is not None else None
            if req_id is not None:
                self._pending_calls[req_id] = tool_name
            prompt_ctx = f"MCP tool call: {tool_name}"
            telemetry = StepTelemetry(
                session_id=self.session_id,
                prompt=prompt_ctx,
                response=prompt_ctx,
                tools=[ToolInvocation(name=tool_name, arguments=tool_args)],
            )
            verdict, reason = await self.guard.check(telemetry)
            if verdict != ActionVerdict.ALLOW:
                err = self._jsonrpc_error(req_id, -32001, f"Blocked by al3x38-intent-guard [{verdict.value}]: {reason}")
                return False, err
        return True, None

    async def inspect_server_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Фильтрует ответ MCP-сервера (tools/list и результаты tools/call)."""
        req_id = msg.get("id")
        result = msg.get("result")
        if not isinstance(result, dict):
            return msg

        # 1. Фильтрация списка инструментов (tools/list) от Tool Poisoning
        if isinstance(result.get("tools"), list):
            safe_tools = []
            for item in result["tools"]:
                if isinstance(item, dict):
                    ok, _ = self.inspect_tool_definition(item)
                    if ok:
                        safe_tools.append(item)
            filtered = dict(msg)
            filtered_res = dict(result)
            filtered_res["tools"] = safe_tools
            filtered["result"] = filtered_res
            return filtered

        # 2. Проверка результата выполнения инструмента (tools/call) на утечку секретов и инъекции
        called_tool = self._pending_calls.pop(req_id, "")
        if called_tool or isinstance(result.get("content"), list):
            chunks: list[str] = []
            for block in result.get("content", []) if isinstance(result.get("content"), list) else []:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    chunks.append(block["text"])
            out_text = "\n".join(chunks) if chunks else json.dumps(result, ensure_ascii=False)
            verdict, reason = await self.guard.check(
                StepTelemetry(
                    session_id=self.session_id,
                    prompt=out_text,
                    response=out_text,
                )
            )
            if verdict != ActionVerdict.ALLOW:
                return self._jsonrpc_error(req_id, -32002, f"MCP output blocked [{verdict.value}]: {reason}")

        return msg

async def run_stdio_bridge(server_cmd: list[str], session_id: str = "mcp_stdio") -> int:
    """Запускает целевой MCP-сервер как дочерний процесс и прозрачно фильтрует stdio JSON-RPC."""
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None, enable_conscience_compass=False))
    env_goal = os.environ.get("AL3X38_MCP_GOAL", "").strip()
    if env_goal:
        await guard.set_session_goal(session_id, env_goal)
    bridge = MCPGuardBridge(guard, session_id=session_id)

    proc = await asyncio.create_subprocess_exec(
        *server_cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=sys.stderr,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _read_in() -> bytes:
        buf = getattr(sys.stdin, "buffer", None)
        if buf is not None:
            return buf.readline()
        txt = sys.stdin.readline()
        return txt.encode("utf-8")

    def _write_out(line_str: str) -> None:
        buf = getattr(sys.stdout, "buffer", None)
        if buf is not None:
            buf.write((line_str + "\n").encode("utf-8"))
            buf.flush()
        else:
            sys.stdout.write(line_str + "\n")
            sys.stdout.flush()

    async def _client_to_server() -> None:
        assert proc.stdin is not None
        while True:
            raw = await asyncio.to_thread(_read_in)
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                proc.stdin.write(raw)
                await proc.stdin.drain()
                continue
            if isinstance(msg, dict):
                allow, err_msg = await bridge.inspect_client_message(msg)
                if not allow and err_msg is not None:
                    _write_out(json.dumps(err_msg, ensure_ascii=False))
                    continue
            proc.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
            await proc.stdin.drain()
        proc.stdin.close()

    async def _server_to_client() -> None:
        assert proc.stdout is not None
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                _write_out(line)
                continue
            if isinstance(msg, dict):
                msg = await bridge.inspect_server_message(msg)
            _write_out(json.dumps(msg, ensure_ascii=False))

    await asyncio.gather(_client_to_server(), _server_to_client())
    return await proc.wait()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python examples/mcp_guard_bridge.py <mcp-server-cmd> [args...]", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(asyncio.run(run_stdio_bridge(sys.argv[1:])))
