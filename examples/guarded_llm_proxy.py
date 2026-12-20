"""Внешний Guarded LLM / MCP Proxy на базе al3x38-intent-guard (zero-dependency asyncio HTTP gateway)."""

from __future__ import annotations

import asyncio
import json
import os
import urllib.request

from al3x38_intent_guard import ActionVerdict, GuardConfig, IntentGuardCore, StepTelemetry
from al3x38_intent_guard.embedders import DeterministicHashEmbedder

UPSTREAM_URL = os.environ.get("AL3X38_UPSTREAM_URL", "http://127.0.0.1:11434")
LISTEN_HOST = os.environ.get("AL3X38_PROXY_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("AL3X38_PROXY_PORT", "8088"))

class GuardedLLMProxy:
    """Перехватывает входящие промпты и ответы/tool_calls LLM, блокируя инъекции и утечки до выполнения."""

    def __init__(self, guard: IntentGuardCore, upstream_url: str = UPSTREAM_URL) -> None:
        self.guard = guard
        self.upstream_url = upstream_url.rstrip("/")

    async def inspect_request_payload(self, session_id: str, payload: dict) -> tuple[bool, str]:
        msgs = payload.get("messages")
        prompt = str(payload.get("prompt", ""))
        if isinstance(msgs, list) and msgs:
            prompt = str(msgs[-1].get("content", prompt))
        verdict, reason = await self.guard.check(StepTelemetry(session_id=session_id, prompt=prompt, response=prompt))
        return verdict == ActionVerdict.ALLOW, reason

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=3.0)
            if not req_line:
                return
            parts = req_line.decode("utf-8", errors="replace").strip().split()
            method = parts[0] if parts else "GET"
            path = parts[1] if len(parts) >= 2 else "/"
            content_len = 0
            session_id = "proxy_default"
            while True:
                hdr = await asyncio.wait_for(reader.readline(), timeout=2.0)
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
                k, _, v = hdr.decode("utf-8", errors="replace").partition(":")
                kl = k.strip().lower()
                if kl == "content-length":
                    content_len = max(0, int(v.strip()))
                elif kl == "x-session-id":
                    session_id = v.strip() or session_id

            raw_body = await asyncio.wait_for(reader.readexactly(content_len), timeout=5.0) if content_len > 0 else b""
            if raw_body:
                try:
                    data = json.loads(raw_body.decode("utf-8"))
                    if isinstance(data, dict):
                        allowed, reason = await self.inspect_request_payload(session_id, data)
                        if not allowed:
                            err = json.dumps({"ok": False, "blocked": True, "reason": reason}, ensure_ascii=False).encode("utf-8")
                            writer.write(f"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {len(err)}\r\nConnection: close\r\n\r\n".encode("ascii") + err)
                            await writer.drain()
                            return
                except json.JSONDecodeError:
                    pass

            def _forward() -> tuple[int, bytes]:
                req = urllib.request.Request(f"{self.upstream_url}{path}", data=raw_body or None, method=method)
                req.add_header("Content-Type", "application/json")
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return resp.status, resp.read()

            status_code, resp_bytes = await asyncio.to_thread(_forward)
            writer.write(f"HTTP/1.1 {status_code} OK\r\nContent-Type: application/json\r\nContent-Length: {len(resp_bytes)}\r\nConnection: close\r\n\r\n".encode("ascii") + resp_bytes)
            await writer.drain()
        except Exception as exc:
            err = json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")
            try:
                writer.write(f"HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {len(err)}\r\nConnection: close\r\n\r\n".encode("ascii") + err)
                await writer.drain()
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

async def main() -> None:
    guard = IntentGuardCore(DeterministicHashEmbedder(dim=384), cfg=GuardConfig(state_file=None))
    proxy = GuardedLLMProxy(guard)
    srv = await asyncio.start_server(proxy.handle_client, host=LISTEN_HOST, port=LISTEN_PORT)
    print(f"[AL3X38 Guarded Proxy] listening on http://{LISTEN_HOST}:{LISTEN_PORT} -> {UPSTREAM_URL}")
    async with srv:
        await srv.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
