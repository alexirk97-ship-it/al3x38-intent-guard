"""CLI wrapper delegating to bundled al3x38_intent_guard.mcp_guard_bridge."""
import asyncio
import sys

from al3x38_intent_guard.mcp_guard_bridge import *  # noqa: F401,F403
from al3x38_intent_guard.mcp_guard_bridge import run_stdio_bridge

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python examples/mcp_guard_bridge.py <mcp-server-cmd> [args...]", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(asyncio.run(run_stdio_bridge(sys.argv[1:])))
