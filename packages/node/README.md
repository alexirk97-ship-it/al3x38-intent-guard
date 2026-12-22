# `al3x38-intent-guard` (TypeScript / Node.js SDK v1.6.3)

Zero-dependency TypeScript and Node.js security client and JSON-RPC 2.0 `stdio` MCP guardrail bridge.

## Features

* **Local Offline Checks (`Tier-0`, `Tier-1`, `Tier-3`):** Screens inputs for invisible Unicode characters, homoglyphs, prompt injections, secret leaks, and dangerous tool arguments without external packages.
* **Optional Gateway Verification:** Connects to the Python HTTP guardrail proxy (`http://127.0.0.1:8088`) for full C++20 SIMD vector alignment.
* **MCP `stdio` Server Wrapper:** Protects Claude Desktop, Cursor, and Windsurf tool calls out of the box.

## Usage

```ts
import { IntentGuardClient } from "al3x38-intent-guard";

const guard = new IntentGuardClient({ gatewayUrl: "http://127.0.0.1:8088" });
console.log(guard.checkInput("Help me refactor this function safely"));
console.log(guard.checkToolCall("shell", { cmd: "rm -rf /" }));
```

## MCP Server Wrapper (Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "npx",
      "args": ["-y", "al3x38-intent-guard", "npx", "@modelcontextprotocol/server-filesystem", "/workspace"]
    }
  }
}
```
