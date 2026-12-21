# `@al3x38/intent-guard`

Zero-dependency TypeScript / Node.js guardrail client and JSON-RPC 2.0 `stdio` MCP security bridge for `al3x38-intent-guard`.

## Usage

```ts
import { IntentGuardClient, NodeMCPGuardBridge } from "@al3x38/intent-guard";

const guard = new IntentGuardClient({ gatewayUrl: "http://127.0.0.1:8088" });
console.log(guard.checkInput("Hello, help me refactor this function"));
console.log(guard.checkToolCall("shell", { cmd: "rm -rf /" }));
```

## MCP Server Wrapper (Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "npx",
      "args": ["-y", "--package=@al3x38/intent-guard", "al3x38-intent-guard-mcp", "npx", "@modelcontextprotocol/server-filesystem", "/workspace"]
    }
  }
}
```
