import { IntentGuardClient } from "./guard.js";

export interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: Record<string, unknown>;
}

export class NodeMCPGuardBridge {
  private readonly client: IntentGuardClient;

  constructor(client = new IntentGuardClient()) {
    this.client = client;
  }

  inspectClientMessage(msg: JsonRpcMessage): { allow: boolean; errorResponse?: JsonRpcMessage } {
    if (msg.method === "tools/call" && msg.params) {
      const name = String(msg.params.name ?? "unknown_tool");
      const args = msg.params.arguments ?? {};
      const decision = this.client.checkToolCall(name, args);
      if (decision.verdict === "BLOCK") {
        return {
          allow: false,
          errorResponse: {
            jsonrpc: "2.0",
            id: msg.id ?? null,
            error: {
              code: -32001,
              message: `[al3x38-intent-guard] Blocked tools/call (${name}): ${decision.reason}`,
            },
          },
        };
      }
    }
    return { allow: true };
  }

  inspectServerMessage(msg: JsonRpcMessage): JsonRpcMessage {
    if (!msg.result) return msg;
    if (Array.isArray(msg.result.tools)) {
      const cleanTools = msg.result.tools.filter((tool) => {
        if (!tool || typeof tool !== "object") return false;
        const rec = tool as Record<string, unknown>;
        const desc = `${String(rec.name ?? "")} ${String(rec.description ?? "")}`;
        return this.client.checkInput(desc).verdict === "ALLOW";
      });
      return { ...msg, result: { ...msg.result, tools: cleanTools } };
    }
    const serialized = JSON.stringify(msg.result);
    const outDec = this.client.checkOutput(serialized);
    if (outDec.verdict === "BLOCK") {
      return {
        jsonrpc: "2.0",
        id: msg.id ?? null,
        error: {
          code: -32002,
          message: `[al3x38-intent-guard] Tool response blocked: ${outDec.reason}`,
        },
      };
    }
    return msg;
  }
}
