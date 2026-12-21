import { IntentGuardClient } from "./guard.js";
export interface JsonRpcMessage {
    jsonrpc?: string;
    id?: string | number | null;
    method?: string;
    params?: Record<string, unknown>;
    result?: Record<string, unknown>;
    error?: Record<string, unknown>;
}
export declare class NodeMCPGuardBridge {
    private readonly client;
    constructor(client?: IntentGuardClient);
    inspectClientMessage(msg: JsonRpcMessage): {
        allow: boolean;
        errorResponse?: JsonRpcMessage;
    };
    inspectServerMessage(msg: JsonRpcMessage): JsonRpcMessage;
}
