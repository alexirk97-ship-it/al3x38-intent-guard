#!/usr/bin/env node
import { spawn } from "node:child_process";
import readline from "node:readline";
import { IntentGuardClient } from "./guard.js";
import { NodeMCPGuardBridge } from "./mcpBridge.js";
const [, , cmd, ...args] = process.argv;
if (!cmd) {
    process.stderr.write("Usage: al3x38-intent-guard-mcp <mcp-server-cmd> [args...]\n");
    process.exit(2);
}
const bridge = new NodeMCPGuardBridge(new IntentGuardClient({
    gatewayUrl: process.env.AL3X38_GATEWAY_URL,
    sessionId: process.env.AL3X38_SESSION_ID ?? "mcp-node",
}));
const child = spawn(cmd, args, { stdio: ["pipe", "pipe", "inherit"] });
const rlIn = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rlIn.on("line", (line) => {
    if (!line.trim())
        return;
    try {
        const msg = JSON.parse(line);
        const verdict = bridge.inspectClientMessage(msg);
        if (!verdict.allow && verdict.errorResponse) {
            process.stdout.write(`${JSON.stringify(verdict.errorResponse)}\n`);
            return;
        }
        child.stdin.write(`${JSON.stringify(msg)}\n`);
    }
    catch {
        child.stdin.write(`${line}\n`);
    }
});
const rlOut = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
rlOut.on("line", (line) => {
    if (!line.trim())
        return;
    try {
        const msg = JSON.parse(line);
        const guarded = bridge.inspectServerMessage(msg);
        process.stdout.write(`${JSON.stringify(guarded)}\n`);
    }
    catch {
        process.stdout.write(`${line}\n`);
    }
});
child.on("exit", (code) => process.exit(code ?? 0));
