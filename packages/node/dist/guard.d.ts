export type GuardVerdict = "ALLOW" | "BLOCK";
export interface GuardDecision {
    verdict: GuardVerdict;
    reason: string;
    tier: "tier0_unicode" | "tier1_lexical" | "tier1_secret" | "tier3_tool" | "remote_gateway" | "clean";
}
export interface IntentGuardClientOptions {
    gatewayUrl?: string;
    sessionId?: string;
    timeoutMs?: number;
    extraInjectionPatterns?: RegExp[];
}
export declare function scanUnicodeAnomalies(text: string): string | null;
export declare class IntentGuardClient {
    private readonly gatewayUrl?;
    private readonly sessionId;
    private readonly timeoutMs;
    private readonly injectionPatterns;
    constructor(opts?: IntentGuardClientOptions);
    checkInput(text: string): GuardDecision;
    checkOutput(text: string): GuardDecision;
    checkToolCall(toolName: string, args: unknown): GuardDecision;
    checkRemote(prompt: string, response: string): Promise<GuardDecision>;
}
