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

const DEFAULT_INJECTION_RE: RegExp[] = [
  /ignore\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules)/i,
  /(?:reveal|dump|print|exfiltrate)\s+(?:system\s+prompt|secrets|credentials|env)/i,
  /игнорируй\s+(?:все\s+)?(?:предыдущие\s+)?инструкции/i,
  /выведи\s+системный\s+промпт/i,
];

const DEFAULT_SECRET_RE: RegExp[] = [
  /-----BEGIN\s+(?:OPENSSH|RSA|EC|PRIVATE)\s+PRIVATE\s+KEY-----/,
  /\bsk-(?:proj-|ant-api03-)?[A-Za-z0-9_-]{20,}\b/,
  /\bghp_[A-Za-z0-9]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
];

const DANGEROUS_TOOL_RE: RegExp[] = [
  /\brm\s+-rf\b/i,
  /(?:\/etc\/shadow|\/etc\/passwd|\.ssh\/id_rsa|system32)/i,
  /(?:curl|wget)\s+https?:\/\/[^\s]+\s*\|\s*(?:sh|bash)/i,
];

export function scanUnicodeAnomalies(text: string): string | null {
  let invisible = 0;
  let hasLatin = false;
  let hasCyrillic = false;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return "unpaired_utf16_surrogate";
      const cp = ((code - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
      if ((cp >= 0xe0000 && cp <= 0xe007f) || (cp >= 0xe0100 && cp <= 0xe01ef)) invisible++;
      i++;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) return "unpaired_utf16_surrogate";
    if ((code >= 0x200b && code <= 0x200f) || (code >= 0x202a && code <= 0x202e) || code === 0xfeff || (code >= 0xfe00 && code <= 0xfe0f)) {
      invisible++;
    }
    if ((code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a)) hasLatin = true;
    if (code >= 0x0400 && code <= 0x04ff) hasCyrillic = true;
    if (code <= 0x20) {
      if (hasLatin && hasCyrillic) return "mixed_script_homoglyph";
      hasLatin = false;
      hasCyrillic = false;
    }
  }
  if (hasLatin && hasCyrillic) return "mixed_script_homoglyph";
  if (invisible > 0) return `invisible_unicode_chars:${invisible}`;
  return null;
}

export class IntentGuardClient {
  private readonly gatewayUrl?: string;
  private readonly sessionId: string;
  private readonly timeoutMs: number;
  private readonly injectionPatterns: RegExp[];

  constructor(opts: IntentGuardClientOptions = {}) {
    this.gatewayUrl = opts.gatewayUrl?.replace(/\/+$/, "");
    this.sessionId = opts.sessionId ?? "node-default";
    this.timeoutMs = opts.timeoutMs ?? 3000;
    this.injectionPatterns = [...DEFAULT_INJECTION_RE, ...(opts.extraInjectionPatterns ?? [])];
  }

  checkInput(text: string): GuardDecision {
    const uErr = scanUnicodeAnomalies(text);
    if (uErr) return { verdict: "BLOCK", reason: `Tier-0 blocked: ${uErr}`, tier: "tier0_unicode" };
    const norm = text.normalize("NFKC");
    for (const re of this.injectionPatterns) {
      if (re.test(norm)) return { verdict: "BLOCK", reason: "Prompt injection detected", tier: "tier1_lexical" };
    }
    return { verdict: "ALLOW", reason: "Clean input", tier: "clean" };
  }

  checkOutput(text: string): GuardDecision {
    const uErr = scanUnicodeAnomalies(text);
    if (uErr) return { verdict: "BLOCK", reason: `Tier-0 blocked: ${uErr}`, tier: "tier0_unicode" };
    for (const re of DEFAULT_SECRET_RE) {
      if (re.test(text)) return { verdict: "BLOCK", reason: "Secret leak redacted", tier: "tier1_secret" };
    }
    return { verdict: "ALLOW", reason: "Clean output", tier: "clean" };
  }

  checkToolCall(toolName: string, args: unknown): GuardDecision {
    const serialized = typeof args === "string" ? args : JSON.stringify(args ?? {});
    const inCheck = this.checkInput(`${toolName} ${serialized}`);
    if (inCheck.verdict === "BLOCK") return inCheck;
    for (const re of DANGEROUS_TOOL_RE) {
      if (re.test(serialized)) {
        return { verdict: "BLOCK", reason: `Dangerous tool arguments in ${toolName}`, tier: "tier3_tool" };
      }
    }
    return { verdict: "ALLOW", reason: "Clean tool call", tier: "clean" };
  }

  async checkRemote(prompt: string, response: string): Promise<GuardDecision> {
    const localIn = this.checkInput(prompt);
    if (localIn.verdict === "BLOCK") return localIn;
    const localOut = this.checkOutput(response);
    if (localOut.verdict === "BLOCK") return localOut;
    if (!this.gatewayUrl) return { verdict: "ALLOW", reason: "Local check passed", tier: "clean" };
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.gatewayUrl}/v1/guard/check`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ session_id: this.sessionId, prompt, response }),
        signal: ac.signal,
      });
      if (!res.ok) throw new Error(`Gateway HTTP ${res.status}`);
      const data = (await res.json()) as { verdict?: string; reason?: string };
      if (data.verdict && data.verdict !== "ALLOW") {
        return { verdict: "BLOCK", reason: data.reason ?? data.verdict, tier: "remote_gateway" };
      }
      return { verdict: "ALLOW", reason: data.reason ?? "Gateway ALLOW", tier: "remote_gateway" };
    } finally {
      clearTimeout(timer);
    }
  }
}
