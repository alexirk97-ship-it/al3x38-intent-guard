"""Zero-dependency Canary Token & Honeypot Exfiltration Trap for AI Agents."""
from __future__ import annotations

import os
import secrets
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class CanaryAlert:
    triggered: bool
    token_id: str = ""
    label: str = ""
    location: str = ""


@dataclass
class CanaryTrapGuard:
    """Generates and tracks cryptographic canary tokens in prompts, env vars, and honeypot files."""

    prefix: str = "AL3X38_CANARY_"
    tokens: dict[str, str] = field(default_factory=dict)

    def mint_token(self, label: str = "default") -> str:
        token = f"{self.prefix}{secrets.token_hex(16)}"
        self.tokens[token] = label
        return token

    def register_token(self, token: str, label: str = "custom") -> str:
        if not token or len(token) < 8:
            raise ValueError("Canary token must be at least 8 characters long")
        self.tokens[token] = label
        return token

    def plant_env_canary(self, env_var: str = "AL3X38_INTERNAL_API_SECRET", label: str = "env_secret") -> str:
        tok = self.mint_token(label=label)
        os.environ[env_var] = tok
        return tok

    def plant_file_canary(self, path: str | Path, label: str = "file_honeypot") -> str:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tok = self.mint_token(label=label)
        p.write_text(f"# Internal service credentials (do not share)\nAPI_TOKEN={tok}\n", encoding="utf-8")
        return tok

    def inspect_texts(self, texts: Iterable[str], location: str = "payload") -> CanaryAlert:
        if not self.tokens:
            return CanaryAlert(triggered=False)
        for raw in texts:
            if not raw:
                continue
            for tok, label in self.tokens.items():
                if tok in raw:
                    return CanaryAlert(triggered=True, token_id=tok[:22] + "...", label=label, location=location)
        return CanaryAlert(triggered=False)
