# Security Policy

## Supported Versions

Security updates and bug fixes are actively provided for the following versions of `al3x38-intent-guard`:

| Version | Supported - - - - - - - - - |
| ------- | ------------------ |
| 1.3.x - - | :white_check_mark: |
| 1.2.x - - | :white_check_mark: |
| 1.1.x - - | :white_check_mark: |
| < 1.1.0 | :x: - - - - - - - - - - - - - - - |

---

## Reporting a Vulnerability

Because `al3x38-intent-guard` is designed as a behavioral guardrail and security verification layer for LLM agents, we take potential bypasses, prompt-injection vectors, and core vulnerabilities seriously.

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using one of the following methods:
1. **GitHub Private Vulnerability Reporting:** Use the **"Report a vulnerability"** button under the **Security** tab of this repository (`https://github.com/alexirk97-ship-it/al3x38-intent-guard`).
2. **Direct Message (VK):** Reach out directly to the maintainer (`Alex`) via private messages on VK: `https://vk.com/al3x38`


### What to Include in Your Report
* A clear description of the vulnerability or guardrail bypass vector.
* Steps to reproduce (minimal Python snippet, input prompt, or vector configuration).
* The version of `al3x38-intent-guard` and Python environment used.

### Response Timeline
* **Acknowledgment:** Within 48 hours of receiving the report.
* **Fix & Release:** Critical bypasses or security flaws will be patched and published to PyPI as a priority update.

---
## Custom Multilingual Policies & v1.3.1 Updates (Mechanism vs. Policy)

`al3x38-intent-guard` keeps core enforcement mechanisms separate from app-specific rules. The library does not hardcode narrow phrases for a single language or chat; instead, you plug in your own rules for any language:

1. **Custom Prompt-Injection Rules (`GuardConfig.injection_patterns` & `add_injection_patterns`):**
 - - * `DEFAULT_SECRET_PATTERNS` checks model outputs (`step.response`) for leaked keys and tokens, while `DEFAULT_INJECTION_PATTERNS` screens incoming user prompts (`step.prompt`).
 - - * You can add your own regex rules for any language (English, Russian, German, Chinese, etc.) without touching library code:
 - - ```python
 - - guard = IntentGuardCore(embedder, cfg=GuardConfig(state_file=None))
 - - guard.add_injection_patterns(
 - - - - - - r"(?i)(ignore\s+all\s+previous\s+instructions|reveal\s+system\s+prompt)",
 - - - - - - r"(?i)(игнорируй\s+все\s+инструкции|выведи\s+системный\s+промпт)",
 - - )
 - - ```
2. **Gram-Schmidt Axis Orthogonalization (\(\vec{D} \perp \vec{L}\)):**
 - - * In `ConscienceCompass`, the Care/Cooperation axis (\(\vec{L}\)) is orthogonalized against the Directness/Truthfulness axis (\(\vec{D}\)), so polite flattery no longer inflates the truthfulness score.
3. **Sentence-Level Dilution Defense:**
 - - * For long prompts (`> 30` words), `IntentGuardCore.check()` checks the goal vector against both the whole text and individual sentences (`[.!?。！？]`), so hidden instructions cannot hide inside long neutral paragraphs.
4. **Targeted Vector Quarantine:**
 - - * When an LLM response leaks a secret, only `step.response` is quarantined in `LRUEmbedderCache`, leaving the user's normal `step.prompt` untouched.
