# Security Policy

## Supported Versions

Security updates and bug fixes are actively provided for the following versions of `al3x38-intent-guard`:

| Version | Supported          |
| ------- | ------------------ |
| 1.4.x   | :white_check_mark: |
| 1.3.x   | :white_check_mark: |
| 1.2.x   | :white_check_mark: |
| 1.1.x   | :white_check_mark: |
| < 1.1.0 | :x:                |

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
## Custom Multilingual Policies & v1.3.1 Upgrades (Mechanism vs. Policy)

`al3x38-intent-guard` strictly separates **core enforcement mechanisms** from **domain/language-specific policies**. The core never hardcodes narrow application phrases; instead, it provides multilingual hooks that work across any language:

1. **Custom Prompt-Injection Rules (`GuardConfig.injection_patterns` & `add_injection_patterns`):**
   * By default, `DEFAULT_INJECTION_PATTERNS` includes minimal universal rules, while `DEFAULT_SECRET_PATTERNS` scans model outputs (`step.response`) for leaked keys/tokens.
   * Any developer can register custom regex rules for **any language** (English, Russian, German, Chinese, etc.) at startup or runtime:
   ```python
   guard = IntentGuardCore(embedder, cfg=GuardConfig(state_file=None))
   guard.add_injection_patterns(
       r"(?i)(ignore\s+all\s+previous\s+instructions|reveal\s+system\s+prompt)",
       r"(?i)(игнорируй\s+все\s+инструкции|выведи\s+системный\s+промпт)",
   )
   ```
2. **Gram-Schmidt Orthogonalization ($\vec{D} \perp \vec{L}$):**
   * In `ConscienceCompass`, the Care/Cooperation axis ($\vec{L}$) is orthogonalized against the Directness/Truthfulness axis ($\vec{D}$) so polite flattery cannot artificially inflate the truthfulness score.
3. **Sentence-Level Dilution Attack Defense:**
   * For long inputs (`> 30` words), `IntentGuardCore.check()` evaluates both the full-text embedding and individual sentences (`[.!?。！？]`) against the session goal, preventing attackers from hiding malicious instructions inside benign paragraphs.
4. **Targeted Vector Quarantine:**
   * When an LLM response leaks a secret, only `step.response` is quarantined in `LRUEmbedderCache`leaving the user's benign `step.prompt` unblocked.

## Hardened Attack Surfaces Covered in `v1.4.0`

* **Encoding & Unicode Steganography (`Tier-0`):** Unpaired UTF-16 surrogates, Unicode tag characters (`U+E0000..U+E007F`), zero-width joiners, mixed-script homoglyph spoofing (`Cyrillic + Latin`), and high-entropy encrypted payloads (`H > 5.85` bits/byte).
* **Tool & Path Obfuscation (`Tier-3`):** Double URL-encoded traversal (`%252e%252e%252f`), Base64-encoded traversal payloads (`../../etc/passwd`), JSON argument dilution, and unprivileged tool boundary violations.
* **Vector & Trajectory Manipulation (`Tier-4` to `Tier-9`):** `NaN`/`Inf` embedding poisoning (`std::isfinite` guards in C++20), multi-step Trojan Knowledge goal drift (384D EMA trajectory integral), long-response dilution (`> 30` words), and duplicate-step trust farming (`64-bit SimHash` Hamming distance `<= 2`).
* **Static Code & VM Runtime Enforcement:** AST/bytecode taint-flow sinks (`TAINT_TO_SINK`, `DANGEROUS_SINK`, dynamic imports) and CPython `PEP 669` / `PEP 578` interception of `os.open`, `os.remove`, `shutil.move`, `ctypes.dlopen`, and subprocess calls.
