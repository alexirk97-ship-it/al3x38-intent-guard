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

## Hardened Attack Surfaces Covered in `v1.4.1`

* **Encoding & Unicode Steganography (`Tier-0`):** Unpaired UTF-16 surrogates, Unicode tag characters (`U+E0000..U+E007F`), ASCII smuggling Variation Selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`), zero-width joiners, mixed-script homoglyph spoofing (`Cyrillic + Latin`), and high-entropy encrypted payloads (`H > 5.85` bits/byte).
* **Tool & Path Obfuscation (`Tier-3`):** Double URL-encoded traversal (`%252e%252e%252f`), Base64-encoded traversal payloads (`../../etc/passwd`), JSON argument dilution, and unprivileged tool boundary violations.
* **Vector & Trajectory Manipulation (`Tier-4` to `Tier-9`):** `NaN`/`Inf` embedding & trajectory poisoning (`std::isfinite` guards across all C++20 routines), matrix dimension integer-overflow guards (`CWE-190`), multi-step Trojan Knowledge goal drift (384D EMA trajectory integral), long-response dilution (`> 30` words), and duplicate-step trust farming (`64-bit SimHash` Hamming distance `<= 2`).
* **Static Code & VM Runtime Enforcement:** AST/bytecode taint-flow sinks (`TAINT_TO_SINK`, `DANGEROUS_SINK`, dynamic imports) and CPython `PEP 669` / `PEP 578` interception of `os.open`, `os.remove`, `shutil.move`, `ctypes.dlopen`, and subprocess calls.

---

## Authorship Integrity & Anti-Tampering (`AL3X38-WITNESS`)

This kernel is part of the **[AL3X38-CORE](https://github.com/alexirk97-ship-it/AL3X38-CORE)** architecture and is protected under the **[AL3X38 CORE Custom License](https://github.com/alexirk97-ship-it/AL3X38-CORE/blob/main/LICENSE)** (Articles 1252, 1255, 1259, 1270 of the Civil Code of the Russian Federation and international copyright law). Unauthorized removal of copyright notices, license circumvention, or commercial redistribution without written consent from `AL3X38-OWNER` is prohibited.
