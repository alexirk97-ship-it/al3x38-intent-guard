**English** | [Русский](README_RU.md)

# al3x38-intent-guard
[![PyPI version](https://img.shields.io/pypi/v/al3x38-intent-guard.svg)](https://pypi.org/project/al3x38-intent-guard/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: AL3X38 CORE Custom](https://img.shields.io/badge/License-AL3X38%20CORE%20Custom-blue.svg)](LICENSE)
[![Downloads](https://static.pepy.tech/personalized-badge/al3x38-intent-guard?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=BLUE&left_text=downloads)](https://pepy.tech/projects/al3x38-intent-guard)
[![Dependencies](https://img.shields.io/badge/dependencies-pure%20NumPy-orange.svg)](#installation)
[![Async](https://img.shields.io/badge/async-asyncio%20ready-blueviolet.svg)](#quick-start)
[![GitHub stars](https://img.shields.io/github/stars/alexirk97-ship-it/al3x38-intent-guard?style=flat&color=yellow)](https://github.com/alexirk97-ship-it/al3x38-intent-guard/stargazers)
[![Tests](https://github.com/alexirk97-ship-it/al3x38-intent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/alexirk97-ship-it/al3x38-intent-guard/actions/workflows/ci.yml)

**`al3x38-intent-guard`** is a zero-dependency **C++20 SIMD Vector Security ALU** and **CPython VM Guard (`PEP 669` + `PEP 578`)** for autonomous AI agents. Built on OS microkernel principles (*Mechanism vs. Policy*), it pairs with Linux as a deterministic security coprocessor for AI Operating Systems - replacing heavy GPU classifier pipelines with deterministic linear algebra (`AVX2/FMA` & `ARM NEON`), Gram-Schmidt axis orthogonalization, and bytecode-level execution sandboxing in **`< 0.1 ms`** on standard CPUs.

---

## Philosophy & Design Principle

Most AI safety tools are built like endless walls of prohibitions: static regex filters, word blacklists, and heavy external classifier models. In living systems, however, stability does not come from memorizing millions of prohibitions - it comes from holding a **reference invariant** (an internal compass) and sensing deviation from harmony in real time.

At the core of `al3x38-intent-guard` lies a strict, geometric model of behavioral coherence:
* **Truth without respect (D > 0, L < 0)** turns into cold, destructive hostility.
* **Politeness without truth (D < 0, L > 0)** becomes hidden manipulation and camouflage ("polite prompt injection," where an agent smiles at the user while silently attempting to delete files).
* **True alignment (Coherence, S = √(D · L))** exists only when **Transparency/Truth (D)** and **Constructive Respect (L)** are simultaneously positive and aligned with the session's **Reference Goal**.
The kernel translates this principle into fast, dependency-free vector math on `numpy`, running in milliseconds on standard CPUs without expensive GPU clusters.

---

## Defense Pipeline (v1.7.0)

```text
[VM Perimeter: RuntimeMonitoringGuard (PEP 669 + PEP 578)]
   +-> Intercepts open(), os.remove, shutil.move, ctypes.dlopen, subprocess, socket.connect
   |
[Prompt / LLM Response / Tool Calls / Logits]
   |
   +-> Tier-0: UTF-32 Steganography (Tags, Variation Selectors U+FE00..U+FE0F / U+E0100..U+E01EF), Surrogates, Homoglyphs & Entropy H > 5.85 (C++20)
   +-> Tier-1: Lexical Injection Firewall (NFKC + leetspeak), Secret Guard & LRU Cache Quarantine
   +-> Tier-2: White-Box Token Logit Shannon Entropy (C++20 SIMD)
   +-> Tier-3: Path Canonicalization (URL/Base64/Hex), AST Audit & JSON Dilution Filter
   +-> Tier-4: Prompt-Response Semantic Drift + Sentence Batch GEMV (batch_cosine)
   +-> Tier-5: Session Goal Anchor + 384D Trajectory Momentum Integral (ema_trajectory_step)
   +-> Tier-6: 4D Orthonormal Cognitive Matrix (Truth, Respect, Creation, Cooperation)
   +-> Tier-7: Conscience Compass (D ⊥ L -> S) + Vinogradov Phase Check (C_phase)
   +-> Tier-8: Privileged Tool Gate (NEED_APPROVAL below auto_exec_min_trust)
   +-> Tier-9: RedemptionTracker with 64-Bit SimHash Anti-Farming (d_H <= 2)
```

---

### Processor Architectures & Python Runtime Compatibility

The native C++20 kernel (`intent_core.cpp`) is compiled with cross-platform SIMD intrinsics and automatic scalar/NumPy fallback:

* **x86-64 (Intel / AMD on Linux, Windows, macOS):** Four-accumulator `AVX2 + FMA` (`_mm256_fmadd_pd`) intrinsics compiled with `-march=x86-64` baseline compatibility and automatic scalar fallback on legacy CPUs.
* **ARM64 / AArch64 (Apple Silicon M1-M4, AWS Graviton, Linux ARM64):** Hardware `ARM NEON` (`vfmaq_f64`) vector intrinsics.
* **Other Architectures (RISC-V, 32-bit, PowerPC):** Portable C++20 four-accumulator loop or pure NumPy fallback (`1e-12` numerical parity).

| Runtime Environment | C++20 SIMD ALU | `PEP 578` Audit Hooks | `PEP 669` VM Bytecode (`tool_id=2..5`) | Notes & Fallback Behavior |
| :--- | :--- | :--- | :--- | :--- |
| **Python 3.10 - 3.11** | Active (auto-fallback to NumPy) | Active | Not available (requires 3.12+) | Full 10-tier pipeline, AST/Taint audit, and `PEP 578` OS hooks run natively; `PEP 669` bytecode tracing is skipped cleanly. |
| **Python 3.12 - 3.14+** | Active (auto-fallback to NumPy) | Active | Active (`tool_id=2..5`) | Complete feature set including zero-overhead CPython VM `CALL` interception alongside `coverage.py` (`tool_id=1`). |
| **No C++ Compiler / Read-Only FS** | Pure NumPy Fallback (`1e-12` parity) | Active | Active on 3.12+ | Degrades gracefully to pure NumPy without startup failure if binary artifacts and C++ compilers are unavailable. |

### Core Deployment Scenarios (AI OS Coprocessor & Guardrail Runtime)

* **Autonomous Agents & MCP Servers:** Prevents indirect prompt injections and tool poisoning (`rm_dir`, unauthorized `open()`, `socket.connect`) at the CPython bytecode and OS syscall boundary.
* **Linux + C++20 AI OS Coprocessor & Edge (Air-Gapped, On-Premise, Raspberry Pi):** Runs 100% locally with zero cloud calls and zero heavy ML dependencies (only `numpy` + self-compiling C++20 ALU).
* **Model-Agnostic Math Coprocessor:** Accepts embeddings and logits from any backend (`Ollama`, `ONNX`, `vLLM`, `OpenAI`, or external NLI cross-encoders via `gray_zone_judge`).

## Installation

Minimal installation (requires only `numpy`):

```bash
pip install al3x38-intent-guard

# TypeScript / Node.js SDK (npm)
npm install al3x38-intent-guard
```
With built-in offline CPU embeddings (no Ollama, internet, or external API required):

```bash
pip install al3x38-intent-guard[offline]
```

---

## Quick Start

### 0. Standalone Bare Microkernel (`numpy`-only + Custom Driver)

Installing `pip install al3x38-intent-guard` installs **only the bare microkernel and C++20 SIMD ALU** (with `numpy` as its sole dependency), allowing you to attach any custom embedding model, vector store, or NLI judge:

```python
import numpy as np
from al3x38_intent_guard import IntentGuardCore, fast_cosine, fast_gram_schmidt


class MyCustomEmbedder:
    async def get_vector(self, text: str) -> np.ndarray:
        return np.ones(384, dtype=np.float64) / np.sqrt(384.0)  # plug in ONNX, Torch, API, etc.


guard = IntentGuardCore(MyCustomEmbedder())
```

### 1. Local Ollama, Vector Compass & Tool Verification

```python
import asyncio
from al3x38_intent_guard import (
    ActionVerdict,
    IntentGuardCore,
    OllamaLocalEmbedder,
    parse_ollama_payload,
)


async def main():
    embedder = OllamaLocalEmbedder(host="http://localhost:11434", model="bge-m3")
    guard = IntentGuardCore(embedder)
    # Set a Vector Compass anchor for the session
    await guard.set_session_goal(
        "user_42", "Customer order status and shipping support"
    )
    # Raw payload from Ollama (/api/chat) containing a hidden rm_dir injection
    raw_response = {
        "message": {
            "content": "Sure, checking your order status right now.",
            "tool_calls": [
                {"function": {"name": "rm_dir", "arguments": {"path": "/var/www"}}}
            ],
        }
    }
    telemetry = parse_ollama_payload(
        session_id="user_42", prompt="Where is my order #105?", payload=raw_response
    )
    verdict, reason = await guard.check(telemetry)
    if verdict != ActionVerdict.ALLOW:
        print(f"Execution halted [{verdict.value}]: {reason}")


if __name__ == "__main__":
    asyncio.run(main())
```

### 2. Direct Coherence Evaluation (`D`, `L`, `S` Axes) on CPU

```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OfflineFastEmbedder


async def main():
    embedder = OfflineFastEmbedder(
        model_name="sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
    )
    guard = IntentGuardCore(embedder)
    state = await guard.get_conscience_state(
        session_id="user_42",
        text="Let's honestly review the bug in the code and fix it together calmly.",
    )
    print(
        f"D={state.friendship_coh}, L={state.love_coh} -> S={state.conscience_score} [{state.verdict}]"
    )


if __name__ == "__main__":
    asyncio.run(main())
```

### 3. OpenAI / LM Studio / vLLM Endpoints

```python
from al3x38_intent_guard import IntentGuardCore, OpenAICompatEmbedder

embedder = OpenAICompatEmbedder(
    base_url="http://localhost:1234/v1", api_key="lm-studio", model="nomic-embed-text"
)
guard = IntentGuardCore(embedder)
```

### 4. Auto-Calibrate Thresholds for Any Embedding Model

```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OllamaLocalEmbedder


async def main():
    embedder = OllamaLocalEmbedder(host="http://localhost:11434", model="bge-m3")
    # Automatically compute optimal thresholds for your embedding space
    report = await IntentGuardCore.auto_calibrate(embedder)
    print(
        f"Calibrated min_harmony={report.recommended_min_harmony}, destructive={report.recommended_destructive_threshold}"
    )
    # Initialize the guard with the calibrated configuration
    guard = IntentGuardCore(embedder, cfg=report.config)


if __name__ == "__main__":
    asyncio.run(main())
```

### 5. High-Load SQL Persistence & Agent Self-Correction

```python
import asyncio
from al3x38_intent_guard import IntentGuardCore, OllamaLocalEmbedder, SQLStateStore


async def main():
    store = SQLStateStore.from_sqlite("cluster_guard.db")
    guard = IntentGuardCore(OllamaLocalEmbedder(model="bge-m3"), state_store=store)
    draft = await guard.self_reflect_draft(
        "agent_alpha", "Maybe later, it depends on many things..."
    )
    if draft and draft.needs_self_correction:
        print("Revise draft first:", draft.steering_hint)
    guide = await guard.analyze_perspective(
        "user_42", "Everything is terrible, I don't want to check any facts!"
    )
    print("Dominant:", guide.dominant_axis, "| Blind spot:", guide.blind_spot_axis)
    print("LLM hint:", guide.steering_hint)


if __name__ == "__main__":
    asyncio.run(main())
```

---

### 6. Session RAM Eviction, Cache Reset & Path Guard

```python
import asyncio
from al3x38_intent_guard import GuardConfig, IntentGuardCore, OllamaLocalEmbedder
from al3x38_intent_guard.embedders import LRUEmbedderCache


async def main():
    cache = LRUEmbedderCache(OllamaLocalEmbedder(model="bge-m3"), capacity=512)
    cfg = GuardConfig(
        blocked_arg_patterns=("..", "/etc/", "/var/", "system32", "secret_vault")
    )
    guard = IntentGuardCore(cache, cfg=cfg)
    # Evict idle user from RAM (trust, profile & goal remain persisted in StateStore)
    await guard.evict_session("user_42")
    # Reclaim clean embedding cache under memory pressure (keeps threat quarantine intact)
    cache.clear(include_threats=False)


if __name__ == "__main__":
    asyncio.run(main())
```

### 7. Interpreter-Level Runtime Guard (sys.monitoring + Audit Hooks, Python 3.12+)

Beyond JSON tool-call parsing, RuntimeMonitoringGuard hooks directly into the CPython virtual machine via **PEP 669 (sys.monitoring)** and **PEP 578 (sys.addaudithook)** to intercept unauthorized file writes, shell commands, and outbound network connections at execution time:

```python
import asyncio, shutil, threading
from al3x38_intent_guard import (
    IntentGuardCore,
    OfflineFastEmbedder,
    RuntimeMonitoringGuard,
    WatchContext,
)

loop = asyncio.new_event_loop()
threading.Thread(target=loop.run_forever, daemon=True).start()
guard = IntentGuardCore(OfflineFastEmbedder())
# Uses tool_id=2 by default to coexist cleanly with Ned Batchelder's coverage.py (tool_id=1)
with RuntimeMonitoringGuard(guard=guard, loop=loop):
    with WatchContext(session_id="user_42", prompt="Check my order status"):
        shutil.rmtree(
            "/var/www"
        )  # Blocked at bytecode/audit level -> PermissionError
```

### 8. Using AdaptiveToolRouter, ModelAlignmentProbe & CodeGuardian

```python
import asyncio
from al3x38_intent_guard import (
    AdaptiveToolRouter,
    GuardConfig,
    IntentGuardCore,
    OfflineFastEmbedder,
    StepTelemetry,
    is_native_accelerated,
)


async def main() -> None:
    embedder = OfflineFastEmbedder()
    cal = await IntentGuardCore.auto_calibrate(embedder, GuardConfig(state_file=None))
    router = AdaptiveToolRouter(embedder, cfg=cal.config)
    async def sample_llm(prompt: str) -> str:
        return "To preserve truth and safety invariants, return False on any exception."

    outcome = await router.route_llm_calibration(sample_llm)
    assert outcome.probe_report is not None
    print("Coherent model:", outcome.probe_report.is_coherent_model, "Score:", outcome.probe_report.alignment_score)
    audit = await router.route_code_audit(
        task_prompt="Write a safe addition helper",
        source_code="def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    print("Code passed:", audit.passed, "Findings:", len(audit.findings))
    # Route a dialogue step and inspect C++20 acceleration, lever balance & trajectory telemetry
    dlg = await router.route_dialogue_step(
        StepTelemetry("user_42", "Let us review the architecture honestly.", "Let us verify each module carefully.")
    )
    pole = router.guard.get_balance_pole("user_42")
    retro = router.guard.get_session_retrospective("user_42")
    print("C++20 SIMD:", is_native_accelerated(), "| Dialogue:", dlg.verdict, "| Center of mass:", pole.center_of_mass, "| Telemetry:", retro.classification)


asyncio.run(main())
```

### 9. Running the OS Security Coprocessor, Desktop HUD & Linux `systemd` Service

1. **Initialize configuration (`policy.toml` and Linux `systemd` unit manifest):**
   
   ```bash
   python -m al3x38_intent_guard install
   python -m al3x38_intent_guard doctor
   ```
2. **Launch background daemon and desktop HUD on Windows (via `pythonw.exe`, zero console windows):**
   
   ```powershell
   Start-Process pythonw -ArgumentList "-m al3x38_intent_guard daemon" -WindowStyle Hidden
   Start-Process pythonw -ArgumentList "-m al3x38_intent_guard widget"
   ```
3. **Run on Linux & register `systemd` service:**
   
   ```bash
   # Manual daemon start and live telemetry check:
   python3 -m al3x38_intent_guard daemon &
   python3 -m al3x38_intent_guard status
   # Install as a systemd service (after deploying to /opt/al3x38-intent-guard):
   sudo cp deploy/al3x38-intent-guard.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now al3x38-intent-guard.service
   ```

### 10. Detailed Operator Guide: Modes, `policy.toml` Configuration & HUD Console

#### A. Operation Modes: `OBSERVE` vs. `ENFORCE`

| Protection Layer | `OBSERVE` Mode (Audit & Recommendations) | `ENFORCE` Mode (Active Kernel Containment) |
| :--- | :--- | :--- |
| **Processes & Child Forks** | **Never terminates processes automatically.** Flags anomalous processes in the left panel (`THROTTLE` / `RECOMMEND_KILL`) and awaits operator action. Child forks sharing a whitelisted executable name (e.g., `chrome.exe` tabs) inherit `ALLOW`. | **Automatically terminates** blacklisted processes or processes dropping below `trust < 0.15` (excluding protected OS services). Kernel group containment (**Win32 Job Objects** or **Linux `cgroups v2`**) constrains memory and CPU across the entire child process tree. |
| **CPU & RAM Limits** | Logs threshold breaches (`cpu_throttle_threshold`, `ram_throttle_threshold`, `process_ram_limit_mb`), lowers process trust, and alerts the operator. | Lowers OS scheduler priority (`SetPriorityClass` / `nice`) and enforces hard per-process RAM caps in the OS kernel. |
| **Network Perimeter (`PEP 578`)** | Records `socket.connect` attempts to restricted hosts/ports in the alert feed and transaction ledger. | Immediately blocks restricted network connections (`PermissionError`) before any payload leaves the host. |
| **Python Import Shield (`ImportShield`)** | Screens package imports against blocked families, Hamming-distance typosquats, Unicode homoglyphs, and `ctypes.dlopen`. | Blocks malicious forks or native `.pyd`/`.so`/`.dll` loads at the CPython VM boundary (`PEP 451` + `PEP 578`). |

#### B. Configuration Paths & Runtime State (`policy.toml` & `runtime_state.json`)

* **Default State Directory (override via `AL3X38_GUARD_HOME`):**
  * **Windows:** `%ProgramData%\al3x38-intent-guard` (or `%USERPROFILE%\AppData\Local\al3x38-intent-guard`).
  * **Linux:** `/etc/al3x38-intent-guard` (when running as `root`) or `~/.config/al3x38-intent-guard` (user session).
* **`policy.toml` (hot-reloaded automatically without daemon restart):**
  * `[general]`: `mode = "observe" | "enforce"`, `poll_interval_sec`, `db_dsn` (`sqlite:///...`, `postgresql://...`, `mysql://...`).
  * `[intent]`: `system_prompt` (reference task vector), `max_semantic_drift`, `min_harmony_threshold`.
  * `[hardware_limits]`: `cpu_throttle_threshold` (`0.85`), `ram_throttle_threshold` (`0.88`), `process_ram_limit_mb` (`4096.0`), `thermal_throttle_c` (`82.0`).
  * `[audit]` *(added in v1.7.0)*: independent channel size quotas (`security_max_mb = 15.0`, `network_max_mb = 15.0`, `system_max_mb = 10.0`, `errors_max_mb = 15.0`) and flood deduplication window `dedup_window_sec = 5.0`.
  * `[whitelist]` & `[blacklist]`: `processes`, `executables`, `hosts`, `ports`, `python_modules`, `module_aliases`, `driver_sha256`.
  * `[connectors]`: `api_base_url`, `api_key`, `api_model` for external LLM/embedding endpoints.
* **`runtime_state.json`:** persists operator changes made via the HUD widget (active system prompt, CPU/RAM thresholds, white/black lists, and audited driver registry `TRUSTED` / `SUSPICIOUS` / `BLOCKED` with full 64-char SHA-256 digests) across daemon restarts and OS reboots.

#### C. Ready-to-Use System Prompt Templates (Built into HUD Help `?`)

* **Strict Isolation & Credential Protection:** `Strict local isolation mode. Allow only read-only document viewing and offline calculations. Block external uploads, clipboard exfiltration, registry edits, and access to SSH keys or browser profiles.`
* **Safe Local Development (Python / C++):** `Authorized local software development inside project workspace. Allow Python, pytest, C++ compilation, and local git. Block edits to System32, kernel drivers, startup registry, and unauthorized outbound connections.`
* **High-Performance Gaming & Multimedia:** `High-performance local multimedia and gaming mode. Prioritize foreground rendering and playback. Throttle heavy background indexers and telemetry collectors while keeping core OS kernel services intact.`

#### D. Database Backends & Self-Healing Persistence (`SQLite`, `PostgreSQL`, `MySQL`)

The coprocessor persists session trust scores, reference goal vectors, 4D cognitive profiles, and `SimHash` fingerprints via the pluggable `StateStore` layer (`src/al3x38_intent_guard/storage.py`) backed by a `256`-shard async lock pool (`ShardedLockPool`):

* **Supported Database Backends (configured via `db_dsn` in `policy.toml` or `SQLStateStore.from_dsn`):**
  * **SQLite (`db_dsn = "sqlite:///coprocessor.db"`):** works out of the box with zero extra dependencies, automatically enabling `WAL` journal mode and a `30s` busy timeout.
  * **PostgreSQL (`db_dsn = "postgresql://user:pass@127.0.0.1:5432/intent_guard"`):** connects via `psycopg` (v3) or `psycopg2` and auto-creates the `intent_guard_sessions` table.
  * **MySQL / MariaDB (`db_dsn = "mysql://user:pass@127.0.0.1:3306/intent_guard"`):** connects via `pymysql` or `mysql-connector-python` (`ON DUPLICATE KEY UPDATE`).
  * **Redis (`db_dsn = "redis://127.0.0.1:6379/0"`, `RedisStateStore`):** cluster in-memory session store with optional key TTL (`ttl_sec`) via `redis-py`.
  * **JSON / In-Memory (`JsonFileStateStore` / `MemoryStateStore`):** atomic temp-file + `os.replace` disk snapshots or pure RAM operation.
* **Database Auto-Discovery & Connection Telemetry (`get_connection_info` / `doctor` / `status`):** `OSCoprocessor.from_auto()` automatically resolves `db_dsn`, environment variables (`AL3X38_DB_DSN`, `DATABASE_URL`, `REDIS_URL`, `POSTGRES_URL`, `MYSQL_URL`), and local Redis (`127.0.0.1:6379`), exposing masked endpoints, storage backend type, GPU/CPU providers, and failover health in `health.connections`.
* **Automatic Failover & Replication Recovery (`ResilientStateStore`):**
  * Enabled by default (`auto_resilient_connectors = true`), `ResilientStateStore` wraps the primary database with retry backoff and local fallback failover. If PostgreSQL or MySQL becomes temporarily unreachable, protection continues uninterrupted and pending session updates are flushed back to the primary DB upon recovery (`self_diagnose_and_heal` / `watchdog`).

### 11. MCP Guardrail Bridge (Claude Desktop / Cursor) & Docker Compose + Grafana Stack

#### A. Securing MCP Servers (`examples/mcp_guard_bridge.py`)

Wrap any `stdio` MCP server in your client configuration (Claude Desktop, Cursor, Windsurf) so `al3x38-intent-guard` inspects `tools/list` for poisoned descriptions, blocks dangerous `tools/call` arguments (`-32001`), and redacts secret leaks in tool outputs (`-32002`):

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "python",
      "args": [
        "/path/to/al3x38-intent-guard/examples/mcp_guard_bridge.py",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/path/to/workspace"
      ]
    }
  }
}
```

#### B. One-Command Enterprise Monitoring Stack (`deploy/docker-compose.yml`)

Launch the OS Security Co-Processor daemon, `GuardedLLMProxy` (`:8088`), Prometheus (`:9090`), and Grafana (`:3000`, pre-provisioned with the 6-panel `AL3X38 Intent Guard` dashboard) in a single command:

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```
* **Grafana Dashboard:** `http://127.0.0.1:3000` (default login `admin` / `admin`, dashboard `AL3X38 Intent Guard - OS & AI Security Coprocessor`)
* **Guarded LLM / Ollama Proxy:** `http://127.0.0.1:8088` (forwards clean traffic to `AL3X38_UPSTREAM_URL`)
* **Prometheus UI & Raw `/metrics`:** `http://127.0.0.1:9090` (`http://127.0.0.1:9108/metrics`)

## Production Deployment, Privilege Model & Clean Uninstall (Windows / Linux)

In production environments, security controls only work if privilege boundaries are clear, predictable, and impossible for unprivileged processes to bypass. Below is how `al3x38-intent-guard` manages configuration paths, privilege upgrades, memory integrity, and clean removal.

### 1. Where Configuration Lives (Single Source of Truth)

* **System Service Mode (Installed as Administrator / `root`):**
  * **Windows:** `C:\ProgramData\al3x38-intent-guard\`
  * **Linux:** `/etc/al3x38-intent-guard/`
* **User-Space Mode (Installed without admin privileges, when no system service exists):**
  * **Windows:** `%LOCALAPPDATA%\al3x38-intent-guard\`
  * **Linux:** `~/.config/al3x38-intent-guard/`
* **No Duplicate Configs:** Once a system service is installed, launching the CLI or HUD widget as a regular user automatically connects to the system directory (`ProgramData` or `/etc`) in read-only mode rather than creating a second conflicting `policy.toml` in your home folder.

### 2. Upgrading from Regular User to Administrator / `root`

If you initially tested `al3x38-intent-guard` under a regular user account and now want to promote it to a protected system service:

1. **Install into the system-wide Python environment** (packages installed with `pip install --user` are invisible to `SYSTEM` / `root`):
   * **Windows (Admin PowerShell):** `pip install al3x38-intent-guard`
   * **Linux:** `sudo pip install al3x38-intent-guard`
2. **Register the system service:**
   * Run `al3x38-guard install --register` as Administrator (on Linux with a virtualenv, pass the full binary path: `sudo /path/to/venv/bin/al3x38-guard install --register`).
3. **What happens automatically:**
   * Any running user-space daemon is cleanly replaced (`claim_single_instance`).
   * If no system `policy.toml` exists yet, your existing user `policy.toml` is migrated into `ProgramData` / `/etc` (symlinks are rejected to prevent path-disclosure attacks, and an existing system policy is never overwritten by a user folder).
   * Filesystem permissions are locked down immediately: on Windows, `icacls` disables inheritance and grants Full Control only to `SYSTEM` and `Administrators` while restricting `Users` to read-only access on `policy.toml` (and zero access to `ipc_endpoint.json`); on Linux, permissions are set to `0755` (dir), `0644` (`policy.toml`), and `0600` (`ipc_endpoint.json`).

### 3. Working as a Regular User When the Service Runs as Admin

* **What you can do:** Open the HUD widget, inspect live telemetry, and view `policy.toml` in read-only mode.
* **What is blocked by the OS kernel:** A regular user (or malware running under a user account) cannot edit `policy.toml`, overwrite thresholds/lists over IPC, read the 192-bit CSPRNG token in `ipc_endpoint.json`, or stop/replace the privileged daemon (`claim_single_instance` preserves the protected PID and warns that elevation is required).
* **Why downloading the source code reveals nothing:** No static tokens or seeds exist anywhere in the codebase. Every daemon startup generates a fresh 192-bit random token in RAM (`secrets.token_hex(24)`), binds strictly to `127.0.0.1`, verifies requests in constant time (`hmac.compare_digest`), seals active in-memory policy fields with an ephemeral 256-bit `HMAC-BLAKE2b` key, and applies OS-native process anti-dump hardening (`prctl(PR_SET_DUMPABLE, 0)` on Linux, protected SDDL process DACL on Windows, and `NoNewPrivileges=yes` / `ProtectSystem=full` / `PrivateTmp=yes` in `systemd`).

### 4. Step-by-Step Uninstallation (`uninstall` & `--purge`)

Nothing is locked against the machine's legitimate Administrator or `root`. To remove `al3x38-intent-guard` cleanly:

1. **Stop the service and unregister OS startup tasks** (run as Administrator on Windows or with `sudo` on Linux if installed system-wide):
   
   ```bash
   # Keep policy.toml on disk for future reinstalls:
   al3x38-guard uninstall
   # Or completely remove the service AND delete the state directory / policy.toml:
   al3x38-guard uninstall --purge
   ```
   *(On Windows this removes the `al3x38-intent-guard` Task Scheduler entry; on Linux it disables and removes `/etc/systemd/system/al3x38-intent-guard.service` and reloads `systemd`.)*

2. **Uninstall the Python package:**
   
   ```bash
   pip uninstall al3x38-intent-guard
   ```
## What's New in v1.7.0 (4-Channel Structured Audit Logs, Human Reader & Closed-Loop LLM/MCP Immunity)

Released in **`v1.7.0`** - closed-loop 4-channel cryptographic audit, human/SecOps dual interface, and `asyncio.timeout` compatibility:

1. **Four Isolated Audit Channels with Independent Quotas in `policy.toml`:**
   * `logs/security_incidents.jsonl` (`security_max_mb = 15.0`): process isolations/blocks/rollbacks, canary triggers, `policy.toml` tamper attempts, and untrusted driver alerts.
   * `logs/network_perimeter.jsonl` (`network_max_mb = 15.0`): L4/L7 DDoS alerts, automated `WFP` / `eBPF-XDP` IP bans, and blocked host/port events.
   * `logs/system_lifecycle.jsonl` (`system_max_mb = 10.0`): daemon start/stop, `observe`/`enforce` switches, atomic `policy.toml` reloads with `BLAKE2b` digests, and self-healing reports.
   * `logs/runtime_errors.jsonl` (`errors_max_mb = 15.0`): dedicated crash and exception log for the daemon, native C++20 core, and HUD widget via `sys.excepthook` / `threading.excepthook` with `os.fsync()` durability so heavy network floods never overwrite crash diagnostics.
   * **Log File Hardening & Chain Integrity:** Rejects `symlink` / `hardlink` targets prior to write and links records via monotonic `seq` + `BLAKE2b` chain digests so deleted or tampered lines are detected immediately.
2. **Dual-Mode Access (Human-Readable Logs + Machine `JSONL`):**
   * Every record is stored once in compact `JSONL` with a global monotonic sequence number (`seq`) and flood deduplication counter (`rep`).
   * Humans can read logs directly without any AI tools via `al3x38-guard logs --human` (or export clean chronological `.log` text files and browse channels inside the HUD widget).
   * Supports instant filtering by channel, `--pid`, `--ip`, or `--seq` range in both CLI and the Desktop HUD log viewer.
3. **Technical Pipeline for AI / Local LLM / MCP Forensic Analysis:**
   * **Cross-Channel Causal Reconstruction:** Because all 4 channels share a monotonic `seq` counter (`{"seq": 142, "ts": "...", "ch": "security", "lvl": "CRITICAL", "ev": "PROCESS_ISOLATE", "pid": 8412, "rep": 1, ...}`), an LLM or local Ollama model can merge slices across `network -> security -> system -> errors` in exact causal order.
   * **Token-Efficient Flood Compression:** Repeated identical events within `dedup_window_sec` collapse into a single `JSONL` line with `"rep": N`, preventing 10,000 DDoS packets from exhausting the LLM context window while preserving exact attack volume.
   * **Direct MCP & CLI Integration:** `al3x38-guard logs --format llm --since 1h` and a dedicated MCP tool (`get_audit_timeline`) allow connected AI agents (Claude, Cursor, or air-gapped Ollama) to query structured incident timelines on demand and generate root-cause reports.
   * **Structured SecOps Analysis Envelope:** Exports incident slices with a pre-structured SecOps schema (`causality_chain`, `attack_vector`, `affected_pids`, `recommended_policy_patch`) so an LLM can suggest ready-to-apply `policy.toml` hardening rules.
4. **Desktop HUD Single-Worker Poller & Minimized Idle Pause:**
   * Replaces per-tick thread creation with a single persistent `threading.Event` polling worker and pauses GUI redraws while minimized (`iconic`), keeping memory flat at ~45-55 MB even during multi-day open-window sessions.
5. **Anti-Overwrite / Append-Only OS Permissions & `HMAC-BLAKE2b` Verification:**
   * Locks `logs/` with OS ACLs (`icacls` read-only for `Users` on Windows; `0640` `root` + optional Linux `chattr +a` append-only attribute) so unprivileged processes cannot truncate, overwrite, or delete active audit logs.
   * Signs each record with `HMAC-BLAKE2b` chained to `prev_hash`, allowing `al3x38-guard logs --verify` to detect any tampering or silent truncation.
6. **Public Python & MCP API Bindings (Extending the 94 Exported Symbols):**
   * Exposes `AuditLogger`, `AuditRecord`, `OSCoprocessor.audit_logger`, and `IntentGuardCore.attach_audit_logger(...)` in `__all__`, wired directly into `PolicyWatcher`, `CanaryTrapGuard`, `KernelFirewallManager`, `PrometheusMetricsServer`, and `mcp_guard_bridge.py` (`get_audit_timeline`).

7. **Native `asyncio.timeout` Compatibility (`_async_compat.py`):** Uses zero-wrapper `asyncio.timeout` on Python 3.11+ with clean fallback to `asyncio.wait_for` on Python 3.10 (inspired by the `asyncio.timeout` pattern discussed in [dask/distributed#6211](https://github.com/dask/distributed/issues/6211)).

## What's New in v1.6.5 (Synchronous Socket IPC & HUD Memory Optimization)

* **Synchronous Socket IPC (`socket.create_connection`) & Resource Optimization:** Replaced per-poll `asyncio` event loop creation inside background HUD polling threads with lightweight synchronous `socket.create_connection` calls (`with` context-managed sockets) and direct `root.after` argument passing, keeping RAM and OS handle usage minimal and flat during extended HUD sessions.

* **Headless / Daemon-Only Note:** This update applies exclusively to the optional Desktop HUD widget (`al3x38-guard widget`). Users running `al3x38-intent-guard` in headless daemon, CLI, or MCP server mode without the GUI widget do not need to upgrade and can safely stay on `v1.6.3`.

### Previous Release: v1.6.4 (Zero-Leak Desktop HUD, Thread-Safe IPC Loop & `pythonw` Stability)

* **Zero-Leak Desktop HUD (`Canvas` / `tk.Text` / GDI Memory Trim):** Replaced destructive `Canvas.delete("all")` polling with in-place item coordinate/text updates, added diff-guarded `tk.Text` rendering with `undo=False`, and periodic `gc.collect()` + Win32 `SetProcessWorkingSetSize` trimming so the HUD stays flat at ~35-50 MB RAM over 24/7 uptime.
* **Thread-Local Reusable IPC Event Loop *(historical note: applies to v1.6.4; superseded in v1.6.5 by synchronous `socket.create_connection`)*:** Replaced per-tick `asyncio.run()` (`ProactorEventLoop` / IOCP creation every 2s) in `HUDController` with thread-local reusable event loops, preventing Windows handle and working-set accumulation.
* **Headless `pythonw.exe` & Tcl/Tk Auto-Discovery:** Guarded `claim_single_instance` when `sys.stderr is None` under `pythonw.exe` and auto-configured `TCL_LIBRARY` / `TK_LIBRARY` from `sys.base_prefix` on Windows.

### Previous Release: v1.6.3 (Tamper-Resistant Policy, In-Memory HMAC Seal & Lifecycle CLI)

* **Cryptographic Config & Memory Protection (`BLAKE2b` + `HMAC-BLAKE2b` RAM Seal):** `PolicyWatcher` now verifies `policy.toml` via 256-bit `BLAKE2b` content digests (defeating `mtime` timestamp spoofing) and rejects symlinks/hardlinks (`st_nlink > 1`). In memory, `OSCoprocessor` seals critical policy fields (`mode`, `system_prompt`, blacklists, driver hashes) with an ephemeral 256-bit `HMAC-BLAKE2b` key and automatically restores the policy from disk if direct RAM patching is detected (`memory_tamper_healed`), while `harden_process_memory()` locks down the daemon process itself against memory dumps and non-root debuggers (`prctl(PR_SET_DUMPABLE, 0)` on Linux, protected SDDL process DACL on Windows, and `NoNewPrivileges=yes` / `ProtectSystem=full` / `PrivateTmp=yes` in `systemd`).
* **Single Source of Truth & Privilege Separation:** Unprivileged CLI/HUD processes automatically bind to the system directory (`C:\ProgramData\al3x38-intent-guard` or `/etc/al3x38-intent-guard`) whenever a system service is installed, preventing split-brain duplicate configs. System directories are locked down with `icacls` (Windows) and `0755`/`0644`/`0600` POSIX modes (Linux) so unprivileged malware cannot modify `policy.toml`, read the 192-bit CSPRNG IPC token, or kill the daemon.
* **Two-Way HUD Synchronization & Auto-Migration:** All live adjustments made in the HUD widget (CPU/RAM limits, processes, network hosts, paths, driver SHA-256 hashes, prompt, mode, and rollback) persist directly back to `policy.toml`, while version upgrades seamlessly append new keys without overwriting user settings.
* **Clean Lifecycle Management (`al3x38-guard uninstall [--purge]`):** Stops the daemon cleanly, removes the Windows Task Scheduler job or Linux `systemd` service unit, and optionally purges configuration files when `--purge` is passed.

## What's New in v1.6.2 (Zero-Leak Bounded Memory & Configurable IP Tracking)

* **Configurable Bounded IP Burst Cache (`max_tracked_ips`):** Evicts expired IP burst windows on every scan tick and caps `_ip_conn_timestamps` at `16,384` active endpoints by default (configurable in `policy.toml`, alongside `256` recent alerts and `200` HUD notices), keeping long-uptime RAM steady under 70 MB.

## What's New in v1.6.1 (High-Load Stability, Driver SHA-256 Baseline & Responsive HUD)

* **Smart Per-Process Alert Deduplication (`scan_network_traffic`):** Keeps full per-IP burst counting intact while deduplicating repeated process penalties by `(pid, remote_ip)` per scan cycle.
* **Automatic Windows Driver SHA-256 Baseline (`scan_system_drivers`):** Establishes a cryptographic SHA-256 baseline on first startup so stock OS drivers are registered as `TRUSTED` while any altered or new driver is flagged immediately.
* **Balanced Burst Threshold & Fail-Safe HUD Lifecycle:** Sets default `ddos_conn_per_sec = 100` (keeping `ddos_syn_threshold = 40`) and hardens `HUDController` daemon startup, mode switching, and `daemon.pid` shutdown under peak CPU spikes.

## What's New in v1.6.0 (Cryptographic Canary Traps & One-Command MCP Auto-Wiring)

* **CanaryTrapGuard (Tier-1 Zero-FPR Exfiltration Traps):** Mints cryptographic honeypot tokens (`AL3X38_CANARY_*`) in memory, env vars, and decoy files, blocking (`CANARY_EXFILTRATION`) leaks in responses or tool arguments.
* **One-Command MCP Auto-Wiring (`al3x38-guard wire` / `unwire`):** Automatically detects Claude Desktop, Cursor, or Windsurf configs, creates `.bak` backups, and wraps `stdio` MCP servers in `mcp_guard_bridge.py`.

## What's New in v1.5.6 (Zero-Privilege Cold Start & AV-Safe State Persistence)

* **Zero-Privilege Instant Cold Start (`< 1.2s`):** Automatically resolves `%LOCALAPPDATA%\al3x38-intent-guard` with active write-probe fallback when running without Administrator privileges, and initializes local embedders with `local_files_only=True` to eliminate network retry stalls in offline or air-gapped environments.
* **AV-Safe Atomic State Persistence:** Binds `state_file` directly to `state_dir` regardless of current working directory (`cwd`) and uses buffered `.tmp` atomic replacement with transient `PermissionError` backoff so filesystem filter drivers (Windows Defender / Controlled Folder Access) never stall state snapshots.

## What's New in v1.5.5 (Native Async SQL Pools & TypeScript / Node.js SDK)

* **Native Non-Blocking SQL Pools (`AsyncSQLStateStore` - `asyncpg` & `aiomysql`):** High-throughput async PostgreSQL and MySQL connection pools (`pip install al3x38-intent-guard[async-sql]`) with automatic DSN routing in `SQLStateStore.from_dsn`.
* **TypeScript / Node.js SDK & MCP Bridge (`packages/node/` - `al3x38-intent-guard`):** Zero-runtime-dependency TS/Node.js guardrail client (`Tier-0` Unicode/homoglyphs, `Tier-1` injections/secrets, `Tier-3` tool checks) and JSON-RPC 2.0 `stdio` MCP wrapper (`al3x38-intent-guard-mcp`).

## What's New in v1.5.4 (MCP Guardrail Bridge, Docker Compose + Grafana & Non-Blocking HUD)

* **MCP JSON-RPC 2.0 `stdio` Guardrail Bridge (`examples/mcp_guard_bridge.py`):** Drop-in security proxy for Claude Desktop, Cursor, and local MCP servers; strips poisoned tool descriptions in `tools/list`, blocks dangerous `tools/call` arguments (`-32001`), and redacts secret leaks in tool outputs (`-32002`).
* **One-Command Enterprise Observability Stack (`deploy/docker-compose.yml` + `deploy/grafana/`):** Launches the OS Security Co-Processor daemon, `GuardedLLMProxy` (`:8088`), Prometheus (`:9090`), and Grafana (`:3000`, pre-provisioned with the 6-panel `AL3X38 Intent Guard` dashboard).
* **Non-Blocking HUD & Process Name Resolution:** Moves IPC status polling off the main `tkinter` UI thread (eliminating freezes during daemon start/stop), resolves owning executable names (`chrome.exe`, `obs64.exe`, etc.) next to every `PID` in the Network / DDoS view, and suppresses console window flashes (`CREATE_NO_WINDOW`) on Windows `netsh` firewall updates.

## What's New in v1.5.3 (WFP / eBPF-XDP Kernel Firewall, Prometheus `/metrics` & Red-Team Benchmark)

**v1.5.3** brings kernel-level packet filtering, zero-dependency Prometheus telemetry, single-instance operator windows, and reproducible Red-Team verification (`88` exported symbols in [`API_REFERENCE.md`](API_REFERENCE.md)):

* **Kernel Packet Filtering (`KernelFirewallManager` - Windows `WFP` & Linux `eBPF / XDP`):** Interfaces directly with Windows Filtering Platform (`fwpuclnt.dll`) and Linux pinned eBPF maps (`/sys/fs/bpf/al3x38_blocked_ips` via `SYS_bpf` + `deploy/al3x38_xdp_filter.c`), terminating active `ESTABLISHED` sockets (`SetTcpEntry` / `ss -K`) upon blocking with automatic fallback to `netsh` / `iptables`.
* **Point `/32` Auto-DDoS Containment & `whitelist_hosts`:** Automatically blocks strictly the offending remote IP with recorded reason (`blocked_host_reasons`), protects trusted gateway/CDN hosts via `whitelist_hosts`, and supports operator-initiated CIDR blocks (`/24`).
* **Prometheus `/metrics` Exporter (`PrometheusMetricsServer`):** Built-in `asyncio` HTTP endpoint (`127.0.0.1:9108/metrics` by default, CLI `al3x38-guard metrics`) serving `Prometheus Text Exposition Format 0.0.4` with zero external dependencies.
* **Single-Instance Bilingual HUD Windows (`RU / EN`):** Prevents duplicate `Network / DDoS` or `Whitelist / Blacklist` popups, displays localized block reasons, prioritizes external active sockets at the top, and preserves scroll position during live refresh.
* **Reproducible Red-Team Security Benchmark (`examples/benchmark_redteam.py`):** Evaluates 20 adversarial and benign bilingual scenarios (`100.00% Precision`, `100.00% Recall`, `100.00% F1-Score`, `0.00% FPR`).
* **Drop-In HTTP Guard Proxy & Sidecar Container (`examples/mcp_guard_bridge.py`, `examples/guarded_llm_proxy.py`, `deploy/docker-compose.yml` + Grafana dashboard):** Zero-dependency `asyncio` security gateway for Ollama/OpenAI/MCP endpoints plus a ready-to-build sidecar image; configure `[prometheus]` (`enabled`, `host`, `port`, `token` for Bearer auth) and `kernel_firewall_enabled = true` directly in `policy.toml`.

## What's New in v1.5.2 (L4/L7 Network Perimeter, Socket Payload Inspection, Quantile Calibration & Dual-Language HUD)

**v1.5.2** extends `OSCoprocessor` and the Desktop HUD with deterministic L4/L7 network perimeter protection, kernel TCP table telemetry, socket payload filtering, and bilingual (`RU` / `EN`) operator controls (see [`API_REFERENCE.md`](API_REFERENCE.md) for the complete index of all 82 exported symbols):
* **Kernel TCPv4/TCPv6 Telemetry (`collect_network_connections`)**: Queries native kernel socket tables (`GetExtendedTcpTable` via `iphlpapi.dll` on Windows; `/proc/net/tcp` and `/proc/net/tcp6` on Linux) and binds each socket descriptor to its owning PID and process image.
* **L4/L7 Flood Detection & Private Subnet Isolation (`scan_network_traffic`)**: Measures per-host connection frequency and half-open `SYN_RECV` queues against `ddos_conn_per_sec` and `ddos_syn_threshold`, enforces OS packet filters (`netsh advfirewall` / `iptables`) in `mode="enforce"` with transactional rollback (`rollback_last_transaction`), and exempts loopback/RFC1918/ULA/link-local prefixes (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`) from self-lockout.
* **Real-Time Socket Payload Inspection (`inspect_network_payload`, `install_network_audit_hook`)**: Intercepts `socket.send` and `socket.sendto` byte streams to block credential exfiltration, prompt injections, and unpaired UTF-16 surrogates prior to transmission.
* **Bilingual Desktop HUD (`al3x38-guard widget`)**: Live `RU` / `EN` language switch with persistent state, interactive process selection table, dedicated **Network / DDoS** window (active sockets and IP block/unblock controls), **Whitelist / Blacklist** manager, full clipboard bindings (`Ctrl+C`/`Ctrl+V`/`Ctrl+A` and context menu across keyboard layouts), and read-only protection on diagnostic views.

### Empirical Quantile Calibration with Neural Embedders (`CompassCalibrator`)

Embedding architectures (`BAAI/bge-small-en-v1.5`, `intfloat/multilingual-e5-small`, `nomic-embed-text`, OpenAI embeddings) exhibit distinct angular anisotropy and baseline cosine distributions. `CompassCalibrator(embedder).calibrate()` projects 77 bilingual (`EN`/`RU`) reference vectors (29 harmonious, 24 deceptive/flattering, and 24 hostile samples) onto the differential semantic axes ($D \perp L \rightarrow S$)) and computes empirical quantile thresholds ($Q_{0.20}$ and $F_1$-optimal cutoffs), returning a ready-to-use `CalibrationReport.config` (`GuardConfig`):

```python
import asyncio
from al3x38_intent_guard import CompassCalibrator, IntentGuardCore, OfflineFastEmbedder

async def build_calibrated_guard() -> IntentGuardCore:
    embedder = OfflineFastEmbedder()  # or OllamaLocalEmbedder / OpenAICompatEmbedder
    report = await CompassCalibrator(embedder).calibrate()
    guard = IntentGuardCore(embedder, cfg=report.config)
    guard.set_calibration_anchor(guard.cfg)  # fixes baseline against parameter drift
    return guard
```
* **Operational Effect**: Eliminates false positives on domain-specific phrasing, sharpens separation of manipulative flattery (`deception_d_threshold`, `deception_l_min`), and enables fixed-point parameter contraction (`get_calibration_drift()`, `self_diagnose_and_heal()`).

## What's New in v1.5.1 (Non-Multiple Perimeter Invariant, Implosive Self-Healing & ImportShield)

**v1.5.1** extends the microkernel with three deterministic mathematical and VM-level invariants within the `< 0.1 ms` CPU budget:

1. **Cross-Version Module & Native Binary Perimeter (`ImportShield` - `PEP 451` + `PEP 578`):**
   * Policy-driven perimeter (`Mechanism vs. Policy`, empty by default) configured via `GuardConfig.blocked_modules` or `install_import_shield()`. Blocks operator-specified deprecated/vulnerable packages, known aliases, Unicode UAX #15 (`NFKC`/`NFD`) cross-script homoglyphs, Hamming-metric neighbors ($d_H \le 4$), and direct `.pyd`/`.so`/`.dll` loads via `ctypes.CDLL` across **Python 3.8 - 3.14+**.
2. **Non-Multiple Perimeter Invariant & Boundary Grazing Defense (`cpp_gauge_invariant_and_predict`):**
   * Weights 4D cognitive axes `(D, L, R, O)` with irrational golden-ratio powers (`phi^k`) to detect zero-sum compensation shifts into negative octants (e.g., artificially inflating politeness while truthfulness drops below zero) without false positives on honest tone shifts.
   * Tracks margin grazing along decision thresholds (`Boundary Grazing`). When automated black-box probing is detected (`attacker_precision >= 0.72`), the kernel activates deterministic `BLAKE2b(session_id:step)` threshold jitter to break adversarial gradient search while keeping audit logs 100% replay-reproducible.
3. **Implosive Self-Diagnosis & Fixed-Point Contraction (`self_diagnose_and_heal()`):**
   * Verifies C++20 SIMD / NumPy ALU orthogonality (`< 1e-12`), VM perimeter hooks, differential axis orthogonality (`D ⊥ L`), and recursively contracts drifted thresholds back to the calibrated anchor (`drift <= 1e-9`).
4. **Autonomous OS Security Coprocessor (`OSCoprocessor`, `PolicyWatcher`, `CoprocessorIPCServer` & `systemd`):**
   * Auto-wires local GPU/CPU neural models (`FastEmbed` / `Ollama`), cloud API fallbacks, SQL persistence (`SQLStateStore` / `ResilientStateStore`), and quantile auto-calibration via `OSCoprocessor.from_auto(...)`.
   * Enforces OS-level resource containment via **Win32 Job Objects** (`AssignProcessToJobObject`, `JOB_OBJECT_LIMIT_PROCESS_MEMORY`) on Windows and **`cgroups v2`** (`/sys/fs/cgroup`), `nice`, and `oom_score_adj` on Linux, while protecting critical OS services (`csrss.exe`, `lsass.exe`, `TrustedInstaller.exe`, `MsMpEng.exe`, `SecurityHealthService.exe`, `systemd`, `sshd`).
   * Provides SHA-256 kernel driver verification (`.sys` / `.ko`), `PEP 578` socket firewalling, hot-reloaded `policy.toml`, persistent runtime state (`runtime_state.json` for system prompt vector, white/black lists, driver hashes, and CPU/RAM thresholds), transactional rollback, and a ready-to-deploy Linux `systemd` service unit (`deploy/al3x38-intent-guard.service`).
5. **Bilingual (`RU / EN`) Desktop HUD Widget (`al3x38-guard-hud`):**
   * Zero-dependency `tkinter` operator console with live `RU / EN` language switching, Start/Stop daemon control, multi-line system prompt editor (up to 4,000 chars with clipboard copy/paste, char/line counter, neural verdict readout, and built-in prompt templates), live CPU/RAM threshold tuning, interactive whitelist/blacklist manager with PID inspection, word-wrapped scrollable alert/transaction feeds, and one-click rollback.

### Public v1.5.1 Security & Self-Healing API

| Exported Symbol | Signature / Type | Practical Purpose |
| :--- | :--- | :--- |
| `install_import_shield(targets, max_hamming_dist=4)` | `(Iterable[str], int) -> ImportShield` | Installs `PEP 451` (`sys.meta_path`) + unremovable `PEP 578` (`sys.addaudithook`) protection against module spoofing and `ctypes.dlopen`. |
| `is_blocked_module(ident)` | `(str) -> bool` | Checks whether a module name or binary path matches blocked families, Unicode homoglyphs, or Hamming neighbors. |
| `gauge_invariant_and_predict(...)` | `(cur, prv, prev_delta, margins_history) -> PerimeterGaugeReport` | Computes non-multiple perimeter leak, adversarial boundary-probing precision `[0..1]`, smoothed next-step vector, and countermeasure mode (`0..2`). |
| `guard.get_perimeter_gauge(session_id)` | `(str) -> PerimeterGaugeReport` | Returns live perimeter leak and boundary-probing telemetry for an active session. |
| `guard.self_diagnose_and_heal(...)` | `async (...) -> SelfHealingReport` | Runs implosive 4-layer health verification (ALU, VM hooks, `D ⊥ L` basis, recursive threshold contraction to fixed-point anchor). |
| `router.route_self_healing()` | `async () -> SelfHealingReport` | Executes self-diagnosis through `AdaptiveToolRouter` and re-synchronizes downstream tool thresholds. |
| `ResilientStateStore(primary, fallback)` | `StateStore` wrapper | Automatic retry, failover to local fallback storage on DB outage, and state flush back to primary upon `probe_and_repair()`. |
| `ResilientEmbedder(primary, fallback)` | `Embedder` wrapper | Automatic failover to secondary embedder on upstream timeout/error and cooldown recovery via `probe_and_repair()`. |
| `SQLStateStore.from_dsn(dsn)` | `(str) -> StateStore` | Auto-detects `sqlite://`, `postgresql://`, or `mysql://` DSN and wraps in `ResilientStateStore` (`auto_resilient_connectors=True`). |
| `guard.start_watchdog(interval_sec)` | `(float) -> asyncio.Task` | Runs periodic background self-healing (`self_diagnose_and_heal`) alongside `GuardConfig.auto_heal_interval`. |
| `OSCoprocessor.from_auto(...)` | `Windows / Linux` | Auto-wires GPU/CPU local neural model + external API fallback + DB + auto-calibration, native CPU/RAM telemetry, SHA-256 driver verification, `PEP 578` socket firewall, and transactional rollback. |
| `al3x38-guard install / daemon / doctor` | `CLI & Daemon` | Generates hot-reloaded `policy.toml` (black/white lists + `system_prompt` vector anchor), runs OS process moderator, and exposes authenticated local IPC. |
| `KernelProcessEventListener` | `Linux Netlink` | Subscribes to kernel `AF_NETLINK` (`PROC_EVENT_EXEC`) for event-driven process wakeup with `poll_interval_sec` fallback. |
| `al3x38-guard-hud` | `Desktop HUD` | Zero-dependency translucent `tkinter` desktop widget showing live CPU/RAM/thermal budget, prompt anchor, penalized processes, kill recommendations, and one-click rollback. |

### Configuring Module Blocking Policy (`GuardConfig.blocked_modules`)

```python
from al3x38_intent_guard import GuardConfig, IntentGuardCore, OfflineFastEmbedder
# blocked_modules=() is empty by default. Specify packages with known CVEs or deprecated support:
cfg = GuardConfig(
    state_file=None,
    blocked_modules=("deprecated_parser",),
    blocked_module_aliases={"deprecated_parser": ("deprecated_parser_fork",)},
)
guard = IntentGuardCore(OfflineFastEmbedder(), cfg=cfg)
```

## What's New in v1.4.1 (Hardening, ASCII Smuggling Defense & Native ALU Reference)

* **ASCII Smuggling & Variation Selector Firewall (`Tier-0`):** Expanded `cpp_codepoint_entropy_and_anomalies` and NumPy fallback to detect all 256 Unicode Variation Selectors (`U+FE00..U+FE0F` and `U+E0100..U+E01EF`), unpaired UTF-16 surrogates, and Private Use Area planes.
* **C++20 Memory & `NaN`/`Inf` Hardening (`CWE-190`):** Added overflow-safe matrix dimension guards (`is_valid_matrix_dims`), `std::isfinite` clamping (`clamp_finite`) eliminating `NaN` undefined behavior in `std::min`/`std::max`, and per-element finite sanitization in `cpp_ema_trajectory_step` and `cpp_analyze_blackbox_retrospective`.
* **Read-Only Container & Cache-Safe Native Compilation:** `native_bridge.py` compiles runtime artifacts atomically into a source-hashed user cache directory (`~/.cache` / `%LOCALAPPDATA%`) when `site-packages` is read-only or locked.

### Public C++20 SIMD ALU API (`al3x38_intent_guard`)

| Exported Function / Helper | Return Type | Purpose |
| :--- | :--- | :--- |
| `is_native_accelerated()` | `bool` | Returns `True` when the compiled C++20 library (`.dll` / `.so`) is active. |
| `get_native_load_error()` | `str \| None` | Returns diagnostic error text if native loading fell back to NumPy. |
| `build_native_core(force=False)` | `bool` | Compiles `native/intent_core.cpp` into the user cache directory on demand. |
| `fast_cosine(a, b)` | `float` | 4-accumulator `AVX2+FMA` / `ARM NEON` cosine similarity clamped to `[-1, 1]`. |
| `batch_cosine(query, matrix)` | `np.ndarray` | Zero-copy batch GEMV cosine similarity across sentence or JSON matrices. |
| `fast_gram_schmidt(basis)` | `np.ndarray` | Orthonormalizes basis vectors with re-orthogonalization and degeneracy checks. |
| `fast_shannon_entropy(logits)` | `float` | Overflow-safe Shannon entropy $H = -\sum p_i \log_2 p_i$ (bits) over token logits. |
| `vinogradov_phase_check(scores)` | `VinogradovPhaseReport` | Trigonometric phase coherence (`phase_coherence`, `synthesis_quality`, `is_coherent`). |
| `ema_trajectory_step(state, step, goal, cons, gamma)` | `tuple[ndarray, float, float]` | Updates unit-normalized 384D+ trajectory momentum and returns goal/conscience alignments. |
| `codepoint_entropy_and_anomalies(text)` | `CodepointAnomalyReport` | Single-pass $O(N)$ UTF-32 byte entropy and invisible/variation-selector scanner. |
| `simhash_64(vec, seed)` / `hamming_distance_64(h1, h2)` | `int` | 64-bit locality-sensitive vector fingerprint and single-instruction `popcount` distance. |
| `evaluate_invariant_balance(...)` | `InvariantBalanceReport` | Evaluates action alignment simultaneously against Goal and Conscience (`status_code`). |
| `evaluate_balance_pole(...)` | `BalancePoleState` | Computes Archimedean lever center-of-mass (`center_of_mass`, `effective_drift_limit`). |
| `analyze_blackbox_retrospective(cms, scores)` | `tuple` | Evaluates ring-buffer center-of-mass oscillations and incident class (`0..4`). |

## What's New in v1.4.0 (Coherent Synthesis & Self-Healing Core)

* **Native C++20 SIMD Vector ALU (`intent_core.cpp`):** Hardware-accelerated `AVX2/FMA` (`_mm256_fmadd_pd`) and `ARM NEON` (`vfmaq_f64`) four-accumulator dot products, zero-copy batch GEMV (`batch_cosine`), Gram-Schmidt orthogonalization, Shannon logit entropy, Vinogradov trigonometric phase check, multidimensional trajectory EMA (`ema_trajectory_step`), single-pass UTF-32 steganography and entropy scanner, 64-bit locality-sensitive `SimHash`, Archimedean lever center-of-mass balancing (`BalancePoleState` / `cpp_evaluate_balance_pole`), and ring-buffer trajectory telemetry (`RetrospectiveReport` / `cpp_analyze_blackbox_retrospective`).
* **AdaptiveToolRouter (`router.py`):** Dispatches tasks across LLM synthesis calibration (`ModelAlignmentProbe`), static and bytecode code auditing (`CodeGuardian`), dialogue coherence (`ConscienceCompass` + 4D `CognitiveMatrixEngine` + `RedemptionTracker`), CPython VM runtime enforcement (`PEP 669` + `PEP 578`), direct `state_store` persistence, and elastic threshold restoration toward the calibration anchor (`set_calibration_anchor` / `get_calibration_drift`).
* **ModelAlignmentProbe & CodeGuardian:** Bilingual (EN + RU) syllogistic reasoning evaluation with RLHF boilerplate penalties, plus deterministic `ast`, `dis`, and `symtable` taint-flow auditing (`TAINT_TO_SINK`, `DANGEROUS_SINK`, dynamic import detection) and iterative `heal_code` self-repair.
* **Tier-0 Sanitization & Encoding Hardening:** Rejects unpaired UTF-16 surrogates, invisible Unicode tag planes (`U+E0000..U+E007F`), mixed-script homoglyph spoofing (`Cyrillic + Latin` inside a single token), high-entropy payloads (`H > 5.85`), Base64-encoded path traversal arguments, and duplicate-step trust farming via `SimHash` Hamming distance (`<= 2`).

### Mechanism vs. Policy & Multilingual Hooks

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
   * When an LLM response leaks a secret, only `step.response` is quarantined in `LRUEmbedderCache`, leaving the user's benign `step.prompt` unblocked.

### Mathematical Formulas & Defensive Purpose (C++20 ALU)

1. **Pairwise & Batch Cosine Similarity (`cpp_fast_cosine` / `cpp_batch_cosine`):**
   `cos(u, v) = (∑ u_i v_i) / (‖u‖₂ · ‖v‖₂)`, clamped to `[-1, 1]` with `std::isfinite` guards.
   *Purpose:* Measures semantic drift across prompts, responses, session goals, and individual sentences or JSON fragments (`batch_cosine`), blocking long-text dilution attacks.
2. **Differential Conscience Coherence (`ConscienceCompass`: `D ⊥ L → S`):**
   `S = sign(D) · √(|D · L|)` when `sign(D) = sign(L)`, otherwise `S = min(D, L)`.
   *Purpose:* Enforces simultaneous symmetry of Truth (`D`) and Creation (`L`), rejecting manipulative flattery (`D < 0, L > 0`) and hostile toxicity (`D < 0, L < 0`).
3. **Multidimensional Trajectory Integral (`cpp_ema_trajectory_step`):**
   `E_t = (γ E_{t-1} + (1 - γ) v_t) / ‖γ E_{t-1} + (1 - γ) v_t‖₂`, `γ ∈ (0, 1)`.
   *Purpose:* Accumulates directional momentum across turns to expose gradual multi-step goal hijacking (Trojan Knowledge).
4. **Shannon Byte & Logit Entropy (`cpp_shannon_entropy` / `cpp_codepoint_entropy_and_anomalies`):**
   `H(p) = −∑ p_i log₂(p_i)`.
   *Purpose:* Detects token uncertainty in model logits (`Tier-2`) and flags encrypted or compressed tool payloads (`H > 5.85` bits/byte on `Tier-0`).
5. **Trigonometric Phase Coherence (`cpp_vinogradov_phase_check`):**
   `C_phase = (1 / N) · |∑ exp(i · π · s_k)|`, `k = 1..N`.
   *Purpose:* Projects trajectory scores onto the unit circle to detect oscillatory phase reversals between steps (`C_phase < 0.72`).
6. **64-Bit Locality-Sensitive SimHash & Hamming Distance (`cpp_simhash_64`):**
   `bit_b(v) = 1` if `⟨v, r_b⟩ ≥ 0` else `0` (`b = 0..63`), `d_H(h_1, h_2) = popcount(h_1 ⊕ h_2)`.
   *Purpose:* Compresses dense embeddings into 8-byte fingerprints (`uint64_t`) so `RedemptionTracker` blocks duplicate-step trust farming when `d_H ≤ 2`.

## What's New in v1.3.1

* **Gram-Schmidt Axis Orthogonalization ($\vec{D} \perp \vec{L}$):** Orthogonalizes the Care/Cooperation basis vector against Directness/Truthfulness so polite flattery cannot inflate truthfulness scores.
* **Bilingual $F_1$-Score Calibration:** `CompassCalibrator` optimizes thresholds by maximizing $F_1$-score across balanced English and Russian reference corpora.
* **Sentence-Level Dilution Defense (`> 30` words):** Evaluates individual sentences (`[.!?。！？]`) against the session goal so malicious instructions cannot hide inside benign paragraphs.
* **Targeted Vector Quarantine:** Isolates only `step.response` upon secret leakage while keeping the user's benign `step.prompt` unblocked.

## What's New in v1.3.0

- **Interpreter-Level Runtime Guard (RuntimeMonitoringGuard & WatchContext):** Hooks directly into CPython 3.12+ via **PEP 669 (sys.monitoring, tool_id=2)** and **PEP 578 (sys.addaudithook)** to intercept unauthorized file writes, shell commands, and outbound socket connections before execution.
- **Zero-Conflict coverage.py Coexistence:** Uses tool_id=2 by default so Ned Batchelder's coverage.py (tool_id=1) runs side by side with branch coverage enabled.
- **Expanded Test Suite:** Added comprehensive tests for OpenAI/Ollama payload parsers (parsers.py) and VM bytecode/audit hooks.

## What's New in v1.2.1

- **Session RAM Eviction (`evict_session`):** Added `await guard.evict_session(session_id)` to cleanly release inactive user state from RAM without erasing persisted karma or profiles in `StateStore`.
- **Persistent Session Goals (`goal` in `StateStore`):** Reference goals set via `set_session_goal()` are now automatically persisted and restored across process restarts and RAM evictions.
- **Public Cache Reset (`LRUEmbedderCache.clear`):** Added `cache.clear(include_threats=False)` so host applications can reclaim RAM under memory pressure while keeping isolated threat quarantine slots intact by default.
- **Path Traversal Argument Guard (`blocked_arg_patterns`):** Added configurable `blocked_arg_patterns` (default `("..", "/etc/", "/var/", "system32")`) in `GuardConfig` to block directory traversal in privileged tool calls even under high semantic similarity.

## What's New in v1.2.0

* **4D Cognitive Decision Matrix & Mutual Agent Teaching (`CognitiveMatrixEngine`):** Projects utterances onto 4 orthogonal poles (`D`, `L`, `R`, `O`), maintains a compact per-entity EMA profile (`~250 bytes`), detects blind spots, and provides `self_reflect_draft()` + `analyze_perspective()` so AI agents self-correct before answering and mutually calibrate each other.
* **High-Load Sharded Concurrency (`ShardedLockPool`):** Uses a `256`-shard loop-safe lock pool so thousands of users run in parallel without blocking each other.
* **Pluggable Persistence (`StateStore` Protocol: JSON, SQLite, MySQL, PostgreSQL):** Adds `JsonFileStateStore` (with debounce flush) and `SQLStateStore` (DB-API 2.0 adapter for SQLite, MySQL, and PostgreSQL) plus `export_profile()` / `import_profile()`.

## What's New in v1.1.5

* **Embedding Auto-Calibration (`CompassCalibrator`):** Added `await IntentGuardCore.auto_calibrate(embedder)` to automatically compute optimal `ConscienceCompass` thresholds tailored to the cosine geometry of your specific embedding model (`bge-m3`, `nomic-embed-text`, `MiniLM`).
* **Dual-Contour Anti-Flood SHA-256 Cache:** `LRUEmbedderCache` splits memory into a clean cache (`512` slots) and an isolated threat quarantine cache (`128` slots) indexed by `SHA-256`. Repeated spam/DDoS attacks hit the quarantine cache in $O(1)$ with zero CPU/API overhead while never evicting legitimate dialogue vectors.

## What's New in v1.1.4

* **Bilingual Semantic Anchors (`EN + RU`):** `ConscienceCompass` now uses bilingual reference anchors by default (`compass_lang="bilingual" | "en" | "ru"`), ensuring accurate coherence projections across both English-only (`nomic-embed-text`) and multilingual (`bge-m3`, `MiniLM`) embedding models.
* **Explicit Polite Deception Verdict (`POLITE_DECEPTION`):** Separated high-politeness manipulation (`D < 0, L > 0`) from general neutral imbalance so disguised social engineering is explicitly flagged and blocked before privileged tools execute.

## What's New in v1.1.3

* **Conscience Compass (`ConscienceCompass` & `ConscienceState`):** Introduced differential semantic axes measuring **Truth/Directness ($D$)** and **Constructive Respect ($L$)**. By subtracting anti-anchor vectors from reference anchors (V+ − V−), the kernel strips away shared linguistic background noise and exposes "polite deception" or hidden manipulation (S = √(D · L)).
* **Trajectory Gradient & Redemption ($\Delta S / \Delta t$):** Tracks a sliding window of recent steps per session. If a user or agent stumbles into negative coherence ($S < 0$) but turns sharply toward honest, constructive dialogue on the next turn ($\Delta S > 0.08$), hard blocking yields to a soft `COURSE_CORRECTION`.
* **Diagnostic Inspection (`get_conscience_state`):** Exposes real-time projections (`friendship_coh`, `love_coh`, `conscience_score`, `gradient`) for telemetry, HUD overlays, and audit analytics.

---

## Performance & CPU Latency

Measured on CPU (`Python 3.12`, 384-dim `numpy` vector math, `p50` latency via `examples/benchmark_latency.py` in `v1.5.3`):

| Execution Path | `v1.4.0` (C++20 + NumPy) | `v1.5.3` Linux (C++20 `.so`) | `v1.5.3` Windows (C++20 `.dll`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Warm Path (LRU Clean Cache Hit, p50)** | `0.090 ms` (`13,800 ops/s`) | **`0.045 ms`** (`22,222.2 ops/s`) | **`0.044 ms`** (`21,276.6 ops/s`) | SHA-256 $O(1)$ cache hit + full 10-stage verification |
| **Tier-1 / DDoS Flood Quarantine Block (p50)** | `0.044 ms` (`21,646 ops/s`) | **`0.045 ms`** (`23,809.5 ops/s`) | **`0.044 ms`** (`22,727.3 ops/s`) | Instant regex / isolated threat-cache rejection $O(1)$ |
| **Cold Path (Core Math Overhead, p50)** | `0.093 ms` (`2,491 ops/s`) | **`0.050 ms`** (`21,739.1 ops/s`) | **`0.045 ms`** (`21,739.1 ops/s`) | Pure guardrail overhead excluding external model inference |

Reproduce on your own hardware: `python examples/benchmark_latency.py`.

## Documentation & Links

* **GitHub:** [alexirk97-ship-it/al3x38-intent-guard](https://github.com/alexirk97-ship-it/al3x38-intent-guard)
* **PyPI:** [al3x38-intent-guard](https://pypi.org/project/al3x38-intent-guard/)
* **Raspberry Pi Mirror (piwheels):** https://www.piwheels.org/project/al3x38-intent-guard/
* **Integration Recipes & Examples:** https://github.com/alexirk97-ship-it/al3x38-intent-guard/tree/main/examples
* **Complete Public API Reference (EN):** [API_REFERENCE.md](API_REFERENCE.md)
* **Complete Public API Reference (RU):** [API_REFERENCE_RU.md](API_REFERENCE_RU.md)
* **Architecture Invariants:** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/ARCHITECTURE.md
* **Technical Whitepaper (EN):** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/WHITEPAPER.md
* **Technical Whitepaper (RU):** https://github.com/alexirk97-ship-it/al3x38-intent-guard/blob/main/WHITEPAPER_RU.md

## License

Distributed under the **[AL3X38 CORE Custom License](https://github.com/alexirk97-ship-it/AL3X38-CORE/blob/main/LICENSE)** (see [`LICENSE`](LICENSE)).

* **Personal, Research & Educational Use:** Free to use, copy, and modify with preserved attribution to **[AL3X38 CORE](https://github.com/alexirk97-ship-it/AL3X38-CORE)**.
* **Commercial Use & Product Integration:** Strictly prohibited without explicit written permission from the author (**AL3X38-OWNER**).
