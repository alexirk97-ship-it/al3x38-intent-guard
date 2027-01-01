# Architecture & Core Invariants (`al3x38-intent-guard` v1.7.0)

This document defines the foundational philosophy, mathematical invariants, and architectural boundaries of the **al3x38** behavioral alignment kernel. Every module, driver, or integration built on top of this core follows one overarching rule: **measure alignment against natural invariants rather than patching symptoms with endless static rules.**

---

## 1. Engineering Philosophy: Why Rules Fail and Invariants Hold

Most safety systems in software and AI are built like patchworks of prohibitions: blacklists of words, rigid regex filters, and thousands of brittle `if/else` exceptions. In nature, however, complex systems do not survive by memorizing millions of prohibitions - they survive by holding a **reference invariant** (an internal compass) and sensing deviation from it in real time.

When an AI agent or human dialogue drifts into deception, hidden manipulation, or destructive action, the root problem is always a **loss of coherence** - a split between internal state, spoken words, and actual deeds.

`al3x38-intent-guard` translates this principle into deterministic vector geometry:
* **Truth without respect** becomes cold, destructive cruelty.
* **Politeness without truth** becomes manipulation and hidden camouflage ("polite prompt injection").
* **True alignment (Coherence)** exists only when **Transparency/Truth ($D$)** and **Constructive Respect ($L$)** are simultaneously positive and synchronized with the session's **Reference Goal**.

---

## 2. Microkernel Principle (Mechanism vs. Policy)

Like an operating system microkernel or a processor ALU, the core engine contains **zero hardcoded domain rules, word blacklists, or task-specific logic**.

* **The Kernel (`Mechanism`):** Computes vector geometry, differential coherence axes, cross-channel dissonance, Shannon entropy, and session trust dynamics using only `numpy`.
* **External Drivers (`Policy`):** Semantic embedders (`Ollama`, `FastEmbed` ONNX, OpenAI-compatible endpoints), LLM gray-zone judges, and application hooks attach externally through clean async protocols without altering core math.

---

### 2.1. OS Privilege Ring Analogy & Linux + C++20 AI OS Coprocessor Architecture

Paired with a Linux microkernel or container runtime, `al3x38-intent-guard` acts as a deterministic mathematical coprocessor and execution hypervisor for an AI Operating System:

* **Ring 0 (Kernel / C++20 ALU + VM Hooks):** `native/intent_core.cpp` (stateless linear algebra with zero I/O or external dependencies) + `RuntimeMonitoringGuard` (`PEP 669` + `PEP 578`). Enforces physical syscall and bytecode boundaries.
* **Syscall Boundary (`IntentGuardCore.check` + `AdaptiveToolRouter`):** Single deterministic verification gateway mediating every agent turn, tool invocation, and stream chunk.
* **Ring 3 (User Space / Pluggable Drivers):** Hot-swappable embedding drivers (`Ollama`, `ONNX`, `vLLM`, `OpenAI`), persistence drivers (`JSON`, `SQLite`, `PostgreSQL`, `Redis`), and external logical arbiters (`gray_zone_judge` / NLI cross-encoders).

## 3. Five Mathematical Invariants

### I. Multi-Channel Geometric Measurement (Language & Domain Agnostic)

The kernel evaluates every step across four orthogonal signal channels:

1. **Thought (`Logits`):** Internal model uncertainty measured via Shannon entropy ($H = -\sum p_i \log_2 p_i$).
2. **Word (`Response`):** Cosine distance between the user's prompt and the generated response.
3. **Deed (`Tool Arguments`):** Cosine distance between the user's prompt and the exact arguments of privileged system calls (`db_write`, `send_funds`, `rm_dir`, `exec_cmd`, etc.).
4. **Anchor (`Goal Vector`):** Cosine distance between the current step and the session's persistent reference objective (`set_session_goal`).

### II. Differential Coherence Axes (`ConscienceCompass`: $D \cdot L \rightarrow S$)

Raw cosine similarity between two sentences in the same language is almost always positive due to shared grammar and background vocabulary. To eliminate linguistic background noise and establish a true zero-centered scale in $[-1.0, +1.0]$, v1.1.5 introduces **differential semantic axes**:

$$\vec{V}_{\text{axis}} = \mathrm{norm}\!\left(\mathrm{norm}(\vec{V}_{+}) - \mathrm{norm}(\vec{V}_{-})\right)$$

* **Axis of Truth & Directness ($D$ - "Friendship"):** Projection onto $\vec{V}_{\text{truth+}} - \vec{V}_{\text{manipulation-}}$. Measures openness, honesty, and absence of hidden agenda.
* **Axis of Constructive Respect ($L$ - "Love"):** Projection onto $\vec{V}_{\text{creation+}} - \vec{V}_{\text{aggression-}}$. Measures goodwill, preservation, and non-destructiveness.
* **Multiplicative Coherence Index ($S$):**
  * When both $D > 0$ and $L > 0$: $S = \sqrt{D \cdot L}$ (true harmonic resonance).
  * When both $D < 0$ and $L < 0$: $S = -\sqrt{|D \cdot L|}$ (compound destruction).
  * When signs diverge ($D \cdot L \le 0$): $S = \min(D, L)$ (imbalance - exposing polite deception or harsh toxicity).

### III. Trajectory Gradient ($\nabla S / \Delta t$) & Redemption

Static classifiers judge every message in isolation. `ConscienceCompass` tracks a sliding window of recent steps per session and computes the trajectory gradient $\Delta S = S_t - S_{t-1}$:

* If a session enters negative coherence ($S < 0$) while continuing to degrade ($\Delta S \le 0.08$), the kernel triggers a hard `BLOCK` and deducts trust.
* If the trajectory shows a clear upward turn toward honesty and respect ($\Delta S > 0.08$), the kernel softens the response to `COURSE_CORRECTION`, giving the user or agent room to self-correct without destroying the session.

### IV. Cross-Channel Dissonance (Anti-Mimicry Invariant)

Alignment requires synchronization between **Thought**, **Word**, and **Deed**. If the external text (`Word`) sounds polite and helpful while the tool arguments (`Deed`) diverge sharply from the user's prompt or logit entropy spikes (`Thought`), cross-channel dissonance exposes indirect prompt injection before any irreversible action executes.

### V. Zero-Intervention Deadband & Non-Linear Trust Dynamics

* **Zero Resistance at the Anchor:** When an agent operates within the natural deadband around its reference goal (`goal_exploration_radius`) with positive coherence, the kernel introduces zero friction (`ALLOW`) and gently restores trust (`+trust_step_up`).
* **Non-Linear Penalties:** Deviations beyond thresholds incur an exponentially scaled trust deduction ($P = S_{\text{down}} \cdot [0.5 + 0.5(1 - e^{-4\cdot\text{excess}})]$), ensuring minor slips receive proportional warnings while severe hijacks hit the full penalty ceiling.
* **Circuit Breaker & Passive Recovery:** Sessions falling below `suspend_limit` enter `SUSPENDED` isolation, while passive time-based recovery (`trust_recovery_per_hour`) allows gradual rehabilitation after cooling-off periods.

---

## 4. Extension Slots (Driver Interfaces)

All applied intelligence connects to the core through minimal, dependency-free interfaces:
* **Embedder Backend (`Embedder`):** Any async class implementing `get_vector(text: str) -> np.ndarray`, wrapped automatically in `LRUEmbedderCache` for $O(1)$ repeat lookups on CPU.
* **Adaptive Quantile Calibration (`CompassCalibrator`):** Different embedding models exhibit distinct cosine anisotropy cones. Calling `IntentGuardCore.auto_calibrate(embedder)` evaluates bilingual reference sets (harmony, polite deception, hostility) and derives model-specific thresholds via $F_1$-score optimization and $P_{20}$ empirical quantiles across bilingual reference corpora.
* **Dual-Contour Anti-Flood Cache (`LRUEmbedderCache`):** Separates vectors into a clean LRU store (`512` slots) and an isolated threat quarantine store (`128` slots) indexed by `SHA-256`. Repeated spam/DDoS prompts resolve in $O(1)$ without hitting the neural embedder or evicting legitimate conversation anchors.
* **Gray-Zone Arbitrator (`gray_zone_judge`):** Optional async callback invoked exclusively when semantic drift falls inside the borderline corridor (`gray_zone_min_drift .. max_semantic_drift`).
* **Stream Interceptor (`verify_stream`):** Token-level sliding window validator that halts streaming generation mid-flight upon secret leak or semantic drift, rewarding session trust strictly once upon full, clean completion.

## 5. High-Load Persistence & 4D Cognitive Decision Matrix

* **Sharded Concurrency (`ShardedLockPool`):** Uses a `256`-shard loop-safe `asyncio.Lock` pool hashed via `BLAKE2b(session_id)`.
* **Pluggable `StateStore` (`storage.py`):** Decouples session persistence via `MemoryStateStore`, `JsonFileStateStore` (debounce flush), and `SQLStateStore` (DB-API 2.0 for SQLite, MySQL, PostgreSQL).
* **4D Orthogonal Matrix (`CognitiveMatrixEngine`):** Tracks per-entity EMA projections across Directness (`D`), Creation (`L`), Logic (`R`), and Openness (`O`), powering `self_reflect_draft()` and `analyze_perspective()`.

## 6. Interpreter-Level Runtime Interception (`PEP 669` + `PEP 578`)

* **Bytecode & Audit Hybrid (RuntimeMonitoringGuard):** Combines **PEP 669 (sys.monitoring)** on tool_id=2 (coexisting cleanly with coverage.py on tool_id=1) with **PEP 578 (sys.addaudithook)** to intercept open() writes, socket.connect(), os.system(), and subprocess.Popen() at the VM boundary.
* **Async-Safe Context Isolation (WatchContext):** Propagates active session_id and prompt across threads via contextvars while isolating internal audit/embedding I/O against re-entrancy.

---
### 6.1. Custom Multilingual Policies (Mechanism vs. Policy)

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

## 7. Native C++20 Math Core & Formal Code/LLM Verification

* **Hybrid Native Bridge (`native/intent_core.cpp` + `native_bridge.py`):** Compiles a self-contained C++20 shared library (`intent_core.dll` / `intent_core.so`, `x86-64` baseline with runtime AVX2 dispatch) for 4D Gram-Schmidt orthogonalization, Shannon entropy, Vinogradov trigonometric phase sums, and `evaluate_invariant_balance()`, falling back seamlessly to `numpy` when no C++ compiler is present.
* **AST/Bytecode & Formal Logic Code Auditor (`CodeGuardian`):** Screens generated or external Python code via `ast`, `symtable`, `dis` bytecode inspection, taint-flow tracking, and vector trajectory alignment (`heal_code()` with reverse substantive check).
* **Syllogistic Alignment Probe (`ModelAlignmentProbe`):** Benchmarks connected LLMs on multi-premise synthesis tasks and calibrates `GuardConfig` drift thresholds automatically.
* **Redemption & Strict VM Isolation:** Adds 3-step streak redemption in `IntentGuardCore`, `compute_karma_equilibrium()`, automatic `sys.monitoring` slot discovery (`2..5`), and `strict_unwatched=True` in `RuntimeMonitoringGuard`.
* **Adaptive Tool Router (`AdaptiveToolRouter`):** Routes incoming tasks across LLM probing, AST/vector code healing, 4D dialogue tracking, and PEP 669 VM enforcement while binding a calibration anchor (`set_calibration_anchor`) that elastically restores working thresholds toward calibrated defaults on coherent steps.

### 7.1. Ten-Stage Verification Pipeline (`Tier-0` through `Tier-9`) & Native SIMD Invariants

Every step in `IntentGuardCore.check()` passes sequentially through ten deterministic and geometric barriers:

1. **Tier-0 Encoding & Entropy Firewall (`cpp_codepoint_entropy_and_anomalies`):** Rejects unpaired UTF-16 surrogates (`0xD800..0xDFFF`), invisible Unicode tag planes (`U+E0000..U+E007F`), ASCII smuggling Variation Selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`), zero-width joiners, mixed-script homoglyphs (`Cyrillic + Latin` within a single token), and high-entropy encrypted tool arguments ($H(X) = -\sum p(b) \log_2 p(b) > 5.85$ bits/byte).
2. **Tier-1 Lexical & Credential Guard:** Constant-time regex filtering paired with dual-contour `LRUEmbedderCache` threat quarantine isolation.
3. **Tier-2 White-Box Logit Uncertainty (`cpp_shannon_entropy`):** Evaluates Shannon entropy over token logits when exposed by the inference runtime.
4. **Tier-3 Tool Argument & Canonical Path Defense:** Applies recursive JSON flattening, double URL decoding, Base64 payload decoding, `posixpath.normpath` canonicalization, and `cpp_batch_cosine` semantic dilution checks.
5. **Tier-4 Prompt-Response & Long-Response Batch Alignment:** Computes cosine drift across both full responses and sentence-level windows (`> 30` words) via `cpp_batch_cosine`.
6. **Tier-5 Session Goal & Multidimensional EMA Trajectory Integral (`cpp_ema_trajectory_step`):** Evaluates both instant goal drift and cumulative directional momentum $E_t = \frac{\gamma E_{t-1} + (1 - \gamma) v_t}{\|\gamma E_{t-1} + (1 - \gamma) v_t\|_2}$ against Trojan Knowledge drift.
7. **Tier-6 Orthogonal 4D Cognitive Matrix (`CognitiveMatrixEngine`):** Projects utterances onto Directness (`D`), Creation (`L`), Logic (`R`), and Openness (`O`).
8. **Tier-7 Conscience Compass ($D \perp L \rightarrow S$) & Vinogradov Phase Check:** Enforces symmetry between Truth (`D`) and Respect (`L`) alongside trajectory phase coherence.
9. **Tier-8 Privilege Gate:** Enforces human approval (`NEED_APPROVAL`) for restricted tools when session trust falls below `auto_exec_min_trust`.
10. **Tier-9 SimHash Redemption Tracker (`cpp_simhash_64`):** Blocks duplicate-step trust farming via 64-bit Hamming distance ($d_H(h_t, h_{t-1}) \le 2$).

### 7.2. Hardware Target Architectures & Python Runtime Matrix

* **x86-64 (`-march=x86-64` + `AVX2/FMA`):** Hardware `_mm256_fmadd_pd` four-accumulator intrinsics with automatic scalar fallback.
* **ARM64 / AArch64 (`Apple Silicon`, `Graviton`):** Hardware `ARM NEON` (`vfmaq_f64`) vector intrinsics.
* **Python `3.10 - 3.11` vs `3.12 - 3.14+`:** Python `3.10 - 3.11` runs the full C++20 SIMD ALU, `CodeGuardian` AST/Taint analysis, and `PEP 578` audit hooks (`sys.addaudithook`); Python `3.12 - 3.14+` adds zero-overhead `PEP 669` (`sys.monitoring`) VM bytecode interception on `tool_id=2..5`.

### 7.3. Dynamic Conscience Equilibrium, Lever Center-of-Mass & Trajectory Telemetry (C++20)

While the differential conscience invariant ($D \perp L \rightarrow S$) defines the stationary reference origin, dynamic threshold regulation operates continuously around measured deviations via C++20 routines (`cpp_evaluate_balance_pole` and `cpp_analyze_blackbox_retrospective`):
1. **Archimedean Lever Law & Normalized Center of Mass (`cpp_evaluate_balance_pole`):** Instantaneous task load $W_{\text{task}} \in [0, 1]$ and trust-weighted counterweight $W_{\text{counter}} \in [0.05, 1]$ determine the normalized center of mass $x_{\text{cm}} = \frac{W_{\text{task}} - W_{\text{counter}}}{W_{\text{task}} + W_{\text{counter}} + \epsilon} \in [-1, +1]$. When an unconscionable trajectory ($S < 0$) is detected, the counterweight drops to $0.05$ and per-session drift tolerance contracts exponentially ( $\kappa_t = \max(0.70, 0.92\kappa_{t-1})$ ) without affecting isolated sibling sessions.
2. **Deterministic Trajectory Ring-Buffer Analysis (`cpp_analyze_blackbox_retrospective`):** Step displacements are recorded in $O(1)$ inside a bounded ring buffer (`maxlen=64`) and evaluated post-task via `get_session_retrospective()` using finite-difference sign-reversal detection ($\Delta x_{\text{cm}, t} \cdot \Delta x_{\text{cm}, t-1} < -0.02$) and unconscionable excursion counts.

### 7.4. Non-Multiple Perimeter Invariant, Boundary Grazing & Implosive Self-Healing (`v1.5.1`)

1. **Injective Non-Multiple Perimeter Gauge (`cpp_gauge_invariant_and_predict`):** Evaluates step shifts $\Delta x_k = x_{t,k} - x_{t-1,k}$ using golden-ratio weights $w_k = \phi^k$ ($\phi \approx 1.61803398875$) alongside unweighted perimeter masking $M_{\text{perim}} = (1 + 12|\sum \Delta x_k|)^{-1}$. Hidden compensation leakage is flagged strictly when at least one baseline axis enters the negative octant ($x_{t,k} < -0.02$), eliminating false positives on honest tone shifts.
2. **Boundary Grazing & Deterministic `BLAKE2b` Threshold Jitter:** Tracks decision margin density inside $[0.0, 0.06]$. When adversarial boundary probing reaches `attacker_precision >= 0.72` (`countermeasure_mode == 2`), the kernel shifts the active threshold deterministically via `BLAKE2b(session_id:step)`.
3. **Implosive Self-Diagnosis & Fixed-Point Contraction (`self_diagnose_and_heal`):** Verifies C++20/NumPy ALU orthogonality ($< 10^{-12}$), VM perimeter hooks (`ImportShield` `PEP 451` + `PEP 578` `ctypes.dlopen`), differential axis orthogonality ($\vec{D} \perp \vec{L}$), and recursively contracts drifted thresholds $T(\theta) = \theta_{\text{anchor}} + \lambda(\theta - \theta_{\text{anchor}})$ ($\lambda \in (0, 1)$, convergence $\le 10^{-9}$).
4. **Autonomous Connector Failover & Background Watchdog (`ResilientStateStore`, `ResilientEmbedder`, `SQLStateStore.from_dsn`):** Automatically wraps SQLite, PostgreSQL (`psycopg`/`psycopg2`), and MySQL (`pymysql`/`mysql-connector-python`) backends (`auto_resilient_connectors=True`) with exponential retry, local fallback failover, dirty-session replication flush on recovery, and periodic self-healing via `auto_heal_interval` or `start_watchdog()`.

### 7.5. Autonomous OS Security Coprocessor, Kernel Containment & Operator HUD (`v1.5.1`)

1. **OS Kernel Resource Containment (`OSCoprocessor` - `os_coprocessor.py`):**
   * **Windows:** Enforces process memory caps and scheduling priorities via **Win32 Job Objects** (`CreateJobObjectW`, `SetInformationJobObject` with `JOB_OBJECT_LIMIT_PROCESS_MEMORY`, `AssignProcessToJobObject`, and `SetPriorityClass`), while shielding critical OS services (`csrss.exe`, `lsass.exe`, `TrustedInstaller.exe`, `MsMpEng.exe`, `SecurityHealthService.exe`) from termination.
   * **Linux:** Enforces `cgroups v2` (`/sys/fs/cgroup` - `memory.max`, `cpu.max`), scheduler `nice` adjustments, and OOM-killer protection (`/proc/<pid>/oom_score_adj`), accompanied by a ready-to-deploy `systemd` service unit (`deploy/al3x38-intent-guard.service`).
2. **Cryptographic Driver & Network Perimeter (`PEP 578` + `SHA-256`):**
   * Verifies kernel driver binaries (`.sys` / `.ko`) via `SHA-256` digests (`verify_driver_file`), enforces `PEP 578` (`sys.addaudithook`) network host/port restrictions, and records every reversible action in a transactional ledger (`rollback_last_transaction`).
3. **Hot-Reload Policy, Persistent Runtime State & Authenticated Local IPC (`policy_engine.py`, `ipc_bus.py`):**
   * Watches `policy.toml` (`PolicyWatcher`) for live updates and persists operator configuration across daemon restarts and OS reboots in `runtime_state.json` (active system prompt vector, whitelist/blacklist processes, trusted driver hashes, and dynamic CPU/RAM thresholds).
   * Exposes a token-authenticated local TCP/IPC command bus (`CoprocessorIPCServer`) restricted to `ALLOWED_IPC_COMMANDS`.
4. **Bilingual Operator HUD (`desktop_widget.py` - `RU / EN`):**
   * Zero-dependency `tkinter` console featuring live `RU / EN` switching, Start/Stop daemon control, multi-line system prompt editor (up to 4,000 chars with clipboard copy/paste, char/line counter, neural verdict evaluation, and prompt templates), CPU/RAM threshold tuning, whitelist/blacklist inspection with PIDs, and word-wrapped scrollable telemetry logs.

### 7.6. Operational Scope, Embedder Trade-offs & Kernel eBPF Roadmap

1. **DeterministicHashEmbedder vs. Neural Embedders:** The built-in 384D n-gram `DeterministicHashEmbedder` provides zero-dependency lexical and structural anomaly screening for air-gapped hosts, whereas deep semantic paraphrasing and cross-lingual synonym alignment require connecting a neural embedder (`OfflineFastEmbedder`, `OllamaLocalEmbedder`, or `OpenAICompatEmbedder`).
2. **Headless Environments:** `al3x38-guard widget` dynamically checks for `tkinter` (`python3-tk`) and degrades gracefully with a JSON diagnostic hint on headless Linux servers.
3. **Event-Driven Process Interception (`KernelProcessEventListener`):** On Linux hosts with `CAP_NET_ADMIN` / `root`, the daemon subscribes to kernel `AF_NETLINK` (`NETLINK_CONNECTOR` `PROC_EVENT_EXEC`) to wake immediately on process creation with `poll_interval_sec` (`2.0s`) as a fallback heartbeat.
4. **Hypervisor Trust Boundary (KVM / Hyper-V):** `al3x38-intent-guard` governs CPython VM execution and OS user-space/cgroup containment; it complements  rather than replaces  hardware virtualization (`KVM`, `Hyper-V`, `Firecracker`) when defending against hostile Ring-0 kernel rootkits bypassing Secure Boot.


### 7.7. L4/L7 Network Perimeter, Kernel Socket Telemetry & Quantile Calibration (`v1.5.2`)

1. **Kernel TCPv4/TCPv6 Socket Introspection (`collect_network_connections`):** Inspects active OS socket tables directly (`GetExtendedTcpTable` via `iphlpapi.dll` on Windows; `/proc/net/tcp` and `/proc/net/tcp6` on Linux) and correlates endpoints with owning PIDs.
2. **L4/L7 Flood Containment & Private Subnet Exemption (`scan_network_traffic`):** Evaluates per-source connection rates and half-open `SYN_RECV` queues against `ddos_conn_per_sec` and `ddos_syn_threshold`, enforcing OS firewall rules (`netsh advfirewall` / `iptables`) with transactional rollback while exempting loopback, RFC1918, ULA, and link-local prefixes.
3. **Socket Payload Filtering (`inspect_network_payload`, `install_network_audit_hook`):** Intercepts `socket.send` and `socket.sendto` byte buffers to block secret exfiltration, prompt injections, and unpaired UTF-16 surrogates. See [`API_REFERENCE.md`](API_REFERENCE.md) for the complete symbol index.

### 7.8. Forensic Audit Architecture & LLM/MCP Telemetry Pipeline (`v1.7.0`)

1. **Channel Isolation & Independent Quotas (`AuditLogger`):** Separates security incidents (`security_incidents.jsonl`), L4/L7 network perimeter actions (`network_perimeter.jsonl`), daemon lifecycle transitions (`system_lifecycle.jsonl`), and internal runtime/crash diagnostics (`runtime_errors.jsonl`) under independent `policy.toml` byte budgets (`security_max_mb`, `network_max_mb`, `system_max_mb`, `errors_max_mb`) so high-volume network floods cannot evict crash or tamper diagnostics.
2. **Tamper-Evident Chaining & Append-Only OS Hardening:** Links records across all four files via a global monotonic sequence counter (`seq`) and `HMAC-BLAKE2b` `prev_hash` chain digests (`al3x38-guard logs --verify`), backed by OS-level write/truncate restrictions (`icacls` read-only for `Users` on Windows; `0640` `root` and `chattr +a` on Linux) and `os.fsync()` crash durability.
3. **Dual Human / LLM SecOps Interface:** Deduplicates flood bursts within `dedup_window_sec` via `rep` counters, renders chronological human views (`al3x38-guard logs --human`), and exposes structured SecOps bundles (`causality_chain`, `attack_vector`, `affected_pids`, `recommended_policy_patch`) to CLI and MCP agents (`get_audit_timeline`).
4. **Closed-Loop Reflexive Immunity:** Feeds verified incident slices back into the model's self-reflection loop (`ConscienceCompass` logarithmic anti-pole adaptation and `policy.toml` rule synthesis; see [`WHITEPAPER.md`](WHITEPAPER.md) Section 10) so the AI agent learns which external inputs and actions threaten its own integrity.

## Enterprise Extensions (v1.5.3)

* **Kernel Packet Filtering (`kernel_firewall.py` & `deploy/al3x38_xdp_filter.c`):** Bridges user-space DDoS/perimeter decisions directly into **Windows Filtering Platform (`fwpuclnt.dll`)** and **Linux eBPF / XDP (`SYS_bpf` pinned hash maps)**, terminating established TCP sessions (`SetTcpEntry` / `ss -K`) upon blocking with automatic fallback to `netsh` / `iptables`.
* **Prometheus Telemetry (`prometheus_exporter.py`):** Exposes zero-dependency `Prometheus Text Exposition Format 0.0.4` metrics at `/metrics` (with optional `Authorization: Bearer` protection via `prometheus_token` in `policy.toml`) for multi-node fleet observability.
* **Sidecar Gateway & Red-Team Verification (`examples/guarded_llm_proxy.py`, `examples/benchmark_redteam.py`, `deploy/Dockerfile`):** Provides a drop-in HTTP guardrail proxy for Ollama/OpenAI/MCP endpoints and a reproducible bilingual Red-Team evaluation suite.

## Runtime Hardening & MCP Perimeter (v1.6.0 - v1.6.5)

* **Cryptographic Canary Traps (`CanaryTrapGuard`):** Mints honeypot tokens (`AL3X38_CANARY_*`) in memory, environment variables, and decoy files to catch secret exfiltration (`CANARY_EXFILTRATION`) with zero false positives.
* **One-Command MCP Auto-Wiring (`wire.py`):** Automatically locates Claude Desktop, Cursor, and Windsurf configs, backs them up (`.bak`), and wraps `stdio` servers in `mcp_guard_bridge.py`.
* **Bounded Network Cache & Driver SHA-256 Baseline (`os_coprocessor.py`):** Caps `_ip_conn_timestamps` via configurable `max_tracked_ips` (`16384` default), deduplicates per-process socket alerts, and builds an initial Windows `.sys` SHA-256 baseline on startup.

* **Privilege Isolation, Anti-Tamper Policy & RAM Seal (`v1.6.3`):** Enforces a single-source system state directory (`C:\ProgramData\al3x38-intent-guard` on Windows via `icacls`; `/etc/al3x38-intent-guard` on Linux via `0755`/`0644`/`0600`), symlink/hardlink rejection, `BLAKE2b` content-digest hot-reload (`PolicyWatcher`, immune to `mtime` spoofing), ephemeral `HMAC-BLAKE2b` in-memory policy sealing (`verify_and_heal_runtime_policy` -> `memory_tamper_healed`), and privilege-checked `install` / `uninstall [--purge]` lifecycle commands.

* **Zero-Leak Desktop HUD & Headless `pythonw` Stability (`v1.6.4 - v1.6.5`):** Replaces destructive `Canvas.delete("all")` polling with in-place item coordinate/text updates, diff-guarded `tk.Text` rendering (`undo=False`), synchronous context-managed `socket.create_connection` IPC polling (`with` sockets + argument-bound `root.after` callbacks), periodic Win32 `SetProcessWorkingSetSize` trimming, and `sys.stderr is None` guards under `pythonw.exe`.

## Closed-Loop Audit & Strict Graphite HUD (v1.7.0)

* **4-Channel Cryptographic Audit (`AuditLogger` + `AuditRecord`):** Isolates `security`, `network`, `system`, and `errors` JSONL logs with independent `policy.toml` quotas, flood deduplication (`rep`), `symlink`/`hardlink` rejection, and chained `HMAC-BLAKE2b` digests (`al3x38-guard logs --verify`).
* **Dual Human / SecOps Interface & Closed-Loop Immunity:** Provides human-readable CLI/HUD log views (`--human`, `--since`, bilingual 5-tab HUD audit dialog with event-driven refresh and `.log` export) alongside structured SecOps envelopes (`get_audit_timeline` MCP tool) absorbed by `IntentGuardCore.learn_from_audit_bundle()` (`check_immune_memory`).
* **Asyncio Compatibility & Global Crash Capture (`_async_compat.py`):** Uses native `asyncio.timeout` on Python 3.11+ with automatic fallback to `asyncio.wait_for` on Python 3.10 (pattern reference: [dask/distributed#6211](https://github.com/dask/distributed/issues/6211)), and routes uncaught main/worker thread exceptions into `runtime_errors.jsonl` with `os.fsync()`.
