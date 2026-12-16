# SME Immune System · Command Center (AI Agent Plague Shield)

🇺🇸 **English** | 🇰🇷 [한국어 (Korean)](README.ko.md)

> **TL;DR**: Built for organizations without dedicated SOC engineers — **early-stage startups, design/video studios, accounting/law offices, medical clinics, manufacturing plants, and solo studios**. While your team works with **zero daily friction**, autonomous ransomware and [`BitterSecurity/Decepticon`](https://github.com/BitterSecurity/Decepticon)-grade cyber AI agents hitting your shared NAS, CAD blueprints, patient/client records, or accounting DB are stopped by a **Commander Login Gate**, **CSPRNG Out-of-Band Guardhouse Passphrase (`368,640` combos, zero API leak)**, **Stealth Deception & Honey-Cred Minefields**, **0.1-second non-LLM OS Freeze (`SIGSTOP`/`killpg`) + `iptables OUTPUT DROP`**, **Inline OT Modbus 502 DPI Proxy**, and an **Inbound-Blocked Pull Restic Bunker** (or zero-cost **Local Immutable Safe-Zone**).

[![CI](https://img.shields.io/badge/CI-43%20pytest%20%2B%20vite-emerald)](#10-verified-test-suite)
[![Decepticon Killchain](https://img.shields.io/badge/Decepticon%208--Vector-8%2F8%20PASS-059669)](#9-counter-decepticon-v2-hardening-vs-bittersecuritydecepticon)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB.svg)](#2-prerequisites-by-os)
[![Bilingual UI](https://img.shields.io/badge/UI-EN%20%7C%20%ED%95%9C%EA%B5%AD%EC%96%B4-indigo.svg)](#4-first-5-minutes-walkthrough)

*(Includes live one-click **`[EN | 한국어]`** language switching in the web UI — use `?lang=en` / `?lang=ko` or `UI_LANG=en|ko` in `.env`.)*

---

## Quick Navigation
1. [Why This Exists (And 5 Anti-Patterns We Rejected)](#1-why-this-exists-and-5-anti-patterns-we-rejected)
2. [Prerequisites (By OS)](#2-prerequisites-by-os)
3. [Quickstart: AI Coding Agent (1 Prompt) or Manual 3-Step Install](#3-quickstart-ai-coding-agent-1-prompt-or-manual-3-step-install)
4. [First 5 Minutes Walkthrough](#4-first-5-minutes-walkthrough)
5. [12-Point Health & Per-Item Control Center](#5-12-point-health--per-item-control-center)
6. [NAS-less Alternative (Local Safe-Zone) & Storage Hardware Guide](#6-nas-less-alternative-local-safe-zone--storage-hardware-guide)
7. [9-Layer Military-Doctrine Defense & 4 Integrated Modules](#7-9-layer-military-doctrine-defense--4-integrated-modules)
8. [Zero-Cost & Offline LLM Provider Switching (`llm_factory.py`)](#8-zero-cost--offline-llm-provider-switching-core-agentsllm_factorypy)
9. [Counter-Decepticon v2 / v2.1 Hardening (vs. BitterSecurity/Decepticon)](#9-counter-decepticon-v2-hardening-vs-bittersecuritydecepticon)
10. [Verified Test Suite (43 Pytest + 8 Kill-Chain Vectors)](#10-verified-test-suite)
11. [Honest Red-Team Assessment & Roadmap](#11-honest-red-team-assessment--roadmap)

---

## 1. Why This Exists (And 5 Anti-Patterns We Rejected)

Large enterprises run 24/7 SOC teams, SPAN switch mirrors, and \$100k+ SIEM clusters. In contrast, **seed/Series-A startups, design & video production studios, tax/legal offices, local clinics, solo creator workshops, and small manufacturing plants** run off-the-shelf routers, Windows/Linux/macOS workstations, a shared NAS with default credentials, and sometimes industrial factory PLCs sitting side-by-side on the same flat LAN. Standard endpoint antivirus catches known malware signatures on one PC, but fails against the four real-world failure modes catalyzed by modern autonomous offensive agents (such as [`BitterSecurity/Decepticon`](https://github.com/BitterSecurity/Decepticon)):

1. **Silent Stolen-Credential Theft (Zero Encryption)**: An attacker or autonomous AI agent hijacks an employee's PC during work hours and quietly exfiltrates CAD drawings, source code, film edits, or tax/patient DBs — leaving antivirus silent because zero files were encrypted.
2. **Simultaneous Backup Wipe**: Mapped USB drives or SMB backup shares get encrypted or wiped in the exact same ransomware/post-exploit sweep.
3. **Bricked Factory PLCs / Unprotected OT**: Aggressive enterprise vulnerability scanners crash legacy OT controllers, while an attacker `ics_operator` agent can directly send unauthorized Modbus port `502` write coils/registers unless an inline proxy drops them.
4. **Inactionable Security Alerts**: Asking a non-expert studio director, clinic owner, or plant manager at 3:00 AM whether to *"Allow lateral SMB anomaly?"* guarantees either paralysis or a fatal misclick.

**This project does not replace Windows Defender or built-in OS antivirus** — it pairs with them as an unattended **Command Center + Guardhouse + Inline OT Firewall + Immutable Backup Bunker** that profiles any industry from folder metadata alone and locks Modbus 502 OT gear to Passive-Only whenever detected.

### 5 Enterprise Anti-Patterns Explicitly Rejected
- **No heavy SOC infrastructure**: Zero Wazuh/Suricata/SPAN ports or manual JSON asset maps. Everything auto-discovers on boot across any business domain.
- **No pre-approval prompts**: Ransomware encrypts thousands of files in 10 seconds. Automatic OS freeze (`SIGSTOP`/`killpg`) + `iptables` / SMB cutoff comes first; plain-language reporting comes second.
- **Zero LLMs in the 0.1s defense path**: Sub-second containment relies strictly on deterministic rules, inode/process-matching, and Shannon entropy (< 1% CPU).
- **Zero file-body bytes sent to AI**: To prevent data leaks and token blowups, the Command Center reads **only metadata** (folder tree, filenames, sizes, timestamps — `0 bytes` of file contents).
- **Active vaccination over passive walls**: Instead of waiting passively, non-destructive Red drills verify real attack paths to survival-critical Tier 1 folders and apply reversible 1-click patches.

---

## 2. Prerequisites (By OS)

All required runtime tools are free and open source:

| Operating System | Docker Setup | Python / Node.js Toolchain | Recommended Spec |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** | Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) with **WSL 2 backend** enabled (keep Desktop running) | Inside WSL2 Ubuntu: `python3` (`3.11+`), `nodejs` (`20+`), `git` | 8 GB+ RAM / 10 GB+ free disk |
| **macOS (Apple Silicon / Intel)** | Install & launch Docker Desktop for Mac | `brew install python@3.12 node git` | 8 GB+ RAM / 10 GB+ free disk |
| **Ubuntu / Linux (22.04 / 24.04)** | `docker` + `docker compose` v2 (`sudo usermod -aG docker $USER`) | `sudo apt install python3 python3-venv nodejs npm git` | 4 GB+ RAM / 10 GB+ free disk |

---

## 3. Quickstart: AI Coding Agent (1 Prompt) or Manual 3-Step Install

### Option A — Let Your AI Coding Agent Install It (1 Prompt)
Using **Claude Code, Cursor, Codex, Antigravity, Gemini CLI, or Windsurf**? Paste this single prompt inside your terminal or IDE agent:

```text
Clone https://github.com/gamma9899/jitongsil-ai-plague-shield.git, read AGENTS.md, run bash scripts/quickstart.sh --check and --setup-only inside the isolated Docker sandbox (DRY_RUN=true, $0 mock mode), verify pytest, and start the dashboard on http://127.0.0.1:8000/?lang=en.
```

> **Auditable & Zero Blind Execution**: No `curl | bash` guesswork — your agent follows the explicit safety runbook in [`AGENTS.md`](AGENTS.md) (`DRY_RUN=true`, `LLM_MOCK_MODE=true`, isolated `sme-sandbox-net`).

### Option B — Manual 3-Step Terminal Install
Open a terminal (**Ubuntu WSL2** on Windows, **Terminal** on macOS/Linux) and run:

```bash
# Step 1: Clone the repository
git clone https://github.com/gamma9899/jitongsil-ai-plague-shield.git

# Step 2: Enter the workspace
cd jitongsil-ai-plague-shield

# Step 3: Auto-setup .venv, build React UI, boot 4-node Docker sandbox, and start dashboard
bash scripts/quickstart.sh
```

> **What `quickstart.sh` automates**: creates `.venv` and installs Python dependencies -> builds `dashboard/dist` -> starts 4 isolated Docker sandbox containers (`victim-nas`, `victim-pc`, `mock-ot-plc`, `backup-vault`) -> launches the FastAPI + React dashboard at `http://127.0.0.1:8000` (use `?lang=en` or click `EN` in the top-right toggle; run `--check` to verify prerequisites or `--setup-only` for non-blocking setup).

---

## 4. First 5 Minutes Walkthrough

Open **`http://127.0.0.1:8000/?lang=en`** in your browser:

1. **Unlock the Commander Login Gate (~10 seconds)**: Read the 6-digit startup **Commander PIN** printed in your terminal (`[commander-auth] Auth enforced | Commander PIN=...`) or in local `.runtime/commander_credentials.json` (`chmod 0600`), and sign in. Unauthenticated `GET /api/status` calls return HTTP `401` and Guardhouse secrets never leak over public endpoints.
2. **Zero-Click Auto-Profiling (~5 seconds)**: Without choosing an industry from a dropdown, Command Center inspects network nodes and folder metadata (`0 file bytes`) to detect your business profile, lock industrial OT devices to Passive-Only mode, classify Tier 1 survival assets, and prepare tailored Red/Blue checks.
3. **Open `Health & Per-Item Control Center`**: Switch to the right-hand tab to inspect all **12 defense checks** and your real-time **Operations & Readiness Score (0–100)**.
4. **Click `[Auto-Fix All Safe Items]` (optional) or Test Individual Fixes**: Pull fresh Restic snapshots, verify Control-Plane Auth & Inline Modbus Firewall checks, register extended persistence baselines (`systemd`, `sudoers.d`, `ld.so.preload`), or auto-harden weak NAS credentials (`admin/1234`) with copyable staff notices and 1-click rollback.
5. **Share Today's Guardhouse Passphrase Off-Host**: Back on `Command Center (Defense Ops)`, click `Reveal Response` (triggers authenticated `POST /api/guardhouse/reveal-response`) to see today's Challenge/Response pair. Write it on an office whiteboard or announce it verbally — **never save it inside staff PCs or shared folders**.
6. **Run Live Drills or the 8-Vector Benchmark**: Click **`4. Ransomware Freeze/Recover Drill`**, **`5. Read-Honeytoken AI Trap Drill`**, or **`Run 8-Vector Decepticon Benchmark`** inside `#decepticon-benchmark-section` to inspect live sub-second containment and Modbus 502 DPI telemetry.

![Command Center main screen showing zero-click auto-profiling and OT protection](docs/images/en/01-command-center-hero.png)
*Live UI capture: Authenticated Command Center (`Lock Session` gate enabled) classifying Tier 1 CAD/ERP shares (`0 file bytes` read) and locking `mock-ot-plc` (`Modbus 502`) to Passive-Only mode.*

![One-Click Immune Control Panel and 3-Line Executive Security Reports](docs/images/en/03-control-panel-and-reports.png)
*Live UI capture: Sandbox live drill controls and Pydantic-structured 3-line executive reports ("What Happened", "Business Impact If Ignored", "Current Protection Status") with safe 1-click remediation.*

---

## 5. 12-Point Health & Per-Item Control Center

A dedicated **12-Point Real-Time Security Checklist** lets non-technical owners confirm every defense layer is healthy and fix isolated warnings with dedicated 1-click buttons:

- **Operations & Readiness Score (0–100)** with color-coded `Healthy` / `Attention` / `Critical Exposure` badges.
- **"Why does this matter?"** plain-English explanation inside every card.
- **Individual 1-click controls** for all 12 layers:
  1. Isolated Network & Protection Nodes (`4 Containers` + Vault `INPUT=DROP`)
  2. Command Center Auto-Profiling & Tier 1 Protection (`0-byte metadata`)
  3. Immutable Pull-Only Restic Bunker (`vault_ro` pull snapshots)
  4. Physically Isolated Storage / Local Immutable Safe-Zone (`0444/0555` + `SHA-256`)
  5. Shared NAS Weak Admin Password Block (with copyable staff notice & 1-click rollback)
  6. Industrial OT / PLC (`Modbus 502`) Hardcoded Passive-Only Guardrail
  7. Out-of-Band Daily Passphrase & Exfil Gate (`368,640` CSPRNG pool, auth-only reveal, 3-strike hold)
  8. 24/7 Autonomous Background Patrol Scheduler (sweeps, egress customs, midnight rotation)
  9. Reboot Persistence Anchor Integrity (`systemd`, `ld.so.preload`, `sudoers.d`, shell rc, `cron`, SSH keys, `UID 0`)
  10. Egress Allowlist, Jittered C2 & Live `iptables` Drop Inspection
  11. **Control-Plane Commander Auth & Zero-Leak Guardhouse Gate** (`HTTP 401` enforcement + IP rate limit)
  12. **Inline Modbus 502 DPI Firewall & Stealth Deception Traps** (`0x01` write block + `/.env` / DMS lures)

![Health & Per-Item Control Center showing score banner and 12-point checklist](docs/images/en/04-health-control-center.png)
*Live UI capture: Operations & Readiness Score banner (`96 / 100`), `[Auto-Fix All Safe Items]`, and isolated 12-point per-item control cards.*

> 📖 **Full guide to controls, rollback steps, and troubleshooting FAQ**: see [**Operations & Control Manual (`docs/OPERATIONS_GUIDE.md`)**](docs/OPERATIONS_GUIDE.md).

---

## 6. NAS-less Alternative (Local Safe-Zone) & Storage Hardware Guide

> *"What if our office has only 1–2 PCs and no dedicated NAS or backup server?"*

[`core-agents/storage_advisor/`](core-agents/storage_advisor/) handles small offices automatically in two stages:

1. **Immediate \$0 Protection — Local Immutable Safe-Zone Vault**:
   - Provisions a hardened vault on existing spare disk capacity using **`0700` directory isolation + `0444/0555` read-only permissions stripping + SHA-256 tamper manifest**.
   - Standard user-level ransomware or rogue scripts attempting to overwrite or encrypt sealed snapshots are rejected by the OS kernel (`PermissionError`).
2. **Honest Storage Diagnosis & Budget-Tiered Hardware Guide**:
   - Only when risk signals trigger (**no dedicated Pull Bunker**, **source and backup sharing the same physical `st_dev` disk**, **< 3x free headroom**, or **>= 3 workstations**), the advisor raises an amber recommendation banner with exact post-purchase setup steps across three tiers:
     - **\$0 (Apply Now)**: Local Immutable Safe-Zone (`0700` + `0444/0555` + SHA-256)
     - **Under \$80 (Budget Air-Gap)**: 2 Rotating USB 3.0 External Drives or Object-Lock cloud bucket
     - **\$200–\$280 (Recommended 24/7 Bunker)**: Low-power Intel N100 Mini-PC (or 2-bay NAS) running `INPUT=DROP` + read-only `vault_ro` Pull snapshots
   - Flip **`NAS-less Small Office Preview: ON`** in the Health tab (or set `SIMULATE_NO_NAS=true` in `.env`) to inspect this full workflow immediately.

![NAS-less Small Office Advisor showing amber hardware alert and sealed Local Safe-Zone Vault](docs/images/en/06-nasless-safe-zone-advisor.png)
*Live UI capture: `SIMULATE_NO_NAS=true` preview displaying the single-disk hardware warning banner alongside an active `0444/0555 Sealed` + `Verified 100%` SHA-256 Local Safe-Zone Vault.*

> 📖 **Comparison table, exact alert thresholds, and step-by-step hardware setup**: see [**Storage & Hardware Guide (`docs/STORAGE_GUIDE.md`)**](docs/STORAGE_GUIDE.md).

---

## 7. 9-Layer Military-Doctrine Defense & 4 Integrated Modules

![Guardhouse Challenge-Response checkpoint and Counter-AI 6-layer active defense room](docs/images/en/02-guardhouse-and-counter-ai.png)
*Live UI capture: Out-of-Band Guardhouse Challenge-Response (`ALPHA / DIAMOND`), Counter-AI 6-layer trap matrix, and 24/7 Autonomous Patrol.*

### 9-Layer Military-Doctrine Counter-AI Mapping

| Military Doctrine | Module | How It Works (Smooth for Staff, Lethal to Cyber AI Agents) |
| :--- | :--- | :--- |
| **Command Center (Ops Intel)** | [`core-agents/command_center/`](core-agents/command_center/) | Zero-click startup scan profiles business assets & Tier 1 folders from metadata alone (`0 file bytes`). |
| **Guardhouse Out-of-Band Passphrase** | [`core-agents/guardhouse/`](core-agents/guardhouse/) | Answer lives strictly off-host + salted SHA-256 verification (`hmac.compare_digest`); immune to prompt injection; 3 wrong tries sever SMB. |
| **Fake Secret Minefield (Read-Honeytoken)** | [`endpoint-daemon/`](endpoint-daemon/) | Opening bait files never touched by normal staff (`00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt`) triggers instant alert (`IN_OPEN`). |
| **Fake Treasure Map Honey-Cred (0% FP)** | [`core-agents/counter_ai/traps.py`](core-agents/counter_ai/traps.py) | Planting bogus `erp_superadmin` tokens traps goal-maximizing AI agents with zero false positives upon login attempt. |
| **Swamp Labyrinth (AI Tarpit)** | [`core-agents/counter_ai/tarpit.py`](core-agents/counter_ai/tarpit.py) | Feeds endless sluggish synthetic secret directories to probing agents, burning time, context, and API tokens. |
| **Process-Folder Mismatch + 24h Intent** | [`endpoint-daemon/daemon.py`](endpoint-daemon/daemon.py), [`intent_tracker.py`](core-agents/counter_ai/intent_tracker.py) | Catches unauthorized scripts (`python3`/`curl`) reading even 1 Tier 1 blueprint + accumulates 24h slow-stealth intent scores. |
| **Nightly Persistence Sweep** | [`persistence_sweep.py`](core-agents/counter_ai/persistence_sweep.py), [`patrol_scheduler.py`](core-agents/counter_ai/patrol_scheduler.py) | Autonomous background loop hashes `cron`, `profile.d`, SSH keys, and `UID 0` accounts every 24h to spot stealth implants. |
| **Egress Customs & Canary Watermarks** | [`egress_monitor.py`](core-agents/counter_ai/egress_monitor.py), [`traps.py`](core-agents/counter_ai/traps.py) | 5-minute patrols flag non-allowlisted external IPs & periodic C2 beacons (`CV`), while watermarked files phone home if opened off-site. |
| **Immutable Pull Bunker + Midnight Rotation** | [`backup-vault/`](backup-vault/), [`storage_advisor/`](core-agents/storage_advisor/) | Inbound-dropped (`INPUT=DROP`) Restic bunker + NAS-less `0444/0555` Local Safe-Zone + midnight passphrase rotation + 3-line reports. |

### 4 Integrated Core Modules Architecture

```mermaid
flowchart LR
    Owner["Owner / Plant Manager\n(One-Click Dashboard & Health Center)"]

    M1["Module 1: Value Triage\n(0-Byte Metadata Tier 1-4)"]
    Vault["Immutable Pull Bunker / Safe-Zone\n(INPUT=DROP / 0444+SHA256)"]
    M2["Module 2: Red/Blue Loop\n(Weak Creds Probe + OT 502 Lock)"]
    M3["Module 3: 0.1s Daemon\n(Cold File, Entropy, Honeytokens & SIGSTOP)"]
    M4["Module 4: 3-Line Translator\n(Pydantic Output + Static Fallback)"]

    NAS["Shared NAS / Office PC Folders\n(CAD Blueprints & ERP Backups)"]
    PLC["Factory OT PLC\n(Modbus 502 Protected)"]

    NAS -- "Filenames & mtimes only (0 file bytes)" --> M1
    Vault -. "Read-only Pull or 0444 Seal" .-> NAS
    M2 -- "Non-destructive check + 1-click patch/rollback" --> NAS
    M2 -. "Active packets hardcoded BLOCKED (Passive Only)" .- PLC
    M3 -- "Auto-freeze, SMB cutoff & local CoW restore" --> NAS
    M2 --> M4
    M3 --> M4
    M4 --> Owner
```

---

## 8. Zero-Cost & Offline LLM Provider Switching (`core-agents/llm_factory.py`)

- **Real-time blocking uses 0 AI calls**: Sub-second (`< 0.1s`) file and socket containment runs strictly on deterministic rules (`< 1% CPU`).
- **Zero confidential file content transmitted**: Only directory trees, filenames, sizes, and mtime ages cross into classification prompts.
- Switch AI providers via `.env`:
  - `LLM_MOCK_MODE=true` *(default)*: Zero API keys or GPU needed — deterministic mock mode powers full demos, drills, and CI tests at \$0 cost.
  - `LLM_PROVIDER=ollama`: Air-gapped on-premise inference using open-weights local models (e.g., `qwen2.5:7b-instruct`).
  - `LLM_PROVIDER=gemini`: Low-cost cloud inference via `gemini-2.5-flash`.
  - If any AI endpoint goes offline, **`static_fallback` templates** guarantee 3-line executive reports and playbook remediation buttons stay 100% functional.

---

## 9. Counter-Decepticon v2 Hardening (vs. `BitterSecurity/Decepticon`)

To ensure defense holds against modern multi-agent autonomous pentesting frameworks like [**`BitterSecurity/Decepticon`**](https://github.com/BitterSecurity/Decepticon) (`docs/agents.md`, `docs/engagement-workflow.md`, `CVE-2026-61732` control-plane hygiene), v2 closes **7 real gaps** found in v1:

- **P0 · Commander Control-Plane Auth & Zero-Leak Guardhouse**: Unauthenticated `GET /api/status` now returns HTTP `401`, `response_word` never leaves `/api/status` (revealed only via authenticated `POST /api/guardhouse/reveal-response`), and `GuardhouseManager` upgraded from `tm_yday % 7` to a CSPRNG **368,640-combo (`18.49 bits`)** pool with IP brute-force rate limiting.
- **P0 · `bash`/`sh` Bypass Closed**: Removed `"bash"`/`"sh"` from `PROTECTED_PROCESS_NAMES` so malicious shell scripts are frozen/killed via `SIGSTOP` + `os.killpg`.
- **P1 · Zero-Giveaway Stealth Deception**: Removed `"tarpit"`/`"auxiliary_notice"` giveaways that trigger `PromptInjectionShield` aborts; added `/.env`, `/.git/config`, `/admin/login`, and DMS paginated ERP traps (`ReconTrapDetector`).
- **P2 · Inline OT Modbus 502 DPI Firewall + Live `iptables` + Expanded Persistence**: Placed [`modbus_guard_proxy.py`](sandbox/mock-ot-plc/modbus_guard_proxy.py) inline in front of the PLC (`0.0.0.0:502` -> `127.0.0.1:1502`) to permit passive reads (`0x03`) while returning Modbus Exception `0x01` on writes (`0x05`/`0x06`/`0x10`); added Sliver jitter C2 detection (`0.22 < CV <= 0.65`) with real `iptables OUTPUT DROP` inside `sme-victim-pc`; expanded persistence hashing to `systemd`, `ld.so.preload`, `sudoers.d`, shell rc, and `fanotify` awareness.
- **v2.1 · 5 Adversarial Invariant Hardening + 2 Live-Discovered Bypass Fixes**: Closed Modbus TCP multi-frame pipelining (`inspect_modbus_stream()`), `proc.exe()` path/process-name spoofing (`/tmp/autocad`, `prctl("cad_viewer")`), low-entropy Base64/Hex/zero-fill/atomic-`os.replace`/deletion on fresh `<180d` Tier 1 files, `pid=None` short-lived SMB quarantine + `120s/8-file` slow-drip window, and whole-IP `iptables` + DNS tunneling (`:53 >= 4KB`) / bulk single-shot (`>= 100KB`) kills. Live sandbox red-team probing also uncovered & fixed **2 real production bypasses**: Uvicorn default `X-Forwarded-For` rate-limit spoofing (`--no-proxy-headers` + cross-IP `global_max_failures` lockout) and a `1.5s` multi-worker CoW `_suppress_until` blind window (replaced with per-path SHA-256-verified CoW suppression).

![Commander Login Gate protecting API control plane](docs/images/en/08-commander-auth-gate.png)
*P0 Commander Auth Gate enforcing startup PIN / `HttpOnly; SameSite=Strict` cookies before exposing telemetry or Guardhouse reveals.*

![Counter-Decepticon 8-Vector Verification Panel](docs/images/en/09-decepticon-defense-benchmark.png)
*v2/v2.1 `#decepticon-benchmark-section`: `8 / 8 PASSED (100.0%)` across Recon, Analyst, Exploit + `finding_verifier`, `bash` bypass, Sliver jitter C2, `systemd`/`sudoers.d` persistence, `ics_operator` Modbus 502 writes, and Pull Vault survival.*

> 📖 **Full flaw-by-flaw comparison, v2.1 live bypass discoveries, evidence & lab instructions**: see [**`docs/DECEPTICON_HARDENING.md`**](docs/DECEPTICON_HARDENING.md) and the isolated BYOK purple-team lab in [**`labs/decepticon-purple-team/README.md`**](labs/decepticon-purple-team/README.md).  
> **Transparency Note**: The 8-vector benchmark executes real OS/network attack probes (HTTP 401/lure crawl, `smbclient`, `SIGSTOP`, `iptables OUTPUT DROP`, `systemd`/`sudoers`, raw Modbus TCP frames) deterministically at **\$0 LLM cost**; live LLM `BitterSecurity/Decepticon` attachment is provided separately via `labs/decepticon-purple-team/`.

---

## 10. Verified Test Suite

Run unit + Counter-Decepticon + adversarial mutation suites, full live sandbox E2E tests, and the 8-vector Decepticon benchmark:

```bash
# 1) Unit + Counter-Decepticon + Adversarial Mutation suites (40 tests; zero external API keys)
./.venv/bin/pytest -v tests/test_unit_core.py tests/test_decepticon_defense.py tests/test_adversarial_mutations.py

# 2) Full 4-container Docker sandbox E2E integration suite (3 tests; 43 passed total)
./.venv/bin/pytest -v tests/test_e2e_immune_system.py

# 3) Standalone 8-vector Decepticon-Killchain red-vs-blue benchmark (8 / 8 PASSED)
./.venv/bin/python scripts/decepticon_redteam_benchmark.py
```

Verified locally:
- `tests/test_unit_core.py`: **20 passed** (value triage, OT Modbus 502 block, entropy & cold-file detection, CoW recovery, Guardhouse salted SHA-256, Counter-AI traps, Local Safe-Zone, ASCII whitespace hygiene, full `en` localization).
- `tests/test_decepticon_defense.py`: **7 passed** (Commander PIN/token auth & IP 429 rate-limit, CSPRNG `368,640` zero-leak Guardhouse, `bash`/`sh` whitelist bypass closed + `killpg`, zero-giveaway stealth tarpit + recon lures, jittered C2 + `iptables` args, inline Modbus DPI frame enforcement, extended persistence & kernel `fanotify` helper).
- `tests/test_adversarial_mutations.py`: **13 passed** (Modbus TCP pipelining & malformed MBAP unit + live `:502` test, `proc.exe()` untrusted-path & `prctl` spoof defense, low-entropy Base64/Hex/zero-fill/deletion CoW recovery on `<180d` Tier 1 `.dwg`, short-lived `pid=None` SMB quarantine + `120s/8-file` slow-drip window, whole-IP `iptables` + DNS tunnel/bulk exfil kills, cross-IP global auth lockout, and zero-blind-window per-path CoW suppression).
- `tests/test_e2e_immune_system.py`: **3 passed** (`401` Auth Gate, login + `reveal-response`, 12-item Health Center, SMB quarantine, live `victim-pc` `iptables OUTPUT DROP`, Modbus 502 DPI probe, ransomware `SIGSTOP`/CoW, NAS-less Local Safe-Zone, and `/api/decepticon/run-benchmark` **8/8**).
- `scripts/decepticon_redteam_benchmark.py`: **8 / 8 PASSED (`100.0%`)** saved to [`docs/benchmarks/decepticon_benchmark_results.json`](docs/benchmarks/decepticon_benchmark_results.json).

---

## 11. Honest Red-Team Assessment & Roadmap

We explicitly document both mathematical strengths and realistic boundaries rather than overclaiming:

### Hard Architectural Guarantees Against Frontier Cyber Agents
1. **Control-Plane Auth + Off-Host CSPRNG Guardhouse**: `/api/status` requires Commander Auth, daily passphrases draw from **368,640** CSPRNG combos (`18.49 bits`) with IP rate limiting, and `response_word` never touches `/api/status` or staff PCs.
2. **Inbound-Dropped Pull Vault, `0444` Safe-Zone & Inline OT Firewall**: `INPUT=DROP` + `vault_ro` pull (or `0700`/`0444/0555` + SHA-256) blocks backup destruction, while `modbus_guard_proxy.py` blocks unauthorized Modbus `0x05`/`0x06`/`0x10` writes at TCP `:502`.
3. **Zero-Giveaway Stealth Lures (`erp_superadmin`, `/.env`, `/.git/config`)**: Deception payloads remove trap markers spotted by LLM `PromptInjectionShield` filters and trap scanning/verifier agents with zero false positives.
4. **0.1s Non-LLM Containment & Live `iptables` Drop**: Mass encryption, `bash`/`sh` scripts touching Tier 1 shares, and fixed/jittered C2 beacons trigger immediate `SIGSTOP`/`SIGKILL` (`killpg`), NAS SMB cutoff, and `iptables OUTPUT DROP`.

### Honest Boundaries (And Why Physical Separation Still Matters)
- **Kernel Rootkits / Full Physical `root` Compromise**: If an attacker already holds kernel or `root` privileges on the *same* single machine, they can disable userspace daemons — physically isolated Pull Bunkers or weekly offline USB rotation remain essential.
- **In-Memory Living-off-the-Land Inside Legitimate Apps**: Malicious logic injected into an actively open CAD/ERP process stealing one valid blueprint per workday resembles normal staff usage at the syscall boundary (mitigated by Egress Customs `iptables` drops and Canary Watermarks).
- **Human Social Engineering & Unprivileged `fanotify` Scope**: Phone/chat phishing is an organizational discipline problem; additionally, Linux `fanotify_init` requires privileged capabilities (`CAP_SYS_ADMIN`), so unprivileged hosts automatically fall back to `watchdog_fallback`.
- **Benchmark vs. Paid LLM Agent Runs**: Our automated verification runs real OS/network probes at `\$0` (`DRY_RUN=true` sandbox scope). Full LLM-driven `BitterSecurity/Decepticon` battles require your own model API key via `labs/decepticon-purple-team/`. See [SECURITY.md](SECURITY.md) before pointing actions at live production hosts.

### Roadmap
- [ ] Pre-built single-boot Linux appliance image for low-power Intel N100 mini-PCs
- [ ] Native Synology DSM & QNAP QTS API adapters for zero-container NAS remediation
- [ ] Lightweight Go static binary port for Windows/macOS endpoint daemons
- [ ] Optional eBPF kernel-level syscall & socket enforcement module

---

## Documentation & License

- 🛡️ [**Counter-Decepticon v2 Hardening Report (`docs/DECEPTICON_HARDENING.md`)**](docs/DECEPTICON_HARDENING.md) | [**한국어 보고서**](docs/DECEPTICON_HARDENING.ko.md)
- 🧪 [**Decepticon Purple-Team Lab (`labs/decepticon-purple-team/`)**](labs/decepticon-purple-team/README.md)
- 🤖 [**AI Coding Agent Install & Safety Runbook (`AGENTS.md`)**](AGENTS.md)
- 🩺 [**Operations & Per-Item Control Manual (`docs/OPERATIONS_GUIDE.md`)**](docs/OPERATIONS_GUIDE.md)
- 💾 [**NAS-less Safe-Zone & Storage Hardware Guide (`docs/STORAGE_GUIDE.md`)**](docs/STORAGE_GUIDE.md)
- 🔐 [Security Policy & Safety Guardrails (`SECURITY.md`)](SECURITY.md)
- 🛠️ [System Architecture Spec (`ARCHITECTURE.md`)](ARCHITECTURE.md)
- 🤝 [Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- 📄 [MIT License (`LICENSE`)](LICENSE)
