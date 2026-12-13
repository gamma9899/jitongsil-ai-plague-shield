# SME Immune System · Command Center (AI Agent Plague Shield)

🇺🇸 **English** | 🇰🇷 [한국어 (Korean)](README.ko.md)

> **TL;DR**: Built for small-to-medium businesses (SMEs) and factories with zero SOC engineers. While staff work with **zero daily friction**, autonomous ransomware and *"Situational Awareness"*-grade cyber AI agents hitting your shared NAS, CAD blueprints, or accounting DB are stopped by an **Out-of-Band Guardhouse Challenge-Response (`ALPHA`/`DIAMOND`)**, **Read-Honeytoken & Honey-Cred Minefields**, **0.1-second non-LLM OS Freeze (`SIGSTOP`) + SMB Cutoff**, and an **Inbound-Blocked Pull Restic Bunker** (or zero-cost **Local Immutable Safe-Zone**).

[![CI](https://img.shields.io/badge/CI-pytest%20%2B%20vite-emerald)](#9-verified-test-suite)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB.svg)](#2-prerequisites-by-os)
[![Bilingual UI](https://img.shields.io/badge/UI-EN%20%7C%20%ED%95%9C%EA%B5%AD%EC%96%B4-indigo.svg)](#4-first-5-minutes-walkthrough)

*(Includes live one-click **`[EN | 한국어]`** language switching in the web UI — use `?lang=en` / `?lang=ko` or `UI_LANG=en|ko` in `.env`.)*

---

## Quick Navigation
1. [Why This Exists (And 5 Anti-Patterns We Rejected)](#1-why-this-exists-and-5-anti-patterns-we-rejected)
2. [Prerequisites (By OS)](#2-prerequisites-by-os)
3. [3-Step Quickstart](#3-3-step-quickstart)
4. [First 5 Minutes Walkthrough](#4-first-5-minutes-walkthrough)
5. [Health & Per-Item Control Center](#5-health--per-item-control-center)
6. [NAS-less Alternative (Local Safe-Zone) & Storage Hardware Guide](#6-nas-less-alternative-local-safe-zone--storage-hardware-guide)
7. [9-Layer Military-Doctrine Defense & 4 Integrated Modules](#7-9-layer-military-doctrine-defense--4-integrated-modules)
8. [Zero-Cost & Offline LLM Provider Switching (`llm_factory.py`)](#8-zero-cost--offline-llm-provider-switching-core-agentsllm_factorypy)
9. [Verified Test Suite](#9-verified-test-suite)
10. [Honest Red-Team Assessment & Roadmap](#10-honest-red-team-assessment--roadmap)

---

## 1. Why This Exists (And 5 Anti-Patterns We Rejected)

Large enterprises run 24/7 SOC teams, SPAN switch mirrors, and \$100k+ SIEM clusters. Small manufacturers, tool-and-die shops, clinics, and offices have an off-the-shelf router, Windows/Linux workstations, a shared NAS with default credentials, and legacy factory PLCs sitting side-by-side. Standard endpoint antivirus catches known malware on a single PC, but fails against the four real-world failure modes that bankrupted SMEs:

1. **Silent Stolen-Credential Theft (Zero Encryption)**: An attacker or autonomous AI agent hijacks an employee's PC during work hours and quietly reads CAD drawings or accounting databases — leaving antivirus silent because no files were encrypted.
2. **Simultaneous Backup Wipe**: Mapped USB drives or SMB backup shares get encrypted in the exact same ransomware sweep.
3. **Bricked Factory PLCs**: Aggressive enterprise vulnerability scanners crash legacy OT controllers (e.g., Modbus port 502) and halt production lines.
4. **Inactionable Security Alerts**: Asking a non-expert factory owner at 3:00 AM whether to *"Allow lateral SMB anomaly?"* guarantees either paralysis or an accidental click.

**This project does not replace Windows Defender or built-in OS antivirus** — it pairs with them as an unattended **Command Center + Guardhouse + Immutable Backup Bunker** guarding your shared folders and factory network.

### 5 Enterprise Anti-Patterns Explicitly Rejected
- **No heavy SOC infrastructure**: Zero Wazuh/Suricata/SPAN ports or manual JSON asset maps. Everything auto-discovers on boot.
- **No pre-approval prompts**: Ransomware encrypts thousands of files in 10 seconds. Automatic OS freeze (`SIGSTOP`) + SMB cutoff comes first; plain-language reporting comes second.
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

1. **Zero-Click Auto-Profiling (~5 seconds)**: Without choosing an industry from a dropdown, Command Center inspects network nodes and folder metadata (`0 file bytes`) to detect your business profile, lock industrial OT devices to Passive-Only mode, classify Tier 1 survival assets, and prepare tailored Red/Blue checks.
2. **Open `Health & Per-Item Control Center`**: Switch to the right-hand tab to inspect all 10 defense checks and your real-time **Operations & Readiness Score (0–100)**.
3. **Click `[Auto-Fix All Safe Items]` (optional) or Test Individual Fixes**: Pull fresh Restic snapshots, register persistence baselines, or auto-harden weak NAS credentials (`admin/1234`) with copyable staff notices and 1-click rollback.
4. **Share Today's Guardhouse Passphrase Off-Host**: Back on `Command Center (Defense Ops)`, click `Reveal Response` to see today's Challenge/Response pair (e.g., `ALPHA / DIAMOND`). Write it on a factory whiteboard or announce it verbally — **never save it inside staff PCs or shared folders**.
5. **Run a Safe Live Drill**: Click **`4. Ransomware Freeze/Recover Drill`** or **`5. Read-Honeytoken AI Trap Drill`** in the One-Click Immune Control Panel to watch sub-second sandbox containment, Copy-on-Write local recovery, and 3-line executive reporting in action.

![Command Center main screen showing zero-click auto-profiling and OT protection](docs/images/en/01-command-center-hero.png)
*Live UI capture: Zero-click Command Center profiling classifying Tier 1 CAD/ERP shares (`0 file bytes` read) and locking `mock-ot-plc` (`Modbus 502`) to Passive-Only mode.*

![One-Click Immune Control Panel and 3-Line Executive Security Reports](docs/images/en/03-control-panel-and-reports.png)
*Live UI capture: Sandbox live drill controls and Pydantic-structured 3-line executive reports ("What Happened", "Business Impact If Ignored", "Current Protection Status") with safe 1-click remediation.*

---

## 5. Health & Per-Item Control Center

A dedicated **10-Point Real-Time Security Checklist** lets non-technical owners confirm every defense layer is healthy and fix isolated warnings with dedicated 1-click buttons:

- **Operations & Readiness Score (0–100)** with color-coded `Healthy` / `Attention` / `Critical Exposure` badges.
- **"Why does this matter?"** plain-English explanation inside every card.
- **Individual 1-click controls** for all 10 layers:
  1. Isolated Network & Protection Nodes (`4 Containers` + Vault `INPUT=DROP`)
  2. Command Center Auto-Profiling & Tier 1 Protection (`0-byte metadata`)
  3. Immutable Pull-Only Restic Bunker (`vault_ro` pull snapshots)
  4. Physically Isolated Storage / Local Immutable Safe-Zone (`0444/0555` + `SHA-256`)
  5. Shared NAS Weak Admin Password Block (with copyable staff notice & 1-click rollback)
  6. Industrial OT / PLC (`Modbus 502`) Hardcoded Passive-Only Guardrail
  7. Out-of-Band Daily Passphrase & Exfil Gate (instant rotation + pending hold tracking)
  8. 24/7 Autonomous Background Patrol Scheduler (sweeps, egress customs, midnight rotation)
  9. Reboot Persistence Anchor Integrity (`cron`, `profile.d`, SSH keys, `UID 0` accounts, 1-click clean)
  10. Egress Allowlist & C2 Beacon Inspection (live socket & Vault firewall verification)

![Health & Per-Item Control Center showing score banner and items 1 through 4](docs/images/en/04-health-control-center.png)
*Live UI capture: Operations & Readiness Score banner (`90 / 100`), `[Auto-Fix All Safe Items]`, and isolated per-item control cards.*

> 📖 **Full guide to all 10 checks, rollback steps, and troubleshooting FAQ**: see [**Operations & Control Manual (`docs/OPERATIONS_GUIDE.md`)**](docs/OPERATIONS_GUIDE.md).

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

## 9. Verified Test Suite

Run unit tests (no Docker required) and full live sandbox E2E tests (with sandbox containers up):

```bash
# 1) Unit & i18n verification suite (20 tests, zero external API keys required)
./.venv/bin/pytest -v tests/test_unit_core.py

# 2) Full 4-container Docker sandbox E2E integration suite (3 end-to-end tests)
./.venv/bin/pytest -v tests/test_e2e_immune_system.py
```

Verified locally:
- `tests/test_unit_core.py`: **20 passed** (covers value triage, OT Modbus 502 hardcoded block, Shannon entropy & cold-file detection, Copy-on-Write recovery, Guardhouse salted SHA-256 Challenge-Response, Counter-AI honeytokens/tarpit/persistence/egress/watermarks, storage advisor Local Safe-Zone tampering detection, strict ASCII whitespace hygiene across all `.py` files, and full `en` localization with zero stray Hangul).
- `tests/test_e2e_immune_system.py`: **3 passed** (exercises live SMB `INPUT=DROP` vault verification, Red weak-password discovery -> 1-click hardening -> rollback, ransomware simulation `SIGSTOP` + CoW recovery, Guardhouse 3-strike SMB cutoff, Counter-AI live persistence sweep & clean removal, and NAS-less Local Safe-Zone `0444/0555` + `SHA-256` end-to-end).

---

## 10. Honest Red-Team Assessment & Roadmap

We explicitly document both mathematical strengths and realistic boundaries rather than overclaiming:

### Hard Architectural Guarantees Against Frontier Cyber Agents
1. **Out-of-Band Guardhouse (`GuardhouseManager`)**: Today's passphrase resides strictly off-host while validation uses salted SHA-256 (`hmac.compare_digest`). Neither prompt injection nor local disk exfiltration can compute the answer.
2. **Inbound-Dropped Pull Vault & `0444` Safe-Zone**: `INPUT=DROP` + `vault_ro` pull (or `0700`/`0444/0555` + SHA-256) blocks backup destruction by compromised workstations.
3. **Zero-False-Positive Lures (`erp_superadmin` & Read-Honeytokens)**: Goal-directed AI scanners touch synthetic bait credentials/files that legitimate staff never invoke.
4. **0.1s High-Velocity Containment**: Mass encryption or sudden bulk exfiltration hits immediate OS `SIGSTOP`/`SIGKILL` and NAS SMB session termination.

### 3 Honest Limitations (And Why Physical Separation Still Matters)
- **Kernel Rootkits / Full Physical `root` Compromise**: If an attacker already holds kernel or `root` privileges on the *same* single machine, they can disable userspace daemons — which is why our Storage Advisor urges adding physically isolated Pull storage or weekly offline USB rotation for multi-workstation shops.
- **In-Memory Living-off-the-Land Inside Legitimate Apps**: Malicious logic injected into an actively open CAD/ERP process stealing one valid blueprint per workday resembles normal staff usage at the syscall boundary (mitigated by Egress Customs allowlists and Canary Watermarks).
- **Human Social Engineering / Voice Phishing**: Tricking an employee over phone or chat into divulging today's passphrase is an organizational discipline problem, not a software bug.
- **Live Production Scope Note**: The current release provides full Docker sandbox orchestration for pilot deployment, validation, and appliance hardening — see [SECURITY.md](SECURITY.md) before pointing remediation actions at live production hosts.

### Roadmap
- [ ] Pre-built single-boot Linux appliance image for low-power Intel N100 mini-PCs
- [ ] Native Synology DSM & QNAP QTS API adapters for zero-container NAS remediation
- [ ] Lightweight Go static binary port for Windows/macOS endpoint daemons
- [ ] Optional eBPF kernel-level syscall & socket enforcement module

---

## Documentation & License

- 🤖 [**AI Coding Agent Install & Safety Runbook (`AGENTS.md`)**](AGENTS.md)
- 🩺 [**Operations & Per-Item Control Manual (`docs/OPERATIONS_GUIDE.md`)**](docs/OPERATIONS_GUIDE.md)
- 💾 [**NAS-less Safe-Zone & Storage Hardware Guide (`docs/STORAGE_GUIDE.md`)**](docs/STORAGE_GUIDE.md)
- 🔐 [Security Policy & Safety Guardrails (`SECURITY.md`)](SECURITY.md)
- 🛠️ [System Architecture Spec (`ARCHITECTURE.md`)](ARCHITECTURE.md)
- 🤝 [Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- 📄 [MIT License (`LICENSE`)](LICENSE)
