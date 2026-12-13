# 🩺 Operations & Per-Item Control Manual (`OPERATIONS_GUIDE`)

🇺🇸 **English** | 🇰🇷 [한국어](OPERATIONS_GUIDE.ko.md) | [🏠 README](../README.md)

> **Who is this guide for?**  
> Small business owners, plant managers, and IT generalists with **no dedicated security team** who want to check at a glance whether every defense layer is working properly and resolve any single warning with a safe, reversible 1-click button.

---

## 1. First 5 Minutes Checklist After Installation

Open **`http://127.0.0.1:8000/?lang=en`** after launching `bash scripts/quickstart.sh` (or click **`EN`** in the top-right header).  
You will land on **Command Center (Defense Ops)**. Next, switch to **`Health & Per-Item Control Center`** in the top navigation bar:

1. Check the **Operations & Readiness Score (`0–100`)** at the top of the page.
2. If any yellow (**Attention**) or red (**Critical Exposure**) cards appear, click **`[Auto-Fix All Safe Items]`** in the top banner.
3. Initial auto-configuration — LAN node checks, zero-byte Tier 1 folder classification, first immutable Pull Restic snapshot, persistence baseline registration, and egress inspection — completes cleanly in **~10–20 seconds**.
4. Confirm the badge shows **`10/10 Healthy`** (`100 / 100`).
5. Return to **Command Center (Defense Ops)**, click `Reveal Response` on the Guardhouse card, and share today's daily Challenge/Response pair (e.g., `ALPHA / DIAMOND`) **strictly off-host** (factory whiteboard, morning huddle, paper notebook — never inside PC files or shared chats).

![Health & Per-Item Control Center score banner and Items 1 to 4](images/en/04-health-control-center.png)
*Live UI capture: Operations & Readiness Score banner (`90 / 100`), `[Auto-Fix All Safe Items]`, and isolated per-item controls for Items 1–4.*

---

## 2. 10-Point Real-Time Checklist & Isolated 1-Click Controls

Every card in **`Health & Per-Item Control Center`** explains **"Why does this matter?"** in plain English and exposes a single-purpose control button that runs *only* that check or safe remediation without disturbing other layers:

| # | Check Item (`check_id`) | What Yellow / Red Means | What the 1-Click Control Button Does |
| :---: | :--- | :--- | :--- |
| **1** | **Isolated Network & Protection Nodes** (`sandbox_infra`) | One or more of the 4 nodes (`NAS`, `PC`, `Mock OT PLC`, `Immutable Pull Vault`) is stopped or unreachable | Re-scans Docker node health and verifies Vault `INPUT=DROP` isolation |
| **2** | **Command Center Auto-Profiling & Tier 1 Protection** (`command_center_profile`) | Zero-byte folder metadata scan and adaptive defense profile have not completed yet | Runs fresh zero-byte metadata profiling and assigns Tier 1 protection without touching file contents |
| **3** | **Immutable Pull-Only Restic Bunker** (`vault_pull_backup`) | 0 snapshots stored or inbound block is unverified | Pulls a fresh Restic snapshot from NAS/PCs using read-only `vault_ro` credentials |
| **4** | **Physically Isolated Storage / Local Safe-Zone** (`storage_safe_zone`) | No dedicated Pull NAS (`SIMULATE_NO_NAS=true` / single disk) or Local Safe-Zone snapshot unverified | Provisions read-only (`0444/0555`) SHA-256 Local Safe-Zone snapshot or verifies 100% manifest integrity |
| **5** | **Shared NAS Weak Admin Password Block** (`weak_credentials`) | Weak default SMB password (e.g., `admin/1234`) leaves Tier 1 blueprints/ERP exposed to lateral agents | Hardens NAS password safely, proves Red-Team re-attack fails, provides copyable staff notice & **1-click rollback** |
| **6** | **Industrial OT / PLC (`Modbus 502`) Guardrail** (`ot_guardrail`) | Industrial PLC passive guardrail has not been verified yet | Re-verifies code-level active-packet blocking against OT ports (**100% Passive Only**) |
| **7** | **Out-of-Band Daily Passphrase & Exfil Gate** (`guardhouse_oob`) | A suspicious Tier 1 operation is frozen (`SIGSTOP`) awaiting passphrase confirmation on the Command Center tab | Immediately rotates today's Challenge/Response passphrase pair |
| **8** | **24/7 Autonomous Background Patrol Scheduler** (`patrol_scheduler`) | Automated persistence sweep / egress customs patrol has not completed a cycle yet | Runs an immediate persistence sweep, outbound socket check, and midnight rotation check |
| **9** | **Reboot Persistence Anchor Integrity** (`persistence_baseline`) | Baseline missing or unauthorized `cron`, `profile.d`, SSH key, or `UID 0` implant detected | Registers clean baseline hashes or safely removes detected sandbox persistence implants in 1 click |
| **10** | **Egress Allowlist & C2 Beacon Inspection** (`egress_posture`) | Non-allowlisted outbound IP or periodic C2 beacon signature (`CV`) detected on workstation sockets | Inspects live outbound sockets on `victim-pc` and confirms Pull Bunker `INPUT=DROP` posture |

![Health & Per-Item Control Center detailed cards Items 5 to 10](images/en/05-health-items-detail.png)
*Live UI capture: Item 5 critical weak-credential exposure (`1-Click Harden Password`) alongside healthy Items 6–10.*

---

## 3. Common Real-World Operational Scenarios

### Q1. "I clicked `1-Click Harden Password` (Item 5) and now an older ERP app or office printer cannot log into the NAS!"
- **Instant Recovery**: Go to the **Command Center** tab and click **`[Rollback to Previous Password (1-Click)]`** inside the blue Remediation & Staff Notice banner. Original credentials (`admin/1234`) restore in ~1 second.
- **Smooth Rollout**: Click **`Copy Staff Notice`** to share the new credential template with staff and configure printers/ERP shortcuts before re-enabling hardening — **0 seconds of unscheduled downtime**.

### Q2. "Item 7 shows a yellow `Pending Hold(s)` alert from the Guardhouse checkpoint."
- A legitimate staff member may have opened dozens of Tier 1 CAD files rapidly or triggered a script mismatch, putting that process in a reversible **Stage 1 OS Freeze (`SIGSTOP`)**.
- Check the **Guardhouse Challenge-Response** banner on the **Command Center** tab:
  - **If legitimate employee work**: Enter today's off-host Response word (`DIAMOND`) -> process unfreezes (`SIGCONT`) in under 3 seconds.
  - **If unrecognized / rogue agent**: Deliberately fail 3 attempts or click Emergency Cutoff -> immediate **Stage 2 Kill Switch + NAS SMB termination**.

![Guardhouse daily passphrase checkpoint and Counter-AI active defense room](images/en/02-guardhouse-and-counter-ai.png)
*Live UI capture: Revealing today's Out-of-Band passphrase (`ALPHA / DIAMOND`) alongside Counter-AI traps and 24/7 Autonomous Patrol status.*

### Q3. "I ran a red drill (e.g., Persistence Drift or Ransomware Drill) — how do I reset back to `10/10 Healthy` (`100 / 100`)?"
- All drills inside the **One-Click Immune Control Panel** (`4. Ransomware Freeze/Recover Drill`, `5. Read-Honeytoken AI Trap Drill`, `5-2. Bulk Silent Exfil Drill`, and Counter-AI buttons) operate strictly inside the isolated Docker sandbox.
- Any lingering drill finding (such as a simulated persistence implant in Item 9) includes a dedicated remediation button (**`[1-Click Remove Implant]`** / **`[Auto-Fix All Safe Items]`**) in the Health tab to cleanly restore **100 / 100**.

![One-Click Immune Control Panel and 3-line executive security reports](images/en/03-control-panel-and-reports.png)
*Live UI capture: Safe sandbox drill controls paired with Module 4's non-expert 3-line summary reports.*

---

## 4. Recommended Daily, Weekly & Monthly Cadence (~1 Minute/Day)

- **Every Morning (30 seconds)**:
  - Glance at `Command Center`: share the midnight-rotated daily passphrase off-host (whiteboard/briefing; never store on PCs).
  - Verify top tab badge reads **`10/10 Healthy`** (or inspect any flagged Alert).
- **Every Friday Before Closing (1 minute)**:
  - Confirm Item 3 (`Immutable Pull-Only Restic Bunker`) snapshot count incremented automatically.
  - If running without a dedicated NAS, rotate your offline USB drive following [STORAGE_GUIDE.md](STORAGE_GUIDE.md).
- **1st of Every Month (3 minutes)**:
  - Run **`3. LAN Red/Blue Self-Check`** and **`4. Ransomware Freeze/Recover Drill`** in the sandboxed Control Panel to verify automatic containment, Copy-on-Write recovery, and Guardhouse gates remain 100% operational.

---

## 5. Troubleshooting FAQ

| Symptom | Root Cause | Fix |
| :--- | :--- | :--- |
| `scripts/quickstart.sh` reports Docker error | Docker Desktop / Docker Engine daemon is stopped | Start Docker Desktop (Windows/macOS) or run `sudo systemctl start docker` (Linux), then retry |
| Browser cannot connect to `http://127.0.0.1:8000` | Port `8000` occupied or uvicorn not started | Check with `lsof -i :8000` or restart on an alternate port (e.g., `--port 8001`) |
| UI changes missing after `git pull` | Stale static bundle in `dashboard/dist` | Run `cd dashboard && npm run build`, then hard-reload (`Ctrl+Shift+R`) |
| Item 1 shows `Partial Down` | One of the 4 sandbox nodes stopped | Run `docker compose -f sandbox/docker-compose.yml up -d` and click **`Re-Check Containers`** |
