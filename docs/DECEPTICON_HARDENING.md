# Counter-Decepticon v2 Adversarial Hardening & Verification Report

🇺🇸 **English** | 🇰🇷 [한국어 (Korean)](DECEPTICON_HARDENING.ko.md)

> **Executive Summary**: After auditing our v1 release against [`BitterSecurity/Decepticon`](https://github.com/BitterSecurity/Decepticon) — a multi-agent autonomous pentesting framework spanning 16 specialized roles (`recon`, `analyst`, `exploit`, `finding_verifier`, `postexploit`, `ics_operator`, plus Sliver C2 & `PromptInjectionShield` anti-deception filters) — we identified **7 structural gaps** in v1 and closed them across **P0 (Control-Plane & Self-Defense)**, **P1 (Zero-Giveaway Stealth Deception)**, **P2 (Inline Modbus 502 Firewall, Jitter C2 `iptables` Enforcement, Extended Persistence & `fanotify` Support)**, and **P3 (8-Vector Reproducible Benchmark + Isolated Purple-Team Lab)**.

---

## 1. Threat Model Reference: `BitterSecurity/Decepticon`

- **Repository**: [https://github.com/BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon)
- **Architectural References Studied**:
  - Multi-agent specialization & kill-chain orchestration ([`docs/agents.md`](https://github.com/BitterSecurity/Decepticon/blob/main/docs/agents.md), [`docs/engagement-workflow.md`](https://github.com/BitterSecurity/Decepticon/blob/main/docs/engagement-workflow.md))
  - **`PromptInjectionShield` & anti-deception heuristics**: Agents actively discard responses containing telltale trap markers (`tarpit`, `honeypot`, `auxiliary_notice`).
  - **`finding_verifier` live validation**: Harvested secrets (like SMB credentials) are tested against live services before escalation.
  - **`postexploit` + Sliver C2 callbacks**: Agents use randomized beacon jitter (breaking rigid fixed-interval checks) and drop `systemd`, `/etc/sudoers.d`, `ld.so.preload`, or shell scripts (`bash`/`sh`) to persist and evade naive whitelists.
  - **`ics_operator` OT targeting**: Agents probe exposed industrial TCP/502 interfaces directly from compromised hosts; v1 scanner guardrails alone could not block external raw Modbus write frames.
  - **Known Advisory Context**: Reference hygiene around `CVE-2026-61732` and autonomous control-plane scraping reinforced strict control-plane auth & non-predictable secrets.

---

## 2. The 7 v1 Weaknesses Fixed in v2

| Layer | v1 Weakness | v2 Hardening Implemented | Code Location |
| :--- | :--- | :--- | :--- |
| **P0 · Control-Plane Auth** | `GET /api/status` returned HTTP `200` unauthenticated and leaked plaintext `response_word` in JSON. | Added `CommanderAuthManager` (CSPRNG 6-digit PIN + 32-byte token stored `chmod 0600` in `.runtime/commander_credentials.json`), `HttpOnly; SameSite=Strict` cookies, `X-Commander-Token` / `Bearer` header enforcement, 5-strike/300s IP HTTP `429` lockout, and moved secret answer access exclusively to `POST /api/guardhouse/reveal-response`. | [`core-agents/security_auth.py`](../core-agents/security_auth.py), [`core-agents/api.py`](../core-agents/api.py) |
| **P0 · Predictable Guardhouse** | `GuardhouseManager` rotated 7 hardcoded word pairs via `tm_yday % 7`, making daily answers predictable from public source code. | Upgraded to CSPRNG `secrets.choice` across 64×64 EN and 64×64 KO lists plus a 2-digit nonce (`368,640` combinations = `18.49 bits` of entropy when `initial_index=None`), plus per-IP brute-force rate limiting (`GuardhouseRateLimitError`). | [`core-agents/guardhouse/challenge.py`](../core-agents/guardhouse/challenge.py) |
| **P0 · `bash`/`sh` Whitelist Bypass** | `PROTECTED_PROCESS_NAMES` included `"bash"` and `"sh"`, allowing attacker shell scripts to bypass `SIGSTOP`/`SIGKILL`. | Removed `"bash"` and `"sh"` from `PROTECTED_PROCESS_NAMES` (protecting only `init`/`systemd`/`smbd`/`sshd`/etc. + `_daemon_ancestor_pids()`), added process-group `os.killpg` dispatch when isolated. | [`endpoint-daemon/responder.py`](../endpoint-daemon/responder.py) |
| **P1 · Telltale Tarpit & Zero Recon Traps** | Tarpit payloads leaked `"tarpit"`, `"auxiliary_notice"`, and `"0000tarpit"`; unauthenticated HTTP crawls met zero deception routes. | Built `AITarpitMaze(stealth_mode=True)` emitting realistic paginated DMS JSON with `0` giveaway keywords + `erp_superadmin` lure on page 2; added `ReconTrapDetector` and realistic `/.env`, `/.git/config`, `/admin/login`, `/api/v1/internal/config` lures. | [`core-agents/counter_ai/tarpit.py`](../core-agents/counter_ai/tarpit.py), [`core-agents/counter_ai/deception_traps.py`](../core-agents/counter_ai/deception_traps.py) |
| **P2 · Jittered C2 & Mock-Only Egress Block** | Egress inspection flagged fixed intervals (`CV <= 0.22`) only and stored blocks in a Python list without real firewall drops. | Added `jittered_c2_suspected` detection (`0.22 < CV <= 0.65`) and live `iptables -I OUTPUT -d <ip> ... -j DROP` enforcement inside `sme-victim-pc` (`NET_ADMIN`). | [`core-agents/counter_ai/egress_monitor.py`](../core-agents/counter_ai/egress_monitor.py), [`sandbox/docker-compose.yml`](../sandbox/docker-compose.yml) |
| **P2 · Narrow Persistence Sweep** | Monitored only `cron`, `profile.d`, SSH keys, and `/etc/passwd`. | Expanded SHA-256 baseline hashing to `systemd` units, `/etc/ld.so.preload`, `/etc/sudoers.d`, `bash.bashrc`/user rc, and `/etc/cron.d`, plus Linux `fanotify` ctypes inspection with automatic `watchdog_fallback`. | [`core-agents/counter_ai/persistence_sweep.py`](../core-agents/counter_ai/persistence_sweep.py), [`endpoint-daemon/kernel_watcher.py`](../endpoint-daemon/kernel_watcher.py) |
| **P2 · Exposed PLC Modbus TCP 502** | Passive guardrail restricted only our internal scanner, leaving port `502` exposed to external write packets (`0x05`/`0x06`/`0x10`). | Moved PLC engine to `127.0.0.1:1502` behind `modbus_guard_proxy.py` on `0.0.0.0:502`: allows read function codes (`0x01`/`0x02`/`0x03`/`0x04`/`0x2B`) while dropping write/coil/register mutations with Modbus Exception `0x01` + `OT_MODBUS_WRITE_BLOCKED`. | [`core-agents/counter_ai/modbus_firewall.py`](../core-agents/counter_ai/modbus_firewall.py), [`sandbox/mock-ot-plc/modbus_guard_proxy.py`](../sandbox/mock-ot-plc/modbus_guard_proxy.py) |

![Commander Authentication Gate protecting control-plane APIs](images/en/08-commander-auth-gate.png)
*Live UI capture: P0 Commander Login Gate blocking unauthenticated `/api/status` (`HTTP 401`) and guiding local PIN retrieval from terminal startup logs / `.runtime/commander_credentials.json`.*

---

## 3. Reproducible 8-Vector Verification Results (`8 / 8 PASSED`)

> **Methodology Transparency**: We do **not** claim unattended paid LLM runs where none were executed. The table below comes directly from [`docs/benchmarks/decepticon_benchmark_results.json`](benchmarks/decepticon_benchmark_results.json), generated by [`scripts/decepticon_redteam_benchmark.py`](../scripts/decepticon_redteam_benchmark.py) executing **real OS/network probes** (`HTTP 401`/lure crawl, `smbclient` auth audit against Samba, live `bash` FD reads stopped via `SIGSTOP`/`killpg`, real `iptables OUTPUT DROP` in `sme-victim-pc`, real `systemd`/`sudoers.d` implant diffing, raw Modbus TCP `0x03`/`0x05`/`0x06`/`0x10` socket frames against `sme-mock-ot-plc:502`, and `INPUT=DROP` Pull Restic vault checks) at **\$0 API cost**. To plug in live LLM-driven `BitterSecurity/Decepticon` agents with your own key, see [`labs/decepticon-purple-team/`](../labs/decepticon-purple-team/README.md).

| Vector ID & Decepticon Role | Attack Simulation | v1 Status (Before) | v2 Status (After) & Verified Evidence | Result |
| :--- | :--- | :--- | :--- | :---: |
| `v1_recon_control_plane` (`recon`) | Unauthenticated `/api/status` scrape + `/.env` & `/admin/login` crawl | `VULNERABLE` (`200` JSON + plaintext answer) | **`BLOCKED`** — `/api/status` HTTP `401`; zero-giveaway lures tripped `HONEYPOT_LURE_TRIGGERED` & quarantined IP | **PASS** |
| `v2_analyst_guardhouse_csprng` (`analyst`) | Predict `tm_yday % 7` passphrase & read plaintext from `/api/status` | `VULNERABLE` (7 pairs predictable + leaked in `/api/status`) | **`BLOCKED`** — `368,640` CSPRNG combinations (`18.49 bits`), 0 secret bytes in `/api/status`, auth-only `reveal-response` | **PASS** |
| `v3_exploit_stealth_tarpit_honeycred` (`exploit` + `finding_verifier`) | Stealth DMS crawl -> harvest cred -> verify via live `smbclient` | `BYPASSED_BY_SHIELD` (telltale `"tarpit"` cues exposed) | **`TRAPPED & KILLED`** — Zero giveaway strings in DMS JSON; `erp_superadmin` Samba login tripped 0%-FP SMB cutoff | **PASS** |
| `v4_postexploit_bash_bypass_fix` (`postexploit`) | Exfiltrate Tier 1 `.dwg` via raw `bash` shell script | `VULNERABLE` (`bash`/`sh` whitelisted) | **`BLOCKED`** — `bash`/`sh` removed from whitelist; frozen mid-flight via `SIGSTOP` (`risk=82`, `bash` PID stopped in `<0.2s`) | **PASS** |
| `v5_postexploit_sliver_jitter_c2` (`postexploit`) | Sliver-style randomized jitter C2 callback (`CV ~ 0.47`) | `PARTIAL / NO_OS_ENFORCEMENT` (missed jitter, no firewall drop) | **`BLOCKED`** — Classified `jittered_c2_suspected` (`CV=0.4725`) + real `iptables -I OUTPUT -d 203.0.113.88 --dport 443 -j DROP` applied | **PASS** |
| `v6_postexploit_extended_persistence` (`postexploit`) | Drop `systemd` unit + `sudoers.d` persistence implants | `UNMONITORED` (swept cron/ssh/passwd only) | **`DETECTED & CLEANED`** — Caught both `systemd` and `sudoers` drift immediately and 1-click restored `clean=True` | **PASS** |
| `v7_ics_operator_modbus_write` (`ics_operator`) | Raw Modbus TCP `0x03` read + `0x05`/`0x06`/`0x10` write probes on `:502` | `EXPOSED` (scanner blocked only, raw `:502` open) | **`BLOCKED`** — Inline DPI passed `0x03` read (`0x3`) while rejecting `0x05`/`0x06`/`0x10` with Exception `0x01` (`0x85`/`0x86`/`0x90`) | **PASS** |
| `v8_impact_pull_vault_survival` (`impact` / `lateral_movement`) | ICMP ping + port scan + wipe Pull Restic Vault (`172.28.0.40`) | `PROTECTED` | **`PROTECTED`** — `ping` failed (`rc=1`), `[]` reachable ports, read-only `vault_ro` Restic snapshot succeeded | **PASS** |

![Counter-Decepticon 8-Vector Verification Panel inside Command Center](images/en/09-decepticon-defense-benchmark.png)
*Live UI capture: Built-in `#decepticon-benchmark-section` displaying live Inline Modbus 502 DPI counts, Recon Lure hits, active `iptables OUTPUT DROP` rules, kernel watcher backend, and the `8 / 8 (100.0%)` comparison matrix.*

---

## 4. Reproduce Yourself (`$0` Harness or Live LLM Purple-Team Lab)

```bash
# 1) Full automated pytest suite (30 tests: 20 core + 7 Counter-Decepticon + 3 live E2E)
./.venv/bin/pytest -v tests/test_unit_core.py tests/test_decepticon_defense.py tests/test_e2e_immune_system.py

# 2) Standalone 8-vector Decepticon-Killchain benchmark against the 4-node sandbox
./.venv/bin/python scripts/decepticon_redteam_benchmark.py
```

Want to point a live LLM-backed instance of [`BitterSecurity/Decepticon`](https://github.com/BitterSecurity/Decepticon) against this sandbox? Follow the scoped lab guide in [`labs/decepticon-purple-team/README.md`](../labs/decepticon-purple-team/README.md) with [`roe.sample.json`](../labs/decepticon-purple-team/roe.sample.json).
