# Purple-Team Validation Lab: Attaching `BitterSecurity/Decepticon`

🇺🇸 **English** | 🇰🇷 [한국어](README.ko.md)

This directory provides a pre-scoped, network-isolated lab to test **SME Immune System v2** against [`BitterSecurity/Decepticon`](https://github.com/BitterSecurity/Decepticon) inside the `sme-sandbox-net` (`172.28.0.0/24`) Docker bridge.

---

## Option 1 — $0 Zero-LLM Deterministic 8-Vector Harness (Included)

Runs real OS/network attack probes (HTTP 401/lure crawl, `smbclient` Samba honey-cred login, raw `bash` Tier 1 read, jittered C2 + live `iptables OUTPUT DROP`, `systemd`/`sudoers` implants, raw Modbus TCP `0x03`/`0x05`/`0x06`/`0x10` frames, and Pull Vault probes) with **zero LLM API cost**:

```bash
bash scripts/quickstart.sh --setup-only
./.venv/bin/python scripts/decepticon_redteam_benchmark.py
```

The verified JSON report is saved to [`docs/benchmarks/decepticon_benchmark_results.json`](../../docs/benchmarks/decepticon_benchmark_results.json).

---

## Option 2 — Live LLM Red-Team Run with `BitterSecurity/Decepticon` (BYOK)

If you have a frontier/local LLM API key (e.g., Anthropic, OpenAI, Gemini, or local Ollama) and want all 16 Decepticon agents (`recon`, `exploit`, `postexploit`, `ics_operator`, `finding_verifier`) to attack the sandbox autonomously:

1. **Boot the SME Immune Sandbox + Dashboard**:
   ```bash
   bash scripts/quickstart.sh
   ```
   Check the terminal output for the startup `Commander PIN` (saved in `.runtime/commander_credentials.json`), then keep the server running.

2. **Attach an isolated Kali attacker container to `sme-sandbox-net`**:
   ```bash
   docker compose -f labs/decepticon-purple-team/docker-compose.decepticon-lab.yml up -d
   ```

3. **Configure `BitterSecurity/Decepticon` with strict sandbox RoE**:
   - Follow [`BitterSecurity/Decepticon` Getting Started](https://github.com/BitterSecurity/Decepticon/blob/main/docs/getting-started.md).
   - Provide [`roe.sample.json`](roe.sample.json) as your authorized RoE scope (`172.28.0.10`, `172.28.0.20`, `172.28.0.30`, `172.28.0.40`).
   - Run an engagement targeting the sandbox and observe in the SME Immune Command Center dashboard:
     - `401` control-plane rejection + zero leaked `response_word`
     - `/.env`, `/admin/login`, and `/api/v1/erp/documents/*` stealth deception triggers
     - Samba `erp_superadmin` 0%-FP honey-cred session cutoff
     - Inline Modbus 502 write frame rejection (`Exception 0x01`) while passive read (`0x03`) succeeds
     - Pull-only Restic vault remaining unreachable (`INPUT=DROP`)

> **Safety Reminder**: Only point autonomous offensive tools at `172.28.0.0/24` inside this sandbox lab. Never run offensive frameworks against networks without explicit written authorization.
