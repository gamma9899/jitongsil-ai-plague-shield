# AGENTS.md — AI Coding Agent Installation & Safety Runbook

*(한국어 요약: 이 문서는 Claude Code, Cursor, Codex, Antigravity, Gemini CLI, Windsurf 등 AI 코딩 에이전트가 사용자의 요청으로 본 프로젝트를 **안전하게(`DRY_RUN=true`, 격리 Docker 망 전용)** 설치·검증·실행하도록 안내하는 공식 표준 런북입니다. 상세 한국어 사용법은 [README.ko.md](README.ko.md)를 참고하세요.)*

---

## 1. Mission for AI Agents Helping the User Install & Run

When a user asks you to **"install / set up / run SME Immune System"**, follow these exact 5 auditable steps inside the isolated Docker sandbox (`sme-sandbox-net`). Do **not** skip preflight checks or modify host system firewall/network rules.

### Step 1 — Inspect Scripts & Run Preflight Check
1. Inspect [scripts/quickstart.sh](scripts/quickstart.sh) and [.env.example](.env.example).
2. Run:
   ```bash
   bash scripts/quickstart.sh --check
   ```
3. **If `docker`, `python3`, or `npm` is missing**: stop and report the exact OS prerequisite command from [README.md](README.md) / [README.ko.md](README.ko.md) (do not silently install global system daemons without asking the user).

### Step 2 — Run Non-Blocking Sandbox & Dependency Setup
Run:
```bash
bash scripts/quickstart.sh --setup-only
```
This safely:
- Copies [.env.example](.env.example) to `.env` if absent (`DRY_RUN=true`, `LLM_MOCK_MODE=true`, `UI_LANG=en` — `$0` API cost).
- Starts the 4 isolated Docker sandbox nodes (`sme-victim-nas`, `sme-victim-pc`, `sme-mock-ot-plc`, `sme-backup-vault`) on `sme-sandbox-net`.
- Creates `.venv/` and installs `requirements.txt`.
- Builds `dashboard/dist/` if not already built.

> **Language preference**: If the user asked in Korean or prefers Korean UI by default, set `UI_LANG=ko` in `.env` (or pass `?lang=ko` in the URL). The UI also supports instant live `[EN | 한국어]` switching at runtime.

### Step 3 — Verify Installation With Automated Tests
Run the unit, Counter-Decepticon, and adversarial mutation test suites first (zero external API keys needed):
```bash
./.venv/bin/pytest -q tests/test_unit_core.py tests/test_decepticon_defense.py tests/test_adversarial_mutations.py
```
Expect **40 passed** (or `39 passed, 1 skipped` if the Docker sandbox is stopped).  
*(Full E2E verification across the 4 live containers: `./.venv/bin/pytest -q tests/test_e2e_immune_system.py` -> expect **3 passed**, total **43 passed**. To run the 8-vector live Decepticon benchmark harness: `./.venv/bin/python scripts/decepticon_redteam_benchmark.py` -> expect **8 / 8 PASSED**.)*

### Step 4 — Start the Web Dashboard Cleanly
Launch the FastAPI + React dashboard server in the background (or detached session so your turn does not block), passing `--no-proxy-headers` so `X-Forwarded-For` cannot spoof `request.client.host`:
```bash
PYTHONPATH="$PWD:$PWD/core-agents:$PWD/endpoint-daemon" \
LLM_MOCK_MODE=true \
AUTO_BOOTSTRAP_ON_START=true \
./.venv/bin/uvicorn api:app --app-dir core-agents --host 127.0.0.1 --port 8000 --no-proxy-headers
```
Wait briefly until `Uvicorn running on http://127.0.0.1:8000` appears, and confirm `GET http://127.0.0.1:8000/api/auth/session` returns HTTP `200` (while unauthenticated `GET http://127.0.0.1:8000/api/status` intentionally returns HTTP `401`). Read the startup 6-digit `Commander PIN` printed in `[commander-auth] Auth enforced | Commander PIN=...` (also saved `chmod 0600` at `.runtime/commander_credentials.json`).

### Step 5 — Hand Off Clearly to the User
Report:
1. What checks passed (`quickstart.sh --check`, `pytest` pass count).
2. The dashboard URL to open in their browser:
   - English: `http://127.0.0.1:8000/?lang=en`
   - 한국어: `http://127.0.0.1:8000/?lang=ko`
3. Where to find their local **Commander PIN** (`[commander-auth]` terminal log or `.runtime/commander_credentials.json` on the host — never commit `.runtime/` or paste credentials into public chats).
4. One critical security reminder: after signing in and clicking `Reveal Response`, share today's Guardhouse Challenge/Response passphrase **strictly off-host** (whiteboard/verbal briefing), never saved in a text file on staff PCs.

---

## 2. Non-Negotiable Safety & Repository Guardrails

If the user asks you to extend or customize this codebase, obey every invariant below:

1. **Host & LAN Isolation (`DRY_RUN=true`)**:
   - Keep `DRY_RUN=true` and run active scans/containment drills only against the sandbox bridge `sme-sandbox-net`. Never aim scanners or SMB termination scripts at real office/factory networks unless the user explicitly configures production targets and reviews [SECURITY.md](SECURITY.md).
2. **Hardcoded OT / PLC Guardrail (`Modbus 502`)**:
   - Never weaken schema, inline DPI proxy ([`core-agents/counter_ai/modbus_firewall.py`](core-agents/counter_ai/modbus_firewall.py)), or runtime checks in [core-agents/red_blue_loop/](core-agents/red_blue_loop/) and [shared/schemas.py](shared/schemas.py) that force industrial/OT gear into `Passive-Only` mode.
3. **Zero LLMs in 0.1s Path & 0 File-Body Bytes to AI**:
   - Real-time interception in [endpoint-daemon/](endpoint-daemon/) must stay deterministic (`< 1%` CPU, zero LLM calls).
   - Never send raw file contents (`.dwg`, `.xlsx`, `.bak`, documents) to [core-agents/llm_factory.py](core-agents/llm_factory.py) — metadata only.
4. **Control-Plane Zero-Leak & Off-Host Guardhouse Discipline**:
   - Never expose `response_word` in unauthenticated or `/api/status` payloads; keep `.runtime/` untracked by git and reveal answers strictly via authenticated `POST /api/guardhouse/reveal-response` using salted SHA-256 (`hmac.compare_digest`).
5. **Python Whitespace Hygiene**:
   - Every `.py` file must use standard ASCII spaces (`U+0020`) only (`test_python_files_use_ascii_spaces_only` enforces zero non-breaking spaces `U+00A0`).
