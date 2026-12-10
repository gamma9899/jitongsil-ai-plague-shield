# Contributing to SME Immune System

Thank you for helping protect small businesses and factories with accessible open-source security tools!

## Core Design Rules (Please Read Before Opening a PR)

1. **Keep it non-expert friendly**: User-facing strings in Module 4 (`translator`) and `dashboard/` should use plain Korean free of SOC jargon.
2. **Never send file contents to an LLM**: Only metadata (`FolderMetadataSummary`) or aggregated JSON summaries may reach `core-agents/llm_factory.py`.
3. **Never touch real-time detection with LLMs**: Keep `endpoint-daemon/` 100% deterministic, rule/statistics-based, and offline-capable.
4. **Respect the OT guardrail**: Any feature touching network discovery or checks must preserve hardcoded `passive_only=True` protection for industrial protocols (Modbus `502`, etc.).
5. **Python Whitespace Rule**: All `.py` files must use **standard ASCII spaces (`U+0020`)** only (never non-breaking spaces such as `U+00A0`). This is enforced in CI.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Running Tests

### 1. Fast Unit Tests (CI-compatible, no Docker required)
```bash
pytest -v tests/test_unit_core.py
```

### 2. Full Live Sandbox E2E Tests (requires Docker)
```bash
docker compose -f sandbox/docker-compose.yml up -d --build
pytest -v tests/test_e2e_immune_system.py
```

### 3. Dashboard Frontend Build
```bash
cd dashboard
npm ci
npm run build
```

## Non-Destructive Templates Only

For Module 2 (`red_blue_loop`), do not add custom exploit code or aggressive fuzzing scripts. Only verified, non-destructive checks with safe rollback support are accepted.
