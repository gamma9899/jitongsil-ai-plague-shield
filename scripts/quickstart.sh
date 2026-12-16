#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

CHECK_ONLY=false
SETUP_ONLY=false
case "${1:-}" in
    "")
        ;;
    --check)
        CHECK_ONLY=true
        ;;
    --setup-only)
        SETUP_ONLY=true
        ;;
    --help|-h)
        echo "Usage: bash scripts/quickstart.sh [--check | --setup-only | --help]"
        echo "  (no args)     Check tools, start 4-node sandbox, build UI, and launch dashboard"
        echo "  --check       Verify Docker/Python/Node prerequisites and Compose config only"
        echo "  --setup-only  Prepare sandbox, .venv, and frontend bundle cleanly, then exit"
        exit 0
        ;;
    *)
        echo "[ERROR] Unknown option: ${1}. Use --check, --setup-only, or --help." >&2
        exit 1
        ;;
esac

echo "=== SME Immune System Quickstart ==="

# 1. Verify required tools
for cmd in docker python3 npm; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "[ERROR] Required tool '${cmd}' is not installed." >&2
        exit 1
    fi
done
echo "[OK] Prerequisites detected: docker, python3, npm"

# 2. Initialize .env from .env.example if missing
if [[ ! -f "${ROOT_DIR}/.env" && -f "${ROOT_DIR}/.env.example" ]]; then
    cp "${ROOT_DIR}/.env.example" "${ROOT_DIR}/.env"
    echo "[OK] Created .env from .env.example (DRY_RUN=true, LLM_MOCK_MODE=true)"
fi

# 3. Validate compose configuration
docker compose -f "${ROOT_DIR}/sandbox/docker-compose.yml" config >/dev/null
docker compose -f "${ROOT_DIR}/docker-compose.yml" config >/dev/null
echo "[OK] Docker Compose files validated."

if [[ "${CHECK_ONLY}" == "true" ]]; then
    echo "[OK] Quickstart preflight check passed."
    exit 0
fi

# 4. Start isolated sandbox environment
echo "[STEP 1/4] Starting isolated SME sandbox containers (sme-sandbox-net)..."
docker compose -f "${ROOT_DIR}/sandbox/docker-compose.yml" up -d --build

# 5. Setup Python virtual environment
if [[ ! -d "${ROOT_DIR}/.venv" ]]; then
    echo "[STEP 2/4] Creating Python virtual environment..."
    python3 -m venv "${ROOT_DIR}/.venv"
fi
"${ROOT_DIR}/.venv/bin/pip" install --quiet -r "${ROOT_DIR}/requirements.txt"

# 6. Build dashboard bundle if missing
if [[ ! -f "${ROOT_DIR}/dashboard/dist/index.html" ]]; then
    echo "[STEP 3/4] Building React dashboard..."
    (cd "${ROOT_DIR}/dashboard" && npm install --silent && npm run build)
fi

if [[ "${SETUP_ONLY}" == "true" ]]; then
    echo "[OK] Setup complete. Sandbox containers, .venv, and dashboard build are ready."
    echo "     Verify unit tests: ./.venv/bin/pytest -q tests/test_unit_core.py"
    echo "     Start dashboard:   PYTHONPATH=\"${ROOT_DIR}:${ROOT_DIR}/core-agents:${ROOT_DIR}/endpoint-daemon\" ./.venv/bin/uvicorn api:app --app-dir \"${ROOT_DIR}/core-agents\" --host 127.0.0.1 --port 8000 --no-proxy-headers"
    exit 0
fi

# 7. Launch unified FastAPI + Dashboard on localhost:8000
echo "[STEP 4/4] Launching SME Immune System Dashboard at http://127.0.0.1:8000"
export PYTHONPATH="${ROOT_DIR}:${ROOT_DIR}/core-agents:${ROOT_DIR}/endpoint-daemon"
exec "${ROOT_DIR}/.venv/bin/uvicorn" api:app --app-dir "${ROOT_DIR}/core-agents" --host 127.0.0.1 --port 8000 --no-proxy-headers
