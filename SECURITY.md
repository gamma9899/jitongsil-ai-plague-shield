# Security Policy & Safety Guardrails

SME Immune System treats operational safety on factory and small-business networks as a hard engineering constraint, not an optional checklist.

## Built-in Safety Guardrails

1. **`DRY_RUN=true` Default Lock**:
   - All process termination (`SIGSTOP`/`SIGKILL`), SMB session cuts (`smbcontrol`), Blue password rotations, and the synthetic test script (`sandbox/mock_ransomware.py`) default to `DRY_RUN=true`.
   - `sandbox/mock_ransomware.py` additionally enforces an explicit path allowlist (`/mnt/nas_share`, `/share`, `/tmp/sme_test`) and requires a `.sme_sandbox_marker` file before writing any bytes.
2. **Hardcoded OT / Industrial Equipment Protection**:
   - Industrial protocol ports (Modbus TCP `502`, S7comm `102`, OPC UA `4840`, DNP3 `20000`, EtherNet/IP `44818`, BACnet `47808`, etc.) and PLC-like hostnames are enforced at the Pydantic schema layer (`shared/schemas.py`) and in the orchestrator (`core-agents/red_blue_loop/orchestrator.py`) to set `passive_only=True`.
   - Active scan/attack templates against `OT_PLC` assets raise a `ValueError` at validation time.
3. **Zero File-Body Data Exposure**:
   - Module 1 (`value_triage`) uses `os.stat()` metadata only. File contents are never read or transmitted to any LLM provider.
4. **Isolated Sandbox Network**:
   - `sandbox/docker-compose.yml` uses an internal bridge network (`sme-sandbox-net`, `internal: true`) with no host port exposure or internet egress.
5. **Docker Socket Note (`docker-compose.yml`)**:
   - The `sme-dashboard` service mounts `/var/run/docker.sock` **strictly to orchestrate the local sandbox demo containers** (`sme-victim-nas`, `sme-victim-pc`, `sme-backup-vault`) and binds exclusively to `127.0.0.1:8000`.
   - Do **not** expose port `8000` to untrusted public networks, and for production appliance deployments replace `docker exec` orchestration with scoped SSH/NAS API credentials.

## Reporting a Vulnerability

If you discover a security issue or a way to bypass any safety guardrail (such as the OT protection lock or `mock_ransomware.py` sandbox boundary):

- **Do not** open a public GitHub issue with exploit details.
- Report privately via GitHub Security Advisories ("Report a vulnerability" tab) or contact the repository maintainers directly.
- Please include reproduction steps, affected file paths, and expected vs. actual behavior.
