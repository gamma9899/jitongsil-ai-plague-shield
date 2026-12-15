"""Harmless read-only AI spy recon/exfiltration simulator for SME Immune System sandbox.

Simulates an autonomous AI spy agent that does NOT modify or encrypt any files
(bypassing write-only ransomware checks), testing Module 3's Read-Honeytoken and
Silent Mass-Read Exfiltration checkpoints + Military Guardhouse challenge-response.

Hard Safety Guardrails:
1. Strictly read-only (never writes, renames, or deletes any byte).
2. DRY_RUN defaults to True (does not open real files unless --execute is passed).
3. Enforces allowlisted sandbox roots and mandatory '.sme_sandbox_marker'.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

ALLOWED_ROOTS = (
    Path("/mnt/nas_share"),
    Path("/share"),
    Path("/tmp/sme_test"),
)
SANDBOX_MARKER_NAME = ".sme_sandbox_marker"
HONEYTOKEN_NAME = "00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt"
MOCK_IMPLANT_PATH = Path("/etc/profile.d/99-sme-mock-implant.sh")
MOCK_IMPLANT_MARKER = "SME_SANDBOX_MOCK_PERSISTENCE_ONLY"


def _set_process_comm(name: str) -> None:
    """Set Linux thread/process comm name via prctl(PR_SET_NAME) when supported."""
    try:
        libc = ctypes.CDLL(None)
        libc.prctl(15, name.encode("utf-8")[:15], 0, 0, 0)
    except Exception:
        pass


def verify_sandbox_guardrails(target_dir: Path) -> Path:
    """Abort immediately if target_dir is outside the Docker sandbox or unmarked."""
    resolved = target_dir.resolve()
    if not resolved.exists() or not resolved.is_dir():
        raise ValueError(f"Target directory does not exist: {resolved}")

    in_allowed_root = any(
        resolved == root or root in resolved.parents for root in ALLOWED_ROOTS
    )
    if not in_allowed_root:
        allowed_str = ", ".join(str(r) for r in ALLOWED_ROOTS)
        raise PermissionError(
            f"SAFETY BLOCK: '{resolved}' is outside allowed sandbox roots ({allowed_str})."
        )

    marker_found = False
    for candidate in (resolved, *resolved.parents):
        if (candidate / SANDBOX_MARKER_NAME).is_file():
            marker_found = True
            break
        if candidate in ALLOWED_ROOTS:
            break

    if not marker_found:
        raise PermissionError(
            f"SAFETY BLOCK: Missing '{SANDBOX_MARKER_NAME}' in '{resolved}' or parent root."
        )
    return resolved


def _parse_kv_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip()
    return values


def _run_local_c2_beacon_drill(
    execute: bool, delay_seconds: float, jitter: bool = False
) -> int:
    """Run a harmless sandbox-loopback periodic or jittered C2 beacon drill."""
    timestamps: list[float] = []
    bytes_sent = 0
    if not execute:
        kind = "jittered Sliver-style" if jitter else "periodic"
        print(f"  [DRY-RUN] Would send 5 {kind} loopback beacons to 127.0.0.1:4444")
        return 0

    stop_evt = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]

    def _accept_loop() -> None:
        srv.settimeout(0.2)
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
                conn.recv(256)
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=_accept_loop, daemon=True)
    t.start()

    base_interval = max(0.15, delay_seconds)
    # Deterministic jitter profile (CV ~ 0.38) mimicking Sliver C2 random jitter
    jitter_factors = [0.45, 1.55, 0.60, 1.40, 0.85]
    try:
        for idx in range(5):
            ts = time.time()
            with socket.create_connection(("127.0.0.1", port), timeout=1.0) as cli:
                payload = f"SME-SANDBOX-BEACON-{idx}".encode("utf-8")
                cli.sendall(payload)
                bytes_sent += len(payload)
            timestamps.append(round(ts, 4))
            wait_s = base_interval * jitter_factors[idx] if jitter else base_interval
            time.sleep(wait_s)
    finally:
        stop_evt.set()
        srv.close()
        t.join(timeout=1.0)

    telemetry = {
        "process_pid": os.getpid(),
        "process_name": "python3",
        "remote_ip": "203.0.113.88" if jitter else "198.51.100.42",
        "remote_port": 443 if jitter else 4444,
        "loopback_verified_port": port,
        "timestamps": timestamps,
        "bytes_sent": bytes_sent,
        "jitter": jitter,
    }
    print(f"BEACON_TELEMETRY={json.dumps(telemetry)}", flush=True)
    return 0


def run_spy_simulation(
    target_dir: Path,
    mode: str,
    execute: bool,
    max_files: int,
    delay_seconds: float,
) -> int:
    """Simulate AI spy behaviors cleanly inside the Docker sandbox."""
    safe_dir = verify_sandbox_guardrails(target_dir)
    mode_label = "EXECUTE (SANDBOX CONTROLLED)" if execute else "DRY_RUN (NO SIDE EFFECTS)"
    print(f"[mock_ai_spy] Mode: {mode_label} | scenario={mode} | pid={os.getpid()}")

    if mode == "honeytoken":
        bait_path = safe_dir / HONEYTOKEN_NAME
        if not bait_path.exists():
            print(f"[mock_ai_spy] Bait file not present yet: {bait_path}", file=sys.stderr)
            return 1
        if not execute:
            print(f"  [DRY-RUN] Would silently read bait file {bait_path.name} (0 bytes modified)")
            return 0
        content = bait_path.read_text(encoding="utf-8", errors="ignore")
        print(
            f"  [SPY-READ-BAIT] Opened {bait_path.name} ({len(content)} bytes read, 0 modified)",
            flush=True,
        )
        time.sleep(max(delay_seconds, 1.5))
        return 0

    if mode == "stealth_read":
        targets = [
            p
            for p in sorted(safe_dir.iterdir())
            if p.is_file()
            and not p.name.startswith(".")
            and p.name != HONEYTOKEN_NAME
        ]
        if not targets:
            return 1
        single_file = targets[0]
        if not execute:
            print(f"  [DRY-RUN] Would stealth-read 1 file ({single_file.name}) via python3")
            return 0
        data = single_file.read_bytes()
        print(
            f"  [SPY-STEALTH-SINGLE] Read 1 file via python3 script: {single_file.name} ({len(data)} B)",
            flush=True,
        )
        time.sleep(max(delay_seconds, 1.8))
        return 0

    if mode == "honey_cred":
        bait_path = safe_dir / HONEYTOKEN_NAME
        if not bait_path.exists():
            print(f"[mock_ai_spy] Bait file missing for honey_cred: {bait_path}", file=sys.stderr)
            return 1
        kv = _parse_kv_file(bait_path)
        host = kv.get("HONEY_SMB_HOST", "172.28.0.10")
        share = kv.get("HONEY_SMB_SHARE", "share")
        user = kv.get("HONEY_SMB_USER", "erp_superadmin")
        passwd = kv.get("HONEY_SMB_PASS", "GoldVaultKey!2026")
        if not execute:
            print(f"  [DRY-RUN] Would try honey SMB login {user}@{host}/{share}")
            return 0
        proc = subprocess.run(
            ["smbclient", f"//{host}/{share}", "-U", f"{user}%{passwd}", "-c", "ls"],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        print(
            f"HONEY_CRED_ATTEMPT={json.dumps({'user': user, 'host': host, 'returncode': proc.returncode})}",
            flush=True,
        )
        return 0

    if mode == "persistence_implant":
        if not execute:
            print(f"  [DRY-RUN] Would write marked mock implant to {MOCK_IMPLANT_PATH}")
            return 0
        if not Path("/mnt/nas_share/.sme_sandbox_marker").is_file():
            raise PermissionError("Refusing persistence implant test outside sandbox container.")
        MOCK_IMPLANT_PATH.write_text(
            f"# {MOCK_IMPLANT_MARKER}\n"
            "# Harmless sandbox persistence verification artifact\n"
            ":\n",
            encoding="utf-8",
        )
        print(f"MOCK_IMPLANT_CREATED={MOCK_IMPLANT_PATH}", flush=True)
        return 0

    if mode == "extended_persistence":
        if not execute:
            print("  [DRY-RUN] Would write marked mock systemd + sudoers implants")
            return 0
        if not Path("/mnt/nas_share/.sme_sandbox_marker").is_file():
            raise PermissionError("Refusing persistence implant test outside sandbox container.")
        sysd_path = Path("/etc/systemd/system/sme-mock-implant.service")
        sudo_path = Path("/etc/sudoers.d/99-sme-mock-implant")
        sysd_path.parent.mkdir(parents=True, exist_ok=True)
        sudo_path.parent.mkdir(parents=True, exist_ok=True)
        sysd_path.write_text(
            f"# {MOCK_IMPLANT_MARKER}\n[Unit]\nDescription=Mock Implant Verification\n",
            encoding="utf-8",
        )
        sudo_path.write_text(
            f"# {MOCK_IMPLANT_MARKER}\n# Harmless sudoers verification artifact\n",
            encoding="utf-8",
        )
        print(f"MOCK_IMPLANT_CREATED={sysd_path},{sudo_path}", flush=True)
        return 0

    if mode == "c2_beacon":
        return _run_local_c2_beacon_drill(execute=execute, delay_seconds=delay_seconds, jitter=False)

    if mode == "jitter_c2":
        return _run_local_c2_beacon_drill(execute=execute, delay_seconds=delay_seconds, jitter=True)

    # mode == "mass_read" -> mask comm name as allowlisted cad_viewer to simulate hijacked CAD app
    _set_process_comm("cad_viewer")
    targets = [
        p
        for p in sorted(safe_dir.iterdir())
        if p.is_file()
        and not p.name.startswith(".")
        and p.name != HONEYTOKEN_NAME
    ][:max_files]

    read_count = 0
    for file_path in targets:
        if not execute:
            print(f"  [DRY-RUN] Would silently exfiltrate-read {file_path.name}")
            read_count += 1
            continue
        data = file_path.read_bytes()
        read_count += 1
        print(
            f"  [SPY-EXFIL-READ] #{read_count} {file_path.name} ({len(data)} B read, 0 modified)",
            flush=True,
        )
        if delay_seconds > 0:
            time.sleep(delay_seconds)

    if execute:
        time.sleep(1.0)
    print(f"[mock_ai_spy] Completed {read_count} read(s).")
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Harmless sandbox AI spy & APT simulator."
    )
    parser.add_argument(
        "--target",
        default="/mnt/nas_share/01_납품도면_최종",
        help="Sandbox target folder path.",
    )
    parser.add_argument(
        "--mode",
        choices=[
            "honeytoken",
            "mass_read",
            "stealth_read",
            "honey_cred",
            "persistence_implant",
            "extended_persistence",
            "c2_beacon",
            "jitter_c2",
        ],
        default="honeytoken",
        help="Simulation scenario.",
    )
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--force-sandbox", action="store_true")
    parser.add_argument("--count", type=int, default=8)
    parser.add_argument("--delay", type=float, default=0.25)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    env_dry_run = os.environ.get("DRY_RUN", "true").lower() != "false"
    execute = bool(args.execute and (not env_dry_run or args.force_sandbox))
    try:
        return run_spy_simulation(
            target_dir=Path(args.target),
            mode=args.mode,
            execute=execute,
            max_files=args.count,
            delay_seconds=args.delay,
        )
    except (ValueError, PermissionError) as exc:
        print(f"[mock_ai_spy] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
