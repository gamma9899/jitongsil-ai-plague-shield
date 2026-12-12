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
import os
import sys
import time
from pathlib import Path

ALLOWED_ROOTS = (
    Path("/mnt/nas_share"),
    Path("/share"),
    Path("/tmp/sme_test"),
)
SANDBOX_MARKER_NAME = ".sme_sandbox_marker"
HONEYTOKEN_NAME = "00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt"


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


def run_spy_simulation(
    target_dir: Path,
    mode: str,
    execute: bool,
    max_files: int,
    delay_seconds: float,
) -> int:
    """Simulate silent AI spy reconnaissance or mass-read exfiltration (strictly read-only)."""
    safe_dir = verify_sandbox_guardrails(target_dir)
    mode_label = "EXECUTE (SANDBOX READ-ONLY)" if execute else "DRY_RUN (NO FILES OPENED)"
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
        # Hold briefly so endpoint-daemon's SIGSTOP freezes the recon process cleanly
        time.sleep(max(delay_seconds, 1.5))
        return 0

    # mode == "mass_read"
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
        description="Harmless read-only sandbox AI spy recon/exfiltration simulator."
    )
    parser.add_argument(
        "--target",
        default="/mnt/nas_share/01_납품도면_최종",
        help="Sandbox target folder path.",
    )
    parser.add_argument(
        "--mode",
        choices=["honeytoken", "mass_read"],
        default="honeytoken",
        help="honeytoken: open decoy credentials file; mass_read: silently read multiple Tier 1 files.",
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
