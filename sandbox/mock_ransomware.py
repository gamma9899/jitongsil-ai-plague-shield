"""Harmless high-entropy write test generator for SME Immune System sandbox.

Purpose:
- Safely simulates rapid high-entropy file modifications inside an isolated
  Docker sandbox directory to test Module 3 (endpoint-daemon) anomaly signals:
  cold-file modification, velocity spike, and Shannon entropy jump (~7.95-8.0).

Hard Safety Guardrails:
1. DRY_RUN defaults to True (no files are modified unless --execute is passed).
2. Only permitted inside explicitly allowlisted sandbox mount prefixes
   (/mnt/nas_share, /share, /tmp/sme_test).
3. Refuses to execute unless a '.sme_sandbox_marker' file exists in the target
   directory or one of its parent directories inside the allowlisted root.
"""

from __future__ import annotations

import argparse
import math
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Iterable

ALLOWED_ROOTS = (
    Path("/mnt/nas_share"),
    Path("/share"),
    Path("/tmp/sme_test"),
)
SANDBOX_MARKER_NAME = ".sme_sandbox_marker"


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (0.0 to 8.0 bits/byte) of a byte buffer."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / total
        entropy -= prob * math.log2(prob)
    return entropy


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
            f"SAFETY BLOCK: Missing '{SANDBOX_MARKER_NAME}' in '{resolved}' or parent sandbox root."
        )
    return resolved


def iter_target_files(target_dir: Path, max_files: int) -> Iterable[Path]:
    """Yield regular non-hidden test files in deterministic sorted order."""
    candidates = [
        p
        for p in sorted(target_dir.iterdir())
        if p.is_file()
        and not p.name.startswith(".")
        and p.name != "00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt"
    ]
    return candidates[:max_files] if max_files > 0 else candidates


def run_simulation(
    target_dir: Path,
    execute: bool,
    max_files: int,
    delay_seconds: float,
    append_suffix: str,
) -> int:
    """Run dry-run or live high-entropy overwrite strictly inside sandbox."""
    safe_dir = verify_sandbox_guardrails(target_dir)
    files = list(iter_target_files(safe_dir, max_files))

    mode_label = "EXECUTE (SANDBOX LIVE)" if execute else "DRY_RUN (NO FILES MODIFIED)"
    print(f"[mock_ransomware] Mode: {mode_label}")
    print(f"[mock_ransomware] Target: {safe_dir} ({len(files)} files queued, pid={os.getpid()})")

    processed = 0
    for file_path in files:
        raw_before = file_path.read_bytes()
        entropy_before = shannon_entropy(raw_before[:65536])
        size_bytes = max(len(raw_before), 4096)

        if not execute:
            print(
                f"  [DRY-RUN] Would overwrite {file_path.name} "
                f"({size_bytes} B, entropy={entropy_before:.2f} -> ~7.99)"
            )
            processed += 1
            continue

        synthetic_payload = os.urandom(size_bytes)
        entropy_after = shannon_entropy(synthetic_payload[:65536])
        file_path.write_bytes(synthetic_payload)

        final_path = file_path
        if append_suffix and not file_path.name.endswith(append_suffix):
            final_path = file_path.with_name(file_path.name + append_suffix)
            file_path.rename(final_path)

        processed += 1
        print(
            f"  [SANDBOX-WRITE] {final_path.name} "
            f"({size_bytes} B, entropy {entropy_before:.2f} -> {entropy_after:.2f})"
        )
        sys.stdout.flush()

        if delay_seconds > 0:
            time.sleep(delay_seconds)

    print(f"[mock_ransomware] Completed {processed} file(s).")
    return 0


def parse_args() -> argparse.Namespace:
    """Parse CLI options with safe defaults (DRY_RUN=true)."""
    parser = argparse.ArgumentParser(
        description="Harmless sandbox high-entropy file write simulator (DRY_RUN by default)."
    )
    parser.add_argument(
        "--target",
        default="/mnt/nas_share/01_납품도면_최종",
        help="Sandbox target folder path (must be inside allowlisted sandbox root).",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Perform actual synthetic overwrites inside sandbox (requires DRY_RUN=false or --force-sandbox).",
    )
    parser.add_argument(
        "--force-sandbox",
        action="store_true",
        help="Allow --execute even if DRY_RUN env var is unset or true (sandbox marker still mandatory).",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=5,
        help="Maximum number of files to process (0 for all files in folder).",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.3,
        help="Delay in seconds between file writes so endpoint-daemon can test SIGSTOP/Kill.",
    )
    parser.add_argument(
        "--suffix",
        default=".sim_locked",
        help="Optional suffix appended during live sandbox run (empty string to keep name).",
    )
    return parser.parse_args()


def main() -> int:
    """CLI entrypoint enforcing DRY_RUN default."""
    args = parse_args()
    env_dry_run = os.environ.get("DRY_RUN", "true").lower() != "false"
    execute = bool(args.execute and (not env_dry_run or args.force_sandbox))
    if args.execute and not execute:
        print(
            "[mock_ransomware] DRY_RUN=true is active in environment. "
            "Set DRY_RUN=false or pass --force-sandbox to run live inside sandbox."
        )
    try:
        return run_simulation(
            target_dir=Path(args.target),
            execute=execute,
            max_files=args.count,
            delay_seconds=args.delay,
            append_suffix=args.suffix,
        )
    except (ValueError, PermissionError) as exc:
        print(f"[mock_ransomware] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
