"""Pull-Only Immutable Backup Vault Runner (runs INSIDE backup-vault container).

Security guarantees:
- backup-vault blocks 100% of inbound LAN traffic via iptables INPUT=DROP.
- Connects outbound ONLY to victim-nas using the Read-Only SMB account (vault_ro).
- Pulls only folders selected by Module 1's FolderTier policy (backup_included=True).
- Stores deduplicated, immutable snapshots in Restic (/vault/restic-repo).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List

NAS_HOST = os.environ.get("NAS_HOST", "172.28.0.10")
NAS_SHARE = os.environ.get("NAS_SHARE_NAME", "share")
NAS_RO_USER = os.environ.get("NAS_RO_USER", "vault_ro")
NAS_RO_PASS = os.environ.get("NAS_RO_PASS", "VaultReadOnly!2026")
RESTIC_REPO = os.environ.get("RESTIC_REPOSITORY", "/vault/restic-repo")
RESTIC_PASSWORD = os.environ.get("RESTIC_PASSWORD", "sme-vault-sandbox-pass-change-me")
STAGING_ROOT = Path(os.environ.get("VAULT_STAGING_DIR", "/vault/staging"))


def _restic_env() -> dict[str, str]:
    env = os.environ.copy()
    env["RESTIC_REPOSITORY"] = RESTIC_REPO
    env["RESTIC_PASSWORD"] = RESTIC_PASSWORD
    return env


def pull_folder_from_nas(folder_name: str, staging_dir: Path) -> Path:
    """Pull a single business folder from victim-nas via Read-Only SMB."""
    clean_name = folder_name.strip("/")
    local_target = staging_dir / clean_name
    local_target.mkdir(parents=True, exist_ok=True)

    # Pull folder contents recursively over SMB using vault_ro (Read-Only)
    smb_commands = f'cd "{clean_name}"; prompt OFF; recurse ON; mget *'
    cmd = [
        "smbclient",
        f"//{NAS_HOST}/{NAS_SHARE}",
        "-U",
        f"{NAS_RO_USER}%{NAS_RO_PASS}",
        "-c",
        smb_commands,
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(local_target),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"SMB Read-Only Pull failed for '{clean_name}': {proc.stderr or proc.stdout}"
        )
    return local_target


def run_pull_backup(folders: List[str], tag: str = "tier1-pull") -> dict:
    """Pull selected folders over Read-Only SMB and commit a Restic snapshot."""
    if not folders:
        raise ValueError("No folders selected for Pull backup.")

    if STAGING_ROOT.exists():
        shutil.rmtree(STAGING_ROOT)
    STAGING_ROOT.mkdir(parents=True, exist_ok=True)

    pulled_summary = []
    for folder in folders:
        dest = pull_folder_from_nas(folder, STAGING_ROOT)
        files = [p for p in dest.rglob("*") if p.is_file()]
        size_bytes = sum(p.stat().st_size for p in files)
        pulled_summary.append(
            {
                "folder": f"/{folder.strip('/')}",
                "file_count": len(files),
                "size_bytes": size_bytes,
            }
        )

    backup_cmd = [
        "restic",
        "-r",
        RESTIC_REPO,
        "backup",
        str(STAGING_ROOT),
        "--tag",
        tag,
        "--json",
    ]
    proc = subprocess.run(
        backup_cmd,
        env=_restic_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Restic backup failed: {proc.stderr or proc.stdout}")

    snapshot_info = {}
    for line in proc.stdout.splitlines():
        try:
            obj = json.loads(line)
            if obj.get("message_type") == "summary":
                snapshot_info = obj
        except json.JSONDecodeError:
            continue

    return {
        "status": "success",
        "nas_source": f"//{NAS_HOST}/{NAS_SHARE}",
        "account_used": NAS_RO_USER,
        "pulled_folders": pulled_summary,
        "snapshot_id": snapshot_info.get("snapshot_id", "unknown"),
        "files_new": snapshot_info.get("files_new", 0),
        "files_changed": snapshot_info.get("files_changed", 0),
        "total_bytes_processed": snapshot_info.get("total_bytes_processed", 0),
    }


def list_snapshots() -> list:
    """Return all snapshots stored in the immutable Restic vault."""
    proc = subprocess.run(
        ["restic", "-r", RESTIC_REPO, "snapshots", "--json"],
        env=_restic_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    raw = proc.stdout.strip()
    return json.loads(raw) if raw else []


def restore_snapshot(snapshot_id: str, target_dir: str) -> dict:
    """Restore a Restic snapshot into an isolated verification/recovery target."""
    dest = Path(target_dir)
    dest.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["restic", "-r", RESTIC_REPO, "restore", snapshot_id, "--target", str(dest)],
        env=_restic_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Restic restore failed: {proc.stderr or proc.stdout}")
    restored_files = [str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file()]
    return {
        "status": "restored",
        "snapshot_id": snapshot_id,
        "target_dir": str(dest),
        "restored_file_count": len(restored_files),
        "sample_files": sorted(restored_files)[:10],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="SME Pull-Only Restic Backup Vault CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_backup = sub.add_parser("backup", help="Pull folders via Read-Only SMB and snapshot")
    p_backup.add_argument(
        "--folders",
        nargs="+",
        help="Folder names under NAS share (e.g. 01_납품도면_최종 02_회계_ERP백업)",
    )
    p_backup.add_argument(
        "--policy-file",
        help="Optional FolderTier policy JSON; backs up folders with backup_included=true",
    )
    p_backup.add_argument("--tag", default="tier1-pull")

    sub.add_parser("snapshots", help="List Restic snapshots as JSON")

    p_restore = sub.add_parser("restore", help="Restore a Restic snapshot")
    p_restore.add_argument("--snapshot", default="latest")
    p_restore.add_argument("--target", default="/vault/restore_verify")

    args = parser.parse_args()

    if args.command == "backup":
        folders: List[str] = list(args.folders or [])
        if args.policy_file:
            raw = json.loads(Path(args.policy_file).read_text(encoding="utf-8"))
            folders = [
                item["folder_path"].strip("/")
                for item in raw
                if item.get("backup_included") is True
            ]
        result = run_pull_backup(folders=folders, tag=args.tag)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    if args.command == "snapshots":
        print(json.dumps(list_snapshots(), ensure_ascii=False, indent=2))
        return 0

    if args.command == "restore":
        result = restore_snapshot(snapshot_id=args.snapshot, target_dir=args.target)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
