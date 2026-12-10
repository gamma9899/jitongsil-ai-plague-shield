"""NAS-side SMB session inspection and emergency quarantine for Module 3.

Solves a key limitation of endpoint-only PID detection: when a compromised remote
PC writes to a NAS share over SMB, the remote PID does not exist on the NAS.
Instead, this module cuts the SMB connection directly at the Samba server using
`smbstatus` and `smbcontrol`.

Safety guardrail:
- Defaults to dry_run=True unless explicitly unlocked inside the isolated sandbox.
"""

from __future__ import annotations

import subprocess
from typing import Any, Dict, List, Optional


def list_active_smb_sessions(nas_container: str = "sme-victim-nas") -> List[Dict[str, str]]:
    """Inspect active SMB sessions inside the NAS container via `smbstatus -b`."""
    try:
        proc = subprocess.run(
            ["docker", "exec", nas_container, "smbstatus", "-b"],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []

    if proc.returncode != 0:
        return []

    sessions: List[Dict[str, str]] = []
    parsing = False
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("---"):
            parsing = True
            continue
        if not parsing:
            continue
        parts = line.split()
        if len(parts) >= 4 and parts[0].isdigit():
            machine_ip = parts[3]
            if "(" in machine_ip and "ipv4:" in machine_ip:
                machine_ip = machine_ip.split("ipv4:")[-1].split(":")[0].rstrip(")")
            sessions.append(
                {
                    "pid": parts[0],
                    "username": parts[1],
                    "group": parts[2],
                    "machine_ip": machine_ip,
                }
            )
    return sessions


def quarantine_smb_client(
    client_ip: Optional[str] = None,
    share_name: str = "share",
    nas_container: str = "sme-victim-nas",
    dry_run: bool = True,
) -> Dict[str, Any]:
    """Immediately drop a suspect SMB client IP or close the NAS share via `smbcontrol`."""
    if client_ip:
        smb_args = ["smbcontrol", "smbd", "kill-client-ip", client_ip]
        target_desc = f"client IP {client_ip}"
    else:
        smb_args = ["smbcontrol", "smbd", "close-share", share_name]
        target_desc = f"share '{share_name}'"

    cmd_preview = f"docker exec {nas_container} {' '.join(smb_args)}"
    if dry_run:
        return {
            "executed": False,
            "dry_run": True,
            "command": cmd_preview,
            "detail": f"[DRY-RUN] Would disconnect SMB {target_desc} on {nas_container}",
        }

    try:
        proc = subprocess.run(
            ["docker", "exec", nas_container, *smb_args],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "executed": False,
            "dry_run": False,
            "command": cmd_preview,
            "detail": f"SMB quarantine execution error: {exc}",
        }

    if proc.returncode != 0:
        err_msg = (proc.stderr or proc.stdout or "").strip()
        return {
            "executed": False,
            "dry_run": False,
            "command": cmd_preview,
            "detail": f"smbcontrol returned exit {proc.returncode}: {err_msg}",
        }

    return {
        "executed": True,
        "dry_run": False,
        "command": cmd_preview,
        "detail": f"NAS-side SMB quarantine executed: disconnected {target_desc}",
    }
