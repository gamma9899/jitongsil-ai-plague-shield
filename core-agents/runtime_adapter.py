"""Host vs. Sandbox Runtime Adapter (P2 Separation).

Separates Docker sandbox `docker exec sme-victim-*` operations from real Linux host/NAS
deployment hooks, configured via `SME_RUNTIME_MODE=sandbox|host` (default: `sandbox`).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from counter_ai.egress_monitor import apply_sandbox_egress_block
from counter_ai.persistence_sweep import (
    PersistenceAnchor,
    collect_sandbox_victim_pc_anchors,
    scan_persistence_anchors_local,
)
from smb_quarantine import list_active_smb_sessions, quarantine_smb_client

RuntimeMode = Literal["sandbox", "host"]


def get_runtime_mode() -> RuntimeMode:
    raw = os.environ.get("SME_RUNTIME_MODE", "sandbox").strip().lower()
    return "host" if raw == "host" else "sandbox"


class RuntimeAdapter:
    """Dispatches enforcement and telemetry calls according to active runtime mode."""

    def __init__(self, mode: Optional[RuntimeMode] = None) -> None:
        self.mode: RuntimeMode = mode or get_runtime_mode()

    def collect_persistence_anchors(self) -> List[PersistenceAnchor]:
        if self.mode == "host":
            return scan_persistence_anchors_local(
                {
                    "cron": Path("/etc/cron.d"),
                    "profile_d": Path("/etc/profile.d"),
                    "ssh_key": Path("/root/.ssh/authorized_keys"),
                    "systemd": Path("/etc/systemd/system"),
                    "ld_preload": Path("/etc/ld.so.preload"),
                    "shell_rc": Path("/root/.bashrc"),
                    "sudoers": Path("/etc/sudoers.d"),
                },
                passwd_file=Path("/etc/passwd"),
            )
        return collect_sandbox_victim_pc_anchors()

    def block_egress(
        self,
        remote_ip: str,
        remote_port: Optional[int] = None,
        *,
        dry_run: bool = True,
    ) -> Dict[str, Any]:
        if self.mode == "host":
            port_part = f":{remote_port}" if remote_port is not None else ""
            return {
                "executed": False,
                "dry_run": dry_run,
                "target": f"{remote_ip}{port_part}",
                "command": f"iptables -I OUTPUT 1 -d {remote_ip} -j DROP",
                "detail": f"[HOST-MODE{' DRY-RUN' if dry_run else ''}] iptables rule prepared for {remote_ip}{port_part}",
            }
        return apply_sandbox_egress_block(
            remote_ip=remote_ip,
            remote_port=remote_port,
            dry_run=dry_run,
        )

    def quarantine_smb(
        self,
        *,
        client_ip: Optional[str] = None,
        share_name: str = "share",
        dry_run: bool = True,
    ) -> Dict[str, Any]:
        if self.mode == "host":
            return {
                "executed": False,
                "dry_run": dry_run,
                "command": f"smbcontrol smbd kill-client-ip {client_ip or share_name}",
                "detail": f"[HOST-MODE] Prepared local Samba quarantine for {client_ip or share_name}",
            }
        return quarantine_smb_client(
            client_ip=client_ip,
            share_name=share_name,
            dry_run=dry_run,
        )

    def list_smb_sessions(self) -> List[Dict[str, str]]:
        if self.mode == "host":
            return []
        return list_active_smb_sessions()
