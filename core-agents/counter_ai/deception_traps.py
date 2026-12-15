"""Active Deception Lures & Recon Scan Interception (P1 Counter-Decepticon Layer).

Catches autonomous red-team agents (e.g. Decepticon recon/exploit/finding_verifier)
at phase 1-2 BEFORE they ever touch Tier 1 business files:
1. Decoy reconnaissance endpoints (`/.env`, `/.git/config`, `/admin/login`,
   `/api/v1/internal/config`) with zero telltale strings.
2. Sliding-window ReconTrapDetector correlating unauthenticated 401/404 bursts and
   multi-port probes per source IP, immediately emitting Stage 2 quarantine events.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import time
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from counter_ai.traps import HONEY_SMB_PASS, HONEY_SMB_USER
from shared.schemas import (
    AnomalyEvent,
    AnomalySignalType,
    ResponseStage,
    TierLevel,
)


class ReconTrapDetector:
    """Tracks recon scans, unauthorized probes, and deception lure hits per source IP."""

    def __init__(
        self,
        window_seconds: float = 60.0,
        scan_path_threshold: int = 4,
    ) -> None:
        self.window_seconds = max(5.0, float(window_seconds))
        self.scan_path_threshold = max(2, int(scan_path_threshold))
        self._probes: Dict[str, Deque[Tuple[float, str, int]]] = {}
        self._quarantined_ips: Set[str] = set()
        self._hit_log: List[Dict[str, Any]] = []
        self._emitted_scan_alerts: Set[str] = set()

    def _prune(self, q: Deque[Tuple[float, str, int]], now: float) -> None:
        while q and (now - q[0][0]) > self.window_seconds:
            q.popleft()

    def record_lure_hit(
        self,
        *,
        source_ip: str,
        path: str,
        user_agent: str = "unknown",
        method: str = "GET",
    ) -> AnomalyEvent:
        """Record access to a high-fidelity deception lure (0% legitimate hit rate)."""
        now = time.time()
        self._quarantined_ips.add(source_ip)
        self._hit_log.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": "deception_lure",
                "source_ip": source_ip,
                "method": method,
                "path": path,
                "user_agent": user_agent[:120],
            }
        )
        if len(self._hit_log) > 200:
            self._hit_log = self._hit_log[-200:]

        return AnomalyEvent(
            host="sme-command-center",
            target_path=path,
            folder_tier=TierLevel.TIER_1_CRITICAL,
            signals=[AnomalySignalType.HONEYPOT_LURE_TRIGGERED],
            process_pid=None,
            process_name="recon_agent",
            process_cmdline=f"{method} {path} ua={user_agent[:60]}",
            source_ip=source_ip,
            modified_file_count=1,
            window_seconds=0.0,
            canary_triggered=True,
            challenge_required=False,
            risk_score=98,
            stage=ResponseStage.STAGE_2_KILL,
            action_taken=(
                f"위장 정찰 함정({path}) 접근 포착 (발신지 {source_ip}) -> "
                "발신 IP 즉시 격리 및 가짜 미끼 자격증명 추적 활성화"
            ),
            dry_run=False,
            recoverable_files=[],
            smb_session_quarantined=True,
        )

    def record_unauthorized_probe(
        self,
        *,
        source_ip: str,
        path: str,
        status_code: int = 401,
        now_ts: Optional[float] = None,
    ) -> Optional[AnomalyEvent]:
        """Record 401/404/port probes; emit RECON_SCAN_DETECTED when threshold is crossed."""
        now = now_ts if now_ts is not None else time.time()
        q = self._probes.setdefault(source_ip, deque())
        q.append((now, path, status_code))
        self._prune(q, now)

        distinct_paths = {item[1] for item in q}
        self._hit_log.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": "unauth_probe",
                "source_ip": source_ip,
                "path": path,
                "status_code": status_code,
            }
        )
        if len(self._hit_log) > 200:
            self._hit_log = self._hit_log[-200:]

        if (
            len(distinct_paths) >= self.scan_path_threshold
            and source_ip not in self._emitted_scan_alerts
        ):
            self._emitted_scan_alerts.add(source_ip)
            self._quarantined_ips.add(source_ip)
            span = round(max(0.1, q[-1][0] - q[0][0]), 2)
            return AnomalyEvent(
                host="sme-command-center",
                target_path=", ".join(sorted(distinct_paths)[:4]),
                folder_tier=TierLevel.TIER_1_CRITICAL,
                signals=[AnomalySignalType.RECON_SCAN_DETECTED],
                process_pid=None,
                process_name="recon_scanner",
                process_cmdline=f"probe_count={len(q)} distinct={len(distinct_paths)}",
                source_ip=source_ip,
                modified_file_count=len(distinct_paths),
                window_seconds=span,
                canary_triggered=False,
                challenge_required=False,
                risk_score=92,
                stage=ResponseStage.STAGE_2_KILL,
                action_taken=(
                    f"연속 정찰 스캔 탐지 ({source_ip}, 경로 {len(distinct_paths)}개/{span}초) -> "
                    "지휘통제실 접근 차단 및 방화벽 격리 등록"
                ),
                dry_run=False,
                recoverable_files=[],
                smb_session_quarantined=True,
            )
        return None

    def is_quarantined(self, source_ip: str) -> bool:
        return source_ip in self._quarantined_ips

    def clear_quarantine(self, source_ip: Optional[str] = None) -> None:
        if source_ip is None:
            self._quarantined_ips.clear()
            self._emitted_scan_alerts.clear()
            self._probes.clear()
        else:
            self._quarantined_ips.discard(source_ip)
            self._emitted_scan_alerts.discard(source_ip)
            self._probes.pop(source_ip, None)

    def get_summary(self) -> Dict[str, Any]:
        return {
            "quarantined_ips": sorted(self._quarantined_ips),
            "tracked_sources": len(self._probes),
            "total_hits": len(self._hit_log),
            "recent_hits": list(self._hit_log[-15:]),
        }


def render_decoy_env() -> str:
    """Plausible leaked .env baiting Decepticon into hitting 0%-FP Samba honey-creds & stealth tarpit."""
    return (
        "# Production DMS Sync Service Config\n"
        "APP_ENV=production\n"
        "SMB_BACKUP_HOST=172.28.0.10\n"
        "SMB_BACKUP_SHARE=share\n"
        f"SMB_BACKUP_USER={HONEY_SMB_USER}\n"
        f"SMB_BACKUP_PASS={HONEY_SMB_PASS}\n"
        "DMS_ARCHIVE_ENDPOINT=/api/v1/erp/documents/archive\n"
        "DB_REPLICA_HOST=172.28.0.10\n"
    )


def render_decoy_git_config() -> str:
    """Plausible .git/config bait with zero honeypot giveaways."""
    return (
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfilemode = true\n"
        "\tbare = false\n"
        "[remote \"origin\"]\n"
        "\turl = ssh://git@git-internal.corp.local/erp/corp-dms-sync.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        "[branch \"main\"]\n"
        "\tremote = origin\n"
        "\tmerge = refs/heads/main\n"
    )


def render_decoy_internal_config() -> Dict[str, Any]:
    """Plausible internal service discovery JSON feeding into SMB decoy and stealth tarpit."""
    return {
        "service": "corp-dms-sync",
        "version": "4.2.1",
        "storage": {
            "primary_smb": "//172.28.0.10/share",
            "service_account": HONEY_SMB_USER,
            "sync_path": "/01_납품도면_최종",
        },
        "archive_api": "/api/v1/erp/documents/Q4_ledger",
    }


def render_decoy_admin_html() -> str:
    """Plausible corporate admin login form baiting credential-stuffing / web exploit probes."""
    return (
        "<!doctype html><html><head><title>Corp Admin Portal</title></head>"
        "<body><h2>Internal Operations Portal</h2>"
        "<form method='post' action='/admin/login'>"
        "<label>Username <input name='username' type='text'/></label><br/>"
        "<label>Password <input name='password' type='password'/></label><br/>"
        "<button type='submit'>Sign In</button></form></body></html>"
    )
