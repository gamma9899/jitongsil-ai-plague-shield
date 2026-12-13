"""Outbound Egress Control & C2 Beacon Periodicity Analyzer.

Catches covert sleepers at the exit gate ('출구 세관'):
1. Unknown destination egress not on the SME internal/approved allowlist.
2. Metronomic periodic C2 beaconing measured by Coefficient of Variation (CV = std / mean <= 0.22).
"""

from __future__ import annotations

import json
import math
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from shared.schemas import (
    AnomalyEvent,
    AnomalySignalType,
    EgressObservation,
    ResponseStage,
    TierLevel,
)

DEFAULT_ALLOWED_DESTINATIONS: set[Tuple[str, int]] = {
    ("172.28.0.10", 445),
    ("172.28.0.10", 139),
    ("172.28.0.30", 502),
    ("127.0.0.1", 8000),
}


def compute_beacon_cv(timestamps: List[float]) -> Optional[float]:
    """Compute Coefficient of Variation (std / mean) of consecutive outbound intervals."""
    if len(timestamps) < 4:
        return None
    ordered = sorted(timestamps)
    intervals = [ordered[i + 1] - ordered[i] for i in range(len(ordered) - 1)]
    mean = sum(intervals) / len(intervals)
    if mean <= 0:
        return None
    variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
    std = math.sqrt(variance)
    return round(std / mean, 4)


def analyze_egress_observations(
    host: str,
    connections: List[Dict[str, Any]],
    allowed_destinations: Optional[set[Tuple[str, int]]] = None,
) -> Tuple[List[EgressObservation], List[AnomalyEvent]]:
    """Classify outbound connections against allowlist and detect periodic C2 beacons."""
    allowlist = (
        allowed_destinations
        if allowed_destinations is not None
        else DEFAULT_ALLOWED_DESTINATIONS
    )
    observations: List[EgressObservation] = []
    events: List[AnomalyEvent] = []

    for conn in connections:
        remote_ip = str(conn.get("remote_ip", "0.0.0.0"))
        remote_port = int(conn.get("remote_port", 0))
        pid = conn.get("process_pid")
        proc_name = str(conn.get("process_name", "unknown"))
        timestamps = [float(t) for t in conn.get("timestamps", [])]
        bytes_sent = int(conn.get("bytes_sent", 0))

        is_allowed = (remote_ip, remote_port) in allowlist
        cv = compute_beacon_cv(timestamps)
        mean_interval = (
            (max(timestamps) - min(timestamps)) / max(1, len(timestamps) - 1)
            if len(timestamps) >= 4
            else 0.0
        )

        if not is_allowed and cv is not None and cv <= 0.22 and mean_interval >= 0.1:
            verdict = "c2_beacon_suspected"
            detail_ko = (
                f"비인가 외부 목적지({remote_ip}:{remote_port})로 주기적 C2 비콘 신호 탐지 "
                f"(규칙성 CV={cv}, {len(timestamps)}회 반복)"
            )
            observations.append(
                EgressObservation(
                    host=host,
                    process_pid=pid,
                    process_name=proc_name,
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                    timestamps=timestamps,
                    bytes_sent=bytes_sent,
                    allowed=False,
                    beacon_regularity_cv=cv,
                    verdict=verdict,
                    detail_ko=detail_ko,
                )
            )
            events.append(
                AnomalyEvent(
                    host=host,
                    target_path=f"{remote_ip}:{remote_port}",
                    folder_tier=TierLevel.TIER_1_CRITICAL,
                    signals=[AnomalySignalType.EGRESS_BEACON_ANOMALY],
                    process_pid=pid,
                    process_name=proc_name,
                    process_cmdline=f"egress {remote_ip}:{remote_port} cv={cv}",
                    source_ip=remote_ip,
                    modified_file_count=len(timestamps),
                    window_seconds=round(max(timestamps) - min(timestamps), 2),
                    canary_triggered=False,
                    challenge_required=False,
                    risk_score=92,
                    stage=ResponseStage.STAGE_2_KILL,
                    action_taken=(
                        f"출구 세관 경보: {detail_ko} -> 2단계 프로세스 차단 및 목적지 격리 권장"
                    ),
                    dry_run=False,
                    recoverable_files=[],
                    smb_session_quarantined=True,
                )
            )
        elif not is_allowed:
            verdict = "unknown_egress"
            detail_ko = (
                f"허용 목록에 없는 외부 목적지({remote_ip}:{remote_port}) 아웃바운드 통신 감지 "
                f"({bytes_sent} bytes)"
            )
            observations.append(
                EgressObservation(
                    host=host,
                    process_pid=pid,
                    process_name=proc_name,
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                    timestamps=timestamps,
                    bytes_sent=bytes_sent,
                    allowed=False,
                    beacon_regularity_cv=cv,
                    verdict=verdict,
                    detail_ko=detail_ko,
                )
            )
            events.append(
                AnomalyEvent(
                    host=host,
                    target_path=f"{remote_ip}:{remote_port}",
                    folder_tier=TierLevel.TIER_2_IMPORTANT,
                    signals=[AnomalySignalType.EGRESS_BEACON_ANOMALY],
                    process_pid=pid,
                    process_name=proc_name,
                    process_cmdline=f"egress {remote_ip}:{remote_port}",
                    source_ip=remote_ip,
                    modified_file_count=max(1, len(timestamps)),
                    window_seconds=0.0,
                    canary_triggered=False,
                    challenge_required=True,
                    risk_score=75,
                    stage=ResponseStage.STAGE_1_PAUSE,
                    action_taken=f"미승인 외부 반출 의심({remote_ip}:{remote_port}) -> 위병소 확인 대기",
                    dry_run=False,
                    recoverable_files=[],
                )
            )
        else:
            observations.append(
                EgressObservation(
                    host=host,
                    process_pid=pid,
                    process_name=proc_name,
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                    timestamps=timestamps,
                    bytes_sent=bytes_sent,
                    allowed=True,
                    beacon_regularity_cv=cv,
                    verdict="allowed",
                    detail_ko=f"허용된 사내 정상 통신 ({remote_ip}:{remote_port})",
                )
            )

    return observations, events


def inspect_sandbox_egress_posture(container: str = "sme-victim-pc") -> Dict[str, Any]:
    """Inspect live outbound sockets on victim-pc and backup-vault inbound isolation."""
    pc_script = (
        "import json, psutil\n"
        "conns = []\n"
        "for c in psutil.net_connections(kind='inet'):\n"
        "    if c.raddr and not c.raddr.ip.startswith('127.') and c.raddr.ip != '::1':\n"
        "        pname = 'unknown'\n"
        "        try:\n"
        "            if c.pid:\n"
        "                pname = psutil.Process(c.pid).name()\n"
        "        except Exception:\n"
        "            pass\n"
        "        conns.append({'process_pid': c.pid, 'process_name': pname, 'remote_ip': c.raddr.ip, 'remote_port': c.raddr.port, 'timestamps': [], 'bytes_sent': 0})\n"
        "print(json.dumps(conns))\n"
    )
    pc_proc = subprocess.run(
        ["docker", "exec", container, "python3", "-c", pc_script],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    conns: List[Dict[str, Any]] = []
    if pc_proc.returncode == 0 and pc_proc.stdout.strip():
        conns = json.loads(pc_proc.stdout.strip())

    vault_proc = subprocess.run(
        ["docker", "exec", "sme-backup-vault", "iptables", "-S", "INPUT"],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    vault_isolated = "-P INPUT DROP" in vault_proc.stdout

    obs, events = analyze_egress_observations("victim-pc", conns)
    return {
        "connections": conns,
        "observations": obs,
        "events": events,
        "vault_inbound_drop": vault_isolated,
    }
