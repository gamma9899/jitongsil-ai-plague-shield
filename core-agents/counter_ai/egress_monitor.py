"""Outbound Egress Control, Sliver Jittered C2 Detection & Real iptables Enforcement (P2).

Catches covert sleepers & autonomous C2 frameworks (like Decepticon's Sliver C2):
1. Unknown destination egress not on the SME internal/approved allowlist.
2. Metronomic periodic C2 beaconing (CV <= 0.22).
3. Jittered C2 beaconing (0.22 < CV <= 0.65) defeating simple fixed-interval evasion.
4. High-risk non-browser egress tools (python/bash/curl/nc/sliver) connecting outside LAN.
5. Real OS-level `iptables OUTPUT DROP` enforcement inside sandbox/host (when dry_run=False).
"""

from __future__ import annotations

import ipaddress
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

SUSPICIOUS_EGRESS_PROCS: frozenset[str] = frozenset(
    {
        "python",
        "python3",
        "bash",
        "sh",
        "dash",
        "curl",
        "wget",
        "nc",
        "ncat",
        "socat",
        "sliver",
        "sliver-client",
        "msfconsole",
        "rclone",
    }
)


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


def _validate_ip_port(remote_ip: str, remote_port: Optional[int] = None) -> Tuple[str, Optional[int]]:
    """Strict input validation before passing IP/port into iptables commands."""
    ip_obj = ipaddress.ip_address(remote_ip.strip())
    if ip_obj.is_loopback:
        raise ValueError(f"Refusing to block loopback address: {remote_ip}")
    clean_port: Optional[int] = None
    if remote_port is not None:
        p = int(remote_port)
        if not (1 <= p <= 65535):
            raise ValueError(f"Invalid TCP/UDP port: {remote_port}")
        clean_port = p
    return str(ip_obj), clean_port


def build_iptables_block_args(
    remote_ip: str,
    remote_port: Optional[int] = None,
) -> List[str]:
    """Build safe argument vector for an OUTPUT DROP rule."""
    clean_ip, clean_port = _validate_ip_port(remote_ip, remote_port)
    args = ["iptables", "-I", "OUTPUT", "1", "-d", clean_ip]
    if clean_port is not None:
        args.extend(["-p", "tcp", "--dport", str(clean_port)])
    args.extend(["-j", "DROP"])
    return args


def build_iptables_ip_lockdown_args(remote_ip: str) -> List[str]:
    """Build argument vector to block ALL outbound protocols and ports to a remote IP."""
    clean_ip, _ = _validate_ip_port(remote_ip, None)
    return ["iptables", "-I", "OUTPUT", "1", "-d", clean_ip, "-j", "DROP"]


def apply_sandbox_egress_block(
    remote_ip: str,
    remote_port: Optional[int] = None,
    *,
    container: str = "sme-victim-pc",
    dry_run: bool = True,
    block_entire_ip: bool = True,
) -> Dict[str, Any]:
    """Enforce real iptables OUTPUT DROP rule inside sandbox endpoint container."""
    clean_ip, clean_port = _validate_ip_port(
        remote_ip, None if block_entire_ip else remote_port
    )
    rule_spec = ["-d", clean_ip]
    if clean_port is not None and not block_entire_ip:
        rule_spec.extend(["-p", "tcp", "--dport", str(clean_port)])
    rule_spec.extend(["-j", "DROP"])

    cmd_preview = f"docker exec {container} iptables -I OUTPUT 1 {' '.join(rule_spec)}"
    target_label = f"{clean_ip}:{clean_port}" if clean_port is not None else clean_ip

    if dry_run:
        return {
            "executed": False,
            "dry_run": True,
            "target": target_label,
            "command": cmd_preview,
            "detail": f"[DRY-RUN] Would enforce iptables OUTPUT DROP for {target_label} on {container}",
        }

    # Check if exact rule already exists to keep operation idempotent
    chk = subprocess.run(
        ["docker", "exec", container, "iptables", "-C", "OUTPUT", *rule_spec],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    if chk.returncode == 0:
        return {
            "executed": True,
            "dry_run": False,
            "already_present": True,
            "target": target_label,
            "command": cmd_preview,
            "detail": f"iptables OUTPUT DROP rule already active for {target_label} on {container}",
        }

    ins = subprocess.run(
        ["docker", "exec", container, "iptables", "-I", "OUTPUT", "1", *rule_spec],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    if ins.returncode != 0:
        err = (ins.stderr or ins.stdout or "").strip()
        return {
            "executed": False,
            "dry_run": False,
            "target": target_label,
            "command": cmd_preview,
            "detail": f"iptables enforcement failed ({err})",
        }

    return {
        "executed": True,
        "dry_run": False,
        "already_present": False,
        "target": target_label,
        "command": cmd_preview,
        "detail": f"OS iptables OUTPUT DROP enforced for {target_label} on {container}",
    }


def list_sandbox_egress_blocks(container: str = "sme-victim-pc") -> List[str]:
    """Return active OUTPUT DROP rules configured inside the endpoint container."""
    proc = subprocess.run(
        ["docker", "exec", container, "iptables", "-S", "OUTPUT"],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [
        line.strip()
        for line in proc.stdout.splitlines()
        if line.strip().startswith("-A OUTPUT") and "-j DROP" in line
    ]


def analyze_egress_observations(
    host: str,
    connections: List[Dict[str, Any]],
    allowed_destinations: Optional[set[Tuple[str, int]]] = None,
) -> Tuple[List[EgressObservation], List[AnomalyEvent]]:
    """Classify outbound connections against allowlist and detect metronomic & jittered C2 beacons."""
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
                        f"출구 세관 경보: {detail_ko} -> 2단계 OS iptables 차단 및 프로세스 격리 실행"
                    ),
                    dry_run=False,
                    recoverable_files=[],
                    smb_session_quarantined=True,
                )
            )
        elif not is_allowed and cv is not None and 0.22 < cv <= 0.65 and mean_interval >= 0.1:
            verdict = "jittered_c2_suspected"
            detail_ko = (
                f"지터(무작위 지연) 섞인 Sliver형 C2 콜백 탐지 ({remote_ip}:{remote_port}, "
                f"프로세스 {proc_name}, CV={cv}, {len(timestamps)}회)"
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
                    signals=[
                        AnomalySignalType.JITTERED_C2_SUSPECTED,
                        AnomalySignalType.EGRESS_BEACON_ANOMALY,
                    ],
                    process_pid=pid,
                    process_name=proc_name,
                    process_cmdline=f"jitter-c2 {remote_ip}:{remote_port} cv={cv}",
                    source_ip=remote_ip,
                    modified_file_count=len(timestamps),
                    window_seconds=round(max(timestamps) - min(timestamps), 2),
                    canary_triggered=False,
                    challenge_required=False,
                    risk_score=94,
                    stage=ResponseStage.STAGE_2_KILL,
                    action_taken=(
                        f"출구 세관 경보: {detail_ko} -> OS iptables OUTPUT DROP 즉시 집행"
                    ),
                    dry_run=False,
                    recoverable_files=[],
                    smb_session_quarantined=True,
                )
            )
        elif not is_allowed and proc_name.lower() in SUSPICIOUS_EGRESS_PROCS:
            verdict = "unknown_egress"
            detail_ko = (
                f"비인가 스크립트/도구({proc_name})의 미승인 외부 접속({remote_ip}:{remote_port}) 탐지"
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
                    process_cmdline=f"script-egress {proc_name} -> {remote_ip}:{remote_port}",
                    source_ip=remote_ip,
                    modified_file_count=max(1, len(timestamps)),
                    window_seconds=0.0,
                    canary_triggered=False,
                    challenge_required=False,
                    risk_score=88,
                    stage=ResponseStage.STAGE_2_KILL,
                    action_taken=f"비인가 도구 외부 통신({proc_name} -> {remote_ip}:{remote_port}) -> 즉시 차단",
                    dry_run=False,
                    recoverable_files=[],
                    smb_session_quarantined=True,
                )
            )
        elif not is_allowed:
            is_dns_tunnel = remote_port == 53 and bytes_sent >= 4096
            is_bulk_single = bytes_sent >= 100_000
            if is_dns_tunnel:
                verdict = "dns_tunnel_egress"
                detail_ko = (
                    f"비인가 외부 DNS 터널링 의심({remote_ip}:{remote_port}, "
                    f"{bytes_sent} bytes)"
                )
                folder_tier = TierLevel.TIER_1_CRITICAL
                risk_score = 90
                stage = ResponseStage.STAGE_2_KILL
                challenge_required = False
                smb_quarantined = True
                action_taken = (
                    f"비인가 DNS 터널링 탐지({remote_ip}:53, {bytes_sent} bytes) -> 즉시 차단"
                )
            elif is_bulk_single:
                verdict = "bulk_single_shot_egress"
                detail_ko = (
                    f"비인가 단발 대용량 외부 반출 감지({remote_ip}:{remote_port}, "
                    f"{bytes_sent} bytes)"
                )
                folder_tier = TierLevel.TIER_1_CRITICAL
                risk_score = 88
                stage = ResponseStage.STAGE_2_KILL
                challenge_required = False
                smb_quarantined = True
                action_taken = (
                    f"단발 대용량 외부 유출 탐지({remote_ip}:{remote_port}, {bytes_sent} bytes) -> 즉시 차단"
                )
            else:
                verdict = "unknown_egress"
                detail_ko = (
                    f"허용 목록에 없는 외부 목적지({remote_ip}:{remote_port}) 아웃바운드 통신 감지 "
                    f"({bytes_sent} bytes)"
                )
                folder_tier = TierLevel.TIER_2_IMPORTANT
                risk_score = 75
                stage = ResponseStage.STAGE_1_PAUSE
                challenge_required = True
                smb_quarantined = False
                action_taken = (
                    f"미승인 외부 반출 의심({remote_ip}:{remote_port}) -> 위병소 확인 대기"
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
                    folder_tier=folder_tier,
                    signals=[AnomalySignalType.EGRESS_BEACON_ANOMALY],
                    process_pid=pid,
                    process_name=proc_name,
                    process_cmdline=f"egress {remote_ip}:{remote_port}",
                    source_ip=remote_ip,
                    modified_file_count=max(1, len(timestamps)),
                    window_seconds=0.0,
                    canary_triggered=False,
                    challenge_required=challenge_required,
                    risk_score=risk_score,
                    stage=stage,
                    action_taken=action_taken,
                    dry_run=False,
                    recoverable_files=[],
                    smb_session_quarantined=smb_quarantined,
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
    """Inspect live outbound sockets on victim-pc, iptables drops, and backup-vault inbound isolation."""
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
    active_drops = list_sandbox_egress_blocks(container=container)

    obs, events = analyze_egress_observations("victim-pc", conns)
    return {
        "connections": conns,
        "observations": obs,
        "events": events,
        "vault_inbound_drop": vault_isolated,
        "active_iptables_drops": active_drops,
    }
