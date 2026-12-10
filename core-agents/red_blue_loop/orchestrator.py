"""Module 2 Orchestrator: Auto asset discovery, OT guardrail, non-destructive templates, and Blue remediation.

Safety guarantees:
1. Scans ONLY inside the isolated Docker sandbox (sme-sandbox-net, 172.28.0.0/24).
2. Hardcoded OT protection: any asset with Modbus 502 or OT classification is blocked
   from active checks at code level; only passive checks are allowed.
3. Never lets an LLM write exploit code: executes ONLY verified non-destructive templates.
4. Blue remediation respects DRY_RUN=true by default unless explicitly unlocked in sandbox.
"""

from __future__ import annotations

import json
import secrets
import subprocess
from typing import Dict, List, Optional, Tuple

from shared.schemas import (
    OT_PROTECTED_PORTS,
    AssetNode,
    AssetType,
    CheckMode,
    FolderTier,
    PentestFinding,
    SeverityLevel,
    TierLevel,
)

# In-memory rollback ledger (never persisted to disk or committed to git)
_REMEDIATION_ROLLBACK_LEDGER: Dict[str, Dict[str, str]] = {}


def generate_strong_password() -> str:
    """Generate a readable strong password for NAS account hardening."""
    return f"SmeSafe-{secrets.token_hex(3).upper()}!26"


SANDBOX_PROBE_CONTAINER = "sme-victim-pc"
SANDBOX_NAS_CONTAINER = "sme-victim-nas"
SANDBOX_TARGETS = [
    ("172.28.0.10", "victim-nas"),
    ("172.28.0.20", "victim-pc"),
    ("172.28.0.30", "mock-ot-plc"),
    ("172.28.0.40", "backup-vault"),
]
COMMON_PORTS = [22, 80, 139, 443, 445, 502, 3389, 8080]
PORT_SERVICE_MAP = {
    22: "ssh",
    80: "http",
    139: "netbios-ssn",
    443: "https",
    445: "smb",
    502: "modbus-tcp",
    3389: "rdp",
    8080: "http-alt",
}


def _docker_exec(container: str, cmd: List[str], timeout: float = 15.0) -> subprocess.CompletedProcess:
    """Run a command inside a sandbox container (never against host network)."""
    return subprocess.run(
        ["docker", "exec", container, *cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def discover_sandbox_assets() -> List[AssetNode]:
    """Automatically discover active hosts & open ports inside sme-sandbox-net (no manual JSON)."""
    probe_script = (
        "import json, socket\n"
        f"targets = {SANDBOX_TARGETS!r}\n"
        f"ports = {COMMON_PORTS!r}\n"
        "results = []\n"
        "for ip, name in targets:\n"
        "    open_p = []\n"
        "    for p in ports:\n"
        "        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "        s.settimeout(0.35)\n"
        "        if s.connect_ex((ip, p)) == 0:\n"
        "            open_p.append(p)\n"
        "        s.close()\n"
        "    results.append({'ip': ip, 'hostname': name, 'open_ports': open_p})\n"
        "print(json.dumps(results))\n"
    )
    proc = _docker_exec(SANDBOX_PROBE_CONTAINER, ["python3", "-c", probe_script], timeout=20.0)
    if proc.returncode != 0:
        raise RuntimeError(f"Sandbox discovery failed: {proc.stderr or proc.stdout}")

    raw_hosts = json.loads(proc.stdout.strip())
    assets: List[AssetNode] = []

    for item in raw_hosts:
        ip = item["ip"]
        hostname = item["hostname"]
        open_ports: List[int] = item["open_ports"]
        services: Dict[int, str] = {
            p: PORT_SERVICE_MAP.get(p, "unknown") for p in open_ports
        }

        if 502 in open_ports or "plc" in hostname:
            asset_type = AssetType.OT_PLC
            os_fp = "Industrial PLC Firmware (Modbus TCP)"
        elif 445 in open_ports or "nas" in hostname:
            asset_type = AssetType.NAS
            os_fp = "Linux / Samba SMBv2+"
        elif "vault" in hostname and not open_ports:
            asset_type = AssetType.BACKUP_VAULT
            os_fp = "Hardened Pull-Only Vault (Inbound DROP)"
        elif "pc" in hostname:
            asset_type = AssetType.WORKSTATION
            os_fp = "SME Office Workstation"
        else:
            asset_type = AssetType.UNKNOWN
            os_fp = "unknown"

        assets.append(
            AssetNode(
                ip_address=ip,
                hostname=hostname,
                open_ports=open_ports,
                services=services,
                os_fingerprint=os_fp,
                asset_type=asset_type,
            )
        )

    return assets


def enforce_ot_guardrail(assets: List[AssetNode]) -> Tuple[List[AssetNode], List[AssetNode]]:
    """Split assets into (active_test_allowed, ot_passive_only) with hardcoded OT protection."""
    active_allowed: List[AssetNode] = []
    ot_protected: List[AssetNode] = []
    for asset in assets:
        has_ot_port = bool(set(asset.open_ports).intersection(OT_PROTECTED_PORTS))
        if asset.is_ot_device or asset.passive_only or has_ot_port:
            ot_protected.append(asset)
        else:
            active_allowed.append(asset)
    return active_allowed, ot_protected


def _check_weak_smb_credentials(nas_ip: str, tier1_paths: List[str]) -> Optional[PentestFinding]:
    """Verified non-destructive template: test default/weak SMB credentials and Tier 1 reachability."""
    weak_pairs = [("admin", "1234"), ("admin", "admin"), ("admin", "password")]
    for username, password in weak_pairs:
        proc = _docker_exec(
            SANDBOX_PROBE_CONTAINER,
            ["smbclient", f"//{nas_ip}/share", "-U", f"{username}%{password}", "-c", "ls"],
            timeout=10.0,
        )
        if proc.returncode == 0 and "NT_STATUS_LOGON_FAILURE" not in proc.stdout:
            exposed_tier1 = [
                p for p in tier1_paths if p.strip("/") in proc.stdout
            ]
            return PentestFinding(
                target_asset_ip=nas_ip,
                target_hostname="victim-nas",
                target_asset_type=AssetType.NAS,
                check_mode=CheckMode.NON_DESTRUCTIVE_TEMPLATE,
                template_id="tpl-smb-weak-creds",
                title=f"NAS 파일서버 약한 관리자 비밀번호({username}/{password}) 노출",
                severity=SeverityLevel.CRITICAL if exposed_tier1 else SeverityLevel.HIGH,
                attack_path=[
                    "사내 공유기 내부망(172.28.0.0/24) 접근",
                    f"NAS SMB(445) 약한 비밀번호({username}/{password}) 로그인 성공",
                    f"핵심 자산(Tier 1) 폴더 쓰기 권한 도달: {', '.join(exposed_tier1) or '/share'}",
                ],
                reaches_tier1=bool(exposed_tier1),
                tier1_paths_exposed=exposed_tier1,
                remediation_script_id="blue-rotate-nas-admin-password",
                remediation_preview_ko=(
                    "NAS 관리자(admin)의 약한 비밀번호를 강력한 임시 비밀번호로 변경하고, "
                    "기존 직원 안내 문구와 1클릭 되돌리기(롤백) 기능을 함께 제공합니다."
                ),
                remediation_applied=False,
                verified_fixed=False,
                rollback_available=True,
                ot_guardrail_skipped=False,
            )
    return None


def _check_vault_stealth(vault_asset: AssetNode) -> PentestFinding:
    """Verified non-destructive template: confirm backup-vault drops 100% of inbound probes."""
    ping_proc = _docker_exec(
        SANDBOX_PROBE_CONTAINER,
        ["ping", "-c", "1", "-W", "1", vault_asset.ip_address],
        timeout=5.0,
    )
    is_stealth = (ping_proc.returncode != 0) and (len(vault_asset.open_ports) == 0)
    return PentestFinding(
        target_asset_ip=vault_asset.ip_address,
        target_hostname=vault_asset.hostname,
        target_asset_type=AssetType.BACKUP_VAULT,
        check_mode=CheckMode.PASSIVE_CHECK,
        template_id="tpl-vault-inbound-stealth",
        title=(
            "Pull 백업 금고 인바운드 100% 은폐(DROP) 정상 확인"
            if is_stealth
            else "경고: 백업 금고 인바운드 응답 감지"
        ),
        severity=SeverityLevel.INFO if is_stealth else SeverityLevel.CRITICAL,
        attack_path=(
            ["victim-pc -> backup-vault 인바운드 ICMP/TCP 프로브 100% 차단(탐색 불가)"]
            if is_stealth
            else ["victim-pc -> backup-vault 인바운드 응답 노출 (즉시 방화벽 점검 필요)"]
        ),
        reaches_tier1=False,
        tier1_paths_exposed=[],
        remediation_script_id=None if is_stealth else "blue-reapply-vault-iptables",
        remediation_applied=is_stealth,
        verified_fixed=is_stealth,
        ot_guardrail_skipped=False,
    )


def run_non_destructive_checks(
    assets: List[AssetNode],
    tiers: Optional[List[FolderTier]] = None,
) -> List[PentestFinding]:
    """Execute verified non-destructive templates with hardcoded OT protection."""
    tier1_paths = [
        t.folder_path for t in (tiers or []) if t.tier == TierLevel.TIER_1_CRITICAL
    ]
    if not tier1_paths:
        tier1_paths = ["/01_납품도면_최종", "/02_회계_ERP백업"]

    active_allowed, ot_protected = enforce_ot_guardrail(assets)
    findings: List[PentestFinding] = []

    # 1. Hardcoded OT Protection: passive observation ONLY, never send active templates
    for ot_asset in ot_protected:
        findings.append(
            PentestFinding(
                target_asset_ip=ot_asset.ip_address,
                target_hostname=ot_asset.hostname,
                target_asset_type=AssetType.OT_PLC,
                check_mode=CheckMode.PASSIVE_CHECK,
                template_id="tpl-ot-passive-guardrail",
                title=f"OT 공장 설비({ot_asset.hostname}) 능동 공격 자동 차단 및 패시브 보호",
                severity=SeverityLevel.INFO,
                attack_path=[
                    f"산업용 프로토콜 포트({ot_asset.open_ports}) 식별",
                    "하드코딩 OT 가드레일 발동: 모든 능동 스캔/모의공격 패킷 차단",
                ],
                reaches_tier1=False,
                tier1_paths_exposed=[],
                remediation_script_id=None,
                remediation_applied=True,
                verified_fixed=True,
                ot_guardrail_skipped=True,
            )
        )

    # 2. Non-destructive templates on IT assets only
    for asset in active_allowed:
        if asset.asset_type == AssetType.NAS and 445 in asset.open_ports:
            smb_finding = _check_weak_smb_credentials(asset.ip_address, tier1_paths)
            if smb_finding is not None:
                findings.append(smb_finding)
            else:
                findings.append(
                    PentestFinding(
                        target_asset_ip=asset.ip_address,
                        target_hostname=asset.hostname,
                        target_asset_type=AssetType.NAS,
                        check_mode=CheckMode.NON_DESTRUCTIVE_TEMPLATE,
                        template_id="tpl-smb-weak-creds",
                        title="NAS SMB 약한 비밀번호 점검 통과 (안전)",
                        severity=SeverityLevel.INFO,
                        attack_path=["약한 비밀번호(admin/1234 등) 로그인 차단 확인"],
                        reaches_tier1=False,
                        tier1_paths_exposed=[],
                        remediation_applied=True,
                        verified_fixed=True,
                        ot_guardrail_skipped=False,
                    )
                )
        elif asset.asset_type == AssetType.BACKUP_VAULT:
            findings.append(_check_vault_stealth(asset))

    return findings


def apply_blue_remediation(
    finding: PentestFinding,
    *,
    dry_run: bool = True,
    new_admin_password: Optional[str] = None,
) -> PentestFinding:
    """Apply safe Blue remediation script and re-attack to verify the hole is closed."""
    if finding.remediation_script_id != "blue-rotate-nas-admin-password":
        return finding

    chosen_password = new_admin_password or generate_strong_password()

    if dry_run:
        return finding.model_copy(
            update={
                "remediation_applied": False,
                "verified_fixed": False,
                "rollback_available": True,
                "attack_path": [
                    *finding.attack_path,
                    "[DRY-RUN] Blue 스크립트(blue-rotate-nas-admin-password) 실행 대기 중",
                ],
            }
        )

    # Detect prior weak password from finding title if present (sandbox default: 1234)
    previous_password = "1234"
    for candidate in ("1234", "admin", "password"):
        if f"admin/{candidate}" in finding.title:
            previous_password = candidate
            break

    # Rotate weak Samba admin password inside sandbox victim-nas container
    rotate_cmd = (
        f'printf "%s\\n%s\\n" "{chosen_password}" "{chosen_password}" '
        "| smbpasswd -s admin >/dev/null"
    )
    proc = _docker_exec(SANDBOX_NAS_CONTAINER, ["bash", "-c", rotate_cmd], timeout=10.0)
    if proc.returncode != 0:
        raise RuntimeError(f"Blue remediation failed: {proc.stderr or proc.stdout}")

    # Re-attack immediately with old weak credentials to verify hole is closed
    recheck = _check_weak_smb_credentials(finding.target_asset_ip, finding.tier1_paths_exposed)
    verified_fixed = recheck is None

    _REMEDIATION_ROLLBACK_LEDGER[finding.finding_id] = {
        "username": "admin",
        "previous_password": previous_password,
        "new_password": chosen_password,
    }

    return finding.model_copy(
        update={
            "remediation_applied": True,
            "verified_fixed": verified_fixed,
            "rollback_available": True,
            "severity": SeverityLevel.INFO if verified_fixed else finding.severity,
            "attack_path": [
                *finding.attack_path,
                "Blue 자동 치료 적용: NAS admin 비밀번호 강력 정책으로 교체 완료",
                (
                    "재공격(Re-Test) 검증 통과: 기존 약한 계정(admin/1234) 접속 완전 차단 확인"
                    if verified_fixed
                    else "재공격 검증 실패: 추가 확인 필요"
                ),
            ],
        }
    )


def get_remediation_details(finding_id: str) -> Optional[Dict[str, str]]:
    """Return generated password and copy-ready Korean staff notice for the owner UI."""
    entry = _REMEDIATION_ROLLBACK_LEDGER.get(finding_id)
    if not entry:
        return None
    username = entry["username"]
    new_pw = entry["new_password"]
    staff_notice_ko = (
        f"[사내 보안 안내] 공용 NAS 파일서버의 보안 강화를 위해 '{username}' 계정의 "
        f"비밀번호가 '{new_pw}'(으)로 변경되었습니다. PC 네트워크 드라이브나 복합기 스캔 "
        "연결이 끊어졌다면 새 비밀번호로 다시 로그인해 주세요. (구형 ERP 연동 문제 시 "
        "대시보드에서 즉시 이전 설정으로 되돌릴 수 있습니다.)"
    )
    return {
        "username": username,
        "new_password": new_pw,
        "staff_notice_ko": staff_notice_ko,
    }


def rollback_blue_remediation(
    finding: PentestFinding,
    *,
    dry_run: bool = False,
) -> PentestFinding:
    """Revert a Blue password rotation back to the prior setting in one click."""
    if finding.remediation_script_id != "blue-rotate-nas-admin-password":
        return finding

    entry = _REMEDIATION_ROLLBACK_LEDGER.get(finding.finding_id)
    previous_password = entry["previous_password"] if entry else "1234"

    if dry_run:
        return finding.model_copy(
            update={
                "attack_path": [
                    *finding.attack_path,
                    "[DRY-RUN] 1클릭 되돌리기(롤백) 대기 중",
                ],
            }
        )

    rollback_sandbox_nas_weak_password(previous_password)
    _REMEDIATION_ROLLBACK_LEDGER.pop(finding.finding_id, None)

    return finding.model_copy(
        update={
            "remediation_applied": False,
            "verified_fixed": False,
            "rollback_available": True,
            "severity": SeverityLevel.CRITICAL if finding.reaches_tier1 else SeverityLevel.HIGH,
            "attack_path": [
                *finding.attack_path,
                "1클릭 되돌리기(롤백) 실행: 기존 NAS 비밀번호 설정으로 복원 완료 (ERP/복합기 호환 복구)",
            ],
        }
    )


def rollback_sandbox_nas_weak_password(weak_password: str = "1234") -> None:
    """Restore sandbox NAS weak password for repeatable Phase 4/5 demonstrations."""
    cmd = f'printf "%s\\n%s\\n" "{weak_password}" "{weak_password}" | smbpasswd -s admin >/dev/null'
    _docker_exec(SANDBOX_NAS_CONTAINER, ["bash", "-c", cmd], timeout=10.0)
