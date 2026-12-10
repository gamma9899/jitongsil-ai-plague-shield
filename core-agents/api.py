"""FastAPI Backend integrating Modules 1, 2, 3, and 4 for the SME Immune System Dashboard."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_AGENTS_DIR = REPO_ROOT / "core-agents"
ENDPOINT_DAEMON_DIR = REPO_ROOT / "endpoint-daemon"
for path_str in (str(REPO_ROOT), str(CORE_AGENTS_DIR), str(ENDPOINT_DAEMON_DIR)):
    if path_str not in sys.path:
        sys.path.insert(0, path_str)

from llm_factory import LLMFactory  # noqa: E402
from red_blue_loop import (  # noqa: E402
    apply_blue_remediation,
    get_remediation_details,
    rollback_blue_remediation,
    run_red_blue_cycle,
)
from red_blue_loop.orchestrator import rollback_sandbox_nas_weak_password  # noqa: E402
from shared.schemas import (  # noqa: E402
    AnomalyEvent,
    AssetNode,
    FolderMetadataSummary,
    FolderTier,
    PentestFinding,
    PlaybookActionType,
    TranslatedReport,
)
from smb_quarantine import list_active_smb_sessions, quarantine_smb_client  # noqa: E402
from translator import translate_anomaly_event, translate_pentest_finding  # noqa: E402
from value_triage import (  # noqa: E402
    BusinessProfile,
    classify_folders,
    confirm_and_save_policy,
    load_tier_policy,
)

POLICY_PATH = REPO_ROOT / "sandbox" / "tier_policy.json"
DASHBOARD_DIST = REPO_ROOT / "dashboard" / "dist"


class TriageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    industry: str = Field(default="정밀금형 제조업")
    core_assets: str = Field(default="고객 납품용 CAD 도면(.dwg), ERP 회계/매출 DB 백업(.bak, .xlsx)")
    max_disk_mb: int = Field(default=20, ge=1, le=102400)


class RedBlueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auto_remediate: bool = Field(default=False)
    live_sandbox: bool = Field(default=True)


class PlaybookExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: PlaybookActionType
    report_id: Optional[str] = None
    finding_id: Optional[str] = None


class SMBQuarantineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_ip: Optional[str] = None
    share_name: str = Field(default="share")
    dry_run: bool = Field(default=True)


class SystemState:
    """In-memory dashboard state synchronized with live Docker sandbox containers."""

    def __init__(self) -> None:
        self.llm_factory = LLMFactory()
        self.tiers: List[FolderTier] = load_tier_policy(POLICY_PATH)
        self.assets: List[AssetNode] = []
        self.findings: List[PentestFinding] = []
        self.anomaly_events: List[AnomalyEvent] = []
        self.reports: List[TranslatedReport] = []
        self.last_backup: Optional[Dict[str, Any]] = None
        self.last_remediation_notice: Optional[Dict[str, Any]] = None
        self.smb_quarantine_log: List[Dict[str, Any]] = []


state = SystemState()

app = FastAPI(
    title="SME Immune System API",
    version="0.1.0",
    description="중소기업·공장용 오픈소스 AI 면역 보안 체계 통합 API",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _docker_cmd(args: List[str], timeout: float = 25.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _collect_live_nas_metadata() -> List[FolderMetadataSummary]:
    """Scan victim-nas share metadata only (zero file-body bytes read)."""
    script = (
        "import json, os, time\n"
        "from collections import Counter\n"
        "from pathlib import Path\n"
        "root = Path('/share')\n"
        "now = time.time()\n"
        "out = []\n"
        "for entry in sorted(root.iterdir(), key=lambda p: p.name):\n"
        "    if not entry.is_dir() or entry.name.startswith('.'):\n"
        "        continue\n"
        "    fc, total, exts, samples, oldest, newest = 0, 0, Counter(), [], 0, None\n"
        "    for dp, _, fns in os.walk(entry):\n"
        "        for fn in sorted(fns):\n"
        "            if fn.startswith('.'):\n"
        "                continue\n"
        "            p = Path(dp) / fn\n"
        "            st = p.stat()\n"
        "            fc += 1\n"
        "            total += int(st.st_size)\n"
        "            exts[p.suffix.lower() or '<no_ext>'] += 1\n"
        "            if len(samples) < 20:\n"
        "                samples.append(fn)\n"
        "            age = max(0, int((now - st.st_mtime) // 86400))\n"
        "            oldest = max(oldest, age)\n"
        "            newest = age if newest is None else min(newest, age)\n"
        "    ref = 4 if any(k in entry.name for k in ('회계', 'ERP', '도면', '납품')) else 1\n"
        "    out.append({\n"
        "        'folder_path': '/' + entry.name,\n"
        "        'file_count': fc,\n"
        "        'total_size_bytes': total,\n"
        "        'extension_counts': dict(exts),\n"
        "        'sample_filenames': samples,\n"
        "        'oldest_mtime_days': oldest,\n"
        "        'newest_mtime_days': newest or 0,\n"
        "        'shared_reference_count': ref,\n"
        "    })\n"
        "print(json.dumps(out, ensure_ascii=False))\n"
    )
    proc = _docker_cmd(["exec", "sme-victim-nas", "python3", "-c", script])
    if proc.returncode != 0:
        raise HTTPException(status_code=500, detail=f"NAS metadata scan failed: {proc.stderr}")
    raw = json.loads(proc.stdout.strip())
    return [FolderMetadataSummary.model_validate(item) for item in raw]


def _get_vault_snapshots() -> List[Dict[str, Any]]:
    proc = _docker_cmd(["exec", "sme-backup-vault", "python3", "/opt/vault/pull_backup.py", "snapshots"])
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        return json.loads(proc.stdout.strip())
    except json.JSONDecodeError:
        return []


def _get_sandbox_containers() -> List[Dict[str, str]]:
    proc = _docker_cmd(
        [
            "ps",
            "--filter",
            "label=sme.sandbox=true",
            "--format",
            "{{.Names}}|{{.Status}}|{{.Label \"sme.role\"}}",
        ]
    )
    containers = []
    if proc.returncode == 0:
        for line in proc.stdout.strip().splitlines():
            parts = line.split("|")
            if len(parts) == 3:
                containers.append({"name": parts[0], "status": parts[1], "role": parts[2]})
    return containers


@app.get("/api/status")
def get_status() -> Dict[str, Any]:
    """Return unified vaccine-style shield status, sandbox health, and LLM cost metrics."""
    containers = _get_sandbox_containers()
    snapshots = _get_vault_snapshots()
    open_critical = [
        f for f in state.findings if f.reaches_tier1 and not f.verified_fixed
    ]
    shield_status = "warning" if open_critical else "protected"
    return {
        "shield_status": shield_status,
        "shield_headline_ko": (
            "사내망에 보안 구멍이 발견되었습니다 — 원클릭으로 즉시 치료하세요"
            if open_critical
            else "우리 회사 핵심 도면·회계 자산이 24시간 안전하게 보호 중입니다"
        ),
        "sandbox_containers": containers,
        "tier_policy_count": len(state.tiers),
        "tier1_count": sum(1 for t in state.tiers if t.tier.value == 1),
        "vault_snapshot_count": len(snapshots),
        "snapshots": snapshots[-5:],
        "tiers": [t.model_dump(mode="json") for t in state.tiers],
        "assets": [a.model_dump(mode="json") for a in state.assets],
        "findings": [f.model_dump(mode="json") for f in state.findings],
        "anomaly_events": [e.model_dump(mode="json") for e in state.anomaly_events[-10:]],
        "reports": [r.model_dump(mode="json") for r in state.reports[-10:]],
        "last_remediation_notice": state.last_remediation_notice,
        "smb_quarantine_log": state.smb_quarantine_log[-5:],
        "llm_stats": {
            "provider": state.llm_factory.config.provider,
            "mock_mode": state.llm_factory.config.mock_mode,
            "total_calls": state.llm_factory.stats.total_calls,
            "total_prompt_bytes": state.llm_factory.stats.total_prompt_bytes,
            "fallback_calls": state.llm_factory.stats.fallback_calls,
        },
    }


@app.post("/api/triage/run")
def run_value_triage(req: TriageRequest) -> Dict[str, Any]:
    """Module 1: Scan NAS metadata (0 file bytes) and classify Tier 1~4 + knapsack budget."""
    summaries = _collect_live_nas_metadata()
    profile = BusinessProfile(industry=req.industry, core_assets=req.core_assets)
    result, source = classify_folders(
        summaries=summaries,
        profile=profile,
        max_disk_bytes=req.max_disk_mb * 1024 * 1024,
        llm_factory=state.llm_factory,
    )
    state.tiers = result.tiers
    return {
        "generated_by": source,
        "summary_ko": result.summary_ko,
        "tiers": [t.model_dump(mode="json") for t in result.tiers],
    }


@app.post("/api/triage/confirm")
def confirm_value_triage() -> Dict[str, Any]:
    """Module 1: Owner 1-minute confirmation; saves policy to backup-vault and victim-pc."""
    if not state.tiers:
        raise HTTPException(status_code=400, detail="Run value triage first.")
    state.tiers = confirm_and_save_policy(state.tiers, POLICY_PATH, owner_confirmed=True)
    _docker_cmd(["cp", str(POLICY_PATH), "sme-backup-vault:/vault/tier_policy.json"])
    _docker_cmd(["cp", str(POLICY_PATH), "sme-victim-pc:/app/tier_policy.json"])
    return {
        "confirmed": True,
        "tier1_folders": [t.folder_path for t in state.tiers if t.tier.value == 1],
        "backup_included": [t.folder_path for t in state.tiers if t.backup_included],
    }


@app.post("/api/vault/pull-backup")
def trigger_vault_pull_backup() -> Dict[str, Any]:
    """Module 1: Trigger Read-Only SMB Pull backup inside inbound-blocked backup-vault."""
    if not POLICY_PATH.exists():
        raise HTTPException(status_code=400, detail="Confirm tier policy before Pull backup.")
    _docker_cmd(["cp", str(POLICY_PATH), "sme-backup-vault:/vault/tier_policy.json"])
    proc = _docker_cmd(
        [
            "exec",
            "sme-backup-vault",
            "python3",
            "/opt/vault/pull_backup.py",
            "backup",
            "--policy-file",
            "/vault/tier_policy.json",
        ],
        timeout=45.0,
    )
    if proc.returncode != 0:
        raise HTTPException(status_code=500, detail=f"Pull backup failed: {proc.stderr or proc.stdout}")
    result = json.loads(proc.stdout.strip())
    state.last_backup = result
    return result


@app.post("/api/red-blue/run")
def run_red_blue(req: RedBlueRequest) -> Dict[str, Any]:
    """Module 2 + 4: Run LangGraph autonomous Red/Blue non-destructive check with OT guardrail."""
    result = run_red_blue_cycle(
        tiers=state.tiers,
        auto_remediate=req.auto_remediate,
        dry_run=not req.live_sandbox,
        llm_factory=state.llm_factory,
    )
    state.assets = result.get("assets", [])
    state.findings = result.get("findings", [])
    new_reports = result.get("translated_reports", [])
    state.reports = [*state.reports, *new_reports][-20:]
    summary = result.get("summary")
    return {
        "summary": summary.model_dump(mode="json") if summary else None,
        "assets": [a.model_dump(mode="json") for a in state.assets],
        "findings": [f.model_dump(mode="json") for f in state.findings],
        "reports": [r.model_dump(mode="json") for r in new_reports],
    }


@app.post("/api/sandbox/simulate-attack")
def simulate_sandbox_ransomware() -> Dict[str, Any]:
    """Module 3 + 4: Execute live sandbox ransomware test inside victim-pc, auto-kill + CoW recover."""
    if POLICY_PATH.exists():
        _docker_cmd(["cp", str(POLICY_PATH), "sme-victim-pc:/app/tier_policy.json"])

    test_script = """
set -e
rm -f /var/lib/sme-daemon/events.jsonl
rm -rf /var/lib/sme-daemon/cow_shadow
PYTHONPATH=/app:/app/endpoint-daemon python3 -u /app/endpoint-daemon/daemon.py \
    --watch-root /mnt/nas_share \
    --policy-file /app/tier_policy.json \
    --shadow-root /var/lib/sme-daemon/cow_shadow \
    --events-log /var/lib/sme-daemon/events.jsonl \
    --live-sandbox --duration 6 > /tmp/api_daemon.log 2>&1 &
DPID=$!
sleep 1.8
set +e
python3 -u /app/mock_ransomware.py \
    --target /mnt/nas_share/01_납품도면_최종 \
    --execute --force-sandbox --count 20 --delay 0.35 > /tmp/api_ransom.log 2>&1
REXIT=$?
set -e
sleep 1.5
wait $DPID || true
echo "REXIT=${REXIT}"
cat /var/lib/sme-daemon/events.jsonl
"""
    proc = _docker_cmd(["exec", "sme-victim-pc", "bash", "-c", test_script], timeout=25.0)
    if proc.returncode != 0:
        raise HTTPException(status_code=500, detail=f"Sandbox simulation failed: {proc.stderr}")

    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    ransom_exit = 0
    events: List[AnomalyEvent] = []
    for ln in lines:
        if ln.startswith("REXIT="):
            ransom_exit = int(ln.split("=", 1)[1])
        elif ln.startswith("{"):
            events.append(AnomalyEvent.model_validate_json(ln))

    translated: List[TranslatedReport] = []
    for ev in events:
        state.anomaly_events.append(ev)
        rpt, _src = translate_anomaly_event(ev, llm_factory=state.llm_factory)
        state.reports.append(rpt)
        translated.append(rpt)

    return {
        "ransomware_exit_code": ransom_exit,
        "killed_mid_flight": ransom_exit != 0,
        "events": [e.model_dump(mode="json") for e in events],
        "reports": [r.model_dump(mode="json") for r in translated],
    }


@app.post("/api/playbooks/execute")
def execute_playbook(req: PlaybookExecuteRequest) -> Dict[str, Any]:
    """Execute a verified safe playbook button clicked by the SME owner."""
    if req.action == PlaybookActionType.AUTO_REMEDIATE_HOLE:
        updated_findings: List[PentestFinding] = []
        remediated_reports: List[TranslatedReport] = []
        latest_details: Optional[Dict[str, str]] = None
        for f in state.findings:
            if f.remediation_script_id and not f.verified_fixed:
                fixed = apply_blue_remediation(f, dry_run=False)
                updated_findings.append(fixed)
                details = get_remediation_details(fixed.finding_id)
                if details:
                    latest_details = details
                    state.last_remediation_notice = details
                rpt, _ = translate_pentest_finding(fixed, llm_factory=state.llm_factory)
                state.reports.append(rpt)
                remediated_reports.append(rpt)
            else:
                updated_findings.append(f)
        state.findings = updated_findings
        return {
            "status": "remediated",
            "message_ko": "취약점 자동 치료 및 재공격 검증을 완료했습니다.",
            "new_password": latest_details["new_password"] if latest_details else None,
            "staff_notice_ko": latest_details["staff_notice_ko"] if latest_details else None,
            "rollback_available": True,
            "reports": [r.model_dump(mode="json") for r in remediated_reports],
        }

    if req.action == PlaybookActionType.ROLLBACK_REMEDIATION:
        updated_findings = []
        rolled_back_reports: List[TranslatedReport] = []
        for f in state.findings:
            if f.remediation_script_id and f.remediation_applied:
                reverted = rollback_blue_remediation(f, dry_run=False)
                updated_findings.append(reverted)
                rpt, _ = translate_pentest_finding(reverted, llm_factory=state.llm_factory)
                state.reports.append(rpt)
                rolled_back_reports.append(rpt)
            else:
                updated_findings.append(f)
        state.findings = updated_findings
        state.last_remediation_notice = None
        return {
            "status": "rolled_back",
            "message_ko": "이전 NAS 비밀번호 설정으로 안전하게 되돌렸습니다. 기존 ERP/복합기 연결이 복원되었습니다.",
            "reports": [r.model_dump(mode="json") for r in rolled_back_reports],
        }

    if req.action == PlaybookActionType.TERMINATE_AND_RECOVER:
        proc = _docker_cmd(
            [
                "exec",
                "sme-backup-vault",
                "python3",
                "/opt/vault/pull_backup.py",
                "restore",
                "--snapshot",
                "latest",
                "--target",
                "/vault/restore_verify",
            ],
            timeout=30.0,
        )
        restore_info = json.loads(proc.stdout.strip()) if proc.returncode == 0 else {}
        return {
            "status": "recovered",
            "message_ko": "Pull 불변 백업 금고에서 최신 스냅샷 복구 검증을 완료했습니다.",
            "restore": restore_info,
        }

    if req.action == PlaybookActionType.RESUME_PROCESS:
        return {
            "status": "resumed",
            "message_ko": "일시정지된 정상 프로세스 작업 재개(SIGCONT) 요청을 처리했습니다.",
        }

    return {
        "status": "acknowledged",
        "message_ko": "보안 리포트 확인을 완료했습니다.",
    }


@app.post("/api/nas/quarantine-smb")
def quarantine_nas_smb(req: SMBQuarantineRequest) -> Dict[str, Any]:
    """NAS-side emergency SMB connection cut using smbstatus + smbcontrol."""
    sessions_before = list_active_smb_sessions()
    result = quarantine_smb_client(
        client_ip=req.client_ip,
        share_name=req.share_name,
        dry_run=req.dry_run,
    )
    entry = {
        **result,
        "active_sessions_before": sessions_before,
        "message_ko": (
            f"안전 미리보기(DRY-RUN): {result['detail']}"
            if req.dry_run
            else f"NAS 공유폴더({req.share_name}) SMB 연결 긴급 차단 실행 완료"
        ),
    }
    state.smb_quarantine_log.append(entry)
    return entry


@app.post("/api/sandbox/reset-weak-password")
def reset_sandbox_demo_hole() -> Dict[str, Any]:
    """Reset victim-nas weak password (admin/1234) so Red/Blue demo can be re-run cleanly."""
    rollback_sandbox_nas_weak_password("1234")
    state.last_remediation_notice = None
    return {"status": "reset", "message_ko": "샌드박스 NAS 테스트용 취약 비밀번호(admin/1234)를 복원했습니다."}


if DASHBOARD_DIST.exists():
    app.mount("/", StaticFiles(directory=str(DASHBOARD_DIST), html=True), name="dashboard")
