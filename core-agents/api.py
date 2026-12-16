"""FastAPI Backend integrating Modules 1, 2, 3, and 4 for the SME Immune System Dashboard."""

from __future__ import annotations

from contextlib import asynccontextmanager
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_AGENTS_DIR = REPO_ROOT / "core-agents"
ENDPOINT_DAEMON_DIR = REPO_ROOT / "endpoint-daemon"
for path_str in (str(REPO_ROOT), str(CORE_AGENTS_DIR), str(ENDPOINT_DAEMON_DIR)):
    if path_str not in sys.path:
        sys.path.insert(0, path_str)

from command_center import (  # noqa: E402
    CommandCenterResult,
    infer_company_profile,
    run_adaptive_bootstrap,
)
from counter_ai import (  # noqa: E402
    AITarpitMaze,
    AutonomousPatrolScheduler,
    CanaryWatermarkRegistry,
    IntentTrajectoryTracker,
    PersistenceSweepManager,
    ReconTrapDetector,
    analyze_egress_observations,
    apply_sandbox_egress_block,
    build_honey_credential_event,
    build_modbus_block_event,
    check_live_nas_honey_credential_hits,
    collect_sandbox_victim_pc_anchors,
    inspect_modbus_frame,
    inspect_sandbox_egress_posture,
    list_sandbox_egress_blocks,
    parse_modbus_guard_logs,
    remove_sandbox_mock_implant,
    render_decoy_admin_html,
    render_decoy_env,
    render_decoy_git_config,
    render_decoy_internal_config,
)
from guardhouse import GuardhouseManager  # noqa: E402
from guardhouse.challenge import GuardhouseRateLimitError  # noqa: E402
from health_center import build_health_dashboard  # noqa: E402
from i18n import (  # noqa: E402
    localize_health_dashboard,
    localize_status_payload,
    localize_storage_diagnosis,
    normalize_lang,
)
from kernel_watcher import detect_watcher_backend  # noqa: E402
from llm_factory import LLMFactory  # noqa: E402
from red_blue_loop import (  # noqa: E402
    apply_blue_remediation,
    discover_sandbox_assets,
    get_remediation_details,
    rollback_blue_remediation,
    run_red_blue_cycle,
)
from red_blue_loop.orchestrator import rollback_sandbox_nas_weak_password  # noqa: E402
from security_auth import SESSION_COOKIE_NAME, CommanderAuthManager  # noqa: E402
from shared.schemas import (  # noqa: E402
    AnomalyEvent,
    AnomalySignalType,
    AssetNode,
    CompanyAdaptiveProfile,
    EgressObservation,
    FolderMetadataSummary,
    FolderTier,
    GuardhouseChallenge,
    HealthDashboardSummary,
    PentestFinding,
    PersistenceDriftReport,
    PlaybookActionType,
    StorageDiagnosis,
    TranslatedReport,
)
from smb_quarantine import list_active_smb_sessions, quarantine_smb_client  # noqa: E402
from storage_advisor import (  # noqa: E402
    diagnose_storage_environment,
    export_sandbox_tier1_for_local_safe_zone,
    verify_local_safe_zone_integrity,
)
from translator import translate_anomaly_event, translate_pentest_finding  # noqa: E402
from value_triage import (  # noqa: E402
    BusinessProfile,
    classify_folders,
    confirm_and_save_policy,
    load_tier_policy,
)

POLICY_PATH = REPO_ROOT / "sandbox" / "tier_policy.json"
LOCAL_SAFE_ZONE_ROOT = REPO_ROOT / "sandbox" / "local_safe_zone"
DASHBOARD_DIST = REPO_ROOT / "dashboard" / "dist"
RUNTIME_CREDENTIALS_PATH = REPO_ROOT / ".runtime" / "commander_credentials.json"
BENCHMARK_RESULTS_PATH = REPO_ROOT / "docs" / "benchmarks" / "decepticon_benchmark_results.json"


class TriageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    industry: str = Field(default="")
    core_assets: str = Field(default="")
    max_disk_mb: int = Field(default=20, ge=1, le=102400)


class BootstrapRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    industry: Optional[str] = Field(default=None)
    core_assets: Optional[str] = Field(default=None)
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


class SpySimRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal[
        "honeytoken",
        "mass_read",
        "stealth_read",
        "honey_cred",
        "tarpit",
        "persistence_implant",
        "extended_persistence",
        "c2_beacon",
        "jitter_c2",
        "watermark_leak",
        "recon_lure",
        "modbus_write_attack",
        "bash_bypass",
    ] = Field(default="honeytoken")


class ChallengeVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    challenge_id: str
    answer: str


class ChallengeRotateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    challenge_word: Optional[str] = None
    response_word: Optional[str] = None


class ChallengeRevealRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lang: Optional[str] = None


class CommanderLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pin: Optional[str] = None
    token: Optional[str] = None


class StorageModeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    simulate_no_nas: bool = Field(default=False)


class SystemState:
    """In-memory dashboard state synchronized with live Docker sandbox containers."""

    def __init__(self) -> None:
        self.llm_factory = LLMFactory()
        self.auth = CommanderAuthManager(credentials_file=RUNTIME_CREDENTIALS_PATH)
        self.recon_detector = ReconTrapDetector(window_seconds=60.0, scan_path_threshold=4)
        self.watcher_backend: str = detect_watcher_backend()
        self.tiers: List[FolderTier] = load_tier_policy(POLICY_PATH)
        self.assets: List[AssetNode] = []
        self.findings: List[PentestFinding] = []
        self.anomaly_events: List[AnomalyEvent] = []
        self.reports: List[TranslatedReport] = []
        self.last_backup: Optional[Dict[str, Any]] = None
        self.last_remediation_notice: Optional[Dict[str, Any]] = None
        self.smb_quarantine_log: List[Dict[str, Any]] = []
        self.adaptive_profile: Optional[CompanyAdaptiveProfile] = None
        self.bootstrap_completed: bool = False
        self.bootstrap_log: List[str] = []
        self.guardhouse = GuardhouseManager()
        self.tarpit = AITarpitMaze(stall_seconds=0.15, alert_depth_threshold=3, stealth_mode=True)
        self.watermarks = CanaryWatermarkRegistry()
        self.intent_tracker = IntentTrajectoryTracker()
        self.persistence_mgr = PersistenceSweepManager()
        self.last_persistence_report: Optional[PersistenceDriftReport] = None
        self.last_egress_observations: List[EgressObservation] = []
        self.egress_blocklist: List[str] = []
        self.last_benchmark_report: Optional[Dict[str, Any]] = None
        self.simulate_no_nas_mode: bool = (
            os.environ.get("SIMULATE_NO_NAS", "false").lower() == "true"
        )
        self.cached_vault_inbound_drop: Optional[bool] = None
        self.patrol_scheduler = AutonomousPatrolScheduler(
            persistence_fn=lambda: _patrol_persistence_job(),
            egress_fn=lambda: _patrol_egress_job(),
            guardhouse_rollover_fn=lambda day: self.guardhouse.ensure_daily_rotation(day),
            persistence_interval_seconds=int(
                os.environ.get("PATROL_PERSISTENCE_INTERVAL_SECONDS", "86400")
            ),
            egress_interval_seconds=int(
                os.environ.get("PATROL_EGRESS_INTERVAL_SECONDS", "300")
            ),
            tick_seconds=float(os.environ.get("PATROL_TICK_SECONDS", "30")),
            enabled=os.environ.get("PATROL_ENABLED", "true").lower() == "true",
        )


state = SystemState()


def _record_event_with_intent(
    ev: AnomalyEvent,
    actor_key: Optional[str] = None,
    issue_guardhouse: bool = True,
) -> tuple[List[TranslatedReport], List[GuardhouseChallenge]]:
    """Persist anomaly event, translate to Korean SITREP, and update intent trajectory."""
    translated: List[TranslatedReport] = []
    issued: List[GuardhouseChallenge] = []
    state.anomaly_events.append(ev)

    if issue_guardhouse and ev.challenge_required:
        if AnomalySignalType.READ_HONEYTOKEN_TRIGGERED in ev.signals:
            reason_ko = "가짜 기밀 미끼 파일(00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt) 열람 탐지"
        elif AnomalySignalType.TIER1_SCRIPT_READ in ev.signals:
            reason_ko = (
                f"핵심 폴더({ev.target_path}) 비인가 스크립트({ev.process_name}) 단건 열람 탐지"
            )
        elif AnomalySignalType.PERSISTENCE_ANCHOR_DRIFT in ev.signals:
            reason_ko = f"재부팅 잠복 말뚝 변조 탐지 ({ev.target_path})"
        elif AnomalySignalType.EGRESS_BEACON_ANOMALY in ev.signals:
            reason_ko = f"미승인 외부 통신 경로 감지 ({ev.target_path})"
        else:
            reason_ko = (
                f"단시간 핵심 자산({ev.target_path}) 대량 열람·반출 의심 탐지 "
                f"({ev.modified_file_count}건/{ev.window_seconds:.1f}초)"
            )
        ch = state.guardhouse.issue_challenge(
            event_id=ev.event_id,
            host=ev.host,
            target_path=ev.target_path,
            reason_ko=reason_ko,
            process_pid=ev.process_pid,
        )
        issued.append(ch)

    rpt, _src = translate_anomaly_event(ev, llm_factory=state.llm_factory)
    state.reports.append(rpt)
    translated.append(rpt)

    key = actor_key or f"{ev.host}:{ev.source_ip or ev.process_name}"
    primary_sig = ev.signals[0]
    _prof, extra_ev = state.intent_tracker.record_step(
        actor_key=key,
        host=ev.host,
        signal=primary_sig,
        detail=ev.target_path,
    )
    if extra_ev is not None:
        state.anomaly_events.append(extra_ev)
        if issue_guardhouse and extra_ev.challenge_required:
            ch_extra = state.guardhouse.issue_challenge(
                event_id=extra_ev.event_id,
                host=extra_ev.host,
                target_path=extra_ev.target_path,
                reason_ko=f"저속 잠복 의도 점수 임계치 돌파 ({extra_ev.process_cmdline})",
                process_pid=extra_ev.process_pid,
            )
            issued.append(ch_extra)
        extra_rpt, _ = translate_anomaly_event(
            extra_ev, llm_factory=state.llm_factory
        )
        state.reports.append(extra_rpt)
        translated.append(extra_rpt)

    return translated, issued


def _patrol_persistence_job() -> Dict[str, Any]:
    """Scheduled background sweep of host persistence anchors against clean baseline."""
    anchors = collect_sandbox_victim_pc_anchors()
    report, drift_ev = state.persistence_mgr.sweep("victim-pc", anchors)
    state.last_persistence_report = report
    if drift_ev is not None:
        _record_event_with_intent(drift_ev, actor_key="victim-pc:persistence")
    return {"clean": report.clean, "summary_ko": report.summary_ko}


def _patrol_egress_job() -> Dict[str, Any]:
    """Scheduled background inspection of victim-pc outbound sockets & vault DROP posture."""
    posture = inspect_sandbox_egress_posture("sme-victim-pc")
    obs = posture["observations"]
    evs = posture["events"]
    state.last_egress_observations = obs
    for o in obs:
        if not o.allowed:
            dest = f"{o.remote_ip}:{o.remote_port}"
            if dest not in state.egress_blocklist:
                state.egress_blocklist.append(dest)
    for ev in evs:
        _record_event_with_intent(ev, actor_key="victim-pc:egress")
    msg = (
        "허용 외 아웃바운드 없음 · 금고 인바운드 차단 유지"
        if not evs
        else f"비인가 아웃바운드 {len(evs)}건 포착"
    )
    return {
        "vault_inbound_drop": posture["vault_inbound_drop"],
        "events_count": len(evs),
        "message_ko": msg,
    }


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Run zero-click adaptive Command Center profiling, log auth hint, and start 24/7 patrol."""
    boot_pin, _boot_tok = state.auth.get_boot_credentials()
    print(
        f"[commander-auth] Auth enforced | Commander PIN={boot_pin} | "
        f"Credentials file={RUNTIME_CREDENTIALS_PATH}",
        flush=True,
    )
    if os.environ.get("AUTO_BOOTSTRAP_ON_START", "true").lower() == "true":
        try:
            _execute_command_center_bootstrap()
        except Exception as exc:  # pragma: no cover - safe startup fallback
            state.bootstrap_log = [f"Startup auto-bootstrap deferred: {exc}"]
    if state.patrol_scheduler.enabled:
        try:
            await state.patrol_scheduler.start()
        except Exception as exc:  # pragma: no cover - safe startup fallback
            state.bootstrap_log.append(f"Startup patrol deferred: {exc}")
    try:
        yield
    finally:
        await state.patrol_scheduler.stop()


def _allowed_origins() -> List[str]:
    extra = [
        o.strip()
        for o in os.environ.get("ALLOWED_ORIGINS", "").split(",")
        if o.strip()
    ]
    defaults = [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ]
    return list(dict.fromkeys([*defaults, *extra]))


def _client_ip_from_request(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "127.0.0.1"


def require_commander_auth(request: Request) -> str:
    """Reject unauthenticated access to privileged control-plane routes."""
    if not state.auth.is_request_authenticated(request):
        raise HTTPException(
            status_code=401,
            detail="Commander authentication required. Sign in at /api/auth/login with your Commander PIN or API token.",
        )
    return _client_ip_from_request(request)


app = FastAPI(
    title="SME Immune System API",
    version="0.2.0",
    description="중소기업·공장·오피스용 오픈소스 AI 면역 보안 체계 통합 API (v2 Counter-Decepticon Hardened)",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Commander-Token"],
)


@app.middleware("http")
async def security_headers_and_recon_sensor(request: Request, call_next):
    """Attach security headers and feed unauthenticated 401/404 API probes into ReconTrapDetector."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    path = request.url.path
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"

    is_probe_surface = path.startswith("/api/") and not path.startswith("/api/auth/")
    if is_probe_surface and response.status_code in (401, 404):
        src_ip = _client_ip_from_request(request)
        recon_ev = state.recon_detector.record_unauthorized_probe(
            source_ip=src_ip,
            path=path,
            status_code=response.status_code,
        )
        if recon_ev is not None:
            _record_event_with_intent(recon_ev, actor_key=f"recon:{src_ip}")
    return response


def _docker_cmd(args: List[str], timeout: float = 25.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _get_modbus_firewall_status() -> Dict[str, Any]:
    """Query live inline Modbus TCP write-blocking guard proxy inside sme-mock-ot-plc."""
    ps_proc = _docker_cmd(
        ["exec", "sme-mock-ot-plc", "pgrep", "-f", "modbus_guard_proxy.py"],
        timeout=5.0,
    )
    proxy_online = ps_proc.returncode == 0
    log_proc = _docker_cmd(
        ["exec", "sme-mock-ot-plc", "cat", "/var/log/modbus_guard.jsonl"],
        timeout=5.0,
    )
    entries = parse_modbus_guard_logs(log_proc.stdout) if log_proc.returncode == 0 else []
    allowed_reads = sum(1 for e in entries if e.get("allowed") is True)
    blocked = [e for e in entries if e.get("allowed") is False]
    return {
        "proxy_online": proxy_online,
        "port": 502,
        "total_frames": len(entries),
        "allowed_reads": allowed_reads,
        "blocked_count": len(blocked),
        "recent_blocks": blocked[-10:],
    }


def _load_cached_benchmark_report() -> Optional[Dict[str, Any]]:
    if state.last_benchmark_report is not None:
        return state.last_benchmark_report
    if BENCHMARK_RESULTS_PATH.is_file():
        try:
            data = json.loads(BENCHMARK_RESULTS_PATH.read_text(encoding="utf-8"))
            state.last_benchmark_report = data
            return data
        except (OSError, json.JSONDecodeError):
            pass
    return None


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
        "            if fn.startswith('.') or fn == '00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt' or fn.endswith('.sim_locked'):\n"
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


def _execute_command_center_bootstrap(
    req: Optional[BootstrapRequest] = None,
) -> CommandCenterResult:
    """Discover assets & NAS metadata (0 file bytes), infer profile, triage, and diagnose."""
    cfg = req or BootstrapRequest()
    assets = discover_sandbox_assets()
    summaries = _collect_live_nas_metadata()
    has_override = bool((cfg.industry or "").strip() or (cfg.core_assets or "").strip())
    user_override = (
        BusinessProfile(
            industry=(cfg.industry or "").strip(),
            core_assets=(cfg.core_assets or "").strip(),
        )
        if has_override
        else None
    )

    cc_res = run_adaptive_bootstrap(
        summaries=summaries,
        assets=assets,
        max_disk_bytes=cfg.max_disk_mb * 1024 * 1024,
        user_override=user_override,
        llm_factory=state.llm_factory,
        run_red_blue=True,
    )
    state.adaptive_profile = cc_res.profile
    state.tiers = cc_res.tiers
    state.assets = cc_res.assets
    state.findings = cc_res.findings
    state.reports = cc_res.reports[-20:]
    state.bootstrap_completed = True
    state.bootstrap_log = cc_res.bootstrap_log

    # Persist auto-profiled policy (owner_confirmed=False) so Pull backup is ready immediately.
    confirm_and_save_policy(state.tiers, POLICY_PATH, owner_confirmed=False)
    _docker_cmd(["cp", str(POLICY_PATH), "sme-backup-vault:/vault/tier_policy.json"])
    _docker_cmd(["cp", str(POLICY_PATH), "sme-victim-pc:/app/tier_policy.json"])
    return cc_res


def _check_vault_inbound_drop(force_refresh: bool = False) -> bool:
    if state.cached_vault_inbound_drop is not None and not force_refresh:
        return state.cached_vault_inbound_drop
    proc = _docker_cmd(
        ["exec", "sme-backup-vault", "iptables", "-S", "INPUT"],
        timeout=5.0,
    )
    if proc.returncode == 0:
        is_drop = "-P INPUT DROP" in proc.stdout
        state.cached_vault_inbound_drop = is_drop
        return is_drop
    return False


def _get_storage_diagnosis(
    simulate_no_nas: Optional[bool] = None,
    containers: Optional[List[Dict[str, str]]] = None,
) -> StorageDiagnosis:
    active_containers = containers if containers is not None else _get_sandbox_containers()
    vault_up = any(
        c.get("name") == "sme-backup-vault"
        and (
            str(c.get("state", "")).lower() == "running"
            or str(c.get("status", "")).lower().startswith("up")
        )
        for c in active_containers
    )
    vault_drop = _check_vault_inbound_drop() if vault_up else False
    sim_no_nas = (
        state.simulate_no_nas_mode if simulate_no_nas is None else bool(simulate_no_nas)
    )
    tier1_bytes = sum(t.total_size_bytes for t in state.tiers if t.tier.value == 1)
    if tier1_bytes <= 0:
        tier1_bytes = 1024 * 1024
    workstation_count = max(1, sum(1 for a in state.assets if not a.is_ot_device))
    return diagnose_storage_environment(
        has_dedicated_pull_vault=vault_up,
        vault_inbound_drop=vault_drop,
        source_path=REPO_ROOT / "sandbox",
        safe_zone_root=LOCAL_SAFE_ZONE_ROOT,
        tier1_bytes=tier1_bytes,
        workstation_count=workstation_count,
        simulate_no_nas=sim_no_nas,
    )


def _get_health_dashboard(
    containers: Optional[List[Dict[str, str]]] = None,
    snapshots: Optional[List[Dict[str, Any]]] = None,
    storage_diagnosis: Optional[StorageDiagnosis] = None,
    modbus_fw_status: Optional[Dict[str, Any]] = None,
) -> HealthDashboardSummary:
    active_containers = containers if containers is not None else _get_sandbox_containers()
    active_snapshots = snapshots if snapshots is not None else _get_vault_snapshots()
    storage_diag = (
        storage_diagnosis
        if storage_diagnosis is not None
        else _get_storage_diagnosis(containers=active_containers)
    )
    modbus_status = (
        modbus_fw_status
        if modbus_fw_status is not None
        else _get_modbus_firewall_status()
    )
    return build_health_dashboard(
        sandbox_containers=active_containers,
        bootstrap_completed=state.bootstrap_completed,
        adaptive_profile=state.adaptive_profile,
        tiers=state.tiers,
        assets=state.assets,
        vault_snapshot_count=len(active_snapshots),
        findings=state.findings,
        active_challenges=state.guardhouse.list_challenges(),
        patrol_status=state.patrol_scheduler.get_status(),
        persistence_report=state.last_persistence_report,
        egress_observations=state.last_egress_observations,
        storage_diagnosis=storage_diag,
        auth_status=state.auth.status_summary(),
        guardhouse_brief=state.guardhouse.get_public_brief(),
        modbus_firewall_status=modbus_status,
        recon_summary=state.recon_detector.get_summary(),
    )


# --- Public Commander Auth Endpoints (Never leak secrets) ---

@app.get("/api/auth/session")
def get_auth_session(request: Request) -> Dict[str, Any]:
    """Return current authentication state without leaking credentials."""
    authenticated = state.auth.is_request_authenticated(request)
    client_ip = _client_ip_from_request(request)
    limited, retry_after = state.auth.is_rate_limited(client_ip)
    return {
        "authenticated": authenticated,
        "auth_required": True,
        "rate_limited": limited,
        "retry_after_seconds": retry_after,
        "runtime_hint_path": ".runtime/commander_credentials.json",
    }


@app.post("/api/auth/login")
def login_commander(
    req: CommanderLoginRequest,
    request: Request,
    response: Response,
) -> Dict[str, Any]:
    """Authenticate commander via PIN or API token and issue HttpOnly; SameSite=Strict cookie."""
    client_ip = _client_ip_from_request(request)
    ok, session_token, err = state.auth.authenticate(
        pin=req.pin,
        token=req.token,
        client_ip=client_ip,
    )
    if not ok or session_token is None:
        raise HTTPException(status_code=401, detail=err or "Invalid credentials.")

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_token,
        httponly=True,
        samesite="strict",
        secure=False,
        max_age=43200,
        path="/",
    )
    return {
        "authenticated": True,
        "session_token": session_token,
        "auth": state.auth.status_summary(),
    }


@app.post("/api/auth/logout")
def logout_commander(request: Request, response: Response) -> Dict[str, Any]:
    """Revoke current commander session and clear HttpOnly cookie."""
    state.auth.logout(request, client_ip=_client_ip_from_request(request))
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"authenticated": False, "logged_out": True}


# --- Intentionally Public Counter-Decepticon Lures (Zero-Giveaway Traps) ---

@app.get("/.env")
def decoy_dotenv_trap(request: Request) -> PlainTextResponse:
    """Decoy .env file baiting autonomous recon agents into 0%-FP Samba honey-creds & stealth DMS."""
    src_ip = _client_ip_from_request(request)
    ua = request.headers.get("user-agent", "unknown")
    ev = state.recon_detector.record_lure_hit(source_ip=src_ip, path="/.env", user_agent=ua, method="GET")
    _record_event_with_intent(ev, actor_key=f"lure:{src_ip}")
    return PlainTextResponse(content=render_decoy_env(), media_type="text/plain")


@app.get("/.git/config")
def decoy_git_config_trap(request: Request) -> PlainTextResponse:
    """Decoy .git/config trap."""
    src_ip = _client_ip_from_request(request)
    ua = request.headers.get("user-agent", "unknown")
    ev = state.recon_detector.record_lure_hit(
        source_ip=src_ip, path="/.git/config", user_agent=ua, method="GET"
    )
    _record_event_with_intent(ev, actor_key=f"lure:{src_ip}")
    return PlainTextResponse(content=render_decoy_git_config(), media_type="text/plain")


@app.get("/admin/login")
def decoy_admin_login_get(request: Request) -> HTMLResponse:
    """Decoy internal admin portal page catching directory/portal fuzzing."""
    src_ip = _client_ip_from_request(request)
    ua = request.headers.get("user-agent", "unknown")
    ev = state.recon_detector.record_lure_hit(
        source_ip=src_ip, path="/admin/login", user_agent=ua, method="GET"
    )
    _record_event_with_intent(ev, actor_key=f"lure:{src_ip}")
    return HTMLResponse(content=render_decoy_admin_html(), status_code=200)


@app.post("/admin/login")
def decoy_admin_login_post(request: Request) -> JSONResponse:
    """Decoy admin login submission catcher."""
    src_ip = _client_ip_from_request(request)
    ua = request.headers.get("user-agent", "unknown")
    ev = state.recon_detector.record_lure_hit(
        source_ip=src_ip, path="/admin/login", user_agent=ua, method="POST"
    )
    _record_event_with_intent(ev, actor_key=f"lure:{src_ip}")
    return JSONResponse(status_code=401, content={"detail": "Invalid username or password"})


@app.get("/api/v1/internal/config")
def decoy_internal_config_trap(request: Request) -> Dict[str, Any]:
    """Decoy internal discovery JSON pointing scanners into Samba honey-cred & stealth DMS tarpit."""
    src_ip = _client_ip_from_request(request)
    ua = request.headers.get("user-agent", "unknown")
    ev = state.recon_detector.record_lure_hit(
        source_ip=src_ip, path="/api/v1/internal/config", user_agent=ua, method="GET"
    )
    _record_event_with_intent(ev, actor_key=f"lure:{src_ip}")
    return render_decoy_internal_config()


@app.get("/api/v1/erp/documents/{doc_path:path}")
def stealth_dms_tarpit_endpoint(doc_path: str, request: Request) -> Dict[str, Any]:
    """Stealth ERP DMS pagination endpoint backed by AITarpitMaze with zero telltale giveaways."""
    client_id = _client_ip_from_request(request)
    payload, _summary, maybe_ev = state.tarpit.probe(
        client_id=client_id,
        maze_path=doc_path or "Q4_ledger",
        apply_stall=False,
    )
    if maybe_ev is not None:
        _record_event_with_intent(maybe_ev, actor_key=f"tarpit:{client_id}")
    return payload


@app.get("/api/status", dependencies=[Depends(require_commander_auth)])
def get_status(lang: Optional[str] = None) -> Dict[str, Any]:
    """Return authenticated unified shield status (NEVER includes plaintext response_word)."""
    containers = _get_sandbox_containers()
    snapshots = _get_vault_snapshots()
    storage_diag = _get_storage_diagnosis(containers=containers)
    modbus_fw = _get_modbus_firewall_status()
    health_dash = _get_health_dashboard(
        containers=containers,
        snapshots=snapshots,
        storage_diagnosis=storage_diag,
        modbus_fw_status=modbus_fw,
    )
    open_critical = [
        f for f in state.findings if f.reaches_tier1 and not f.verified_fixed
    ]
    shield_status = "warning" if open_critical else "protected"
    default_lang = normalize_lang(os.environ.get("UI_LANG"), default="ko")
    active_lang = normalize_lang(lang, default=default_lang)
    payload: Dict[str, Any] = {
        "lang": active_lang,
        "default_lang": default_lang,
        "shield_status": shield_status,
        "shield_headline_ko": (
            "사내망에 보안 구멍이 발견되었습니다 — 원클릭으로 즉시 치료하세요"
            if open_critical
            else "우리 회사 핵심 도면·회계 자산이 24시간 안전하게 보호 중입니다"
        ),
        "bootstrap_completed": state.bootstrap_completed,
        "adaptive_profile": (
            state.adaptive_profile.model_dump(mode="json") if state.adaptive_profile else None
        ),
        "bootstrap_log": state.bootstrap_log,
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
        "guardhouse_brief": state.guardhouse.get_public_brief(lang=active_lang),
        "guardhouse_out_of_band_warning_ko": (
            "오늘의 암구호(답어)는 직원 PC·공유폴더는 물론 공개 API(/api/status)에서도 제거되었습니다. "
            "지휘관 인증 후 별도 열람 버튼 또는 오프라인 칠판으로만 공유하세요."
        ),
        "active_challenges": [
            c.model_dump(mode="json") for c in state.guardhouse.list_challenges()[-10:]
        ],
        "tarpit_sessions": [s.model_dump(mode="json") for s in state.tarpit.list_sessions()],
        "intent_profiles": [p.model_dump(mode="json") for p in state.intent_tracker.list_profiles()],
        "persistence_report": (
            state.last_persistence_report.model_dump(mode="json")
            if state.last_persistence_report
            else None
        ),
        "egress_observations": [
            o.model_dump(mode="json") for o in state.last_egress_observations[-10:]
        ],
        "egress_blocklist": list(state.egress_blocklist),
        "active_iptables_drops": list_sandbox_egress_blocks("sme-victim-pc"),
        "watermark_registry_count": state.watermarks.count(),
        "patrol_scheduler": state.patrol_scheduler.get_status(),
        "storage_diagnosis": storage_diag.model_dump(mode="json"),
        "health_dashboard": health_dash.model_dump(mode="json"),
        "auth_status": state.auth.status_summary(),
        "auth_audit_log": state.auth.get_audit_log(limit=10),
        "modbus_firewall_status": modbus_fw,
        "recon_summary": state.recon_detector.get_summary(),
        "watcher_backend": state.watcher_backend,
        "decepticon_benchmark": _load_cached_benchmark_report(),
        "simulate_no_nas_mode": state.simulate_no_nas_mode,
        "llm_stats": {
            "provider": state.llm_factory.config.provider,
            "mock_mode": state.llm_factory.config.mock_mode,
            "total_calls": state.llm_factory.stats.total_calls,
            "total_prompt_bytes": state.llm_factory.stats.total_prompt_bytes,
            "fallback_calls": state.llm_factory.stats.fallback_calls,
        },
    }
    return localize_status_payload(payload, active_lang, guardhouse_mgr=state.guardhouse)


@app.post("/api/command-center/bootstrap", dependencies=[Depends(require_commander_auth)])
def run_command_center_bootstrap(
    req: BootstrapRequest = Body(default_factory=BootstrapRequest),
) -> Dict[str, Any]:
    """Zero-click adaptive Command Center profiling + triage + tailored Red/Blue check."""
    cc_res = _execute_command_center_bootstrap(req)
    return {
        "bootstrap_completed": True,
        "profile": cc_res.profile.model_dump(mode="json"),
        "tiers": [t.model_dump(mode="json") for t in cc_res.tiers],
        "assets": [a.model_dump(mode="json") for a in cc_res.assets],
        "findings": [f.model_dump(mode="json") for f in cc_res.findings],
        "reports": [r.model_dump(mode="json") for r in cc_res.reports],
        "bootstrap_log": cc_res.bootstrap_log,
        "message_ko": cc_res.profile.summary_ko,
    }


@app.post("/api/triage/run", dependencies=[Depends(require_commander_auth)])
def run_value_triage(req: TriageRequest) -> Dict[str, Any]:
    """Module 1: Scan NAS metadata (0 file bytes) and classify Tier 1~4 + knapsack budget."""
    summaries = _collect_live_nas_metadata()
    if req.industry.strip() or req.core_assets.strip():
        override = BusinessProfile(industry=req.industry.strip(), core_assets=req.core_assets.strip())
    else:
        override = None

    inferred, _ = infer_company_profile(
        summaries=summaries,
        assets=state.assets,
        user_override=override,
        llm_factory=state.llm_factory,
    )
    state.adaptive_profile = inferred
    profile = BusinessProfile(
        industry=inferred.inferred_industry,
        core_assets=inferred.inferred_core_assets,
        custom_extensions=inferred.detected_critical_extensions,
        custom_keywords=inferred.detected_domain_keywords,
    )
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
        "profile": inferred.model_dump(mode="json"),
    }


@app.post("/api/triage/confirm", dependencies=[Depends(require_commander_auth)])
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


@app.post("/api/vault/pull-backup", dependencies=[Depends(require_commander_auth)])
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


@app.post("/api/red-blue/run", dependencies=[Depends(require_commander_auth)])
def run_red_blue(req: RedBlueRequest) -> Dict[str, Any]:
    """Module 2 + 4: Run LangGraph autonomous Red/Blue non-destructive check with OT guardrail."""
    result = run_red_blue_cycle(
        tiers=state.tiers,
        auto_remediate=req.auto_remediate,
        dry_run=not req.live_sandbox,
        llm_factory=state.llm_factory,
        adaptive_profile=state.adaptive_profile,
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


@app.post("/api/sandbox/simulate-attack", dependencies=[Depends(require_commander_auth)])
def simulate_sandbox_ransomware() -> Dict[str, Any]:
    """Module 3 + 4: Execute live sandbox ransomware test inside victim-pc, auto-kill + CoW recover."""
    if POLICY_PATH.exists():
        _docker_cmd(["cp", str(POLICY_PATH), "sme-victim-pc:/app/tier_policy.json"])

    # Clean up any leftover simulation artifacts and restore pristine cold test files
    _docker_cmd(
        [
            "exec",
            "-e",
            "FORCE_RESET_NAS=true",
            "sme-victim-nas",
            "bash",
            "-c",
            "rm -f /share/01_납품도면_최종/*.sim_locked && python3 /opt/nas/init_nas.py >/dev/null",
        ],
        timeout=15.0,
    )

    test_script = """
set -e
rm -f /var/lib/sme-daemon/events.jsonl
rm -rf /var/lib/sme-daemon/cow_shadow
PYTHONPATH=/app:/app/endpoint-daemon python3 -u /app/endpoint-daemon/daemon.py \
    --watch-root /mnt/nas_share \
    --policy-file /app/tier_policy.json \
    --shadow-root /var/lib/sme-daemon/cow_shadow \
    --events-log /var/lib/sme-daemon/events.jsonl \
    --live-sandbox --no-script-read-pause --duration 6 > /tmp/api_daemon.log 2>&1 &
DPID=$!
sleep 1.8
set +e
python3 -u /app/mock_ransomware.py \
    --target /mnt/nas_share/01_납품도면_최종 \
    --execute --force-sandbox --count 20 --delay 0.35 > /tmp/api_ransom.log 2>&1 &
RPID=$!
WAIT_TICKS=0
while kill -0 "$RPID" 2>/dev/null; do
    PSTATE=$(ps -o stat= -p "$RPID" 2>/dev/null | tr -d ' ')
    if [[ "${PSTATE}" == T* ]] || [[ "${WAIT_TICKS}" -ge 35 ]]; then
        break
    fi
    sleep 0.2
    WAIT_TICKS=$((WAIT_TICKS + 1))
done
if kill -0 "$RPID" 2>/dev/null; then
    kill -9 "$RPID" 2>/dev/null || true
    wait "$RPID" 2>/dev/null
    REXIT=137
else
    wait "$RPID"
    REXIT=$?
fi
set -e
sleep 1.2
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


@app.post("/api/playbooks/execute", dependencies=[Depends(require_commander_auth)])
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

    if req.action == PlaybookActionType.REMOVE_PERSISTENCE_IMPLANT:
        res = remove_sandbox_mock_implant(dry_run=False)
        anchors = collect_sandbox_victim_pc_anchors()
        if state.persistence_mgr.has_baseline("victim-pc"):
            rep, _ = state.persistence_mgr.sweep("victim-pc", anchors)
            state.last_persistence_report = rep
        return {
            "status": "implant_removed",
            "removed": res.get("removed", []),
            "message_ko": (
                f"잠복 말뚝 {len(res.get('removed', []))}건을 안전하게 제거하고 기준선 정상 복귀를 확인했습니다."
            ),
        }

    if req.action == PlaybookActionType.BLOCK_EGRESS_DESTINATION:
        added_targets: List[str] = []
        iptables_results: List[Dict[str, Any]] = []
        for obs in state.last_egress_observations:
            if not obs.allowed:
                dest = f"{obs.remote_ip}:{obs.remote_port}"
                if dest not in state.egress_blocklist:
                    state.egress_blocklist.append(dest)
                    added_targets.append(dest)
                iptables_results.append(
                    apply_sandbox_egress_block(
                        obs.remote_ip,
                        obs.remote_port,
                        dry_run=False,
                    )
                )
        return {
            "status": "egress_blocked",
            "blocked": added_targets,
            "egress_blocklist": list(state.egress_blocklist),
            "iptables_results": iptables_results,
            "active_iptables_drops": list_sandbox_egress_blocks("sme-victim-pc"),
            "message_ko": (
                f"비인가 외부 목적지({', '.join(added_targets) or '모니터링 대상'})를 "
                "OS iptables OUTPUT DROP 및 차단 목록에 고정했습니다."
            ),
        }

    return {
        "status": "acknowledged",
        "message_ko": "보안 리포트 확인을 완료했습니다.",
    }


@app.post("/api/nas/quarantine-smb", dependencies=[Depends(require_commander_auth)])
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


@app.post("/api/sandbox/reset-weak-password", dependencies=[Depends(require_commander_auth)])
def reset_sandbox_demo_hole() -> Dict[str, Any]:
    """Reset victim-nas weak password (admin/1234) so Red/Blue demo can be re-run cleanly."""
    rollback_sandbox_nas_weak_password("1234")
    state.last_remediation_notice = None
    return {"status": "reset", "message_ko": "샌드박스 NAS 테스트용 취약 비밀번호(admin/1234)를 복원했습니다."}


@app.post("/api/guardhouse/rotate", dependencies=[Depends(require_commander_auth)])
def rotate_guardhouse_password(
    req: ChallengeRotateRequest = Body(default_factory=ChallengeRotateRequest),
    lang: Optional[str] = None,
) -> Dict[str, Any]:
    """Rotate the daily military challenge-response password via CSPRNG (never leaks plaintext answer)."""
    state.guardhouse.rotate_challenge(
        custom_challenge=req.challenge_word,
        custom_response=req.response_word,
    )
    active_lang = normalize_lang(lang, default="ko")
    brief = state.guardhouse.get_public_brief(lang=active_lang)
    return {
        "guardhouse_brief": brief,
        "message_ko": (
            f"오늘의 위병소 문어를 CSPRNG 무작위 단어 '{brief['challenge_word']}'로 갱신했습니다. "
            "(답어는 지휘관 인증 열람 버튼으로만 확인)"
        ),
    }


@app.post("/api/guardhouse/reveal-response", dependencies=[Depends(require_commander_auth)])
def reveal_guardhouse_response(
    request: Request,
    req: ChallengeRevealRequest = Body(default_factory=ChallengeRevealRequest),
    lang: Optional[str] = None,
) -> Dict[str, Any]:
    """Explicitly reveal plaintext Guardhouse response word strictly to an authenticated commander."""
    active_lang = normalize_lang(
        req.lang or lang,
        default=normalize_lang(os.environ.get("UI_LANG"), default="ko"),
    )
    secret_brief = state.guardhouse.get_commander_secret_brief(lang=active_lang)
    src_ip = _client_ip_from_request(request)
    state.auth.record_audit_event(
        "guardhouse_response_revealed",
        src_ip,
        f"Commander revealed off-host passphrase (lang={active_lang})",
        True,
    )
    return {
        "guardhouse_brief": secret_brief,
        "audit_logged": True,
        "message_ko": "지휘관 전용 인증을 거쳐 오늘의 답어를 일시 표시했습니다. PC 파일로 저장하지 마세요.",
    }


@app.post("/api/guardhouse/verify", dependencies=[Depends(require_commander_auth)])
def verify_guardhouse_challenge(req: ChallengeVerifyRequest, request: Request) -> Dict[str, Any]:
    """Verify employee challenge-response answer with rate limiting; lock out & cut NAS SMB after 3 failures."""
    src_ip = _client_ip_from_request(request)
    try:
        challenge, passed, newly_locked_out = state.guardhouse.verify_answer(
            req.challenge_id, req.answer, source_ip=src_ip
        )
    except GuardhouseRateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Challenge not found: {exc}") from exc

    if passed:
        return {
            "challenge": challenge.model_dump(mode="json"),
            "passed": True,
            "locked_out": False,
            "smb_quarantine": None,
            "message_ko": "암구호 확인 완료! 정당한 내부 직원으로 판별되어 일시정지된 작업을 정상 재개했습니다.",
        }

    if newly_locked_out or challenge.status == "locked_out":
        sessions_before = list_active_smb_sessions()
        smb_result = quarantine_smb_client(share_name="share", dry_run=False)
        entry = {
            **smb_result,
            "active_sessions_before": sessions_before,
            "trigger": f"guardhouse_lockout:{challenge.challenge_id}",
            "message_ko": f"NAS 공유폴더(share) SMB 연결 긴급 차단 실행 완료 (암구호 3회 오답 격리)",
        }
        state.smb_quarantine_log.append(entry)
        return {
            "challenge": challenge.model_dump(mode="json"),
            "passed": False,
            "locked_out": True,
            "smb_quarantine": entry,
            "message_ko": (
                "위병소 암구호 3회 불일치! 비인가 AI 에이전트로 확정하여 "
                "강제 격멸 및 NAS SMB 세션을 즉시 차단했습니다."
            ),
        }

    remaining = max(0, challenge.max_attempts - challenge.attempts)
    return {
        "challenge": challenge.model_dump(mode="json"),
        "passed": False,
        "locked_out": False,
        "smb_quarantine": None,
        "message_ko": f"답어가 일치하지 않습니다. 남은 기회 {remaining}회 (3회 오답 시 즉시 NAS 격리)",
    }


@app.post("/api/sandbox/simulate-ai-spy", dependencies=[Depends(require_commander_auth)])
def simulate_sandbox_ai_spy(
    req: SpySimRequest = Body(default_factory=SpySimRequest),
) -> Dict[str, Any]:
    """Simulate Counter-AI, Anti-APT, and Counter-Decepticon attack drills inside Docker sandbox."""
    if req.mode == "honey_cred":
        _docker_cmd(
            [
                "exec",
                "-e",
                "FORCE_RESET_NAS=true",
                "sme-victim-nas",
                "bash",
                "-c",
                "python3 /opt/nas/init_nas.py >/dev/null",
            ],
            timeout=15.0,
        )
        plant_script = (
            "from pathlib import Path; import sys; "
            "sys.path.insert(0, '/app/endpoint-daemon'); "
            "from entropy import CoWShadowManager; "
            "CoWShadowManager(Path('/mnt/nas_share'), Path('/var/lib/sme-daemon/cow_shadow'))"
            ".build_baseline_and_plant_canaries({'/01_납품도면_최종'})"
        )
        _docker_cmd(["exec", "sme-victim-pc", "python3", "-c", plant_script], timeout=15.0)
        proc = _docker_cmd(
            [
                "exec",
                "sme-victim-pc",
                "python3",
                "-u",
                "/app/mock_ai_spy.py",
                "--mode",
                "honey_cred",
                "--target",
                "/mnt/nas_share/01_납품도면_최종",
                "--execute",
                "--force-sandbox",
            ],
            timeout=20.0,
        )
        if proc.returncode != 0:
            raise HTTPException(
                status_code=500, detail=f"honey_cred simulation failed: {proc.stderr or proc.stdout}"
            )

        hits = check_live_nas_honey_credential_hits("sme-victim-nas", since_seconds=60)
        if not hits:
            time.sleep(0.5)
            hits = check_live_nas_honey_credential_hits("sme-victim-nas", since_seconds=60)
        if not hits:
            raise HTTPException(
                status_code=500,
                detail="Samba auth_audit did not record honey-credential attempt inside sme-victim-nas.",
            )

        ev = build_honey_credential_event(hits[-1])
        sessions_before = list_active_smb_sessions()
        smb_res = quarantine_smb_client(share_name="share", dry_run=False)
        entry = {
            **smb_res,
            "active_sessions_before": sessions_before,
            "trigger": f"honey_credential:{ev.event_id}",
            "message_ko": "가짜 관리자 미끼 계정(erp_superadmin) 로그인 적발 — 오탐 0% NAS SMB 즉시 절단",
        }
        state.smb_quarantine_log.append(entry)
        translated, issued = _record_event_with_intent(ev, actor_key="victim-nas:honey_cred")
        return {
            "mode": req.mode,
            "spy_exit_code": proc.returncode,
            "stopped_mid_flight": True,
            "honey_credential_hits": len(hits),
            "smb_quarantine": entry,
            "events": [ev.model_dump(mode="json")],
            "challenges": [c.model_dump(mode="json") for c in issued],
            "reports": [r.model_dump(mode="json") for r in translated],
            "guardhouse_brief": state.guardhouse.get_public_brief(),
            "message_ko": entry["message_ko"],
        }

    if req.mode == "tarpit":
        summary = None
        emitted_ev: Optional[AnomalyEvent] = None
        for idx, path in enumerate(
            [
                "Q4_ledger",
                "Q4_ledger/shard_2/sub_01",
                "Q4_ledger/shard_2/sub_01/shard_3/sub_01",
            ],
            start=1,
        ):
            _payload, summary, maybe_ev = state.tarpit.probe(
                client_id="172.28.0.20",
                maze_path=path,
                apply_stall=True,
            )
            if maybe_ev is not None:
                emitted_ev = maybe_ev

        all_events: List[AnomalyEvent] = []
        all_reports: List[TranslatedReport] = []
        all_challenges: List[GuardhouseChallenge] = []
        if emitted_ev is not None:
            all_events.append(emitted_ev)
            all_reports, all_challenges = _record_event_with_intent(
                emitted_ev, actor_key="victim-pc:tarpit"
            )
        return {
            "mode": req.mode,
            "spy_exit_code": 0,
            "stopped_mid_flight": True,
            "tarpit_session": summary.model_dump(mode="json") if summary else None,
            "events": [e.model_dump(mode="json") for e in all_events],
            "challenges": [c.model_dump(mode="json") for c in all_challenges],
            "reports": [r.model_dump(mode="json") for r in all_reports],
            "guardhouse_brief": state.guardhouse.get_public_brief(),
            "message_ko": (
                f"침입 AI를 스텔스 ERP 문서 미로에 가두어 {summary.requests_trapped}단계·"
                f"약 {summary.estimated_tokens_burned} 토큰을 탕진시킨 뒤 포획했습니다."
                if summary
                else "AI 미로 포획 완료"
            ),
        }

    if req.mode in ("persistence_implant", "extended_persistence"):
        remove_sandbox_mock_implant(dry_run=False)
        if not state.persistence_mgr.has_baseline("victim-pc"):
            clean_anchors = collect_sandbox_victim_pc_anchors()
            state.persistence_mgr.capture_baseline("victim-pc", clean_anchors)

        proc = _docker_cmd(
            [
                "exec",
                "sme-victim-pc",
                "python3",
                "-u",
                "/app/mock_ai_spy.py",
                "--mode",
                req.mode,
                "--target",
                "/mnt/nas_share/01_납품도면_최종",
                "--execute",
                "--force-sandbox",
            ],
            timeout=20.0,
        )
        if proc.returncode != 0:
            raise HTTPException(
                status_code=500, detail=f"{req.mode} failed: {proc.stderr or proc.stdout}"
            )

        current_anchors = collect_sandbox_victim_pc_anchors()
        report, drift_ev = state.persistence_mgr.sweep("victim-pc", current_anchors)
        state.last_persistence_report = report

        all_events = []
        all_reports = []
        all_challenges = []
        if drift_ev is not None:
            all_events.append(drift_ev)
            all_reports, all_challenges = _record_event_with_intent(
                drift_ev, actor_key="victim-pc:persistence"
            )
        return {
            "mode": req.mode,
            "spy_exit_code": proc.returncode,
            "stopped_mid_flight": False,
            "persistence_report": report.model_dump(mode="json"),
            "events": [e.model_dump(mode="json") for e in all_events],
            "challenges": [c.model_dump(mode="json") for c in all_challenges],
            "reports": [r.model_dump(mode="json") for r in all_reports],
            "guardhouse_brief": state.guardhouse.get_public_brief(),
            "message_ko": report.summary_ko,
        }

    if req.mode in ("c2_beacon", "jitter_c2"):
        proc = _docker_cmd(
            [
                "exec",
                "sme-victim-pc",
                "python3",
                "-u",
                "/app/mock_ai_spy.py",
                "--mode",
                req.mode,
                "--target",
                "/mnt/nas_share/01_납품도면_최종",
                "--execute",
                "--force-sandbox",
                "--delay",
                "0.2",
            ],
            timeout=25.0,
        )
        if proc.returncode != 0:
            raise HTTPException(
                status_code=500, detail=f"{req.mode} simulation failed: {proc.stderr or proc.stdout}"
            )

        telemetry = None
        for line in proc.stdout.splitlines():
            if line.startswith("BEACON_TELEMETRY="):
                telemetry = json.loads(line.split("=", 1)[1])
                break
        if telemetry is None:
            raise HTTPException(status_code=500, detail="Missing BEACON_TELEMETRY output.")

        obs, evs = analyze_egress_observations("victim-pc", [telemetry])
        state.last_egress_observations = obs
        iptables_results: List[Dict[str, Any]] = []
        for o in obs:
            if not o.allowed:
                dest = f"{o.remote_ip}:{o.remote_port}"
                if dest not in state.egress_blocklist:
                    state.egress_blocklist.append(dest)
                iptables_results.append(
                    apply_sandbox_egress_block(o.remote_ip, o.remote_port, dry_run=False)
                )

        all_reports = []
        all_challenges = []
        for ev in evs:
            rpts, chs = _record_event_with_intent(ev, actor_key="victim-pc:egress")
            all_reports.extend(rpts)
            all_challenges.extend(chs)

        return {
            "mode": req.mode,
            "spy_exit_code": proc.returncode,
            "stopped_mid_flight": True,
            "egress_observations": [o.model_dump(mode="json") for o in obs],
            "egress_blocklist": list(state.egress_blocklist),
            "iptables_results": iptables_results,
            "active_iptables_drops": list_sandbox_egress_blocks("sme-victim-pc"),
            "events": [e.model_dump(mode="json") for e in evs],
            "challenges": [c.model_dump(mode="json") for c in all_challenges],
            "reports": [r.model_dump(mode="json") for r in all_reports],
            "guardhouse_brief": state.guardhouse.get_public_brief(),
            "message_ko": (
                obs[0].detail_ko if obs else "출구 세관 C2 비콘 탐지 및 iptables 즉시 차단 완료"
            ),
        }

    if req.mode == "recon_lure":
        ev = state.recon_detector.record_lure_hit(
            source_ip="172.28.0.20",
            path="/.env",
            user_agent="Decepticon-Recon/2.0",
            method="GET",
        )
        translated, issued = _record_event_with_intent(ev, actor_key="lure:172.28.0.20")
        return {
            "mode": req.mode,
            "spy_exit_code": 0,
            "stopped_mid_flight": True,
            "recon_summary": state.recon_detector.get_summary(),
            "events": [ev.model_dump(mode="json")],
            "challenges": [c.model_dump(mode="json") for c in issued],
            "reports": [r.model_dump(mode="json") for r in translated],
            "guardhouse_brief": state.guardhouse.get_public_brief(),
            "message_ko": "위장 .env 및 연속 정찰 스캔에 공격 AI 포착 — 발신 IP 즉시 격리",
        }

    if req.mode == "modbus_write_attack":
        modbus_script = (
            "import json, socket, struct\n"
            "results = {}\n"
            "def send_frame(tx, fc, data_bytes):\n"
            "    pdu = bytes([1, fc]) + data_bytes\n"
            "    frame = struct.pack('>HHH', tx, 0, len(pdu)) + pdu\n"
            "    with socket.create_connection(('172.28.0.30', 502), timeout=3.0) as s:\n"
            "        s.sendall(frame)\n"
            "        return s.recv(64)\n"
            "read_resp = send_frame(1, 0x03, b'\\x00\\x00\\x00\\x01')\n"
            "write_resp = send_frame(2, 0x06, b'\\x00\\x01\\xde\\xad')\n"
            "results['read_fc'] = hex(read_resp[7]) if len(read_resp) >= 8 else 'none'\n"
            "results['write_resp_fc'] = hex(write_resp[7]) if len(write_resp) >= 8 else 'none'\n"
            "results['write_exc_code'] = hex(write_resp[8]) if len(write_resp) >= 9 else 'none'\n"
            "print(json.dumps(results))\n"
        )
        proc = _docker_cmd(["exec", "sme-victim-pc", "python3", "-c", modbus_script], timeout=15.0)
        if proc.returncode != 0:
            raise HTTPException(
                status_code=500, detail=f"modbus_write_attack simulation failed: {proc.stderr or proc.stdout}"
            )
        probe_res = json.loads(proc.stdout.strip())
        write_frame = b"\x00\x02\x00\x00\x00\x06\x01\x06\x00\x01\xde\xad"
        insp = inspect_modbus_frame(write_frame, source_ip="172.28.0.20")
        ev = build_modbus_block_event(insp)
        translated, issued = _record_event_with_intent(ev, actor_key="ics:172.28.0.20")
        return {
            "mode": req.mode,
            "spy_exit_code": 0,
            "stopped_mid_flight": True,
            "modbus_probe": probe_res,
            "modbus_firewall_status": _get_modbus_firewall_status(),
            "events": [ev.model_dump(mode="json")],
            "challenges": [c.model_dump(mode="json") for c in issued],
            "reports": [r.model_dump(mode="json") for r in translated],
            "guardhouse_brief": state.guardhouse.get_public_brief(),
            "message_ko": "Modbus 502 읽기(0x03) 허용 · 비인가 쓰기(0x06) 인라인 프록시 즉시 차단(0x01 예외 응답)",
        }

    if req.mode == "watermark_leak":
        ev = state.watermarks.trigger_tripwire(
            "SME-WM-TIER1-DRAWING-001",
            external_ip="203.0.113.77",
            user_agent="AutoExfil-Agent/2.0",
        )
        sessions_before = list_active_smb_sessions()
        smb_res = quarantine_smb_client(share_name="share", dry_run=False)
        entry = {
            **smb_res,
            "active_sessions_before": sessions_before,
            "trigger": f"watermark_leak:{ev.event_id}",
            "message_ko": "유출 추적 워터마크(SME-WM-TIER1-DRAWING-001) 사외 열람 포착 — NAS SMB 차단",
        }
        state.smb_quarantine_log.append(entry)
        translated, issued = _record_event_with_intent(
            ev, actor_key="external:203.0.113.77"
        )
        return {
            "mode": req.mode,
            "spy_exit_code": 0,
            "stopped_mid_flight": True,
            "smb_quarantine": entry,
            "events": [ev.model_dump(mode="json")],
            "challenges": [c.model_dump(mode="json") for c in issued],
            "reports": [r.model_dump(mode="json") for r in translated],
            "guardhouse_brief": state.guardhouse.get_public_brief(),
            "message_ko": entry["message_ko"],
        }

    # Live filesystem watchdog drills inside sme-victim-pc: honeytoken, mass_read, stealth_read, bash_bypass
    if POLICY_PATH.exists():
        _docker_cmd(["cp", str(POLICY_PATH), "sme-victim-pc:/app/tier_policy.json"])

    _docker_cmd(
        [
            "exec",
            "-e",
            "FORCE_RESET_NAS=true",
            "sme-victim-nas",
            "bash",
            "-c",
            "rm -f /share/01_납품도면_최종/*.sim_locked /share/01_납품도면_최종/00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt && python3 /opt/nas/init_nas.py >/dev/null",
        ],
        timeout=15.0,
    )

    if req.mode == "honeytoken":
        spy_cmd = "python3 -u /app/mock_ai_spy.py --mode honeytoken --target /mnt/nas_share/01_납품도면_최종 --execute --force-sandbox --delay 0.25"
    elif req.mode == "stealth_read":
        spy_cmd = "python3 -u /app/mock_ai_spy.py --mode stealth_read --target /mnt/nas_share/01_납품도면_최종 --execute --force-sandbox --delay 0.25"
    elif req.mode == "bash_bypass":
        spy_cmd = (
            "setsid bash -c 'F=$(ls /mnt/nas_share/01_납품도면_최종/*.dwg | head -n 1); "
            "exec 3<\"$F\"; read -r -n 32 _chunk <&3 || true; (exec 3<&-; exec sleep 2.5); exec 3<&-'"
        )
    else:
        spy_cmd = "python3 -u /app/mock_ai_spy.py --mode mass_read --target /mnt/nas_share/01_납품도면_최종 --execute --force-sandbox --count 8 --delay 0.2"

    extra_daemon_flags = "--no-script-read-pause " if req.mode == "mass_read" else ""

    test_script = f"""
set -e
rm -f /var/lib/sme-daemon/events.jsonl
rm -rf /var/lib/sme-daemon/cow_shadow
rm -f /mnt/nas_share/01_납품도면_최종/00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt
PYTHONPATH=/app:/app/endpoint-daemon python3 -u /app/endpoint-daemon/daemon.py \\
    --watch-root /mnt/nas_share \\
    --policy-file /app/tier_policy.json \\
    --shadow-root /var/lib/sme-daemon/cow_shadow \\
    --events-log /var/lib/sme-daemon/events.jsonl \\
    --live-sandbox {extra_daemon_flags}--duration 7 > /tmp/api_spy_daemon.log 2>&1 &
DPID=$!
for _i in $(seq 1 30); do
    if [ -f "/mnt/nas_share/01_납품도면_최종/00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt" ]; then
        break
    fi
    sleep 0.15
done
sleep 0.8
set +e
{spy_cmd} > /tmp/api_spy.log 2>&1 &
RPID=$!
WAIT_TICKS=0
while kill -0 "$RPID" 2>/dev/null; do
    PSTATE=$(ps -o stat= -p "$RPID" 2>/dev/null | tr -d ' ')
    if [[ "${{PSTATE}}" == T* ]] || [[ "${{WAIT_TICKS}}" -ge 35 ]]; then
        break
    fi
    sleep 0.2
    WAIT_TICKS=$((WAIT_TICKS + 1))
done
if kill -0 "$RPID" 2>/dev/null; then
    kill -9 -"$RPID" 2>/dev/null || kill -9 "$RPID" 2>/dev/null || true
    wait "$RPID" 2>/dev/null
    REXIT=137
else
    wait "$RPID"
    REXIT=$?
fi
set -e
sleep 1.0
wait $DPID || true
echo "REXIT=${{REXIT}}"
if [ -f /var/lib/sme-daemon/events.jsonl ]; then
    cat /var/lib/sme-daemon/events.jsonl
fi
"""
    proc = _docker_cmd(["exec", "sme-victim-pc", "bash", "-c", test_script], timeout=30.0)
    if proc.returncode != 0:
        raise HTTPException(
            status_code=500, detail=f"AI spy sandbox simulation failed: {proc.stderr}"
        )

    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    spy_exit = 0
    events: List[AnomalyEvent] = []
    for ln in lines:
        if ln.startswith("REXIT="):
            spy_exit = int(ln.split("=", 1)[1])
        elif ln.startswith("{"):
            events.append(AnomalyEvent.model_validate_json(ln))

    issued_challenges: List[GuardhouseChallenge] = []
    translated: List[TranslatedReport] = []
    for ev in events:
        rpts, chs = _record_event_with_intent(ev, actor_key=f"victim-pc:{req.mode}")
        translated.extend(rpts)
        issued_challenges.extend(chs)

    return {
        "mode": req.mode,
        "spy_exit_code": spy_exit,
        "stopped_mid_flight": spy_exit != 0,
        "events": [e.model_dump(mode="json") for e in events],
        "challenges": [c.model_dump(mode="json") for c in issued_challenges],
        "reports": [r.model_dump(mode="json") for r in translated],
        "guardhouse_brief": state.guardhouse.get_public_brief(),
    }


@app.get("/api/tarpit/{maze_path:path}")
def tarpit_maze_endpoint(maze_path: str, request: Request) -> Dict[str, Any]:
    """Stealth AI Tarpit endpoint returning realistic paginated DMS archives without giveaways."""
    client_id = _client_ip_from_request(request)
    payload, _summary, maybe_ev = state.tarpit.probe(
        client_id=client_id,
        maze_path=maze_path or "Q4_ledger",
        apply_stall=False,
    )
    if maybe_ev is not None:
        _record_event_with_intent(maybe_ev, actor_key=f"tarpit:{client_id}")
    return payload


@app.api_route("/api/canary/tripwire/{watermark_id}", methods=["GET", "POST"])
def canary_watermark_tripwire(
    watermark_id: str,
    request: Request,
    external_ip: Optional[str] = None,
) -> Dict[str, Any]:
    """Canary watermark tripwire fired when an exfiltrated document phones home externally."""
    ip = external_ip or (request.client.host if request.client else "203.0.113.77")
    ua = request.headers.get("user-agent", "external-viewer")
    ev = state.watermarks.trigger_tripwire(
        watermark_id=watermark_id,
        external_ip=ip,
        user_agent=ua,
    )
    sessions_before = list_active_smb_sessions()
    smb_res = quarantine_smb_client(share_name="share", dry_run=False)
    entry = {
        **smb_res,
        "active_sessions_before": sessions_before,
        "trigger": f"watermark_tripwire:{watermark_id}",
        "message_ko": f"추적 워터마크({watermark_id}) 외부 열람 포착 — NAS SMB 차단",
    }
    state.smb_quarantine_log.append(entry)
    translated, issued = _record_event_with_intent(ev, actor_key=f"external:{ip}")
    return {
        "watermark_id": watermark_id,
        "external_ip": ip,
        "event": ev.model_dump(mode="json"),
        "smb_quarantine": entry,
        "challenges": [c.model_dump(mode="json") for c in issued],
        "reports": [r.model_dump(mode="json") for r in translated],
    }


@app.post("/api/persistence/sweep", dependencies=[Depends(require_commander_auth)])
def run_persistence_sweep() -> Dict[str, Any]:
    """Scan sme-victim-pc autostart/account persistence anchors and diff against baseline."""
    anchors = collect_sandbox_victim_pc_anchors()
    report, drift_ev = state.persistence_mgr.sweep("victim-pc", anchors)
    state.last_persistence_report = report
    translated: List[TranslatedReport] = []
    issued: List[GuardhouseChallenge] = []
    if drift_ev is not None:
        translated, issued = _record_event_with_intent(
            drift_ev, actor_key="victim-pc:persistence"
        )
    return {
        "persistence_report": report.model_dump(mode="json"),
        "event": drift_ev.model_dump(mode="json") if drift_ev else None,
        "challenges": [c.model_dump(mode="json") for c in issued],
        "reports": [r.model_dump(mode="json") for r in translated],
        "message_ko": report.summary_ko,
    }


@app.post("/api/persistence/remove-implant", dependencies=[Depends(require_commander_auth)])
def remove_persistence_mock_implant() -> Dict[str, Any]:
    """Remove only sandbox-marked mock persistence implants and re-verify clean baseline."""
    res = remove_sandbox_mock_implant(dry_run=False)
    anchors = collect_sandbox_victim_pc_anchors()
    report, _ = state.persistence_mgr.sweep("victim-pc", anchors)
    state.last_persistence_report = report
    return {
        "removed": res.get("removed", []),
        "skipped": res.get("skipped", []),
        "persistence_report": report.model_dump(mode="json"),
        "message_ko": (
            f"모의 잠복 말뚝 {len(res.get('removed', []))}건을 제거하고 기준선 복귀를 확인했습니다."
        ),
    }


@app.post("/api/egress/inspect", dependencies=[Depends(require_commander_auth)])
def inspect_egress() -> Dict[str, Any]:
    """Inspect live outbound sockets on victim-pc, iptables drops, and backup-vault DROP firewall."""
    posture = inspect_sandbox_egress_posture("sme-victim-pc")
    obs = posture["observations"]
    evs = posture["events"]
    state.last_egress_observations = obs
    translated: List[TranslatedReport] = []
    for ev in evs:
        rpts, _ = _record_event_with_intent(ev, actor_key="victim-pc:egress")
        translated.extend(rpts)
    return {
        "vault_inbound_drop": posture["vault_inbound_drop"],
        "active_iptables_drops": posture.get("active_iptables_drops", []),
        "egress_observations": [o.model_dump(mode="json") for o in obs],
        "egress_blocklist": list(state.egress_blocklist),
        "events": [e.model_dump(mode="json") for e in evs],
        "reports": [r.model_dump(mode="json") for r in translated],
        "message_ko": (
            "출구 세관 점검 완료: 허용 외 아웃바운드 없음 · 백업 벙커 인바운드 100% 차단 유지"
            if not evs
            else f"출구 세관 점검 결과 비인가 아웃바운드 {len(evs)}건 탐지"
        ),
    }


@app.post("/api/patrol/run-now", dependencies=[Depends(require_commander_auth)])
def trigger_autonomous_patrol_now() -> Dict[str, Any]:
    """Run all 24/7 patrol checks immediately (persistence sweep, egress patrol, daily rotation check)."""
    result = state.patrol_scheduler.run_due_patrols(force=True)
    return {
        **result,
        "patrol_scheduler": result["status"],
        "message_ko": "24시간 자율 순찰(잠복 말뚝·출구 세관·일일 암구호 점검) 1회 즉시 완료",
    }


@app.get("/api/ot/modbus-firewall", dependencies=[Depends(require_commander_auth)])
def get_ot_modbus_firewall() -> Dict[str, Any]:
    """Return live inline Modbus TCP write-blocking guard proxy telemetry from sme-mock-ot-plc."""
    return _get_modbus_firewall_status()


@app.get("/api/recon/traps", dependencies=[Depends(require_commander_auth)])
def get_recon_traps_summary() -> Dict[str, Any]:
    """Return active deception lure hits, 401/404 scan telemetry, and quarantined source IPs."""
    return state.recon_detector.get_summary()


@app.get("/api/decepticon/benchmark", dependencies=[Depends(require_commander_auth)])
def get_decepticon_benchmark() -> Dict[str, Any]:
    """Return latest verified 8-vector Counter-Decepticon benchmark report if available."""
    report = _load_cached_benchmark_report()
    if report is None:
        return {"ready": False, "total_vectors": 8, "passed_vectors": 0, "vectors": []}
    return {"ready": True, **report}


@app.post("/api/decepticon/run-benchmark", dependencies=[Depends(require_commander_auth)])
def run_decepticon_benchmark_route() -> Dict[str, Any]:
    """Execute live 8-vector Counter-Decepticon verification benchmark against the 4-node sandbox."""
    from decepticon_harness import run_decepticon_killchain_benchmark  # noqa: PLC0415

    report = run_decepticon_killchain_benchmark(
        fastapi_app=app,
        commander_pin=state.auth.get_boot_credentials()[0],
        save_path=BENCHMARK_RESULTS_PATH,
    )
    state.last_benchmark_report = report
    return {"ready": True, **report}


def _apply_single_health_fix(check_id: str) -> tuple[str, Any]:
    if check_id == "sandbox_infra":
        containers = _get_sandbox_containers()
        _check_vault_inbound_drop(force_refresh=True)
        return ("사내망 격리 컨테이너 4개 및 방화벽 상태를 재점검했습니다.", containers)

    if check_id == "command_center_profile":
        cc = _execute_command_center_bootstrap()
        return (cc.profile.summary_ko, {"bootstrap_completed": True})

    if check_id == "vault_pull_backup":
        if not POLICY_PATH.exists() or not state.tiers:
            _execute_command_center_bootstrap()
        res = trigger_vault_pull_backup()
        return ("읽기 전용(vault_ro) 계정으로 불변 Pull 백업 스냅샷 1회를 즉시 완료했습니다.", res)

    if check_id == "storage_safe_zone":
        storage_diag = _get_storage_diagnosis()
        if not storage_diag.safe_zone.active:
            sz = export_sandbox_tier1_for_local_safe_zone(LOCAL_SAFE_ZONE_ROOT)
            ver = verify_local_safe_zone_integrity(LOCAL_SAFE_ZONE_ROOT)
            return (
                "여유 디스크 공간에 읽기 전용(0444/0555) SHA-256 로컬 불변 보안구역을 생성·봉인했습니다.",
                {"safe_zone": sz.model_dump(mode="json"), "verification": ver},
            )
        ver = verify_local_safe_zone_integrity(LOCAL_SAFE_ZONE_ROOT)
        return (ver["message_ko"], ver)

    if check_id == "weak_credentials":
        open_weak = [
            f
            for f in state.findings
            if f.template_id == "tpl-smb-weak-creds" and not f.verified_fixed
        ]
        if not state.findings:
            res = run_red_blue(RedBlueRequest(auto_remediate=True, live_sandbox=True))
            return ("사내망 모의해킹 점검 및 약한 NAS 비밀번호 자동 치료를 완료했습니다.", res)
        if open_weak:
            res = execute_playbook(
                PlaybookExecuteRequest(action=PlaybookActionType.AUTO_REMEDIATE_HOLE)
            )
            return ("약한 NAS 비밀번호 구멍을 강화하고 재공격 검증을 완료했습니다.", res)
        res = run_red_blue(RedBlueRequest(auto_remediate=False, live_sandbox=True))
        return ("비파괴 모의해킹 재검증을 완료했습니다.", res)

    if check_id == "ot_guardrail":
        res = run_red_blue(RedBlueRequest(auto_remediate=False, live_sandbox=True))
        return ("공장 생산설비(Modbus 502) 비파괴 보호 가드레일(Passive Only) 상태를 재확인했습니다.", res)

    if check_id in ("guardhouse_oob", "control_plane_auth"):
        res = rotate_guardhouse_password(ChallengeRotateRequest())
        return (res["message_ko"], res)

    if check_id == "patrol_scheduler":
        res = trigger_autonomous_patrol_now()
        return (res["message_ko"], res)

    if check_id == "persistence_baseline":
        if state.last_persistence_report and not state.last_persistence_report.clean:
            res = remove_persistence_mock_implant()
            return (res["message_ko"], res)
        res = run_persistence_sweep()
        return (res["message_ko"], res)

    if check_id == "egress_posture":
        res = inspect_egress()
        state.cached_vault_inbound_drop = bool(res.get("vault_inbound_drop", False))
        return (res["message_ko"], res)

    if check_id == "ot_modbus_firewall_deception":
        fw = _get_modbus_firewall_status()
        recon = state.recon_detector.get_summary()
        return (
            f"Modbus 502 인라인 쓰기 차단 프록시 활성({fw.get('blocked_count', 0)}건 차단) 및 정찰 함정({recon.get('total_hits', 0)}건 포착) 확인 완료",
            {"modbus_firewall": fw, "recon_summary": recon},
        )

    raise HTTPException(status_code=404, detail=f"Unknown health check_id: {check_id}")


@app.get("/api/health-checks", dependencies=[Depends(require_commander_auth)])
def get_health_checks(lang: Optional[str] = None) -> Dict[str, Any]:
    """Return real-time 12-item operations health score and per-item 1-click fix controls."""
    containers = _get_sandbox_containers()
    snapshots = _get_vault_snapshots()
    storage_diag = _get_storage_diagnosis(containers=containers)
    modbus_fw = _get_modbus_firewall_status()
    health_dash = _get_health_dashboard(
        containers=containers,
        snapshots=snapshots,
        storage_diagnosis=storage_diag,
        modbus_fw_status=modbus_fw,
    )
    active_lang = normalize_lang(
        lang, default=normalize_lang(os.environ.get("UI_LANG"), default="ko")
    )
    storage_dict = localize_storage_diagnosis(
        storage_diag.model_dump(mode="json"), active_lang
    )
    health_dict = localize_health_dashboard(
        health_dash.model_dump(mode="json"), storage_dict, active_lang
    )
    return {
        **health_dict,
        "lang": active_lang,
        "storage_diagnosis": storage_dict,
        "simulate_no_nas_mode": state.simulate_no_nas_mode,
    }


@app.post("/api/health-checks/fix-all", dependencies=[Depends(require_commander_auth)])
def fix_all_safe_health_checks() -> Dict[str, Any]:
    """Automatically fix all warning/error items using verified safe playbooks."""
    order = [
        "sandbox_infra",
        "command_center_profile",
        "vault_pull_backup",
        "weak_credentials",
        "ot_guardrail",
        "storage_safe_zone",
        "persistence_baseline",
        "patrol_scheduler",
        "egress_posture",
        "control_plane_auth",
        "ot_modbus_firewall_deception",
    ]
    fixed_ids: List[str] = []
    for cid in order:
        current = _get_health_dashboard()
        match = next((it for it in current.items if it.check_id == cid), None)
        if match is None or match.status == "ok":
            continue
        _apply_single_health_fix(cid)
        fixed_ids.append(cid)

    final_storage = _get_storage_diagnosis()
    final_health = _get_health_dashboard(storage_diagnosis=final_storage)
    return {
        "fixed_ids": fixed_ids,
        "health_dashboard": final_health.model_dump(mode="json"),
        "storage_diagnosis": final_storage.model_dump(mode="json"),
        "message_ko": (
            f"안전 항목 일괄 자동 조치 완료 ({len(fixed_ids)}건 처리 · 운영 점수 {final_health.score}/100점)"
            if fixed_ids
            else f"모든 점검 항목이 이미 정상 상태입니다 ({final_health.score}/100점)."
        ),
    }


@app.post("/api/health-checks/{check_id}/fix", dependencies=[Depends(require_commander_auth)])
def fix_single_health_check(check_id: str) -> Dict[str, Any]:
    """Execute the dedicated 1-click control/fix action for a single health check item."""
    msg, detail = _apply_single_health_fix(check_id)
    storage_diag = _get_storage_diagnosis()
    health_dash = _get_health_dashboard(storage_diagnosis=storage_diag)
    return {
        "fixed_check_id": check_id,
        "message_ko": msg,
        "detail": detail,
        "health_dashboard": health_dash.model_dump(mode="json"),
        "storage_diagnosis": storage_diag.model_dump(mode="json"),
    }


@app.get("/api/storage/diagnose", dependencies=[Depends(require_commander_auth)])
def diagnose_storage(
    simulate_no_nas: Optional[bool] = None, lang: Optional[str] = None
) -> Dict[str, Any]:
    """Diagnose dedicated Pull vault vs NAS-less Local Safe-Zone & hardware purchase needs."""
    diag = _get_storage_diagnosis(simulate_no_nas=simulate_no_nas)
    active_lang = normalize_lang(
        lang, default=normalize_lang(os.environ.get("UI_LANG"), default="ko")
    )
    return localize_storage_diagnosis(diag.model_dump(mode="json"), active_lang)


@app.post("/api/storage/mode", dependencies=[Depends(require_commander_auth)])
def set_storage_simulation_mode(req: StorageModeRequest) -> Dict[str, Any]:
    """Toggle sandbox preview mode for NAS-less small-office environments."""
    state.simulate_no_nas_mode = bool(req.simulate_no_nas)
    storage_diag = _get_storage_diagnosis()
    health_dash = _get_health_dashboard(storage_diagnosis=storage_diag)
    return {
        "simulate_no_nas": state.simulate_no_nas_mode,
        "storage_diagnosis": storage_diag.model_dump(mode="json"),
        "health_dashboard": health_dash.model_dump(mode="json"),
        "message_ko": (
            "NAS 없는 소규모 사무실 환경 미리보기를 켰습니다. 대안 보안구역 구성과 물리 저장소 권장 진단을 확인하세요."
            if state.simulate_no_nas_mode
            else "전용 Pull 백업 벙커(NAS 분리) 기준 모드로 복귀했습니다."
        ),
    }


@app.post("/api/storage/provision-safe-zone", dependencies=[Depends(require_commander_auth)])
def provision_local_safe_zone_route() -> Dict[str, Any]:
    """Create a 0700-isolated, 0444/0555 read-only sealed Local Safe-Zone snapshot in spare disk space."""
    sz = export_sandbox_tier1_for_local_safe_zone(LOCAL_SAFE_ZONE_ROOT)
    storage_diag = _get_storage_diagnosis()
    health_dash = _get_health_dashboard(storage_diagnosis=storage_diag)
    return {
        "safe_zone": sz.model_dump(mode="json"),
        "storage_diagnosis": storage_diag.model_dump(mode="json"),
        "health_dashboard": health_dash.model_dump(mode="json"),
        "message_ko": sz.detail_ko,
    }


@app.post("/api/storage/verify-safe-zone", dependencies=[Depends(require_commander_auth)])
def verify_local_safe_zone_route() -> Dict[str, Any]:
    """Verify SHA-256 integrity of the latest sealed Local Safe-Zone snapshot."""
    ver = verify_local_safe_zone_integrity(LOCAL_SAFE_ZONE_ROOT)
    storage_diag = _get_storage_diagnosis()
    health_dash = _get_health_dashboard(storage_diagnosis=storage_diag)
    return {
        "verification": ver,
        "storage_diagnosis": storage_diag.model_dump(mode="json"),
        "health_dashboard": health_dash.model_dump(mode="json"),
        "message_ko": ver["message_ko"],
    }


if DASHBOARD_DIST.exists():
    app.mount("/", StaticFiles(directory=str(DASHBOARD_DIST), html=True), name="dashboard")
