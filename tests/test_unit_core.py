"""Fast, Docker-free unit tests for SME Immune System (GitHub Actions CI compatible).

Covers:
1. Python ASCII-only whitespace invariant (U+0020 only, no U+00A0) and compile check.
2. Hardcoded OT guardrail on AssetNode (Modbus 502) and PentestFinding.
3. Module 1 value_triage metadata-only scanner and knapsack backup allocation.
4. Module 3 false-positive-safe Canary behavior (Pause on low-entropy touch, Kill on delete/high-entropy,
   zero *.dwg glob collision, and legacy canary cleanup).
5. Module 4 translator static fallback when LLM is unreachable + rollback playbook button.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_AGENTS_DIR = REPO_ROOT / "core-agents"
ENDPOINT_DAEMON_DIR = REPO_ROOT / "endpoint-daemon"
for path_str in (str(REPO_ROOT), str(CORE_AGENTS_DIR), str(ENDPOINT_DAEMON_DIR)):
    if path_str not in sys.path:
        sys.path.insert(0, path_str)

from daemon import AnomalyDetectorHandler  # noqa: E402
from entropy import (  # noqa: E402
    CANARY_FILENAME,
    LEGACY_CANARY_FILENAME,
    READ_HONEYTOKEN_FILENAME,
    CoWShadowManager,
)
from guardhouse import GuardhouseManager  # noqa: E402
from llm_factory import LLMConfig, LLMFactory  # noqa: E402
from responder import AutomatedResponder  # noqa: E402
from shared.schemas import (  # noqa: E402
    AnomalyEvent,
    AnomalySignalType,
    AssetNode,
    AssetType,
    CheckMode,
    FolderTier,
    PentestFinding,
    PlaybookActionType,
    ResponseStage,
    SeverityLevel,
    TierLevel,
)
from translator import translate_anomaly_event, translate_pentest_finding  # noqa: E402
from value_triage import BusinessProfile, classify_folders, scan_folder_metadata  # noqa: E402


def test_python_files_use_ascii_spaces_only() -> None:
    """Ensure every .py file uses strictly standard ASCII space (U+0020) and compiles."""
    py_files = [
        p
        for p in sorted(REPO_ROOT.rglob("*.py"))
        if ".venv" not in p.parts and "node_modules" not in p.parts
    ]
    assert len(py_files) >= 14
    for py_file in py_files:
        text = py_file.read_text(encoding="utf-8")
        for idx, ch in enumerate(text):
            if ch.isspace() and ch not in (" ", "\n", "\r", "\t"):
                raise AssertionError(f"Non-ASCII whitespace U+{ord(ch):04X} in {py_file}:{idx}")
        compile(text, str(py_file), "exec")


def test_ot_guardrail_enforced_at_schema_level() -> None:
    """Modbus 502 and OT devices must be hardcoded to passive_only=True."""
    plc = AssetNode(ip_address="172.28.0.30", hostname="mock-ot-plc", open_ports=[502])
    assert plc.is_ot_device is True
    assert plc.passive_only is True
    assert plc.asset_type == AssetType.OT_PLC

    with pytest.raises(ValueError):
        PentestFinding(
            target_asset_ip="172.28.0.30",
            target_hostname="mock-ot-plc",
            target_asset_type=AssetType.OT_PLC,
            check_mode=CheckMode.NON_DESTRUCTIVE_TEMPLATE,
            template_id="forbidden-active-template",
            title="Should be blocked by OT guardrail",
            severity=SeverityLevel.INFO,
        )


def test_value_triage_metadata_only_and_knapsack_budget(tmp_path: Path) -> None:
    """Verify Module 1 classifies metadata-only folders and fits Tier 1 into tight disk budget."""
    cad_dir = tmp_path / "01_납품도면_최종"
    cad_dir.mkdir()
    for i in range(5):
        f = cad_dir / f"mold_{i}_최종.dwg"
        f.write_bytes(b"CAD_HEADER" * 100)
        old = time.time() - (370 * 86400)
        os.utime(f, (old, old))

    media_dir = tmp_path / "03_홍보영상_원본"
    media_dir.mkdir()
    (media_dir / "promo_4k.mp4").write_bytes(b"0" * (12 * 1024 * 1024))

    tmp_dir = tmp_path / "04_임시다운로드"
    tmp_dir.mkdir()
    (tmp_dir / "setup.tmp").write_bytes(b"temp" * 100)

    summaries = scan_folder_metadata(tmp_path)
    factory = LLMFactory(LLMConfig(provider="ollama", mock_mode=True))
    result, source = classify_folders(
        summaries=summaries,
        profile=BusinessProfile(industry="정밀금형 제조업", core_assets="납품 CAD 도면(.dwg)"),
        max_disk_bytes=5 * 1024 * 1024,  # 5 MB budget excludes 12 MB video
        llm_factory=factory,
    )
    assert source == "mock"
    assert factory.stats.total_calls == 1
    by_path = {t.folder_path: t for t in result.tiers}
    assert by_path["/01_납품도면_최종"].tier == TierLevel.TIER_1_CRITICAL
    assert by_path["/01_납품도면_최종"].backup_included is True
    assert by_path["/03_홍보영상_원본"].backup_included is False
    assert by_path["/04_임시다운로드"].tier == TierLevel.TIER_4_EXCLUDE


def test_safer_canary_pause_vs_kill_and_no_dwg_collision(tmp_path: Path) -> None:
    """Canary uses .sme_decoy (no *.dwg collision), Pauses on gentle touch, Kills on delete/entropy."""
    watch_root = tmp_path / "share"
    cad_dir = watch_root / "01_납품도면_최종"
    cad_dir.mkdir(parents=True)
    real_dwg = cad_dir / "납품도면_001_최종.dwg"
    real_dwg.write_bytes(b"AC1032_CAD_LOW_ENTROPY_DATA\n" * 64)

    # Plant legacy canary to verify automatic cleanup
    legacy_canary = cad_dir / LEGACY_CANARY_FILENAME
    legacy_canary.write_bytes(b"legacy")

    shadow_root = tmp_path / "shadow"
    cow = CoWShadowManager(watch_root=watch_root, shadow_root=shadow_root)
    indexed = cow.build_baseline_and_plant_canaries(tier1_folders={"/01_납품도면_최종"})
    assert indexed == 1
    assert not legacy_canary.exists()

    canary_path = cad_dir / CANARY_FILENAME
    assert canary_path.exists()
    assert [p.name for p in cad_dir.glob("*.dwg")] == ["납품도면_001_최종.dwg"]

    # Case 1: Gentle low-entropy write/touch -> Stage 1 Pause ONLY (never instant Kill)
    handler_pause = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=AutomatedResponder(dry_run=True, cow_manager=cow),
        tier_map={},
        events_log_path=tmp_path / "events_pause.jsonl",
        host_name="test-pc",
    )
    canary_path.write_bytes(b"gentle accidental text touch without encryption")
    handler_pause._evaluate_path(canary_path)
    assert len(handler_pause.emitted_events) == 1
    assert handler_pause.emitted_events[0].stage == ResponseStage.STAGE_1_PAUSE
    assert handler_pause.emitted_events[0].canary_triggered is True

    # Case 2: High-entropy overwrite -> immediate Stage 2 Kill
    handler_kill = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=AutomatedResponder(dry_run=True, cow_manager=cow),
        tier_map={},
        events_log_path=tmp_path / "events_kill.jsonl",
        host_name="test-pc",
    )
    canary_path.write_bytes(os.urandom(32768))
    handler_kill._evaluate_path(canary_path)
    assert len(handler_kill.emitted_events) == 1
    assert handler_kill.emitted_events[0].stage in (
        ResponseStage.STAGE_2_KILL,
        ResponseStage.STAGE_3_RECOVER,
    )
    assert "SIGKILL" in handler_kill.emitted_events[0].action_taken

    # Case 3: Canary deletion -> immediate Stage 2 Kill / Stage 3 Recover
    handler_del = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=AutomatedResponder(dry_run=True, cow_manager=cow),
        tier_map={},
        events_log_path=tmp_path / "events_del.jsonl",
        host_name="test-pc",
    )
    canary_path.unlink()
    handler_del._evaluate_path(canary_path, deleted=True)
    assert len(handler_del.emitted_events) == 1
    assert handler_del.emitted_events[0].stage in (
        ResponseStage.STAGE_2_KILL,
        ResponseStage.STAGE_3_RECOVER,
    )
    assert "SIGKILL" in handler_del.emitted_events[0].action_taken


def test_translator_static_fallback_and_rollback_button() -> None:
    """Verify Module 4 static Korean fallback works offline and includes 1-click rollback button."""
    offline_factory = LLMFactory(
        LLMConfig(
            provider="ollama",
            mock_mode=False,
            ollama_base_url="http://127.0.0.1:19999",
            timeout_seconds=0.5,
        )
    )
    evt = AnomalyEvent(
        host="victim-pc",
        target_path="/mnt/nas_share/01_납품도면_최종/test.dwg",
        folder_tier=TierLevel.TIER_1_CRITICAL,
        signals=[AnomalySignalType.COLD_FILE_TAMPER, AnomalySignalType.VELOCITY_ENTROPY_SPIKE],
        process_pid=9999,
        process_name="suspicious_proc",
        shannon_entropy=7.96,
        modified_file_count=2,
        window_seconds=0.8,
        cold_file_age_days=370,
        risk_score=95,
        stage=ResponseStage.STAGE_1_PAUSE,
        action_taken="SIGSTOP applied",
        dry_run=True,
    )
    anom_report, source = translate_anomaly_event(evt, llm_factory=offline_factory)
    assert source == "static_fallback"
    assert anom_report.generated_by == "static_fallback"
    assert len(anom_report.recommended_playbooks) >= 2

    remediated_finding = PentestFinding(
        target_asset_ip="172.28.0.10",
        target_hostname="victim-nas",
        target_asset_type=AssetType.NAS,
        check_mode=CheckMode.NON_DESTRUCTIVE_TEMPLATE,
        template_id="tpl-smb-weak-creds",
        title="NAS 파일서버 약한 관리자 비밀번호(admin/1234) 노출",
        severity=SeverityLevel.INFO,
        reaches_tier1=True,
        tier1_paths_exposed=["/01_납품도면_최종"],
        remediation_script_id="blue-rotate-nas-admin-password",
        remediation_applied=True,
        verified_fixed=True,
        rollback_available=True,
    )
    pentest_report, p_source = translate_pentest_finding(
        remediated_finding, llm_factory=offline_factory
    )
    assert p_source == "static_fallback"
    actions = [b.action for b in pentest_report.recommended_playbooks]
    assert PlaybookActionType.ROLLBACK_REMEDIATION in actions


def test_adaptive_command_center_webtoon_studio_zero_input(tmp_path: Path) -> None:
    """Zero user input on a Webtoon/Design studio auto-infers industry, Tier 1, and OT-safe scenarios."""
    from command_center import run_adaptive_bootstrap

    manuscript_dir = tmp_path / "01_연재원고_최종"
    manuscript_dir.mkdir()
    for i in range(4):
        f = manuscript_dir / f"episode_{i + 1:02d}_최종.clip"
        f.write_bytes(b"CLIP_STUDIO_LAYER" * 64)
        old = time.time() - (200 * 86400)
        os.utime(f, (old, old))
    psd_file = manuscript_dir / "cover_원본.psd"
    psd_file.write_bytes(b"8BPS_PSD_DATA" * 64)
    os.utime(psd_file, (time.time() - (200 * 86400),) * 2)

    acct_dir = tmp_path / "02_정산_원고료"
    acct_dir.mkdir()
    (acct_dir / "작가정산_최종.xlsx").write_bytes(b"XLSX_SHEET" * 32)

    tmp_dir = tmp_path / "03_임시다운로드"
    tmp_dir.mkdir()
    (tmp_dir / "brush_pack.tmp").write_bytes(b"tmp" * 50)

    summaries = scan_folder_metadata(tmp_path)
    assets = [
        AssetNode(
            ip_address="172.28.0.10",
            hostname="studio-nas",
            open_ports=[445],
            asset_type=AssetType.NAS,
        ),
        AssetNode(
            ip_address="172.28.0.30",
            hostname="mock-ot-plc",
            open_ports=[502],
            asset_type=AssetType.OT_PLC,
        ),
    ]
    factory = LLMFactory(LLMConfig(provider="ollama", mock_mode=True))
    res = run_adaptive_bootstrap(
        summaries=summaries,
        assets=assets,
        max_disk_bytes=10 * 1024 * 1024,
        user_override=None,
        llm_factory=factory,
        run_red_blue=False,
    )

    assert res.profile.source == "auto_profiled"
    assert "스튜디오" in res.profile.inferred_industry or "디자인" in res.profile.inferred_industry
    assert ".clip" in res.profile.detected_critical_extensions
    assert ".psd" in res.profile.detected_critical_extensions
    assert len(res.profile.ot_assets_detected) == 1
    ot_scenarios = [s for s in res.profile.tailored_scenarios if s.target_hostname == "mock-ot-plc"]
    assert len(ot_scenarios) == 1
    assert ot_scenarios[0].check_mode == CheckMode.PASSIVE_CHECK

    by_path = {t.folder_path: t for t in res.tiers}
    assert by_path["/01_연재원고_최종"].tier == TierLevel.TIER_1_CRITICAL
    assert by_path["/01_연재원고_최종"].backup_included is True
    assert by_path["/03_임시다운로드"].tier == TierLevel.TIER_4_EXCLUDE


def test_adaptive_command_center_custom_dental_lab_free_text(tmp_path: Path) -> None:
    """Arbitrary free-text override ('치과 기공소' / '.stl') promotes custom files to Tier 1 offline."""
    from command_center import run_adaptive_bootstrap

    scan_dir = tmp_path / "01_구강스캔_데이터"
    scan_dir.mkdir()
    for i in range(3):
        (scan_dir / f"patient_crown_{i}.stl").write_bytes(b"solid crown_mesh\n" * 64)

    junk_dir = tmp_path / "02_임시파일"
    junk_dir.mkdir()
    (junk_dir / "installer.tmp").write_bytes(b"tmp" * 32)

    summaries = scan_folder_metadata(tmp_path)
    assets = [
        AssetNode(
            ip_address="172.28.0.10",
            hostname="lab-nas",
            open_ports=[445],
            asset_type=AssetType.NAS,
        )
    ]
    factory = LLMFactory(LLMConfig(provider="ollama", mock_mode=True))
    override = BusinessProfile(
        industry="치과 기공소",
        core_assets="구강스캔(.stl), 보철물 설계",
    )
    res = run_adaptive_bootstrap(
        summaries=summaries,
        assets=assets,
        max_disk_bytes=10 * 1024 * 1024,
        user_override=override,
        llm_factory=factory,
        run_red_blue=False,
    )

    assert res.profile.source == "user_overridden"
    assert res.profile.inferred_industry == "치과 기공소"
    assert ".stl" in res.profile.detected_critical_extensions
    by_path = {t.folder_path: t for t in res.tiers}
    assert by_path["/01_구강스캔_데이터"].tier == TierLevel.TIER_1_CRITICAL
    assert by_path["/01_구강스캔_데이터"].backup_included is True
    assert by_path["/02_임시파일"].tier == TierLevel.TIER_4_EXCLUDE


def test_read_honeytoken_and_mass_read_exfiltration_detection(tmp_path: Path) -> None:
    """Verify Read-Honeytoken trap and Mass-Read Exfiltration trigger Stage 1 Pause + Challenge."""
    watch_root = tmp_path / "nas_share"
    tier1_dir = watch_root / "01_납품도면_최종"
    tier1_dir.mkdir(parents=True)
    old_mtime = time.time() - (300 * 86400)
    for idx in range(1, 7):
        dwg = tier1_dir / f"drawing_{idx:02d}.dwg"
        dwg.write_bytes(b"AC1027_DWG_HEADER" * 16)
        os.utime(dwg, (old_mtime, old_mtime))

    shadow_root = tmp_path / "shadow"
    cow = CoWShadowManager(watch_root=watch_root, shadow_root=shadow_root)
    indexed = cow.build_baseline_and_plant_canaries(tier1_folders={"/01_납품도면_최종"})
    assert indexed == 6
    honeytoken_path = tier1_dir / READ_HONEYTOKEN_FILENAME
    assert honeytoken_path.exists()

    tier1_policy = FolderTier(
        folder_path="/01_납품도면_최종",
        tier=TierLevel.TIER_1_CRITICAL,
        business_criticality_score=95,
        irreplaceability_score=95,
        lifecycle_signal_score=90,
        value_density_score=85,
        reference_centrality_score=90,
        composite_score=92.0,
        total_size_bytes=4096,
        file_count=6,
        oldest_mtime_days=300,
        backup_included=True,
        rationale_ko="테스트용 핵심 납품도면 폴더",
    )

    # Case 1: Silent AI Spy opens the Read-Honeytoken credential decoy -> Pause + Challenge
    handler_honey = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=AutomatedResponder(dry_run=True, cow_manager=cow),
        tier_map={"/01_납품도면_최종": tier1_policy},
        events_log_path=tmp_path / "events_honey.jsonl",
        host_name="test-pc",
    )
    handler_honey._evaluate_read_open(honeytoken_path)
    assert len(handler_honey.emitted_events) == 1
    ev_h = handler_honey.emitted_events[0]
    assert AnomalySignalType.READ_HONEYTOKEN_TRIGGERED in ev_h.signals
    assert ev_h.stage == ResponseStage.STAGE_1_PAUSE
    assert ev_h.challenge_required is True

    offline_factory = LLMFactory(
        LLMConfig(
            provider="ollama",
            mock_mode=False,
            ollama_base_url="http://127.0.0.1:19999",
            timeout_seconds=0.5,
        )
    )
    rpt, source = translate_anomaly_event(ev_h, llm_factory=offline_factory)
    assert source == "static_fallback"
    assert PlaybookActionType.VERIFY_CHALLENGE_AND_RESUME in [
        btn.action for btn in rpt.recommended_playbooks
    ]

    # Case 2: Rapid Mass-Read of 5 Tier 1 drawings -> Silent Exfiltration Checkpoint
    handler_mass = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=AutomatedResponder(dry_run=True, cow_manager=cow),
        tier_map={"/01_납품도면_최종": tier1_policy},
        events_log_path=tmp_path / "events_mass.jsonl",
        host_name="test-pc",
    )
    for idx in range(1, 5):
        handler_mass._evaluate_read_open(tier1_dir / f"drawing_{idx:02d}.dwg")
    assert len(handler_mass.emitted_events) == 0

    handler_mass._evaluate_read_open(tier1_dir / "drawing_05.dwg")
    assert len(handler_mass.emitted_events) == 1
    ev_m = handler_mass.emitted_events[0]
    assert AnomalySignalType.MASS_READ_EXFILTRATION in ev_m.signals
    assert ev_m.stage == ResponseStage.STAGE_1_PAUSE
    assert ev_m.challenge_required is True
    assert ev_m.modified_file_count >= 5


def test_guardhouse_challenge_response_pass_and_lockout() -> None:
    """Verify salted SHA-256 Challenge-Response passes legitimate staff and locks out after 3 failures."""
    gh = GuardhouseManager(initial_index=0)
    pub_brief = gh.get_public_brief()
    assert pub_brief["challenge_word"] == "화랑"
    assert "response_word" not in pub_brief
    secret_brief = gh.get_commander_secret_brief()
    assert secret_brief["response_word"] == "백두산"

    gh.rotate_challenge(custom_challenge="충무", custom_response="한라산")
    assert gh.get_public_brief()["challenge_word"] == "충무"
    assert "response_word" not in gh.get_public_brief()
    assert gh.get_commander_secret_brief()["response_word"] == "한라산"

    # Employee knows today's response word -> passes immediately
    ch_pass = gh.issue_challenge(
        event_id="evt-emp-1",
        host="victim-pc",
        target_path="/mnt/nas_share/01_납품도면_최종",
        reason_ko="정상 직원 야근 대량 도면 열람 확인",
    )
    updated, passed, locked_out = gh.verify_answer(ch_pass.challenge_id, " 한라산 ")
    assert passed is True
    assert locked_out is False
    assert updated.status == "passed"

    # External AI spy fails 3 guesses -> permanent lockout
    ch_spy = gh.issue_challenge(
        event_id="evt-spy-2",
        host="victim-pc",
        target_path="/mnt/nas_share/01_납품도면_최종/00_ERP_ADMIN_PASSWORDS_DO_NOT_OPEN.txt",
        reason_ko="가짜 기밀 미끼 파일 열람",
    )
    for wrong_idx, guess in enumerate(["남산", "금강산"], start=1):
        u, ok, newly_locked = gh.verify_answer(ch_spy.challenge_id, guess)
        assert ok is False
        assert newly_locked is False
        assert u.status == "pending"
        assert u.attempts == wrong_idx

    u3, ok3, newly_locked3 = gh.verify_answer(ch_spy.challenge_id, "지리산")
    assert ok3 is False
    assert newly_locked3 is True
    assert u3.status == "locked_out"
    assert u3.attempts == 3

    # Even submitting the right answer after lockout remains blocked
    u4, ok4, newly_locked4 = gh.verify_answer(ch_spy.challenge_id, "한라산")
    assert ok4 is False
    assert newly_locked4 is False
    assert u4.status == "locked_out"


def test_honey_credential_log_parser_and_watermark_tripwire() -> None:
    """Verify 0%-FP Honey-Credential Samba log detection and Canary Watermark tripwire."""
    from counter_ai import (
        CanaryWatermarkRegistry,
        HONEY_SMB_USER,
        build_honey_credential_event,
        parse_samba_honey_auth_logs,
    )

    sample_log = (
        "Auth: [SMB2,(null)] user [WORKGROUP]\\[admin] status [NT_STATUS_OK]\n"
        f"Auth: [SMB2,(null)] user [WORKGROUP]\\[{HONEY_SMB_USER}] status [NT_STATUS_NO_SUCH_USER] "
        "remote host [ipv4:172.28.0.20:49210]\n"
    )
    hits = parse_samba_honey_auth_logs(sample_log)
    assert len(hits) == 1
    assert hits[0]["client_ip"] == "172.28.0.20"

    hc_ev = build_honey_credential_event(hits[0])
    assert AnomalySignalType.HONEY_CREDENTIAL_USED in hc_ev.signals
    assert hc_ev.stage == ResponseStage.STAGE_2_KILL
    assert hc_ev.challenge_required is False

    offline_factory = LLMFactory(LLMConfig(provider="ollama", mock_mode=True))
    hc_rpt, _ = translate_anomaly_event(hc_ev, llm_factory=offline_factory)
    hc_actions = [b.action for b in hc_rpt.recommended_playbooks]
    assert PlaybookActionType.RESUME_PROCESS not in hc_actions
    assert PlaybookActionType.VERIFY_CHALLENGE_AND_RESUME not in hc_actions

    registry = CanaryWatermarkRegistry()
    wm_ev = registry.trigger_tripwire("SME-WM-TIER1-DRAWING-001", external_ip="198.51.100.99")
    assert AnomalySignalType.CANARY_WATERMARK_OPENED in wm_ev.signals
    assert wm_ev.source_ip == "198.51.100.99"
    assert wm_ev.stage == ResponseStage.STAGE_2_KILL


def test_ai_tarpit_maze_burns_tokens_and_emits_alert() -> None:
    """Verify Stealth Tarpit feeds realistic DMS decoys (0 giveaways), burns tokens, and emits Stage 2 alert."""
    import json
    from counter_ai import AITarpitMaze

    maze = AITarpitMaze(stall_seconds=0.0, alert_depth_threshold=3)
    _, sum1, ev1 = maze.probe("172.28.0.20", "Q4_ledger", apply_stall=False)
    _, sum2, ev2 = maze.probe("172.28.0.20", "Q4_ledger/shard_2", apply_stall=False)
    payload3, sum3, ev3 = maze.probe(
        "172.28.0.20", "Q4_ledger/shard_2/shard_3", apply_stall=False
    )

    assert ev1 is None and sum1.alert_emitted is False
    assert ev2 is None and sum2.alert_emitted is False
    assert ev3 is not None
    assert AnomalySignalType.TARPIT_INTRUSION_TRAPPED in ev3.signals
    assert ev3.stage == ResponseStage.STAGE_2_KILL
    assert sum3.requests_trapped == 3
    assert sum3.estimated_tokens_burned >= 360
    assert "tarpit" not in json.dumps(payload3).lower()
    assert "auxiliary_notice" not in payload3
    assert payload3["archive_sync"]["service_user"] == "erp_superadmin"


def test_low_and_slow_intent_trajectory_cumulative_detection() -> None:
    """Verify slow multi-step recon stays below single-window rules yet triggers Intent Tracker."""
    from counter_ai import IntentTrajectoryTracker

    tracker = IntentTrajectoryTracker(pause_threshold=70, kill_threshold=95, window_seconds=86400.0)
    t0 = 1700000000.0

    prof1, ev1 = tracker.record_step(
        actor_key="pc-07",
        host="victim-pc",
        signal=AnomalySignalType.PROCESS_FOLDER_MISMATCH,
        detail="slow step 1",
        now_ts=t0,
    )
    assert prof1.cumulative_score == 35
    assert ev1 is None

    prof2, ev2 = tracker.record_step(
        actor_key="pc-07",
        host="victim-pc",
        signal=AnomalySignalType.TIER1_SCRIPT_READ,
        detail="slow step 2 (+30m)",
        now_ts=t0 + 1800,
    )
    assert prof2.cumulative_score == 75
    assert ev2 is not None
    assert AnomalySignalType.INTENT_TRAJECTORY_EXCEEDED in ev2.signals
    assert ev2.stage == ResponseStage.STAGE_1_PAUSE
    assert ev2.challenge_required is True

    prof3, ev3 = tracker.record_step(
        actor_key="pc-07",
        host="victim-pc",
        signal=AnomalySignalType.EGRESS_BEACON_ANOMALY,
        detail="slow step 3 (+60m)",
        now_ts=t0 + 3600,
    )
    assert prof3.cumulative_score == 120
    assert ev3 is not None
    assert ev3.stage == ResponseStage.STAGE_2_KILL
    assert ev3.challenge_required is False


def test_single_file_tier1_script_read_detection(tmp_path: Path) -> None:
    """Verify reading even 1 Tier 1 file via python3 script triggers TIER1_SCRIPT_READ."""
    import subprocess
    import psutil

    watch_root = tmp_path / "nas_share"
    tier1_dir = watch_root / "01_납품도면_최종"
    tier1_dir.mkdir(parents=True)
    dwg = tier1_dir / "drawing_single_secret.dwg"
    dwg.write_bytes(b"AC1027_CONFIDENTIAL_CAD" * 16)

    shadow_root = tmp_path / "shadow"
    cow = CoWShadowManager(watch_root=watch_root, shadow_root=shadow_root)
    cow.build_baseline_and_plant_canaries(tier1_folders={"/01_납품도면_최종"})

    tier1_policy = FolderTier(
        folder_path="/01_납품도면_최종",
        tier=TierLevel.TIER_1_CRITICAL,
        business_criticality_score=95,
        irreplaceability_score=95,
        lifecycle_signal_score=90,
        value_density_score=85,
        reference_centrality_score=90,
        composite_score=92.0,
        total_size_bytes=4096,
        file_count=1,
        oldest_mtime_days=10,
        backup_included=True,
        rationale_ko="테스트용 핵심 폴더",
    )
    handler = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=AutomatedResponder(dry_run=True, cow_manager=cow),
        tier_map={"/01_납품도면_최종": tier1_policy},
        events_log_path=tmp_path / "events_stealth.jsonl",
        host_name="test-pc",
    )

    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            f"import time; f = open({str(dwg)!r}, 'rb'); _ = f.read(16); time.sleep(4.0)",
        ]
    )
    try:
        ps_child = psutil.Process(child.pid)
        for _ in range(25):
            if any(of.path == str(dwg.resolve()) for of in ps_child.open_files()):
                break
            time.sleep(0.05)
        handler._evaluate_read_open(dwg)
    finally:
        child.terminate()
        child.wait(timeout=3.0)

    assert len(handler.emitted_events) == 1
    ev = handler.emitted_events[0]
    assert AnomalySignalType.TIER1_SCRIPT_READ in ev.signals
    assert ev.stage == ResponseStage.STAGE_1_PAUSE
    assert ev.challenge_required is True
    assert ev.modified_file_count == 1


def test_persistence_sweep_baseline_diff_detects_new_implant(tmp_path: Path) -> None:
    """Verify baseline diff detects new persistence implants with clean initial baseline."""
    from counter_ai import PersistenceSweepManager, scan_persistence_anchors_local

    cron_dir = tmp_path / "cron"
    profile_dir = tmp_path / "profile.d"
    ssh_file = tmp_path / "authorized_keys"
    passwd_file = tmp_path / "passwd"
    cron_dir.mkdir()
    profile_dir.mkdir()
    (profile_dir / "00-base.sh").write_text("export PATH=/usr/bin\n", encoding="utf-8")
    ssh_file.write_text("", encoding="utf-8")
    passwd_file.write_text("root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8")

    dir_map = {"cron": cron_dir, "profile_d": profile_dir, "ssh_key": ssh_file}
    mgr = PersistenceSweepManager()

    base_anchors = scan_persistence_anchors_local(dir_map, passwd_file=passwd_file)
    rep_clean, ev_clean = mgr.sweep("victim-pc", base_anchors)
    assert rep_clean.clean is True
    assert ev_clean is None

    (profile_dir / "99-evil-implant.sh").write_text("# implant\n", encoding="utf-8")
    curr_anchors = scan_persistence_anchors_local(dir_map, passwd_file=passwd_file)
    rep_drift, ev_drift = mgr.sweep("victim-pc", curr_anchors)

    assert rep_drift.clean is False
    assert len(rep_drift.added_anchors) == 1
    assert ev_drift is not None
    assert AnomalySignalType.PERSISTENCE_ANCHOR_DRIFT in ev_drift.signals
    assert ev_drift.stage == ResponseStage.STAGE_1_PAUSE


def test_egress_allowlist_and_periodic_c2_beacon_detection() -> None:
    """Verify allowed internal traffic passes while periodic unapproved beacons fail closed."""
    from counter_ai import analyze_egress_observations, compute_beacon_cv

    cv = compute_beacon_cv([100.0, 105.0, 110.0, 115.0, 120.0])
    assert cv is not None and cv <= 0.05

    conns = [
        {
            "process_pid": 1001,
            "process_name": "smbd",
            "remote_ip": "172.28.0.10",
            "remote_port": 445,
            "timestamps": [100.0, 102.0],
            "bytes_sent": 4096,
        },
        {
            "process_pid": 2002,
            "process_name": "python3",
            "remote_ip": "198.51.100.42",
            "remote_port": 4444,
            "timestamps": [100.0, 105.0, 110.0, 115.0, 120.0],
            "bytes_sent": 256,
        },
    ]
    obs, evs = analyze_egress_observations("victim-pc", conns)
    assert obs[0].verdict == "allowed"
    assert obs[0].allowed is True
    assert obs[1].verdict == "c2_beacon_suspected"
    assert obs[1].allowed is False
    assert len(evs) == 1
    assert AnomalySignalType.EGRESS_BEACON_ANOMALY in evs[0].signals
    assert evs[0].stage == ResponseStage.STAGE_2_KILL


def test_autonomous_patrol_scheduler_nightly_egress_and_midnight_rotation() -> None:
    """Verify scheduler runs persistence (24h), egress (5m), and midnight Guardhouse rollover."""
    from datetime import datetime, timedelta
    from counter_ai import AutonomousPatrolScheduler

    gh = GuardhouseManager(initial_index=0)
    d0 = gh.get_commander_brief()["date_key"]
    d1 = (datetime.strptime(d0, "%Y-%m-%d").date() + timedelta(days=1)).strftime("%Y-%m-%d")

    pers_calls = 0
    egress_calls = 0

    def _mock_pers() -> dict:
        nonlocal pers_calls
        pers_calls += 1
        return {"clean": True, "summary_ko": "기준선 정상"}

    def _mock_egress() -> dict:
        nonlocal egress_calls
        egress_calls += 1
        return {"events_count": 0, "message_ko": "정상"}

    sched = AutonomousPatrolScheduler(
        persistence_fn=_mock_pers,
        egress_fn=_mock_egress,
        guardhouse_rollover_fn=gh.ensure_daily_rotation,
        persistence_interval_seconds=86400,
        egress_interval_seconds=300,
        tick_seconds=30.0,
    )

    t0 = 1700000000.0
    r0 = sched.run_due_patrols(now_ts=t0, today_key=d0)
    assert r0["executed_persistence"] is True
    assert r0["executed_egress"] is True
    assert r0["rotated_guardhouse"] is False
    assert pers_calls == 1 and egress_calls == 1

    # +60s: neither interval elapsed, same date
    r1 = sched.run_due_patrols(now_ts=t0 + 60, today_key=d0)
    assert r1["executed_persistence"] is False
    assert r1["executed_egress"] is False
    assert r1["rotated_guardhouse"] is False

    # +305s: egress interval (300s) elapsed, persistence (86400s) not yet elapsed
    r2 = sched.run_due_patrols(now_ts=t0 + 305, today_key=d0)
    assert r2["executed_persistence"] is False
    assert r2["executed_egress"] is True
    assert r2["rotated_guardhouse"] is False
    assert egress_calls == 2 and pers_calls == 1

    # +86405s and next date: persistence, egress, AND daily Guardhouse rotation fire cleanly
    r3 = sched.run_due_patrols(now_ts=t0 + 86405, today_key=d1)
    assert r3["executed_persistence"] is True
    assert r3["executed_egress"] is True
    assert r3["rotated_guardhouse"] is True
    assert pers_calls == 2 and egress_calls == 3
    assert gh.get_commander_brief()["challenge_word"] == "충무"
    assert sched.get_status()["guardhouse_auto_rotations"] == 1


def test_local_safe_zone_provisioning_sealing_and_tamper_detection(tmp_path: Path) -> None:
    """Verify 0700 + 0444/0555 read-only Safe-Zone provisioning blocks writes and detects SHA-256 tampering."""
    from storage_advisor import (
        provision_local_safe_zone,
        verify_local_safe_zone_integrity,
    )
    from storage_advisor.advisor import _unlock_tree_best_effort

    src_dir = tmp_path / "tier1_drawings"
    src_dir.mkdir(parents=True)
    (src_dir / "drawing_a.dwg").write_bytes(b"AC1027_BLUEPRINT_DATA")
    (src_dir / "ledger_b.xlsx").write_bytes(b"PK_ACCOUNTING_SNAPSHOT")

    safe_zone_root = tmp_path / "local_safe_zone"
    try:
        status = provision_local_safe_zone([src_dir], safe_zone_root, dry_run=False)
        assert status.active is True
        assert status.sealed_read_only is True
        assert status.integrity_verified is True
        assert status.snapshot_count == 1
        assert status.protected_file_count == 2
        assert status.latest_snapshot_id is not None

        ver_ok = verify_local_safe_zone_integrity(safe_zone_root)
        assert ver_ok["verified"] is True
        assert ver_ok["checked_files"] == 2
        assert ver_ok["mismatches"] == []

        snap_subdir = (
            safe_zone_root / "snapshots" / status.latest_snapshot_id / "tier1_drawings"
        )
        sealed_file = snap_subdir / "drawing_a.dwg"
        assert (sealed_file.stat().st_mode & 0o222) == 0
        if os.geteuid() != 0:
            with pytest.raises(PermissionError):
                sealed_file.write_bytes(b"RANSOMWARE_OVERWRITE")

        # Simulate privileged/offline tampering and confirm SHA-256 verification catches it
        snap_subdir.chmod(0o755)
        sealed_file.chmod(0o644)
        sealed_file.write_bytes(b"CORRUPTED_BY_TAMPER")
        ver_bad = verify_local_safe_zone_integrity(safe_zone_root)
        assert ver_bad["verified"] is False
        assert any("변조 탐지" in msg for msg in ver_bad["mismatches"])
    finally:
        _unlock_tree_best_effort(safe_zone_root)


def test_storage_advisor_diagnoses_nasless_and_triggers_purchase_alert(tmp_path: Path) -> None:
    """Verify storage advisor warns when NAS is missing, flips cleanly after Safe-Zone, and praises Pull bunker."""
    from storage_advisor import (
        diagnose_storage_environment,
        provision_local_safe_zone,
    )
    from storage_advisor.advisor import _unlock_tree_best_effort

    src_dir = tmp_path / "tier1_erp"
    src_dir.mkdir(parents=True)
    (src_dir / "erp_backup.bak").write_bytes(b"ERP_DATA" * 100)
    safe_zone_root = tmp_path / "safe_zone"

    try:
        # 1) NAS-less environment before creating Local Safe-Zone -> hardware_recommended + purchase alert
        diag_before = diagnose_storage_environment(
            has_dedicated_pull_vault=True,
            vault_inbound_drop=True,
            source_path=src_dir,
            safe_zone_root=safe_zone_root,
            tier1_bytes=1024 * 1024,
            workstation_count=4,
            simulate_no_nas=True,
            min_headroom_bytes=1024 * 1024,
        )
        assert diag_before.mode == "hardware_recommended"
        assert diag_before.purchase_alert_required is True
        assert len(diag_before.recommendations) == 3

        # 2) Provision Local Safe-Zone -> mode becomes local_safe_zone_active with improved score
        provision_local_safe_zone([src_dir], safe_zone_root, dry_run=False)
        diag_sz = diagnose_storage_environment(
            has_dedicated_pull_vault=False,
            vault_inbound_drop=False,
            source_path=src_dir,
            safe_zone_root=safe_zone_root,
            tier1_bytes=1024 * 1024,
            workstation_count=4,
            simulate_no_nas=True,
            min_headroom_bytes=1024 * 1024,
        )
        assert diag_sz.mode == "local_safe_zone_active"
        assert diag_sz.security_score >= 75
        assert diag_sz.safe_zone.active is True
        assert diag_sz.purchase_alert_required is True

        # 3) Dedicated Pull bunker active -> pull_bunker_optimal with zero purchase alert
        diag_opt = diagnose_storage_environment(
            has_dedicated_pull_vault=True,
            vault_inbound_drop=True,
            source_path=src_dir,
            safe_zone_root=safe_zone_root,
            tier1_bytes=1024 * 1024,
            workstation_count=4,
            simulate_no_nas=False,
            min_headroom_bytes=1024 * 1024,
        )
        assert diag_opt.mode == "pull_bunker_optimal"
        assert diag_opt.purchase_alert_required is False
        assert diag_opt.security_score == 96
    finally:
        _unlock_tree_best_effort(safe_zone_root)


def test_health_dashboard_evaluates_all_10_checks_and_scores(tmp_path: Path) -> None:
    """Verify build_health_dashboard returns all 12 items, friendly descriptions, and 100/100 healthy score."""
    from health_center import build_health_dashboard
    from shared.schemas import CompanyAdaptiveProfile, PersistenceDriftReport
    from storage_advisor import diagnose_storage_environment

    safe_zone_root = tmp_path / "empty_safe_zone"
    nasless_diag = diagnose_storage_environment(
        has_dedicated_pull_vault=False,
        vault_inbound_drop=False,
        source_path=tmp_path,
        safe_zone_root=safe_zone_root,
        tier1_bytes=1024,
        workstation_count=2,
        simulate_no_nas=True,
        min_headroom_bytes=1024,
    )
    degraded = build_health_dashboard(
        sandbox_containers=[],
        bootstrap_completed=False,
        adaptive_profile=None,
        tiers=[],
        assets=[],
        vault_snapshot_count=0,
        findings=[],
        active_challenges=[],
        patrol_status={"enabled": False, "running": False},
        persistence_report=None,
        egress_observations=[],
        storage_diagnosis=nasless_diag,
        modbus_firewall_status={"proxy_online": False, "blocked_count": 0},
    )
    assert len(degraded.items) == 12
    assert degraded.score < 100
    assert degraded.overall_status == "critical"
    assert degraded.error_count >= 1
    assert all(item.why_important_ko and item.fix_button_label_ko for item in degraded.items)

    optimal_diag = diagnose_storage_environment(
        has_dedicated_pull_vault=True,
        vault_inbound_drop=True,
        source_path=tmp_path,
        safe_zone_root=safe_zone_root,
        tier1_bytes=1024,
        workstation_count=2,
        simulate_no_nas=False,
        min_headroom_bytes=1024,
    )
    healthy = build_health_dashboard(
        sandbox_containers=[
            {"name": f"c{i}", "status": "Up 5m (healthy)", "role": "node"} for i in range(4)
        ],
        bootstrap_completed=True,
        adaptive_profile=CompanyAdaptiveProfile(
            inferred_industry="정밀 부품 제조",
            inferred_core_assets="CAD 도면 및 ERP 회계 백업",
            summary_ko="자동 프로파일 완료",
        ),
        tiers=[
            FolderTier(
                folder_path="/01_납품도면_최종",
                tier=TierLevel.TIER_1_CRITICAL,
                business_criticality_score=95,
                irreplaceability_score=95,
                lifecycle_signal_score=90,
                value_density_score=85,
                reference_centrality_score=90,
                composite_score=92.0,
                file_count=5,
                total_size_bytes=2048,
                backup_included=True,
                rationale_ko="최우선 보호 폴더",
            )
        ],
        assets=[
            AssetNode(
                ip_address="172.28.0.20",
                hostname="mock-ot-plc",
                asset_type=AssetType.OT_PLC,
                open_ports=[502],
                is_ot_device=True,
                passive_only=True,
            )
        ],
        vault_snapshot_count=2,
        findings=[
            PentestFinding(
                target_asset_ip="172.28.0.10",
                target_hostname="victim-nas",
                target_asset_type=AssetType.NAS,
                check_mode=CheckMode.NON_DESTRUCTIVE_TEMPLATE,
                template_id="tpl-smb-weak-creds",
                title="Weak SMB fixed",
                severity=SeverityLevel.INFO,
                reaches_tier1=False,
                remediation_applied=True,
                verified_fixed=True,
            ),
            PentestFinding(
                target_asset_ip="172.28.0.20",
                target_hostname="mock-ot-plc",
                target_asset_type=AssetType.OT_PLC,
                check_mode=CheckMode.PASSIVE_CHECK,
                template_id="tpl-ot-passive-guardrail",
                title="OT Protected",
                severity=SeverityLevel.INFO,
                ot_guardrail_skipped=True,
            ),
        ],
        active_challenges=[],
        patrol_status={
            "enabled": True,
            "running": True,
            "persistence_runs": 1,
            "egress_runs": 1,
        },
        persistence_report=PersistenceDriftReport(
            host="victim-pc",
            baseline_count=4,
            current_count=4,
            clean=True,
            summary_ko="잠복 말뚝 0건 — 기준선 청결",
        ),
        egress_observations=[],
        storage_diagnosis=optimal_diag,
        auth_status={"auth_enforced": True},
        guardhouse_brief={"csprng_enabled": True, "response_redacted": True, "pool_size": 368640},
        modbus_firewall_status={"proxy_online": True, "blocked_count": 3},
        recon_summary={"total_hits": 2},
    )
    assert len(healthy.items) == 12
    assert healthy.score == 100
    assert healthy.overall_status == "healthy"
    assert healthy.warning_count == 0
    assert healthy.error_count == 0


def test_bilingual_en_localization_and_guardhouse_en_passphrase(tmp_path: Path) -> None:
    """Verify Guardhouse EN passphrase verification and complete EN API localization."""
    import re
    from guardhouse import GuardhouseManager
    from health_center import build_health_dashboard
    from i18n import localize_status_payload
    from shared.schemas import CompanyAdaptiveProfile, PersistenceDriftReport
    from storage_advisor import diagnose_storage_environment
    from translator import translate_pentest_finding

    gh = GuardhouseManager(initial_index=4)  # ("태극", "금강산") / ("ALPHA", "DIAMOND")
    ko_brief = gh.get_public_brief(lang="ko")
    en_brief = gh.get_commander_secret_brief(lang="en")
    assert ko_brief["challenge_word"] == "태극"
    assert "response_word" not in ko_brief
    assert en_brief["challenge_word"] == "ALPHA"
    assert en_brief["response_word"] == "DIAMOND"

    ch = gh.issue_challenge(
        event_id="evt-en-test",
        host="victim-pc",
        target_path="/01_납품도면_최종",
        reason_ko="Test challenge",
    )
    updated, passed, locked = gh.verify_answer(ch.challenge_id, "diamond")
    assert passed is True and locked is False and updated.status == "passed"

    finding = PentestFinding(
        target_asset_ip="172.28.0.10",
        target_hostname="victim-nas",
        target_asset_type=AssetType.NAS,
        check_mode=CheckMode.NON_DESTRUCTIVE_TEMPLATE,
        template_id="tpl-smb-weak-creds",
        title="NAS 파일서버 약한 관리자 비밀번호(admin/1234) 노출",
        severity=SeverityLevel.CRITICAL,
        reaches_tier1=True,
        tier1_paths_exposed=["/01_납품도면_최종"],
        remediation_script_id="blue-rotate-nas-admin-password",
    )
    rpt, _ = translate_pentest_finding(finding, llm_factory=LLMFactory(LLMConfig(mock_mode=True)))
    diag = diagnose_storage_environment(
        has_dedicated_pull_vault=False,
        vault_inbound_drop=False,
        source_path=tmp_path,
        safe_zone_root=tmp_path / "sz",
        tier1_bytes=1024,
        workstation_count=3,
        simulate_no_nas=True,
        min_headroom_bytes=1024,
    )
    health = build_health_dashboard(
        sandbox_containers=[{"name": f"c{i}", "status": "Up 2m", "role": "n"} for i in range(4)],
        bootstrap_completed=True,
        adaptive_profile=CompanyAdaptiveProfile(
            inferred_industry="정밀금형·CAD 제조 공장 (OT 설비 혼재)",
            inferred_core_assets=".dwg",
            detected_critical_extensions=[".dwg", ".xlsx"],
            summary_ko="지휘통제실 요약",
        ),
        tiers=[],
        assets=[],
        vault_snapshot_count=1,
        findings=[finding],
        active_challenges=[],
        patrol_status={"enabled": True, "running": True, "persistence_runs": 1, "egress_runs": 1},
        persistence_report=PersistenceDriftReport(
            host="victim-pc",
            baseline_count=6,
            current_count=6,
            clean=True,
            summary_ko="victim-pc 잠복 말뚝 점검 완료: 기준선 6개 모두 정상 (변경 없음)",
        ),
        egress_observations=[],
        storage_diagnosis=diag,
        auth_status={"auth_enforced": True},
        guardhouse_brief=ko_brief,
        modbus_firewall_status={"proxy_online": True, "blocked_count": 2},
        recon_summary={"total_hits": 1},
    )

    payload = {
        "shield_status": "warning",
        "shield_headline_ko": "경고",
        "guardhouse_out_of_band_warning_ko": "공유 금지",
        "guardhouse_brief": ko_brief,
        "adaptive_profile": {
            "inferred_industry": "정밀금형·CAD 제조 공장 (OT 설비 혼재)",
            "inferred_core_assets": "도면",
            "detected_critical_extensions": [".dwg"],
            "ot_assets_detected": ["mock-ot-plc (172.28.0.30)"],
            "summary_ko": "요약",
            "tailored_scenarios": [
                {
                    "scenario_id": "scn-1",
                    "name_ko": "OT 보호",
                    "target_ip": "172.28.0.30",
                    "target_hostname": "mock-ot-plc",
                    "check_mode": "passive_check",
                    "template_id": "tpl-ot-passive-guardrail",
                    "target_tier1_paths": [],
                    "rationale_ko": "패시브 확인",
                }
            ],
        },
        "reports": [rpt.model_dump(mode="json")],
        "tiers": [],
        "persistence_report": {
            "summary_ko": "victim-pc 잠복 말뚝 점검 완료: 기준선 6개 모두 정상 (변경 없음)"
        },
        "egress_observations": [],
        "patrol_scheduler": {"recent_log": ["[2026-12-13] 출구 세관 순찰: 정상"]},
        "active_challenges": [],
        "storage_diagnosis": diag.model_dump(mode="json"),
        "health_dashboard": health.model_dump(mode="json"),
    }

    en_payload = localize_status_payload(payload, "en", guardhouse_mgr=gh)
    assert en_payload["lang"] == "en"
    assert not re.search(r"[가-힣]", en_payload["shield_headline_ko"])
    assert not re.search(r"[가-힣]", en_payload["guardhouse_out_of_band_warning_ko"])
    assert not re.search(r"[가-힣]", en_payload["guardhouse_brief"]["challenge_word"])
    assert "response_word" not in en_payload["guardhouse_brief"]
    assert not re.search(r"[가-힣]", en_payload["adaptive_profile"]["summary_ko"])
    assert not re.search(r"[가-힣]", en_payload["reports"][0]["headline"])
    assert len(en_payload["health_dashboard"]["items"]) == 12
    for item in en_payload["health_dashboard"]["items"]:
        for key in ("category_ko", "title_ko", "status_label_ko", "summary_ko", "why_important_ko", "fix_button_label_ko", "fix_description_ko"):
            assert not re.search(r"[가-힣]", item[key]), f"Hangul found in {key}: {item[key]}"
    assert not re.search(r"[가-힣]", en_payload["storage_diagnosis"]["headline_ko"])
    for rec in en_payload["storage_diagnosis"]["recommendations"]:
        assert not re.search(r"[가-힣]", rec["title_ko"])
        assert not re.search(r"[가-힣]", rec["budget_label_ko"])





