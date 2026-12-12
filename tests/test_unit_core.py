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
    brief = gh.get_commander_brief()
    assert brief["challenge_word"] == "화랑"
    assert brief["response_word"] == "백두산"

    rotated = gh.rotate_challenge(custom_challenge="충무", custom_response="한라산")
    assert rotated["challenge_word"] == "충무"
    assert rotated["response_word"] == "한라산"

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

