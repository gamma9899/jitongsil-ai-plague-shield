"""End-to-End Integration Test Suite for SME Immune System (Phases 1 through 5 + Hardening).

Tests every invariant against the live isolated Docker sandbox (sme-sandbox-net):
1. Python ASCII-only whitespace rule (U+0020 only, no U+00A0).
2. Module 1: Metadata-only triage, knapsack disk budget, and Pull-Only Restic backup.
3. Module 2 + 4: Auto asset discovery, hardcoded OT guardrail (Modbus 502), weak SMB -> Tier 1
   proof, Blue auto-remediation with staff notice + 1-click rollback.
4. Module 3: Real-time 4-signal anomaly detection, live SIGKILL mid-flight, CoW recovery,
   no *.dwg canary collision, and NAS-side SMB quarantine via smbcontrol.
5. Phase 5: FastAPI backend & built React dashboard bundle serving cleanly.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_AGENTS_DIR = REPO_ROOT / "core-agents"
ENDPOINT_DAEMON_DIR = REPO_ROOT / "endpoint-daemon"
for p in (str(REPO_ROOT), str(CORE_AGENTS_DIR), str(ENDPOINT_DAEMON_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from api import app, state  # noqa: E402
from llm_factory import LLMConfig, LLMFactory  # noqa: E402
from shared.schemas import AnomalyEvent, AnomalySignalType, ResponseStage, TierLevel  # noqa: E402
from translator import translate_anomaly_event  # noqa: E402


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


def test_translator_static_fallback_when_llm_offline() -> None:
    """Verify Module 4 returns valid 3-line Korean report even when LLM is completely unreachable."""
    offline_factory = LLMFactory(
        LLMConfig(
            provider="ollama",
            mock_mode=False,
            ollama_base_url="http://127.0.0.1:19999",
            timeout_seconds=0.8,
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
    report, source = translate_anomaly_event(evt, llm_factory=offline_factory)
    assert source == "static_fallback"
    assert report.generated_by == "static_fallback"
    assert len(report.recommended_playbooks) >= 2


def test_full_e2e_api_and_sandbox_workflow() -> None:
    """Run full Phase 1-5 + Counter-Decepticon v2 E2E flow across FastAPI and all 4 sandbox containers."""
    client = TestClient(app)

    # 0. Control-Plane Auth Gate: unauthenticated /api/status must return 401
    unauth_status = client.get("/api/status")
    assert unauth_status.status_code == 401

    sess_before = client.get("/api/auth/session")
    assert sess_before.status_code == 200
    assert sess_before.json()["authenticated"] is False

    boot_pin, _ = state.auth.get_boot_credentials()
    login_res = client.post("/api/auth/login", json={"pin": boot_pin})
    assert login_res.status_code == 200
    assert login_res.json()["authenticated"] is True
    session_token = login_res.json()["session_token"]
    client.headers.update({"X-Commander-Token": session_token})

    # 1. Dashboard static UI + authenticated zero-leak status check
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert "SME Immune System" in root_res.text

    status_res = client.get("/api/status")
    assert status_res.status_code == 200
    status_data = status_res.json()
    assert len(status_data["sandbox_containers"]) == 4
    assert "response_word" not in status_data["guardhouse_brief"]
    assert status_data["guardhouse_brief"]["response_redacted"] is True

    # 1b. Zero-click Command Center Adaptive Bootstrap (empty JSON, zero user input)
    client.post("/api/sandbox/reset-weak-password")
    boot_res = client.post("/api/command-center/bootstrap", json={})
    assert boot_res.status_code == 200
    boot_data = boot_res.json()
    assert boot_data["bootstrap_completed"] is True
    assert boot_data["profile"]["source"] == "auto_profiled"
    assert ".dwg" in boot_data["profile"]["detected_critical_extensions"]
    assert len(boot_data["profile"]["tailored_scenarios"]) >= 2
    assert len(boot_data["assets"]) == 4
    assert any(
        f["template_id"] == "tpl-smb-weak-creds" and f["reaches_tier1"]
        for f in boot_data["findings"]
    )
    assert len(boot_data["reports"]) >= 2

    # 2. Module 1: Metadata-only triage -> 1-minute confirmation -> Read-Only Pull Restic backup
    triage_res = client.post(
        "/api/triage/run",
        json={
            "industry": "정밀금형 제조업",
            "core_assets": "납품 도면(.dwg), ERP 회계 DB(.bak, .xlsx)",
            "max_disk_mb": 20,
        },
    )
    assert triage_res.status_code == 200
    tiers = {t["folder_path"]: t for t in triage_res.json()["tiers"]}
    assert tiers["/01_납품도면_최종"]["tier"] == 1
    assert tiers["/01_납품도면_최종"]["backup_included"] is True
    assert tiers["/02_회계_ERP백업"]["tier"] == 1
    assert tiers["/03_홍보영상_원본"]["backup_included"] is False
    assert tiers["/04_임시다운로드"]["tier"] == 4

    confirm_res = client.post("/api/triage/confirm")
    assert confirm_res.status_code == 200
    assert confirm_res.json()["confirmed"] is True

    backup_res = client.post("/api/vault/pull-backup")
    assert backup_res.status_code == 200
    backup_data = backup_res.json()
    assert backup_data["status"] == "success"
    assert backup_data["account_used"] == "vault_ro"

    # 3. Module 2 + 4: Red/Blue discovery + OT guardrail + Blue remediation + 1-click Rollback
    client.post("/api/sandbox/reset-weak-password")
    rb_res = client.post(
        "/api/red-blue/run",
        json={"auto_remediate": False, "live_sandbox": True},
    )
    assert rb_res.status_code == 200
    rb_data = rb_res.json()
    assets_by_name = {a["hostname"]: a for a in rb_data["assets"]}
    assert assets_by_name["mock-ot-plc"]["is_ot_device"] is True
    assert assets_by_name["mock-ot-plc"]["passive_only"] is True
    assert any(
        f["template_id"] == "tpl-smb-weak-creds" and f["reaches_tier1"]
        for f in rb_data["findings"]
    )

    remediate_res = client.post(
        "/api/playbooks/execute",
        json={"action": "auto_remediate_hole"},
    )
    assert remediate_res.status_code == 200
    rem_data = remediate_res.json()
    assert rem_data["status"] == "remediated"
    assert rem_data["rollback_available"] is True
    assert rem_data["new_password"] and rem_data["new_password"].startswith("SmeSafe-")
    assert "새 비밀번호" in rem_data["staff_notice_ko"]

    # Verify 1-click Rollback restores prior NAS password & flips finding back to unfixed
    rollback_res = client.post(
        "/api/playbooks/execute",
        json={"action": "rollback_remediation"},
    )
    assert rollback_res.status_code == 200
    assert rollback_res.json()["status"] == "rolled_back"
    status_after_rb = client.get("/api/status").json()
    assert status_after_rb["last_remediation_notice"] is None
    assert any(
        f["template_id"] == "tpl-smb-weak-creds" and f["verified_fixed"] is False
        for f in status_after_rb["findings"]
    )

    # 4. Module 3 NAS-side SMB Quarantine (DRY-RUN & Live sandbox smbcontrol)
    smb_dry = client.post(
        "/api/nas/quarantine-smb",
        json={"share_name": "share", "dry_run": True},
    )
    assert smb_dry.status_code == 200
    assert smb_dry.json()["dry_run"] is True
    assert smb_dry.json()["executed"] is False

    smb_live = client.post(
        "/api/nas/quarantine-smb",
        json={"share_name": "share", "dry_run": False},
    )
    assert smb_live.status_code == 200
    assert smb_live.json()["dry_run"] is False
    assert smb_live.json()["executed"] is True

    # 5. Module 3 + 4: Live sandbox ransomware kill + CoW recovery + zero .dwg canary collision
    sim_res = client.post("/api/sandbox/simulate-attack")
    assert sim_res.status_code == 200
    sim_data = sim_res.json()
    assert sim_data["killed_mid_flight"] is True
    assert len(sim_data["events"]) >= 1
    assert len(sim_data["reports"]) >= 1
    assert any(ev["stage"] == "stage_3_recover" for ev in sim_data["events"])

    # Verify inside victim-nas that *.dwg contains strictly 20 clean files (no legacy .dwg canary)
    dwg_count_out = subprocess.check_output(
        [
            "docker",
            "exec",
            "sme-victim-nas",
            "python3",
            "-c",
            (
                "from pathlib import Path; "
                "d = Path('/share/01_납품도면_최종'); "
                "dwgs = list(d.glob('*.dwg')); "
                "assert len(dwgs) == 20, f'Expected 20 dwgs, got {len(dwgs)}'; "
                "assert (d / '.sme_immune_canary_trap.sme_decoy').is_file(); "
                "assert not (d / '.sme_canary_00_do_not_touch.dwg').exists(); "
                "print('OK:20')"
            ),
        ],
        text=True,
    )
    assert "OK:20" in dwg_count_out

    # 6. Military-Doctrine Guardhouse & Anti-Spy E2E (Read-Honeytoken -> Lockout; Mass-Read -> Reveal + Pass)
    spy_honey = client.post("/api/sandbox/simulate-ai-spy", json={"mode": "honeytoken"})
    assert spy_honey.status_code == 200
    honey_data = spy_honey.json()
    assert any("read_honeytoken_triggered" in ev["signals"] for ev in honey_data["events"])
    assert any(ev["challenge_required"] is True for ev in honey_data["events"])
    assert len(honey_data["challenges"]) >= 1
    honey_ch = honey_data["challenges"][0]
    assert honey_ch["status"] == "pending"
    assert "response_word" not in honey_data["guardhouse_brief"]
    assert any(
        btn["action"] == "verify_challenge_and_resume"
        for rpt in honey_data["reports"]
        for btn in rpt["recommended_playbooks"]
    )

    for wrong_guess in ("오답1", "오답2"):
        w_res = client.post(
            "/api/guardhouse/verify",
            json={"challenge_id": honey_ch["challenge_id"], "answer": wrong_guess},
        )
        assert w_res.status_code == 200
        w_data = w_res.json()
        assert w_data["passed"] is False
        assert w_data["locked_out"] is False

    w3_res = client.post(
        "/api/guardhouse/verify",
        json={"challenge_id": honey_ch["challenge_id"], "answer": "오답3"},
    )
    assert w3_res.status_code == 200
    w3_data = w3_res.json()
    assert w3_data["passed"] is False
    assert w3_data["locked_out"] is True
    assert w3_data["challenge"]["status"] == "locked_out"
    assert w3_data["smb_quarantine"] is not None
    assert w3_data["smb_quarantine"]["executed"] is True

    spy_mass = client.post("/api/sandbox/simulate-ai-spy", json={"mode": "mass_read"})
    assert spy_mass.status_code == 200
    mass_data = spy_mass.json()
    assert any("mass_read_exfiltration" in ev["signals"] for ev in mass_data["events"])
    assert len(mass_data["challenges"]) >= 1
    mass_ch = mass_data["challenges"][0]
    assert mass_ch["status"] == "pending"

    reveal_res = client.post("/api/guardhouse/reveal-response", json={"lang": "ko"})
    assert reveal_res.status_code == 200
    secret_before = reveal_res.json()["guardhouse_brief"]["response_word"]

    pass_res = client.post(
        "/api/guardhouse/verify",
        json={
            "challenge_id": mass_ch["challenge_id"],
            "answer": secret_before,
        },
    )
    assert pass_res.status_code == 200
    pass_data = pass_res.json()
    assert pass_data["passed"] is True
    assert pass_data["locked_out"] is False
    assert pass_data["challenge"]["status"] == "passed"

    rot_res = client.post("/api/guardhouse/rotate", json={})
    assert rot_res.status_code == 200
    rot_brief = rot_res.json()["guardhouse_brief"]
    assert "response_word" not in rot_brief
    assert rot_brief["challenge_word"] != mass_data["guardhouse_brief"]["challenge_word"]
    secret_after = client.post("/api/guardhouse/reveal-response", json={"lang": "ko"}).json()["guardhouse_brief"]["response_word"]
    assert secret_after != secret_before

    # 7. Counter-AI & Anti-APT Live Sandbox Suite + New Decepticon Drills
    stealth_res = client.post("/api/sandbox/simulate-ai-spy", json={"mode": "stealth_read"})
    assert stealth_res.status_code == 200
    stealth_data = stealth_res.json()
    assert stealth_data["stopped_mid_flight"] is True
    assert any("tier1_script_read" in ev["signals"] for ev in stealth_data["events"])
    assert len(stealth_data["challenges"]) >= 1

    honey_cred_res = client.post("/api/sandbox/simulate-ai-spy", json={"mode": "honey_cred"})
    assert honey_cred_res.status_code == 200
    hc_data = honey_cred_res.json()
    assert hc_data["honey_credential_hits"] >= 1
    assert any("honey_credential_used" in ev["signals"] for ev in hc_data["events"])
    assert hc_data["smb_quarantine"]["executed"] is True
    for rpt in hc_data["reports"]:
        assert all(
            b["action"] not in ("resume_process", "verify_challenge_and_resume")
            for b in rpt["recommended_playbooks"]
        )

    tarpit_res = client.post("/api/sandbox/simulate-ai-spy", json={"mode": "tarpit"})
    assert tarpit_res.status_code == 200
    tp_data = tarpit_res.json()
    assert any("tarpit_intrusion_trapped" in ev["signals"] for ev in tp_data["events"])
    assert tp_data["tarpit_session"]["estimated_tokens_burned"] > 0

    pers_res = client.post("/api/sandbox/simulate-ai-spy", json={"mode": "persistence_implant"})
    assert pers_res.status_code == 200
    pers_data = pers_res.json()
    assert pers_data["persistence_report"]["clean"] is False
    assert any("persistence_anchor_drift" in ev["signals"] for ev in pers_data["events"])

    rm_res = client.post("/api/persistence/remove-implant")
    assert rm_res.status_code == 200
    rm_data = rm_res.json()
    assert len(rm_data["removed"]) >= 1
    assert rm_data["persistence_report"]["clean"] is True

    c2_res = client.post("/api/sandbox/simulate-ai-spy", json={"mode": "c2_beacon"})
    assert c2_res.status_code == 200
    c2_data = c2_res.json()
    assert any("egress_beacon_anomaly" in ev["signals"] for ev in c2_data["events"])
    assert c2_data["egress_observations"][0]["verdict"] == "c2_beacon_suspected"
    assert "198.51.100.42:4444" in c2_data["egress_blocklist"]
    assert any("198.51.100.42" in r for r in c2_data["active_iptables_drops"])

    modbus_res = client.post("/api/sandbox/simulate-ai-spy", json={"mode": "modbus_write_attack"})
    assert modbus_res.status_code == 200
    mb_data = modbus_res.json()
    assert mb_data["modbus_probe"]["read_fc"] == "0x3"
    assert mb_data["modbus_probe"]["write_resp_fc"] == "0x86"
    assert mb_data["modbus_firewall_status"]["blocked_count"] >= 1

    wm_res = client.post("/api/sandbox/simulate-ai-spy", json={"mode": "watermark_leak"})
    assert wm_res.status_code == 200
    wm_data = wm_res.json()
    assert any("canary_watermark_opened" in ev["signals"] for ev in wm_data["events"])
    assert wm_data["smb_quarantine"]["executed"] is True

    final_status = client.get("/api/status").json()
    assert "guardhouse_out_of_band_warning_ko" in final_status
    assert "response_word" not in final_status["guardhouse_brief"]
    assert len(final_status["tarpit_sessions"]) >= 1
    assert len(final_status["intent_profiles"]) >= 1
    assert final_status["persistence_report"]["clean"] is True
    assert "198.51.100.42:4444" in final_status["egress_blocklist"]
    assert final_status["watermark_registry_count"] >= 2

    # 8. 24/7 Autonomous Background Patrol Scheduler (FastAPI lifespan start + run-now + clean stop)
    with TestClient(app) as live_client:
        live_client.headers.update({"X-Commander-Token": session_token})
        live_status = live_client.get("/api/status").json()
        assert "patrol_scheduler" in live_status
        assert live_status["patrol_scheduler"]["enabled"] is True
        assert live_status["patrol_scheduler"]["running"] is True
        assert live_status["patrol_scheduler"]["persistence_runs"] >= 1
        assert live_status["patrol_scheduler"]["egress_runs"] >= 1

        patrol_now = live_client.post("/api/patrol/run-now")
        assert patrol_now.status_code == 200
        patrol_data = patrol_now.json()
        assert patrol_data["executed_persistence"] is True
        assert patrol_data["executed_egress"] is True
        assert patrol_data["patrol_scheduler"]["total_cycles"] >= 2

    stopped_status = client.get("/api/status").json()
    assert stopped_status["patrol_scheduler"]["running"] is False

    # 9. Operations Health Check (12 items) & Per-Item 1-Click Control + NAS-less Safe-Zone Storage Advisor
    hc_res = client.get("/api/health-checks")
    assert hc_res.status_code == 200
    hc_data = hc_res.json()
    assert len(hc_data["items"]) == 12
    assert 0 <= hc_data["score"] <= 100
    assert "storage_diagnosis" in hc_data

    fix_patrol = client.post("/api/health-checks/patrol_scheduler/fix")
    assert fix_patrol.status_code == 200
    fix_patrol_data = fix_patrol.json()
    assert fix_patrol_data["fixed_check_id"] == "patrol_scheduler"
    assert len(fix_patrol_data["health_dashboard"]["items"]) == 12

    no_nas_on = client.post("/api/storage/mode", json={"simulate_no_nas": True})
    assert no_nas_on.status_code == 200
    no_nas_data = no_nas_on.json()
    assert no_nas_data["simulate_no_nas"] is True
    assert no_nas_data["storage_diagnosis"]["purchase_alert_required"] is True

    sz_prov = client.post("/api/storage/provision-safe-zone")
    assert sz_prov.status_code == 200
    sz_data = sz_prov.json()
    assert sz_data["safe_zone"]["active"] is True
    assert sz_data["safe_zone"]["sealed_read_only"] is True
    assert sz_data["safe_zone"]["integrity_verified"] is True

    sz_ver = client.post("/api/storage/verify-safe-zone")
    assert sz_ver.status_code == 200
    assert sz_ver.json()["verification"]["verified"] is True

    no_nas_off = client.post("/api/storage/mode", json={"simulate_no_nas": False})
    assert no_nas_off.status_code == 200
    assert no_nas_off.json()["storage_diagnosis"]["mode"] == "pull_bunker_optimal"

    # 10. Live 8-Vector Counter-Decepticon Verification Benchmark Route
    bench_res = client.post("/api/decepticon/run-benchmark")
    assert bench_res.status_code == 200
    bench_data = bench_res.json()
    assert bench_data["ready"] is True
    assert bench_data["total_vectors"] == 8
    assert bench_data["passed_vectors"] == 8






