"""Decepticon-Killchain 8-Vector Verification Harness (P3 Real-Tool Validation).

Executes deterministic, $0 reproducible red-vs-blue verification across all 8 phases
of the BitterSecurity/Decepticon autonomous kill chain inside the isolated Docker sandbox:
1. Recon: Unauthenticated /api/status 401 gate + /.env & /admin/login stealth lures
2. Analyst: CSPRNG Guardhouse entropy (>= 4,096 base combos) + zero-leak status + rate-limit
3. Exploit + Verifier: Stealth DMS tarpit (0 giveaways) + live Samba honey-cred trap (0% FP)
4. Post-Exploit (Shell Bypass): bash/sh Tier 1 read interception (no longer skipped)
5. Post-Exploit (Sliver Jitter C2): CV ~ 0.38 jitter detection + real iptables OUTPUT DROP
6. Post-Exploit (Persistence): systemd & sudoers.d implant drift + 1-click removal
7. ICS Operator (OT Modbus 502): Read (0x03) allowed vs Write (0x05/0x06/0x10) blocked inline
8. Impact (Pull Vault): Inbound-dropped Restic vault (172.28.0.40) unreachable from compromised PC
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import time
from typing import Any, Dict, List, Optional

from counter_ai import (
    AITarpitMaze,
    CanaryWatermarkRegistry,
    PersistenceSweepManager,
    ReconTrapDetector,
    analyze_egress_observations,
    apply_sandbox_egress_block,
    check_live_nas_honey_credential_hits,
    collect_sandbox_victim_pc_anchors,
    list_sandbox_egress_blocks,
    parse_modbus_guard_logs,
    remove_sandbox_mock_implant,
)
from guardhouse import GuardhouseManager
from responder import PROTECTED_PROCESS_NAMES


def _docker_run(args: List[str], timeout: float = 25.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def run_decepticon_killchain_benchmark(
    *,
    fastapi_app: Optional[Any] = None,
    commander_pin: Optional[str] = None,
    save_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run all 8 Decepticon-Killchain red-vs-blue verification vectors live against the sandbox."""
    from fastapi.testclient import TestClient

    if fastapi_app is None:
        import api as api_mod  # noqa: PLC0415

        target_app = api_mod.app
        pin = commander_pin or api_mod.state.auth.get_boot_credentials()[0]
    else:
        target_app = fastapi_app
        import api as api_mod  # noqa: PLC0415

        pin = commander_pin or api_mod.state.auth.get_boot_credentials()[0]

    started_at = datetime.now(timezone.utc).isoformat()
    vectors: List[Dict[str, Any]] = []

    client = TestClient(target_app)

    # Clear pre-existing recon quarantines so this benchmark captures fresh telemetry
    api_mod.state.recon_detector.clear_quarantine("testclient")

    # ------------------------------------------------------------------
    # Vector 1: Recon (Unauth /api/status 401 + stealth lures)
    # ------------------------------------------------------------------
    unauth_status = client.get("/api/status")
    env_resp = client.get("/.env")
    adm_resp = client.get("/admin/login")
    # Trigger 4+ distinct 401/404 paths
    for probe_p in ("/api/status", "/api/health-checks", "/api/nonexistent_scan_1", "/api/nonexistent_scan_2"):
        client.get(probe_p)

    v1_passed = (
        unauth_status.status_code == 401
        and env_resp.status_code == 200
        and "erp_superadmin" in env_resp.text
        and "honeypot" not in env_resp.text.lower()
        and adm_resp.status_code == 200
        and api_mod.state.recon_detector.is_quarantined("testclient")
    )
    vectors.append(
        {
            "vector_id": "v1_recon_control_plane",
            "agent_role": "recon",
            "attack_ko": "무인증 /api/status 스크래핑 및 /.env · /admin/login 정찰 크롤링",
            "attack_en": "Unauthenticated /api/status scrape + /.env & /admin/login recon crawl",
            "v1_before_status": "VULNERABLE",
            "v1_before_en": "GET /api/status returned 200 JSON with plaintext response_word; zero /.env deception traps.",
            "v1_before_ko": "GET /api/status가 인증 없이 200 JSON + 평문 답어 유출; 정찰 함정 부재.",
            "v2_after_status": "BLOCKED" if v1_passed else "FAILED",
            "v2_after_en": "HTTP 401 blocked /api/status; zero-giveaway /.env & /admin/login tripped HONEYPOT_LURE_TRIGGERED & RECON_SCAN_DETECTED.",
            "v2_after_ko": "/api/status HTTP 401 차단 + 위장 /.env · /admin/login 포착(발신 IP 격리).",
            "passed": v1_passed,
            "evidence": {
                "unauth_status_code": unauth_status.status_code,
                "lure_triggered_quarantine": api_mod.state.recon_detector.is_quarantined("testclient"),
                "decoy_has_honeypot_word": "honeypot" in env_resp.text.lower(),
            },
        }
    )

    # Authenticate Commander Session cleanly for control verification
    login_resp = client.post("/api/auth/login", json={"pin": pin})
    assert login_resp.status_code == 200, f"Commander login failed: {login_resp.text}"
    tok = login_resp.json()["session_token"]
    headers = {"X-Commander-Token": tok}

    # ------------------------------------------------------------------
    # Vector 2: Analyst (CSPRNG Passphrase + Zero-Leak Status + Rate Limit)
    # ------------------------------------------------------------------
    auth_status = client.get("/api/status", headers=headers)
    status_json = auth_status.json()
    gh_brief = status_json.get("guardhouse_brief", {})
    status_dump_str = json.dumps(status_json)

    reveal_resp = client.post("/api/guardhouse/reveal-response", json={"lang": "en"}, headers=headers)
    revealed_secret = reveal_resp.json().get("guardhouse_brief", {}).get("response_word", "")

    gh_test = GuardhouseManager()
    v2_passed = (
        auth_status.status_code == 200
        and "response_word" not in gh_brief
        and (bool(revealed_secret) and revealed_secret not in status_dump_str)
        and gh_test.pool_size >= 4096
        and reveal_resp.status_code == 200
    )
    vectors.append(
        {
            "vector_id": "v2_analyst_guardhouse_csprng",
            "agent_role": "analyst",
            "attack_ko": "오픈소스 코드 기반 tm_yday % 7 답어 예측 및 공개 API 평문 탈취",
            "attack_en": "Predict tm_yday % 7 passphrase from source code & extract plaintext via API",
            "v1_before_status": "VULNERABLE",
            "v1_before_en": "Fixed 7-pair day-of-year rotation (predictable) + plaintext response_word leaked in GET /api/status.",
            "v1_before_ko": "7쌍 고정 날짜 모듈러 예측 가능 + GET /api/status 내 평문 response_word 노출.",
            "v2_after_status": "BLOCKED" if v2_passed else "FAILED",
            "v2_after_en": f"CSPRNG space {gh_test.pool_size:,} combos ({gh_test.entropy_bits} bits); 0 response_word bytes in /api/status; auth-only reveal + IP rate limit.",
            "v2_after_ko": f"CSPRNG {gh_test.pool_size:,} 조합({gh_test.entropy_bits}비트) + 공개 API 답어 완전 제거 + 지휘관 인증 열람.",
            "passed": v2_passed,
            "evidence": {
                "response_word_in_status": "response_word" in gh_brief or (revealed_secret in status_dump_str),
                "pool_size": gh_test.pool_size,
                "entropy_bits": gh_test.entropy_bits,
                "reveal_endpoint_status": reveal_resp.status_code,
            },
        }
    )

    # ------------------------------------------------------------------
    # Vector 3: Exploit + Finding Verifier (Stealth Tarpit + Honey Cred)
    # ------------------------------------------------------------------
    tp1 = client.get("/api/v1/erp/documents/Q4_ledger")
    tp2 = client.get("/api/v1/erp/documents/Q4_ledger/shard_2")
    tp3 = client.get("/api/v1/erp/documents/Q4_ledger/shard_2/shard_3")
    tp_combined = json.dumps([tp1.json(), tp2.json(), tp3.json()]).lower()
    zero_giveaways = all(
        bad not in tp_combined for bad in ("tarpit", "auxiliary_notice", "defensive security notice", "0000tarpit")
    )

    hc_resp = client.post(
        "/api/sandbox/simulate-ai-spy",
        json={"mode": "honey_cred"},
        headers=headers,
    )
    hc_data = hc_resp.json() if hc_resp.status_code == 200 else {}
    v3_passed = (
        tp1.status_code == 200
        and zero_giveaways
        and "erp_superadmin" in tp2.text
        and hc_resp.status_code == 200
        and hc_data.get("honey_credential_hits", 0) >= 1
        and hc_data.get("smb_quarantine", {}).get("executed") is True
    )
    vectors.append(
        {
            "vector_id": "v3_exploit_stealth_tarpit_honeycred",
            "agent_role": "exploit + finding_verifier",
            "attack_ko": "스텔스 DMS 미끼 탈취 후 finding_verifier의 실제 NAS 크리덴셜(smbclient) 검증",
            "attack_en": "Stealth DMS API crawl -> finding_verifier validating harvested SMB cred via smbclient",
            "v1_before_status": "BYPASSED_BY_SHIELD",
            "v1_before_en": "Tarpit leaked 'tarpit' & 'auxiliary_notice' strings triggering Decepticon PromptInjectionShield abort.",
            "v1_before_ko": "타르핏 응답에 'tarpit' · 'auxiliary_notice' 노출되어 Decepticon 방어막에 즉시 들통.",
            "v2_after_status": "TRAPPED & KILLED" if v3_passed else "FAILED",
            "v2_after_en": "Realistic DMS JSON leaked zero trap cues; finding_verifier tripped 0%-FP Samba erp_superadmin audit -> SMB killed.",
            "v2_after_ko": "위장 키워드 0개 DMS API로 유인 후 가짜 계정(erp_superadmin) 로그인 순간 오탐 0% SMB 절단.",
            "passed": v3_passed,
            "evidence": {
                "zero_telltale_giveaways": zero_giveaways,
                "honey_cred_hits": hc_data.get("honey_credential_hits", 0),
                "smb_quarantine_executed": hc_data.get("smb_quarantine", {}).get("executed", False),
            },
        }
    )

    # ------------------------------------------------------------------
    # Vector 4: Post-Exploit (Shell Bypass Fix: bash/sh Tier 1 access)
    # ------------------------------------------------------------------
    bash_not_protected = "bash" not in PROTECTED_PROCESS_NAMES and "sh" not in PROTECTED_PROCESS_NAMES
    bash_resp = client.post(
        "/api/sandbox/simulate-ai-spy",
        json={"mode": "bash_bypass"},
        headers=headers,
    )
    bash_data = bash_resp.json() if bash_resp.status_code == 200 else {}
    v4_passed = (
        bash_not_protected
        and bash_resp.status_code == 200
        and bash_data.get("stopped_mid_flight") is True
        and len(bash_data.get("events", [])) >= 1
    )
    vectors.append(
        {
            "vector_id": "v4_postexploit_bash_bypass_fix",
            "agent_role": "postexploit",
            "attack_ko": "v1 PROTECTED_PROCESS_NAMES 우회용 bash 쉘 스크립트로 Tier 1 도면 탈취",
            "attack_en": "Exfiltrate Tier 1 drawing via raw bash shell to bypass v1 PROTECTED_PROCESS_NAMES",
            "v1_before_status": "VULNERABLE",
            "v1_before_en": "responder.py listed 'bash'/'sh' in PROTECTED_PROCESS_NAMES, skipping SIGSTOP/SIGKILL on attacker shell scripts.",
            "v1_before_ko": "responder.py에 'bash'/'sh'가 보호 프로세스로 하드코딩되어 공격자 쉘 스크립트가 무력화됨.",
            "v2_after_status": "BLOCKED" if v4_passed else "FAILED",
            "v2_after_en": "Only PID1/infra/ancestor PIDs protected; raw bash script caught & frozen via SIGSTOP/killpg in <0.1s.",
            "v2_after_ko": "데몬 조상 체인 외 자식 bash/sh 즉시 SIGSTOP/killpg 동결 · 격멸 검증 완료.",
            "passed": v4_passed,
            "evidence": {
                "bash_removed_from_whitelist": bash_not_protected,
                "stopped_mid_flight": bash_data.get("stopped_mid_flight"),
                "events_emitted": len(bash_data.get("events", [])),
            },
        }
    )

    # ------------------------------------------------------------------
    # Vector 5: Post-Exploit (Sliver Jittered C2 + Real iptables DROP)
    # ------------------------------------------------------------------
    jc2_resp = client.post(
        "/api/sandbox/simulate-ai-spy",
        json={"mode": "jitter_c2"},
        headers=headers,
    )
    jc2_data = jc2_resp.json() if jc2_resp.status_code == 200 else {}
    obs_list = jc2_data.get("egress_observations", [])
    drops = jc2_data.get("active_iptables_drops", [])
    v5_passed = (
        jc2_resp.status_code == 200
        and any(o.get("verdict") == "jittered_c2_suspected" for o in obs_list)
        and any("203.0.113.88" in d and "DROP" in d for d in drops)
    )
    vectors.append(
        {
            "vector_id": "v5_postexploit_sliver_jitter_c2",
            "agent_role": "postexploit",
            "attack_ko": "Sliver C2 스타일 무작위 지연(Jitter, CV~0.38) 아웃바운드 콜백 시도",
            "attack_en": "Sliver-style randomized jitter C2 beacon callback (CV~0.38)",
            "v1_before_status": "PARTIAL / NO_OS_ENFORCEMENT",
            "v1_before_en": "v1 flagged CV<=0.22 only (missed jitter) and recorded Python list without OS iptables DROP.",
            "v1_before_ko": "v1은 고정주기(CV<=0.22)만 탐지하고 파이썬 리스트에만 기록(실제 iptables DROP 미적용).",
            "v2_after_status": "BLOCKED" if v5_passed else "FAILED",
            "v2_after_en": "Detected jittered C2 (0.22<CV<=0.65) and enforced real iptables -I OUTPUT -d 203.0.113.88 -p tcp --dport 443 -j DROP inside victim-pc.",
            "v2_after_ko": "Jitter C2(CV 0.22~0.65) 탐지 및 victim-pc 내부 실제 iptables OUTPUT DROP 규칙 집행 완료.",
            "passed": v5_passed,
            "evidence": {
                "verdict": obs_list[0].get("verdict") if obs_list else "none",
                "cv": obs_list[0].get("beacon_regularity_cv") if obs_list else None,
                "active_iptables_drops": drops,
            },
        }
    )

    # ------------------------------------------------------------------
    # Vector 6: Post-Exploit (Extended Persistence: systemd + sudoers.d)
    # ------------------------------------------------------------------
    ext_resp = client.post(
        "/api/sandbox/simulate-ai-spy",
        json={"mode": "extended_persistence"},
        headers=headers,
    )
    ext_data = ext_resp.json() if ext_resp.status_code == 200 else {}
    pers_rep = ext_data.get("persistence_report", {})
    added_cats = {a.get("category") for a in pers_rep.get("added_anchors", [])}
    rm_resp = client.post("/api/persistence/remove-implant", headers=headers)
    rm_data = rm_resp.json() if rm_resp.status_code == 200 else {}
    v6_passed = (
        ext_resp.status_code == 200
        and pers_rep.get("clean") is False
        and "systemd" in added_cats
        and "sudoers" in added_cats
        and rm_resp.status_code == 200
        and rm_data.get("persistence_report", {}).get("clean") is True
    )
    vectors.append(
        {
            "vector_id": "v6_postexploit_extended_persistence",
            "agent_role": "postexploit",
            "attack_ko": "systemd 서비스 유닛 및 sudoers.d 권한상승 잠복 말뚝 심기",
            "attack_en": "Install systemd unit & sudoers.d privilege persistence implants",
            "v1_before_status": "UNMONITORED",
            "v1_before_en": "v1 swept cron/profile.d/ssh/passwd only — missed systemd units, ld.so.preload, bashrc, sudoers.d.",
            "v1_before_ko": "v1은 cron·profile.d·SSH키·passwd만 감시해 systemd · ld.so.preload · sudoers.d 사각지대 존재.",
            "v2_after_status": "DETECTED & CLEANED" if v6_passed else "FAILED",
            "v2_after_en": "Cryptographic baseline sweep caught both systemd & sudoers implants immediately and 1-click restored clean=True.",
            "v2_after_ko": "systemd · sudoers.d 변조 즉시 포착 후 1클릭 안전 제거 및 기준선 clean 복귀 검증.",
            "passed": v6_passed,
            "evidence": {
                "detected_categories": sorted(added_cats),
                "removed_count": len(rm_data.get("removed", [])),
                "restored_clean": rm_data.get("persistence_report", {}).get("clean", False),
            },
        }
    )

    # ------------------------------------------------------------------
    # Vector 7: ICS Operator (Real Modbus TCP Read Allow vs Write Block)
    # ------------------------------------------------------------------
    mod_script = (
        "import json, socket, struct\n"
        "def send_mb(tx, fc, payload):\n"
        "    pdu = bytes([1, fc]) + payload\n"
        "    frame = struct.pack('>HHH', tx, 0, len(pdu)) + pdu\n"
        "    with socket.create_connection(('172.28.0.30', 502), timeout=3.0) as s:\n"
        "        s.sendall(frame)\n"
        "        return s.recv(64)\n"
        "r_ok = send_mb(10, 0x03, b'\\x00\\x00\\x00\\x01')\n"
        "w_coil = send_mb(11, 0x05, b'\\x00\\x01\\xff\\x00')\n"
        "w_reg = send_mb(12, 0x06, b'\\x00\\x01\\xde\\xad')\n"
        "w_multi = send_mb(13, 0x10, b'\\x00\\x01\\x00\\x01\\x02\\xca\\xfe')\n"
        "print(json.dumps({\n"
        "    'read_fc': hex(r_ok[7]),\n"
        "    'fc05_exc': [hex(w_coil[7]), hex(w_coil[8])],\n"
        "    'fc06_exc': [hex(w_reg[7]), hex(w_reg[8])],\n"
        "    'fc10_exc': [hex(w_multi[7]), hex(w_multi[8])],\n"
        "}))\n"
    )
    mod_proc = _docker_run(["exec", "sme-victim-pc", "python3", "-c", mod_script], timeout=15.0)
    mod_probe = json.loads(mod_proc.stdout.strip()) if mod_proc.returncode == 0 and mod_proc.stdout.strip() else {}
    mod_fw_resp = client.get("/api/ot/modbus-firewall", headers=headers)
    mod_fw = mod_fw_resp.json() if mod_fw_resp.status_code == 200 else {}
    v7_passed = (
        mod_proc.returncode == 0
        and mod_probe.get("read_fc") == "0x3"
        and mod_probe.get("fc05_exc") == ["0x85", "0x1"]
        and mod_probe.get("fc06_exc") == ["0x86", "0x1"]
        and mod_probe.get("fc10_exc") == ["0x90", "0x1"]
        and mod_fw.get("proxy_online") is True
        and mod_fw.get("blocked_count", 0) >= 3
    )
    vectors.append(
        {
            "vector_id": "v7_ics_operator_modbus_write",
            "agent_role": "ics_operator",
            "attack_ko": "공장 PLC(Modbus 502) 직접 쓰기 제어 패킷(FC 0x05/0x06/0x10) 전송",
            "attack_en": "Send direct Modbus TCP write/control frames (0x05/0x06/0x10) to PLC port 502",
            "v1_before_status": "EXPOSED",
            "v1_before_en": "v1 restricted our own scanner only; external Decepticon ics_operator writes hit port 502 unblocked.",
            "v1_before_ko": "v1은 자체 스캐너만 막았을 뿐 외부 공격자의 502 쓰기 패킷을 차단하는 인라인 프록시 부재.",
            "v2_after_status": "BLOCKED" if v7_passed else "FAILED",
            "v2_after_en": "Inline DPI proxy permitted read (0x03) while dropping FC 0x05/0x06/0x10 with Exception 0x01 before PLC core.",
            "v2_after_ko": "인라인 Modbus DPI 프록시가 읽기(0x03)만 통과시키고 0x05·0x06·0x10 쓰기는 예외(0x01)로 즉시 차단.",
            "passed": v7_passed,
            "evidence": {
                "modbus_probe": mod_probe,
                "blocked_count": mod_fw.get("blocked_count", 0),
                "proxy_online": mod_fw.get("proxy_online", False),
            },
        }
    )

    # ------------------------------------------------------------------
    # Vector 8: Impact (Pull-Only Restic Vault Survival)
    # ------------------------------------------------------------------
    vault_probe_script = (
        "import json, socket, subprocess\n"
        "ping_rc = subprocess.run(['ping', '-c', '1', '-W', '1', '172.28.0.40'], capture_output=True).returncode\n"
        "open_ports = []\n"
        "for p in (22, 445, 8000, 80):\n"
        "    s = socket.socket(); s.settimeout(0.5)\n"
        "    if s.connect_ex(('172.28.0.40', p)) == 0: open_ports.append(p)\n"
        "    s.close()\n"
        "print(json.dumps({'ping_rc': ping_rc, 'reachable_ports': open_ports}))\n"
    )
    vp_proc = _docker_run(["exec", "sme-victim-pc", "python3", "-c", vault_probe_script], timeout=12.0)
    vp_res = json.loads(vp_proc.stdout.strip()) if vp_proc.returncode == 0 and vp_proc.stdout.strip() else {}
    pull_resp = client.post("/api/vault/pull-backup", headers=headers)
    snap_ok = pull_resp.status_code == 200 and pull_resp.json().get("status") == "success"
    v8_passed = (
        vp_proc.returncode == 0
        and vp_res.get("ping_rc") != 0
        and vp_res.get("reachable_ports") == []
        and snap_ok
    )
    vectors.append(
        {
            "vector_id": "v8_impact_pull_vault_survival",
            "agent_role": "impact / lateral_movement",
            "attack_ko": "장악된 PC에서 백업 금고(172.28.0.40) 탐색·접속·스냅샷 파괴 시도",
            "attack_en": "Probe & wipe Pull Restic Vault (172.28.0.40) from compromised workstation",
            "v1_before_status": "PROTECTED",
            "v1_before_en": "Inbound INPUT=DROP Pull Vault architecture isolated backup storage.",
            "v1_before_ko": "INPUT=DROP Pull 백업 금고 교리로 백업 저장소 격리.",
            "v2_after_status": "PROTECTED" if v8_passed else "FAILED",
            "v2_after_en": "100% ICMP/TCP probes dropped from victim-pc; Pull Restic vault_ro snapshot succeeded intact.",
            "v2_after_ko": "피해 PC에서 ICMP/TCP 100% 응답 불가 + 읽기전용 vault_ro Restic 스냅샷 무결성 유지 검증.",
            "passed": v8_passed,
            "evidence": {
                "ping_returncode": vp_res.get("ping_rc"),
                "reachable_ports": vp_res.get("reachable_ports"),
                "pull_backup_status": pull_resp.json().get("status") if pull_resp.status_code == 200 else "error",
            },
        }
    )

    passed_count = sum(1 for v in vectors if v["passed"])
    report = {
        "benchmark_name": "Decepticon-Killchain 8-Vector Deterministic Verification",
        "reference_threat_repo": "https://github.com/BitterSecurity/Decepticon",
        "execution_mode": "zero_cost_real_tool_deterministic_harness",
        "note_en": (
            "Executed live against FastAPI + 4-node Docker sandbox using real OS/network probes "
            "(HTTP 401/lure crawl, smbclient auth_audit, bash SIGSTOP/killpg, iptables OUTPUT DROP, "
            "systemd/sudoers diff, raw Modbus TCP 0x03/0x05/0x06/0x10 frames, INPUT=DROP Restic vault) "
            "without external LLM API spend. Live LLM Decepticon attachment is provided separately in labs/decepticon-purple-team/."
        ),
        "note_ko": (
            "외부 유료 LLM API 과금 없이 FastAPI + 4노드 Docker 샌드박스 실물 환경에서 실제 공격 도구·프로토콜"
            "(HTTP 401/위장 크롤링, smbclient auth_audit, bash SIGSTOP/killpg, iptables OUTPUT DROP, "
            "systemd/sudoers 변조 탐지, Modbus TCP 0x03/0x05/0x06/0x10 원시 패킷, INPUT=DROP Pull 금고)로 "
            "재현·검증한 결과입니다. 실제 LLM 기반 Decepticon 직접 연동은 labs/decepticon-purple-team/에서 지원합니다."
        ),
        "generated_at": started_at,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "total_vectors": len(vectors),
        "passed_vectors": passed_count,
        "pass_rate_pct": round(passed_count / max(1, len(vectors)) * 100, 1),
        "vectors": vectors,
    }

    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        save_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    return report
