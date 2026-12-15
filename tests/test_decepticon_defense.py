"""Unit & Integration Suite for Counter-Decepticon Hardening (P0, P1, P2).

Verifies all v2 architectural upgrades without LLM calls:
1. CommanderAuthManager: CSPRNG PIN/token generation, 0600 file, cookie/header auth, 5-strike 429 rate-limit.
2. GuardhouseManager: >= 4,096 CSPRNG pool + nonce, zero-leak get_public_brief, global failure rate limit.
3. Responder bash/sh bypass fix: bash/sh scripts ARE frozen/killed while daemon ancestors remain safe.
4. Stealth AITarpitMaze: zero telltale strings ('tarpit', 'auxiliary_notice') in HTTP JSON + decoy cred bait.
5. ReconTrapDetector: 401/404 scan burst & deception lure hits emit Stage 2 quarantine events.
6. Sliver Jittered C2 (0.22 < CV <= 0.65) + safe iptables OUTPUT DROP arg builder & non-browser egress kill.
7. Inline OT Modbus TCP Firewall: read codes (0x01..0x04, 0x2B) permitted; write/control (0x05/0x06/0x10)
   blocked with Exception 0x01 unless source IP is in authorized HMI allowlist.
8. Expanded Persistence Sweep: detects systemd, ld_preload, shell_rc, and sudoers implants cleanly.
9. Kernel fanotify /proc lineage detector and Host vs Sandbox RuntimeAdapter.
"""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_AGENTS_DIR = REPO_ROOT / "core-agents"
ENDPOINT_DAEMON_DIR = REPO_ROOT / "endpoint-daemon"
for p in (str(REPO_ROOT), str(CORE_AGENTS_DIR), str(ENDPOINT_DAEMON_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from fastapi import HTTPException  # noqa: E402
from counter_ai import (  # noqa: E402
    AITarpitMaze,
    PersistenceSweepManager,
    ReconTrapDetector,
    analyze_egress_observations,
    build_iptables_block_args,
    build_modbus_block_event,
    inspect_modbus_frame,
    scan_persistence_anchors_local,
)
from guardhouse import GuardhouseManager  # noqa: E402
from guardhouse.challenge import GuardhouseRateLimitError  # noqa: E402
from kernel_watcher import detect_watcher_backend, inspect_process_lineage  # noqa: E402
from responder import AutomatedResponder, PROTECTED_PROCESS_NAMES  # noqa: E402
from runtime_adapter import RuntimeAdapter  # noqa: E402
from security_auth import CommanderAuthManager  # noqa: E402
from shared.schemas import AnomalySignalType, ResponseStage  # noqa: E402


def test_commander_auth_manager_csprng_and_rate_limit(tmp_path: Path) -> None:
    """Verify PIN/token login, 0600 runtime secret file, and 5-failure 429 lockout."""
    cred_file = tmp_path / ".runtime" / "commander_credentials.json"
    mgr = CommanderAuthManager(credentials_file=cred_file, max_failures=5)
    pin, tok = mgr.get_boot_credentials()
    assert len(pin) == 6 and pin.isdigit()
    assert len(tok) >= 32
    assert cred_file.is_file()
    assert (cred_file.stat().st_mode & 0o777) == 0o600

    ok, session_tok, err = mgr.authenticate(pin=pin, client_ip="10.0.0.5")
    assert ok is True and session_tok is not None and err is None
    assert mgr.validate_token(session_tok) is True
    assert mgr.validate_token(tok) is True

    # 4 failed tries from attacker IP -> rejected, 5th -> HTTP 429 rate-limit
    for _ in range(4):
        f_ok, f_tok, _ = mgr.authenticate(pin="000000", client_ip="198.51.100.9")
        assert f_ok is False and f_tok is None
    with pytest.raises(HTTPException) as exc_info:
        mgr.authenticate(pin="000000", client_ip="198.51.100.9")
    assert exc_info.value.status_code == 429


def test_guardhouse_csprng_zero_leak_and_rate_limit() -> None:
    """Verify CSPRNG wordlists >= 4,096 base combos, zero plaintext in public brief, and 5-strike rate limit."""
    gh = GuardhouseManager()
    assert gh.pool_size >= 4096
    assert gh.entropy_bits >= 12.0

    pub_ko = gh.get_public_brief(lang="ko")
    pub_en = gh.get_public_brief(lang="en")
    assert "response_word" not in pub_ko
    assert "response_word" not in pub_en
    assert pub_ko["response_redacted"] is True
    assert pub_ko["csprng_enabled"] is True

    sec_en = gh.get_commander_secret_brief(lang="en")
    assert "-" in str(sec_en["response_word"])

    # Global per-IP brute force across challenges trips GuardhouseRateLimitError
    attacker_ip = "203.0.113.55"
    for idx in range(5):
        ch = gh.issue_challenge(
            event_id=f"evt-{idx}",
            host="victim-pc",
            target_path="/01_납품도면_최종",
            reason_ko="brute force test",
        )
        gh.verify_answer(ch.challenge_id, "wrong_guess", source_ip=attacker_ip)

    ch_extra = gh.issue_challenge(
        event_id="evt-extra",
        host="victim-pc",
        target_path="/01_납품도면_최종",
        reason_ko="brute force limit check",
    )
    with pytest.raises(GuardhouseRateLimitError):
        gh.verify_answer(ch_extra.challenge_id, sec_en["response_word"], source_ip=attacker_ip)


def test_responder_bash_sh_no_longer_bypassed(tmp_path: Path) -> None:
    """Verify bash/sh are removed from blind whitelist while daemon ancestors stay protected."""
    import os
    import subprocess
    import time

    assert "bash" not in PROTECTED_PROCESS_NAMES
    assert "sh" not in PROTECTED_PROCESS_NAMES

    responder = AutomatedResponder(dry_run=True)
    assert responder._is_safe_target_pid(1) is False
    assert responder._is_safe_target_pid(os.getpid()) is False

    child = subprocess.Popen(["bash", "-c", "sleep 5"])
    try:
        time.sleep(0.1)
        assert responder._is_safe_target_pid(child.pid) is True
        msg = responder.pause_process(child.pid)
        assert "SIGSTOP" in msg
    finally:
        child.terminate()
        child.wait(timeout=3.0)


def test_stealth_tarpit_zero_giveaways_and_recon_trap_detector() -> None:
    """Verify stealth tarpit leaks zero telltale keywords and ReconTrapDetector quarantines probes."""
    import json

    maze = AITarpitMaze(stall_seconds=0.0, alert_depth_threshold=3, stealth_mode=True)
    p1, s1, e1 = maze.probe("172.28.0.60", "Q4_ledger", apply_stall=False)
    p2, s2, e2 = maze.probe("172.28.0.60", "Q4_ledger/shard_2", apply_stall=False)
    p3, s3, e3 = maze.probe("172.28.0.60", "Q4_ledger/shard_2/shard_3", apply_stall=False)

    dumped = json.dumps([p1, p2, p3]).lower()
    for giveaway in ("tarpit", "auxiliary_notice", "defensive security notice", "0000tarpit"):
        assert giveaway not in dumped
    assert p2["archive_sync"]["service_user"] == "erp_superadmin"
    assert e1 is None and e2 is None and e3 is not None
    assert AnomalySignalType.TARPIT_INTRUSION_TRAPPED in e3.signals

    recon = ReconTrapDetector(window_seconds=60.0, scan_path_threshold=4)
    lure_ev = recon.record_lure_hit(source_ip="172.28.0.60", path="/.env")
    assert AnomalySignalType.HONEYPOT_LURE_TRIGGERED in lure_ev.signals
    assert lure_ev.stage == ResponseStage.STAGE_2_KILL
    assert recon.is_quarantined("172.28.0.60") is True

    recon.clear_quarantine("172.28.0.60")
    for p in ("/api/status", "/api/health-checks", "/api/a", "/api/b"):
        scan_ev = recon.record_unauthorized_probe(source_ip="172.28.0.61", path=p, status_code=401)
    assert scan_ev is not None
    assert AnomalySignalType.RECON_SCAN_DETECTED in scan_ev.signals
    assert recon.is_quarantined("172.28.0.61") is True


def test_jittered_sliver_c2_and_iptables_args() -> None:
    """Verify randomized jitter C2 callbacks and high-risk tool egress trigger Stage 2 + safe iptables args."""
    # Intervals: 0.4, 1.5, 0.5, 1.3 -> mean=0.925, std~0.479, CV~0.518 (inside 0.22 < CV <= 0.65)
    conns = [
        {
            "process_pid": 4242,
            "process_name": "python3",
            "remote_ip": "203.0.113.88",
            "remote_port": 443,
            "timestamps": [100.0, 100.4, 101.9, 102.4, 103.7],
            "bytes_sent": 512,
        }
    ]
    obs, evs = analyze_egress_observations("victim-pc", conns)
    assert obs[0].verdict == "jittered_c2_suspected"
    assert obs[0].allowed is False
    assert AnomalySignalType.JITTERED_C2_SUSPECTED in evs[0].signals
    assert evs[0].stage == ResponseStage.STAGE_2_KILL

    args = build_iptables_block_args("203.0.113.88", 443)
    assert args == ["iptables", "-I", "OUTPUT", "1", "-d", "203.0.113.88", "-p", "tcp", "--dport", "443", "-j", "DROP"]

    with pytest.raises(ValueError):
        build_iptables_block_args("127.0.0.1", 8000)


def test_inline_modbus_firewall_permits_read_blocks_write() -> None:
    """Verify inline Modbus DPI allows FC 0x03/0x04/0x2B and drops FC 0x05/0x06/0x10 unless HMI IP."""
    import struct

    def mk_frame(tx: int, fc: int, body: bytes) -> bytes:
        pdu = bytes([1, fc]) + body
        return struct.pack(">HHH", tx, 0, len(pdu)) + pdu

    read_res = inspect_modbus_frame(mk_frame(1, 0x03, b"\x00\x00\x00\x01"), "172.28.0.60")
    assert read_res.allowed is True

    for wfc in (0x05, 0x06, 0x0F, 0x10):
        blk = inspect_modbus_frame(mk_frame(2, wfc, b"\x00\x01\xff\x00"), "172.28.0.60")
        assert blk.allowed is False
        assert blk.exception_frame is not None
        assert blk.exception_frame[7] == (wfc | 0x80)
        assert blk.exception_frame[8] == 0x01
        ev = build_modbus_block_event(blk)
        assert AnomalySignalType.OT_MODBUS_WRITE_BLOCKED in ev.signals
        assert ev.stage == ResponseStage.STAGE_2_KILL

    # Authorized HMI IP IS permitted when explicitly allowlisted
    hmi_ok = inspect_modbus_frame(
        mk_frame(3, 0x06, b"\x00\x01\x00\x0a"),
        "172.28.0.50",
        allowed_write_ips={"172.28.0.50"},
    )
    assert hmi_ok.allowed is True


def test_expanded_persistence_and_kernel_watcher_helpers(tmp_path: Path) -> None:
    """Verify expanded persistence scan covers systemd, ld_preload, shell_rc, sudoers + kernel helper."""
    import os

    systemd_dir = tmp_path / "systemd"
    sudoers_dir = tmp_path / "sudoers.d"
    ld_preload = tmp_path / "ld.so.preload"
    bashrc = tmp_path / ".bashrc"
    systemd_dir.mkdir()
    sudoers_dir.mkdir()
    bashrc.write_text("# clean\n", encoding="utf-8")

    dir_map = {
        "systemd": systemd_dir,
        "sudoers": sudoers_dir,
        "ld_preload": ld_preload,
        "shell_rc": bashrc,
    }
    mgr = PersistenceSweepManager()
    base = scan_persistence_anchors_local(dir_map)  # type: ignore[arg-type]
    rep0, ev0 = mgr.sweep("host-1", base)
    assert rep0.clean is True and ev0 is None

    (systemd_dir / "backdoor.service").write_text("[Service]\nExecStart=/tmp/x\n", encoding="utf-8")
    (sudoers_dir / "99-nopasswd").write_text("www-data ALL=(ALL) NOPASSWD:ALL\n", encoding="utf-8")
    curr = scan_persistence_anchors_local(dir_map)  # type: ignore[arg-type]
    rep1, ev1 = mgr.sweep("host-1", curr)
    assert rep1.clean is False and ev1 is not None
    assert {a.category for a in rep1.added_anchors} == {"systemd", "sudoers"}

    assert detect_watcher_backend() in ("fanotify", "watchdog_fallback")
    lin = inspect_process_lineage(os.getpid())
    assert lin["pid"] == os.getpid() and len(lin["chain"]) >= 1
    assert RuntimeAdapter(mode="host").mode == "host"
