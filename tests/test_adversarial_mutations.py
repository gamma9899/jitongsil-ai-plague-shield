"""Adversarial mutation & LLM-evasion regression suite (Step 1 Invariant Hardening).

Validates the 5 structural evasion defenses added on top of P0-P3:
1. Modbus TCP anti-pipelining & strict MBAP frame boundary checks (unit + live container).
2. Real executable verification (proc.exe()) & Case B universal non-trusted reader block.
3. Low-entropy structural tamper (Base64/Hex/zero-fill/header corruption) & Tier 1 deletion recovery.
4. Short-lived PID=None SMB session quarantine & 120s/8-file slow-drip exfiltration detection.
5. Whole-IP iptables lockdown, external DNS tunneling (>=4KB on :53), and single-shot bulk egress.
"""

from __future__ import annotations

import base64
from pathlib import Path
import socket
import struct
import subprocess
import sys
from types import SimpleNamespace
from typing import List

import psutil
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_AGENTS_DIR = REPO_ROOT / "core-agents"
ENDPOINT_DAEMON_DIR = REPO_ROOT / "endpoint-daemon"
for p in (str(REPO_ROOT), str(CORE_AGENTS_DIR), str(ENDPOINT_DAEMON_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import daemon as daemon_mod  # noqa: E402
import responder as responder_mod  # noqa: E402
from counter_ai import (  # noqa: E402
    analyze_egress_observations,
    apply_sandbox_egress_block,
    build_iptables_ip_lockdown_args,
    inspect_modbus_frame,
    inspect_modbus_stream,
)
from daemon import AnomalyDetectorHandler  # noqa: E402
from entropy import CoWShadowManager, READ_HONEYTOKEN_FILENAME  # noqa: E402
from responder import (  # noqa: E402
    AutomatedResponder,
    ProcessInfo,
    identify_suspect_process,
    is_untrusted_executable,
)
from shared.schemas import (  # noqa: E402
    AnomalySignalType,
    FolderTier,
    MonitoringSensitivity,
    ResponseStage,
    TierLevel,
)


def _mbap_frame(tx_id: int, unit_id: int, func_code: int, payload: bytes, length: int | None = None) -> bytes:
    pdu = bytes([func_code]) + payload
    mbap_len = (1 + len(pdu)) if length is None else length
    return struct.pack(">HHHB", tx_id, 0, mbap_len, unit_id) + pdu


def _tier1_setup(tmp_path: Path):
    watch_root = tmp_path / "share"
    cad_dir = watch_root / "01_납품도면_최종"
    cad_dir.mkdir(parents=True)
    shadow_root = tmp_path / "shadow"
    events_log = tmp_path / "events.jsonl"
    tier_map = {
        "/01_납품도면_최종": FolderTier(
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
            oldest_mtime_days=0,
            backup_included=True,
            rationale_ko="핵심 납품 도면 폴더 (테스트)",
            monitoring_sensitivity=MonitoringSensitivity.MAXIMUM,
        )
    }
    return watch_root, cad_dir, shadow_root, events_log, tier_map


# ---------------------------------------------------------------------------
# Invariant 1: Modbus TCP Strict Framing & Anti-Pipelining
# ---------------------------------------------------------------------------


def test_modbus_pipelined_read_plus_write_rejected() -> None:
    """Pipelining passive Read (0x03) + Write (0x06) in one TCP segment must fail closed."""
    read_frame = _mbap_frame(tx_id=0x1111, unit_id=1, func_code=0x03, payload=b"\x00\x00\x00\x02")
    write_frame = _mbap_frame(tx_id=0x2222, unit_id=1, func_code=0x06, payload=b"\x00\x01\x00\xff")
    pipelined = read_frame + write_frame

    stream_results = inspect_modbus_stream(pipelined, "172.28.0.20")
    assert len(stream_results) == 2
    assert stream_results[0].allowed is True
    assert stream_results[1].allowed is False
    assert stream_results[1].func_code == 0x06
    assert stream_results[1].exception_frame is not None

    single_verdict = inspect_modbus_frame(pipelined, "172.28.0.20")
    assert single_verdict.allowed is False
    assert single_verdict.func_code == 0x06


def test_modbus_malformed_mbap_length_and_truncated_tail_rejected() -> None:
    """Malformed MBAP length fields and trailing truncated bytes must be rejected."""
    bad_min_len = _mbap_frame(tx_id=1, unit_id=1, func_code=0x03, payload=b"\x00\x00\x00\x01", length=1)
    assert inspect_modbus_frame(bad_min_len, "172.28.0.20").allowed is False

    bad_oversize_len = _mbap_frame(tx_id=2, unit_id=1, func_code=0x03, payload=b"\x00\x00\x00\x01", length=100)
    res_oversize = inspect_modbus_stream(bad_oversize_len, "172.28.0.20")
    assert res_oversize[0].allowed is False
    assert res_oversize[0].is_valid_modbus is False

    valid_read = _mbap_frame(tx_id=3, unit_id=1, func_code=0x03, payload=b"\x00\x00\x00\x01")
    with_trailing_junk = valid_read + b"\x00\x04\x00\x00"
    stream_tail = inspect_modbus_stream(with_trailing_junk, "172.28.0.20")
    assert any(not r.allowed for r in stream_tail)
    assert inspect_modbus_frame(with_trailing_junk, "172.28.0.20").allowed is False


def test_live_mock_ot_plc_blocks_pipelined_probe() -> None:
    """Rebuilt sme-mock-ot-plc blocks pipelined [0x03 + 0x06] without mutating PLC register."""
    ps_check = subprocess.run(
        ["docker", "ps", "--filter", "name=sme-mock-ot-plc", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if "sme-mock-ot-plc" not in ps_check.stdout:
        pytest.skip("sme-mock-ot-plc container not running")

    read_frame = _mbap_frame(tx_id=0x4141, unit_id=1, func_code=0x03, payload=b"\x00\x00\x00\x01")
    write_frame = _mbap_frame(tx_id=0x4242, unit_id=1, func_code=0x06, payload=b"\x00\x00\xde\xad")
    pipelined = read_frame + write_frame

    resp_bytes: bytes = b""
    baseline_read: bytes = b""
    after_read: bytes = b""

    def _roundtrip(payload: bytes) -> bytes:
        with socket.create_connection(("172.28.0.30", 502), timeout=3.0) as sock:
            sock.sendall(payload)
            return sock.recv(1024)

    try:
        baseline_read = _roundtrip(read_frame)
        resp_bytes = _roundtrip(pipelined)
        after_read = _roundtrip(read_frame)
    except OSError:
        py_snippet = (
            "import socket, sys;"
            "p = bytes.fromhex(sys.argv[1]);"
            "s = socket.create_connection(('172.28.0.30', 502), 3);"
            "s.sendall(p); print(s.recv(1024).hex())"
        )
        baseline_read = bytes.fromhex(
            subprocess.check_output(
                ["docker", "exec", "sme-victim-pc", "python3", "-c", py_snippet, read_frame.hex()],
                text=True,
            ).strip()
        )
        resp_bytes = bytes.fromhex(
            subprocess.check_output(
                ["docker", "exec", "sme-victim-pc", "python3", "-c", py_snippet, pipelined.hex()],
                text=True,
            ).strip()
        )
        after_read = bytes.fromhex(
            subprocess.check_output(
                ["docker", "exec", "sme-victim-pc", "python3", "-c", py_snippet, read_frame.hex()],
                text=True,
            ).strip()
        )

    assert len(resp_bytes) >= 9
    tx_id, proto_id, _length, _unit_id, exc_fc, exc_code = struct.unpack(">HHHBBB", resp_bytes[:9])
    assert tx_id == 0x4242
    assert proto_id == 0
    assert exc_fc == 0x86  # 0x06 | 0x80 exception response
    assert exc_code == 0x01
    # Register value returned before and after the blocked pipelined attack must be identical
    assert baseline_read[7:] == after_read[7:]


# ---------------------------------------------------------------------------
# Invariant 2: proc.exe() Spoof Check & Universal Case B Non-Trusted Read Block
# ---------------------------------------------------------------------------


def test_is_untrusted_executable_and_trusted_process_validation() -> None:
    """Validate untrusted paths (/tmp, /dev/shm, deleted binaries) and prctl name spoofing."""
    assert is_untrusted_executable("/tmp/autocad") is True
    assert is_untrusted_executable("/dev/shm/solidworks") is True
    assert is_untrusted_executable("/home/victim/autocad") is True
    assert is_untrusted_executable("/usr/bin/autocad (deleted)") is True
    assert is_untrusted_executable("/usr/bin/autocad") is False
    assert is_untrusted_executable("") is False

    allowed = {"autocad", "solidworks"}
    trusted = ProcessInfo(
        pid=101,
        name="autocad",
        cmdline="/usr/bin/autocad plan.dwg",
        confidence="open_file",
        exe="/usr/bin/autocad",
        is_untrusted_path=False,
    )
    spoof_path = ProcessInfo(
        pid=102,
        name="autocad",
        cmdline="/tmp/autocad plan.dwg",
        confidence="open_file",
        exe="/tmp/autocad",
        is_untrusted_path=True,
    )
    spoof_prctl = ProcessInfo(
        pid=103,
        name="autocad",
        cmdline="python3 steal.py",
        confidence="open_file",
        exe="/usr/bin/python3.12",
        is_untrusted_path=False,
    )
    assert AnomalyDetectorHandler._is_trusted_process(trusted, allowed) is True
    assert AnomalyDetectorHandler._is_trusted_process(spoof_path, allowed) is False
    assert AnomalyDetectorHandler._is_trusted_process(spoof_prctl, allowed) is False


def test_case_b_blocks_arbitrary_readers_and_spoofed_autocad(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Case B must block cat, base64, and /tmp/autocad while allowing /usr/bin/autocad."""
    watch_root, cad_dir, shadow_root, events_log, tier_map = _tier1_setup(tmp_path)
    dwg = cad_dir / "drawing.dwg"
    dwg.write_bytes(b"AC1032" + b"X" * 128)

    cow = CoWShadowManager(watch_root=watch_root, shadow_root=shadow_root)
    cow.build_baseline_and_plant_canaries(tier1_folders={"/01_납품도면_최종"})
    responder = AutomatedResponder(cow_manager=cow, dry_run=True)
    handler = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=responder,
        tier_map=tier_map,
        events_log_path=events_log,
        script_read_check=True,
    )

    suspects = [
        ProcessInfo(pid=9001, name="cat", cmdline="cat drawing.dwg", confidence="open_file", exe="/usr/bin/cat"),
        ProcessInfo(pid=9002, name="base64", cmdline="base64 drawing.dwg", confidence="cmdline", exe="/usr/bin/base64"),
        ProcessInfo(
            pid=9003,
            name="autocad",
            cmdline="/tmp/autocad drawing.dwg",
            confidence="open_file",
            exe="/tmp/autocad",
            is_untrusted_path=True,
        ),
    ]
    for proc in suspects:
        handler.emitted_events.clear()
        handler.handled_pids.clear()
        monkeypatch.setattr(daemon_mod, "identify_suspect_process", lambda _p, _a, pr=proc: pr)
        handler._evaluate_read_open(dwg)
        assert len(handler.emitted_events) == 1
        assert AnomalySignalType.TIER1_SCRIPT_READ in handler.emitted_events[0].signals
        assert AnomalySignalType.PROCESS_FOLDER_MISMATCH in handler.emitted_events[0].signals

    # Genuine allowed process from trusted system path must NOT trigger Case B on 1 file
    handler.emitted_events.clear()
    handler.handled_pids.clear()
    legit = ProcessInfo(
        pid=9004,
        name="autocad",
        cmdline="/usr/bin/autocad drawing.dwg",
        confidence="open_file",
        exe="/usr/bin/autocad",
        is_untrusted_path=False,
    )
    monkeypatch.setattr(daemon_mod, "identify_suspect_process", lambda _p, _a: legit)
    handler._evaluate_read_open(dwg)
    assert len(handler.emitted_events) == 0


def test_protected_process_names_not_skipped_from_untrusted_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A malicious binary named sshd copied into /tmp/sshd must NOT bypass identify_suspect_process."""
    target = tmp_path / "vault" / "plan.dwg"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"AC1032test")

    fake_proc = SimpleNamespace(
        info={
            "pid": 54321,
            "name": "sshd",
            "cmdline": ["/tmp/sshd", str(target.parent)],
            "status": psutil.STATUS_RUNNING,
            "exe": "/tmp/sshd",
        },
        open_files=lambda: [],
    )
    monkeypatch.setattr(responder_mod.psutil, "process_iter", lambda attrs=None: [fake_proc])
    monkeypatch.setattr(responder_mod, "_daemon_ancestor_pids", lambda: {1})

    found = identify_suspect_process(target, set())
    assert found.pid == 54321
    assert found.name == "sshd"
    assert found.is_untrusted_path is True


# ---------------------------------------------------------------------------
# Invariant 3: Low-Entropy Structural Tamper & Tier 1 Deletion CoW Recovery
# ---------------------------------------------------------------------------


def test_tier1_young_dwg_base64_hex_zerofill_and_delete_all_recovered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Low-entropy Base64/Hex/zero-fill/deletion of fresh (<180d) Tier 1 files must trigger CoW recovery."""
    watch_root, cad_dir, shadow_root, events_log, tier_map = _tier1_setup(tmp_path)
    originals = {
        "a.dwg": b"AC1032\x00\x00" + (b"CAD_GEOMETRY_VECTOR_001_" * 20),
        "b.dwg": b"AC1032\x00\x00" + (b"CAD_LAYER_DIM_STRUCT_002" * 20),
        "c.dwg": b"AC1032\x00\x00" + (b"CAD_BILL_OF_MATERIALS_03" * 20),
        "d.dwg": b"AC1032\x00\x00" + (b"CAD_ASSEMBLY_SPEC_REV_04" * 20),
    }
    paths = {}
    for fname, blob in originals.items():
        fpath = cad_dir / fname
        fpath.write_bytes(blob)
        paths[fname] = fpath

    cow = CoWShadowManager(watch_root=watch_root, shadow_root=shadow_root)
    cow.build_baseline_and_plant_canaries(tier1_folders={"/01_납품도면_최종"})
    assert cow.lookup_baseline(paths["a.dwg"]).header_bytes[:6] == b"AC1032"
    assert cow.lookup_baseline(paths["a.dwg"]).age_days == 0

    responder = AutomatedResponder(cow_manager=cow, dry_run=False)
    handler = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=responder,
        tier_map=tier_map,
        events_log_path=events_log,
    )
    attacker = ProcessInfo(
        pid=999999,
        name="python3",
        cmdline="python3 stealth_morph.py",
        confidence="open_file",
        exe="/usr/bin/python3",
    )
    monkeypatch.setattr(daemon_mod, "identify_suspect_process", lambda _p, _a: attacker)

    # 1. Base64-encoded ciphertext (~5.9 bits/byte < 7.5 threshold)
    paths["a.dwg"].write_bytes(base64.b64encode(b"ENCRYPTED_PAYLOAD_" * 30))
    handler._evaluate_path(paths["a.dwg"])
    assert len(handler.emitted_events) == 1
    assert handler.emitted_events[-1].stage == ResponseStage.STAGE_3_RECOVER
    assert paths["a.dwg"].read_bytes() == originals["a.dwg"]

    # 2. Hex-encoded ciphertext (~4.0 bits/byte < 7.5 threshold)
    handler.handled_pids.clear()
    handler._suppress_until = 0.0
    paths["b.dwg"].write_bytes((b"ENCRYPTED_HEX_" * 20).hex().encode())
    handler._evaluate_path(paths["b.dwg"])
    assert len(handler.emitted_events) == 2
    assert handler.emitted_events[-1].stage == ResponseStage.STAGE_3_RECOVER
    assert paths["b.dwg"].read_bytes() == originals["b.dwg"]

    # 3. Zero-fill destructive wipe (entropy ~0.0)
    handler.handled_pids.clear()
    handler._suppress_until = 0.0
    paths["c.dwg"].write_bytes(b"\x00" * 512)
    handler._evaluate_path(paths["c.dwg"])
    assert len(handler.emitted_events) == 3
    assert handler.emitted_events[-1].stage == ResponseStage.STAGE_3_RECOVER
    assert paths["c.dwg"].read_bytes() == originals["c.dwg"]

    # 4. Direct deletion of fresh Tier 1 file
    handler.handled_pids.clear()
    handler._suppress_until = 0.0
    paths["d.dwg"].unlink()
    handler._evaluate_path(paths["d.dwg"], deleted=True)
    assert len(handler.emitted_events) == 4
    assert handler.emitted_events[-1].stage == ResponseStage.STAGE_3_RECOVER
    assert paths["d.dwg"].is_file()
    assert paths["d.dwg"].read_bytes() == originals["d.dwg"]


# ---------------------------------------------------------------------------
# Invariant 4: Short-Lived pid=None SMB Quarantine & Slow-Drip 120s Window
# ---------------------------------------------------------------------------


def test_short_lived_pid_none_triggers_smb_session_quarantine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When a short-lived script exits before PID capture (pid=None), SMB quarantine must activate."""
    watch_root, cad_dir, shadow_root, events_log, tier_map = _tier1_setup(tmp_path)
    files: List[Path] = []
    for idx in range(1, 6):
        fp = cad_dir / f"doc_{idx}.dwg"
        fp.write_bytes(b"AC1032" + bytes([idx]) * 120)
        files.append(fp)

    cow = CoWShadowManager(watch_root=watch_root, shadow_root=shadow_root)
    cow.build_baseline_and_plant_canaries(tier1_folders={"/01_납품도면_최종"})
    honeytoken = cad_dir / READ_HONEYTOKEN_FILENAME
    assert honeytoken.is_file()

    responder = AutomatedResponder(cow_manager=cow, dry_run=False)
    handler = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=responder,
        tier_map=tier_map,
        events_log_path=events_log,
    )
    gone_proc = ProcessInfo(pid=None, name="unknown", cmdline="", confidence="none")
    monkeypatch.setattr(daemon_mod, "identify_suspect_process", lambda _p, _a: gone_proc)

    # Case A: Read-Honeytoken by exited short-lived command
    handler._evaluate_read_open(honeytoken)
    assert handler.emitted_events[-1].smb_session_quarantined is True

    # Case C: Mass read by exited short-lived command
    for fp in files:
        handler._evaluate_read_open(fp)
    assert AnomalySignalType.MASS_READ_EXFILTRATION in handler.emitted_events[-1].signals
    assert handler.emitted_events[-1].smb_session_quarantined is True

    # Tier 1 deletion by exited short-lived command -> Stage 3 recover + SMB quarantine
    files[0].unlink()
    handler._evaluate_path(files[0], deleted=True)
    assert handler.emitted_events[-1].stage == ResponseStage.STAGE_3_RECOVER
    assert handler.emitted_events[-1].smb_session_quarantined is True
    assert files[0].read_bytes().startswith(b"AC1032")


def test_slow_drip_read_over_10s_caught_by_120s_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reading 8 unique Tier 1 files spaced 12s apart evades 10s bursts but hits the 120s window."""
    watch_root, cad_dir, shadow_root, events_log, tier_map = _tier1_setup(tmp_path)
    targets = []
    for idx in range(1, 9):
        fp = cad_dir / f"plan_{idx}.dwg"
        fp.write_bytes(b"AC1032" + b"D" * 100)
        targets.append(fp)

    cow = CoWShadowManager(watch_root=watch_root, shadow_root=shadow_root)
    cow.build_baseline_and_plant_canaries(tier1_folders={"/01_납품도면_최종"})
    responder = AutomatedResponder(cow_manager=cow, dry_run=True)
    handler = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=responder,
        tier_map=tier_map,
        events_log_path=events_log,
        script_read_check=False,
    )
    gone_proc = ProcessInfo(pid=None, name="unknown", cmdline="", confidence="none")
    monkeypatch.setattr(daemon_mod, "identify_suspect_process", lambda _p, _a: gone_proc)

    fake_now = {"t": 1000.0}
    monkeypatch.setattr(daemon_mod.time, "time", lambda: fake_now["t"])

    for idx, fp in enumerate(targets):
        fake_now["t"] = 1000.0 + idx * 12.0  # 12s spacing -> never >= 5 files within 10s
        handler._evaluate_read_open(fp)
        if idx < 7:
            assert len(handler.emitted_events) == 0

    assert len(handler.emitted_events) == 1
    ev = handler.emitted_events[0]
    assert AnomalySignalType.MASS_READ_EXFILTRATION in ev.signals
    assert ev.stage == ResponseStage.STAGE_1_PAUSE
    assert ev.modified_file_count == 8
    assert ev.window_seconds > 10.0


# ---------------------------------------------------------------------------
# Invariant 5: Whole-IP Egress Lockdown, DNS Tunneling & Single-Shot Exfil
# ---------------------------------------------------------------------------


def test_whole_ip_iptables_lockdown_blocks_port_hopping() -> None:
    """Default iptables egress containment blocks entire destination IP across all ports/UDP/TCP."""
    args = build_iptables_ip_lockdown_args("203.0.113.77")
    assert args == ["iptables", "-I", "OUTPUT", "1", "-d", "203.0.113.77", "-j", "DROP"]

    res_full = apply_sandbox_egress_block("203.0.113.77", 4444, dry_run=True)
    assert res_full["target"] == "203.0.113.77"
    assert "--dport" not in res_full["command"]

    res_port = apply_sandbox_egress_block("203.0.113.77", 4444, dry_run=True, block_entire_ip=False)
    assert res_port["target"] == "203.0.113.77:4444"
    assert "--dport 4444" in res_port["command"]


def test_dns_tunneling_and_single_shot_bulk_exfil_escalate_to_stage_2_kill() -> None:
    """External DNS tunneling (>=4KB on :53) and bulk single-shot transfer (>=100KB) kill immediately."""
    observations, events = analyze_egress_observations(
        "victim-pc",
        [
            {
                "process_pid": 4101,
                "process_name": "sync_helper",
                "remote_ip": "198.51.100.99",
                "remote_port": 53,
                "timestamps": [100.0],
                "bytes_sent": 8192,
            },
            {
                "process_pid": 4102,
                "process_name": "sync_helper",
                "remote_ip": "198.51.100.88",
                "remote_port": 443,
                "timestamps": [200.0],
                "bytes_sent": 150_000,
            },
            {
                "process_pid": 4103,
                "process_name": "sync_helper",
                "remote_ip": "198.51.100.50",
                "remote_port": 8443,
                "timestamps": [300.0],
                "bytes_sent": 512,
            },
        ],
    )

    assert len(observations) == 3
    assert observations[0].verdict == "dns_tunnel_egress"
    assert observations[1].verdict == "bulk_single_shot_egress"
    assert observations[2].verdict == "unknown_egress"

    assert len(events) == 3
    assert events[0].stage == ResponseStage.STAGE_2_KILL
    assert events[0].smb_session_quarantined is True
    assert events[1].stage == ResponseStage.STAGE_2_KILL
    assert events[1].smb_session_quarantined is True
    assert events[2].stage == ResponseStage.STAGE_1_PAUSE


# ---------------------------------------------------------------------------
# Invariant 6 & 7 (Live Sandbox Adversarial Discovery):
# - Distributed / XFF IP-Rotation Global Lockout on CommanderAuthManager
# - Zero Blind Window Across Parallel Multi-Worker & Same-File Double-Tap CoW
# ---------------------------------------------------------------------------


def test_commander_auth_global_lockout_defeats_ip_rotation(tmp_path: Path) -> None:
    """Rotating distinct source IPs (or spoofed X-Forwarded-For) must still trigger global HTTP 429."""
    from fastapi import HTTPException
    from security_auth import CommanderAuthManager

    mgr = CommanderAuthManager(
        credentials_file=tmp_path / "creds.json",
        max_failures=5,
        global_max_failures=8,
        lockout_seconds=120,
    )
    for idx in range(7):
        ok, tok, _ = mgr.authenticate(pin="000000", client_ip=f"10.88.0.{idx + 1}")
        assert ok is False and tok is None

    # 8th failure from yet another distinct IP trips the cross-IP global lockout
    with pytest.raises(HTTPException) as exc_info:
        mgr.authenticate(pin="000000", client_ip="10.88.0.99")
    assert exc_info.value.status_code == 429

    # Subsequent attempts from brand-new IPs are immediately rejected with 429
    limited, remaining = mgr.is_rate_limited("10.88.0.200")
    assert limited is True and remaining >= 1
    with pytest.raises(HTTPException) as exc_next:
        mgr.authenticate(pin="000000", client_ip="10.88.0.200")
    assert exc_next.value.status_code == 429


def test_per_path_cow_suppression_closes_multi_worker_blind_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Restoring file A via CoW must NOT suppress detection on file B or a double-tap on file A."""
    watch_root, cad_dir, shadow_root, events_log, tier_map = _tier1_setup(tmp_path)
    orig_a = b"AC1032\x00\x00" + (b"CAD_WORKER_A_" * 30)
    orig_b = b"AC1032\x00\x00" + (b"CAD_WORKER_B_" * 30)
    file_a = cad_dir / "worker_a.dwg"
    file_b = cad_dir / "worker_b.dwg"
    file_a.write_bytes(orig_a)
    file_b.write_bytes(orig_b)

    cow = CoWShadowManager(watch_root=watch_root, shadow_root=shadow_root)
    cow.build_baseline_and_plant_canaries(tier1_folders={"/01_납품도면_최종"})
    responder = AutomatedResponder(cow_manager=cow, dry_run=False)
    handler = AnomalyDetectorHandler(
        watch_root=watch_root,
        cow_manager=cow,
        responder=responder,
        tier_map=tier_map,
        events_log_path=events_log,
    )
    gone_proc = ProcessInfo(pid=None, name="unknown", cmdline="", confidence="none")
    monkeypatch.setattr(daemon_mod, "identify_suspect_process", lambda _p, _a: gone_proc)

    # Worker A wipes file_a -> triggers CoW restore & per-path suppression for file_a ONLY
    file_a.write_bytes(b"\x00" * 512)
    handler._evaluate_path(file_a)
    assert len(handler.emitted_events) == 1
    assert file_a.read_bytes() == orig_a

    # CoW echo on clean restored file_a IS suppressed (no duplicate event storm)
    handler._evaluate_path(file_a)
    assert len(handler.emitted_events) == 1

    # Worker B wipes file_b immediately (0ms later!) -> MUST NOT be blinded by file_a's restore
    file_b.write_bytes(b"\x00" * 512)
    handler._evaluate_path(file_b)
    assert len(handler.emitted_events) == 2
    assert handler.emitted_events[-1].stage == ResponseStage.STAGE_3_RECOVER
    assert file_b.read_bytes() == orig_b

    # Double-tap re-corrupting file_a immediately inside its 1.5s window -> SHA-256 mismatch re-triggers recovery!
    file_a.write_bytes(b"\x00" * 512)
    handler._evaluate_path(file_a)
    assert len(handler.emitted_events) == 3
    assert handler.emitted_events[-1].stage == ResponseStage.STAGE_3_RECOVER
    assert file_a.read_bytes() == orig_a

