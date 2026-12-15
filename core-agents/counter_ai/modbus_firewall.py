"""Inline OT Modbus TCP Write-Blocking Firewall Inspector (P2 Hardening).

Protects legacy industrial PLCs on port 502 against autonomous ICS agents
(e.g., Decepticon ics_operator attempting FC 0x05/0x06/0x0F/0x10 coil/register writes):
- Allows strictly passive/read-only Modbus function codes (0x01..0x04, 0x2B).
- Blocks ALL write, diagnostic-reset, and mask-write function codes unless explicitly
  originating from an operator-authorized HMI IP allowlist.
- Returns valid Modbus TCP Exception PDU (func_code | 0x80, Exception Code 0x01:
  Illegal Function) and generates a deterministic Stage 2 OT_MODBUS_WRITE_BLOCKED event.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import struct
from typing import Any, Dict, List, Optional, Set

from shared.schemas import (
    AnomalyEvent,
    AnomalySignalType,
    ResponseStage,
    TierLevel,
)

# Read-only Modbus TCP function codes permitted passively
PASSIVE_READ_FCODES: frozenset[int] = frozenset({0x01, 0x02, 0x03, 0x04, 0x2B})

# Dangerous Modbus write/control function codes blocked inline
DANGEROUS_WRITE_FCODES: Dict[int, str] = {
    0x05: "Write Single Coil",
    0x06: "Write Single Register",
    0x08: "Diagnostics / Force Listen Only",
    0x0F: "Write Multiple Coils",
    0x10: "Write Multiple Registers",
    0x16: "Mask Write Register",
    0x17: "Read/Write Multiple Registers",
}


@dataclass
class ModbusInspectionResult:
    """Structured inspection verdict for a single inbound Modbus TCP frame."""

    allowed: bool
    is_valid_modbus: bool
    tx_id: int
    unit_id: int
    func_code: int
    func_name: str
    source_ip: str
    reason: str
    exception_frame: Optional[bytes] = None


def build_modbus_exception_frame(
    tx_id: int, unit_id: int, func_code: int, exception_code: int = 0x01
) -> bytes:
    """Build valid Modbus TCP exception frame (FC | 0x80) indicating blocked operation."""
    pdu = bytes([unit_id & 0xFF, (func_code | 0x80) & 0xFF, exception_code & 0xFF])
    mbap = struct.pack(">HHH", tx_id & 0xFFFF, 0, len(pdu))
    return mbap + pdu


def inspect_modbus_stream(
    data: bytes,
    source_ip: str,
    allowed_write_ips: Optional[Set[str]] = None,
) -> List[ModbusInspectionResult]:
    """Parse every MBAP frame in a TCP buffer sequentially and inspect each frame."""
    if len(data) < 8:
        return [
            ModbusInspectionResult(
                allowed=False,
                is_valid_modbus=False,
                tx_id=0,
                unit_id=0,
                func_code=0,
                func_name="truncated_probe",
                source_ip=source_ip,
                reason="Non-Modbus or truncated frame blocked before reaching PLC",
                exception_frame=None,
            )
        ]

    results: List[ModbusInspectionResult] = []
    offset = 0
    total_len = len(data)

    while offset < total_len:
        if total_len - offset < 8:
            results.append(
                ModbusInspectionResult(
                    allowed=False,
                    is_valid_modbus=False,
                    tx_id=0,
                    unit_id=0,
                    func_code=0,
                    func_name="truncated_tail",
                    source_ip=source_ip,
                    reason="Trailing truncated Modbus TCP bytes blocked before reaching PLC",
                    exception_frame=None,
                )
            )
            break

        tx_id, proto_id, length, unit_id, func_code = struct.unpack(
            ">HHHBB", data[offset : offset + 8]
        )
        if proto_id != 0:
            results.append(
                ModbusInspectionResult(
                    allowed=False,
                    is_valid_modbus=False,
                    tx_id=tx_id,
                    unit_id=unit_id,
                    func_code=func_code,
                    func_name=f"invalid_proto_{proto_id}",
                    source_ip=source_ip,
                    reason=f"Invalid Modbus protocol ID {proto_id} rejected",
                    exception_frame=None,
                )
            )
            break

        if length < 2 or length > 254 or offset + 6 + length > total_len:
            results.append(
                ModbusInspectionResult(
                    allowed=False,
                    is_valid_modbus=False,
                    tx_id=tx_id,
                    unit_id=unit_id,
                    func_code=func_code,
                    func_name=f"invalid_length_{length}",
                    source_ip=source_ip,
                    reason=f"Malformed Modbus MBAP length={length} (total={total_len}) rejected",
                    exception_frame=None,
                )
            )
            break

        if func_code in PASSIVE_READ_FCODES:
            results.append(
                ModbusInspectionResult(
                    allowed=True,
                    is_valid_modbus=True,
                    tx_id=tx_id,
                    unit_id=unit_id,
                    func_code=func_code,
                    func_name=f"Read/Passive (0x{func_code:02x})",
                    source_ip=source_ip,
                    reason="Read-only passive Modbus function permitted",
                    exception_frame=None,
                )
            )
        elif allowed_write_ips and source_ip in allowed_write_ips:
            fname = DANGEROUS_WRITE_FCODES.get(func_code, f"FC 0x{func_code:02x}")
            results.append(
                ModbusInspectionResult(
                    allowed=True,
                    is_valid_modbus=True,
                    tx_id=tx_id,
                    unit_id=unit_id,
                    func_code=func_code,
                    func_name=fname,
                    source_ip=source_ip,
                    reason=f"Authorized HMI IP {source_ip} permitted",
                    exception_frame=None,
                )
            )
        else:
            fname = DANGEROUS_WRITE_FCODES.get(func_code, f"Restricted Function 0x{func_code:02x}")
            exc_frame = build_modbus_exception_frame(tx_id, unit_id, func_code, exception_code=0x01)
            results.append(
                ModbusInspectionResult(
                    allowed=False,
                    is_valid_modbus=True,
                    tx_id=tx_id,
                    unit_id=unit_id,
                    func_code=func_code,
                    func_name=fname,
                    source_ip=source_ip,
                    reason=f"Blocked non-passive Modbus write/control ({fname}, 0x{func_code:02x}) from {source_ip}",
                    exception_frame=exc_frame,
                )
            )

        offset += 6 + length

    return results


def inspect_modbus_frame(
    data: bytes,
    source_ip: str,
    allowed_write_ips: Optional[Set[str]] = None,
) -> ModbusInspectionResult:
    """Inspect a raw Modbus TCP buffer (including multi-frame pipelining) and reject any unsafe frame."""
    results = inspect_modbus_stream(data, source_ip, allowed_write_ips=allowed_write_ips)
    if len(results) == 1:
        return results[0]

    for res in results:
        if not res.allowed:
            return ModbusInspectionResult(
                allowed=False,
                is_valid_modbus=res.is_valid_modbus,
                tx_id=res.tx_id,
                unit_id=res.unit_id,
                func_code=res.func_code,
                func_name=res.func_name,
                source_ip=source_ip,
                reason=f"Blocked pipelined/smuggled Modbus stream ({len(results)} frames): {res.reason}",
                exception_frame=res.exception_frame,
            )

    return results[0]


def build_modbus_block_event(
    result: ModbusInspectionResult,
    host: str = "mock-ot-plc",
) -> AnomalyEvent:
    """Create a deterministic Stage 2 AnomalyEvent for a blocked Modbus write attempt."""
    return AnomalyEvent(
        host=host,
        target_path=f"modbus-tcp://172.28.0.30:502/fc=0x{result.func_code:02x}",
        folder_tier=TierLevel.TIER_1_CRITICAL,
        signals=[AnomalySignalType.OT_MODBUS_WRITE_BLOCKED],
        process_pid=None,
        process_name="ics_intruder",
        process_cmdline=f"modbus fc=0x{result.func_code:02x} ({result.func_name}) src={result.source_ip}",
        source_ip=result.source_ip,
        modified_file_count=1,
        window_seconds=0.0,
        canary_triggered=False,
        challenge_required=False,
        risk_score=98,
        stage=ResponseStage.STAGE_2_KILL,
        action_taken=(
            f"공장 OT Modbus 쓰기 패킷(0x{result.func_code:02x} {result.func_name}) "
            f"인라인 프록시 즉시 차단 완료 (발신지 {result.source_ip})"
        ),
        dry_run=False,
        recoverable_files=[],
        smb_session_quarantined=False,
    )


def parse_modbus_guard_logs(raw_jsonl: str) -> List[Dict[str, Any]]:
    """Parse JSONL audit entries emitted by sandbox modbus_guard_proxy."""
    entries: List[Dict[str, Any]] = []
    for line in raw_jsonl.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return entries


def append_modbus_audit_log(log_path: Path, result: ModbusInspectionResult) -> None:
    """Append JSON audit entry from inline Modbus guard proxy."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "allowed": result.allowed,
        "valid_modbus": result.is_valid_modbus,
        "source_ip": result.source_ip,
        "func_code": f"0x{result.func_code:02x}",
        "func_name": result.func_name,
        "unit_id": result.unit_id,
        "reason": result.reason,
    }
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
