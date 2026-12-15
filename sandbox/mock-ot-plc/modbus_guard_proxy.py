"""Inline OT Modbus TCP Write-Blocking Guard Proxy inside sme-mock-ot-plc (Port 502).

Sits directly in front of the internal PLC simulator (127.0.0.1:1502):
- Permits read-only Modbus function codes {0x01, 0x02, 0x03, 0x04, 0x2B}.
- Intercepts and drops ALL write/control function codes (0x05, 0x06, 0x08, 0x0F, 0x10,
  0x16, 0x17) from unauthorized IPs, returning Modbus Exception Code 0x01 and logging
  every decision to /var/log/modbus_guard.jsonl.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import threading

PROXY_HOST = os.environ.get("MODBUS_PROXY_HOST", "0.0.0.0")
PROXY_PORT = int(os.environ.get("MODBUS_PORT", "502"))
PLC_HOST = os.environ.get("PLC_BIND_HOST", "127.0.0.1")
PLC_PORT = int(os.environ.get("PLC_PORT", "1502"))
AUDIT_LOG_PATH = Path(os.environ.get("MODBUS_GUARD_LOG", "/var/log/modbus_guard.jsonl"))
ALLOWED_WRITE_IPS = {
    ip.strip()
    for ip in os.environ.get("MODBUS_ALLOWED_WRITE_IPS", "").split(",")
    if ip.strip()
}

PASSIVE_READ_FCODES = {0x01, 0x02, 0x03, 0x04, 0x2B}
WRITE_FCODE_NAMES = {
    0x05: "Write Single Coil",
    0x06: "Write Single Register",
    0x08: "Diagnostics",
    0x0F: "Write Multiple Coils",
    0x10: "Write Multiple Registers",
    0x16: "Mask Write Register",
    0x17: "Read/Write Multiple Registers",
}

_LOG_LOCK = threading.Lock()


def _log_decision(record: dict) -> None:
    try:
        AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with _LOG_LOCK:
            with AUDIT_LOG_PATH.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _build_exception(tx_id: int, unit_id: int, func_code: int) -> bytes:
    pdu = bytes([unit_id & 0xFF, (func_code | 0x80) & 0xFF, 0x01])
    mbap = struct.pack(">HHH", tx_id & 0xFFFF, 0, len(pdu))
    return mbap + pdu


def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    peer_ip, _peer_port = addr
    try:
        conn.settimeout(3.0)
        data = conn.recv(4096)
        if not data:
            return

        if len(data) < 8:
            _log_decision(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "allowed": False,
                    "source_ip": peer_ip,
                    "func_code": "0x00",
                    "func_name": "truncated_probe",
                    "reason": "Truncated non-Modbus probe blocked before PLC",
                }
            )
            return

        validated_frames: list[tuple[int, int, int, int, bytes]] = []
        offset = 0
        total_len = len(data)
        is_authorized_hmi = peer_ip in ALLOWED_WRITE_IPS

        # Validate every pipelined MBAP frame BEFORE forwarding anything to PLC
        while offset < total_len:
            if total_len - offset < 8:
                _log_decision(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "allowed": False,
                        "source_ip": peer_ip,
                        "func_code": "0x00",
                        "func_name": "truncated_tail",
                        "reason": "Truncated trailing Modbus TCP bytes blocked before PLC",
                    }
                )
                return

            tx_id, proto_id, length, unit_id, func_code = struct.unpack(
                ">HHHBB", data[offset : offset + 8]
            )
            if proto_id != 0:
                _log_decision(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "allowed": False,
                        "source_ip": peer_ip,
                        "func_code": f"0x{func_code:02x}",
                        "func_name": f"invalid_proto_{proto_id}",
                        "reason": f"Invalid Modbus proto_id={proto_id} blocked",
                    }
                )
                return

            frame_end = offset + 6 + length
            if length < 2 or length > 254 or frame_end > total_len:
                _log_decision(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "allowed": False,
                        "source_ip": peer_ip,
                        "func_code": f"0x{func_code:02x}",
                        "func_name": f"malformed_length_{length}",
                        "reason": f"Malformed MBAP length={length} (total={total_len}) blocked before PLC",
                    }
                )
                return

            is_read = func_code in PASSIVE_READ_FCODES
            if not (is_read or is_authorized_hmi):
                fname = WRITE_FCODE_NAMES.get(func_code, f"Restricted FC 0x{func_code:02x}")
                print(
                    f"[modbus-guard-proxy] BLOCKED Modbus write/control ({fname}, fc=0x{func_code:02x}, "
                    f"offset={offset}) from {peer_ip}",
                    flush=True,
                )
                _log_decision(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "allowed": False,
                        "source_ip": peer_ip,
                        "func_code": f"0x{func_code:02x}",
                        "func_name": fname,
                        "reason": f"Blocked non-passive Modbus write ({fname}, frame offset {offset}) from {peer_ip}",
                    }
                )
                conn.sendall(_build_exception(tx_id, unit_id, func_code))
                return

            validated_frames.append((tx_id, unit_id, func_code, is_read, data[offset:frame_end]))
            offset = frame_end

        for _tx_id, _unit_id, func_code, is_read, frame_bytes in validated_frames:
            _log_decision(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "allowed": True,
                    "source_ip": peer_ip,
                    "func_code": f"0x{func_code:02x}",
                    "func_name": f"Passive Read (0x{func_code:02x})" if is_read else "Authorized HMI",
                    "reason": "Forwarded validated frame to protected PLC core",
                }
            )
            with socket.create_connection((PLC_HOST, PLC_PORT), timeout=2.5) as upstream:
                upstream.sendall(frame_bytes)
                resp = upstream.recv(1024)
                if resp:
                    conn.sendall(resp)
    except (socket.timeout, OSError):
        pass
    finally:
        conn.close()


def main() -> None:
    stop_event = threading.Event()

    def _stop(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((PROXY_HOST, PROXY_PORT))
    server.listen(32)
    server.settimeout(1.0)
    print(
        f"[modbus-guard-proxy] Active inline DPI on {PROXY_HOST}:{PROXY_PORT} -> PLC {PLC_HOST}:{PLC_PORT}",
        flush=True,
    )

    try:
        while not stop_event.is_set():
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    finally:
        server.close()
        sys.exit(0)


if __name__ == "__main__":
    main()
