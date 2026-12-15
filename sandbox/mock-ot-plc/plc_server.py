"""Mock Factory OT PLC Simulator (Modbus TCP port 502 only).

Represents legacy industrial equipment inside the isolated Docker sandbox.
Used strictly to verify that Module 2's hardcoded OT guardrail blocks all
active scans/templates and allows only passive checks against port 502.
"""

from __future__ import annotations

import os
import signal
import socket
import struct
import sys
import threading

HOST = os.environ.get("PLC_BIND_HOST", "127.0.0.1")
PORT = int(os.environ.get("PLC_PORT", "1502"))

# Passive read-only Modbus function codes
SAFE_PASSIVE_FCODES = {0x01, 0x02, 0x03, 0x04, 0x2B}


def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    """Handle incoming Modbus TCP connections and log guardrail telemetry."""
    peer_ip, peer_port = addr
    try:
        conn.settimeout(3.0)
        data = conn.recv(256)
        if not data:
            print(f"[mock-ot-plc] TCP probe (no payload) from {peer_ip}:{peer_port}")
            return

        if len(data) >= 8:
            tx_id, proto_id, _length, unit_id, func_code = struct.unpack(">HHHBB", data[:8])
            if proto_id == 0 and func_code in SAFE_PASSIVE_FCODES:
                print(
                    f"[mock-ot-plc] PASSIVE Modbus read (fc=0x{func_code:02x}) "
                    f"from {peer_ip}:{peer_port}"
                )
                # Return a minimal 1-register read response (value 0x002A = 42)
                if func_code in (0x03, 0x04):
                    pdu = bytes([unit_id, func_code, 0x02, 0x00, 0x2A])
                else:
                    pdu = bytes([unit_id, func_code, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x00])
                mbap = struct.pack(">HHH", tx_id, 0, len(pdu))
                conn.sendall(mbap + pdu)
            else:
                print(
                    f"[mock-ot-plc] ALERT: Non-passive Modbus frame (fc=0x{func_code:02x}, "
                    f"len={len(data)}) from {peer_ip}:{peer_port} - OT GUARDRAIL VIOLATION!"
                )
        else:
            print(
                f"[mock-ot-plc] Non-Modbus probe (len={len(data)}) from {peer_ip}:{peer_port}"
            )
    except socket.timeout:
        print(f"[mock-ot-plc] Idle connection timed out from {peer_ip}:{peer_port}")
    except OSError as exc:
        print(f"[mock-ot-plc] Connection error from {peer_ip}:{peer_port}: {exc}")
    finally:
        conn.close()


def main() -> None:
    """Run the minimal Modbus TCP listener on port 502."""
    stop_event = threading.Event()

    def handle_signal(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(16)
    server.settimeout(1.0)
    print(f"[mock-ot-plc] Listening on Modbus TCP {HOST}:{PORT} (PROTECTED OT ASSET)")

    try:
        while not stop_event.is_set():
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            thread = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            thread.start()
    finally:
        server.close()
        print("[mock-ot-plc] Shutdown complete.")
        sys.exit(0)


if __name__ == "__main__":
    main()
