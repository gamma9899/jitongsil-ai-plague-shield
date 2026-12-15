#!/bin/sh
set -eu

python3 -u /opt/plc/plc_server.py &
PLC_PID=$!

for _i in $(seq 1 20); do
    if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 1502), 1); s.close()" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

trap 'kill "$PLC_PID" 2>/dev/null || true; exit 0' TERM INT
exec python3 -u /opt/plc/modbus_guard_proxy.py
