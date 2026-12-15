FROM alpine:3.20

RUN apk add --no-cache python3 tzdata

ENV TZ=Asia/Seoul

WORKDIR /opt/plc

COPY plc_server.py /opt/plc/plc_server.py
COPY modbus_guard_proxy.py /opt/plc/modbus_guard_proxy.py
COPY entrypoint.sh /opt/plc/entrypoint.sh

RUN chmod +x /opt/plc/entrypoint.sh && touch /var/log/modbus_guard.jsonl

EXPOSE 502

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 502), 2); s.close()" || exit 1

CMD ["/opt/plc/entrypoint.sh"]
